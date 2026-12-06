import asyncio
import socket

import httpcore
import httpx

from app.services import url_fetch


def test_follows_redirects_with_head_without_fetching_page_body():
    async def run():
        probes = []

        async def resolve(hostname):
            assert hostname in {"example.com", "cdn.example.net"}
            return "93.184.216.34", None

        async def probe(url, method, address):
            probes.append((url, method, address))
            if url.endswith("/start"):
                return 302, "/final"
            return 200, None

        result = await url_fetch.expand_url(
            "https://example.com/start",
            resolver=resolve,
            probe=probe,
        )
        assert result.status == "complete"
        assert result.final_url == "https://example.com/final"
        assert result.redirected is True
        assert result.hops == 1
        assert result.resolved_ip == "93.184.216.34"
        assert probes == [
            ("https://example.com/start", "HEAD", "93.184.216.34"),
            ("https://example.com/final", "HEAD", "93.184.216.34"),
        ]

    asyncio.run(run())


def test_dns_resolution_prefers_public_ipv4_when_ipv4_and_ipv6_are_available(monkeypatch):
    async def run():
        loop = asyncio.get_running_loop()

        async def getaddrinfo(_hostname, _port, **_kwargs):
            return [
                (
                    socket.AF_INET6,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("2606:4700:4700::1111", 0, 0, 0),
                ),
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("1.1.1.1", 0),
                ),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        assert await url_fetch._resolve_public_address("example.com") == ("1.1.1.1", None)

    asyncio.run(run())


def test_dns_resolution_rejects_mixed_public_and_private_answers(monkeypatch):
    async def run():
        loop = asyncio.get_running_loop()

        async def getaddrinfo(_hostname, _port, **_kwargs):
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("93.184.216.34", 0),
                ),
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    ("10.0.0.8", 0),
                ),
            ]

        monkeypatch.setattr(loop, "getaddrinfo", getaddrinfo)
        assert await url_fetch._resolve_public_address("example.com") == (
            None,
            "non_public_destination",
        )

    asyncio.run(run())


def test_head_unsupported_uses_bounded_get_fallback():
    async def run():
        calls = []

        async def resolve(_hostname):
            return "93.184.216.34", None

        async def probe(_url, method, _address):
            calls.append(method)
            return (405, None) if method == "HEAD" else (200, None)

        result = await url_fetch.expand_url(
            "https://example.com",
            resolver=resolve,
            probe=probe,
        )
        assert result.status == "complete"
        assert calls == ["HEAD", "GET"]

    asyncio.run(run())


def test_detects_redirect_loop():
    async def run():
        async def resolve(_hostname):
            return "93.184.216.34", None

        async def probe(url, _method, _address):
            if url.endswith("/first"):
                return 302, "/second"
            return 302, "/first"

        result = await url_fetch.expand_url(
            "https://example.com/first",
            resolver=resolve,
            probe=probe,
        )
        assert result.status == "blocked"
        assert result.error["code"] == "redirect_loop"
        assert result.redirected is True
        assert result.hops == 1

    asyncio.run(run())


def test_blocks_private_destination_before_connecting():
    async def run():
        calls = []

        async def resolve(hostname):
            if hostname == "example.com":
                return "93.184.216.34", None
            return None, "non_public_destination"

        async def probe(url, _method, _address):
            calls.append(url)
            return 302, "http://127.0.0.1/admin"

        result = await url_fetch.expand_url(
            "https://example.com",
            resolver=resolve,
            probe=probe,
        )
        assert result.status == "blocked"
        assert result.final_url == "http://127.0.0.1/admin"
        assert result.error["code"] == "non_public_destination"
        assert calls == ["https://example.com/"]

    asyncio.run(run())


def test_rejects_localhost_and_caps_redirect_hops():
    async def run():
        calls = []

        async def resolve(_hostname):
            return "93.184.216.34", None

        async def probe(url, _method, _address):
            calls.append(url)
            return 302, f"/hop-{len(calls)}"

        local = await url_fetch.expand_url("http://localhost")
        capped = await url_fetch.expand_url(
            "https://example.com",
            resolver=resolve,
            probe=probe,
        )

        assert local.status == "blocked"
        assert local.error["code"] == "non_public_domain"
        assert capped.status == "incomplete"
        assert capped.error["code"] == "too_many_redirects"
        assert capped.hops == url_fetch.MAX_REDIRECT_HOPS
        assert len(calls) == url_fetch.MAX_REDIRECT_HOPS + 1

    asyncio.run(run())


def test_pinned_backend_connects_to_validated_ip_not_dns_hostname():
    class Backend:
        def __init__(self):
            self.host = None

        async def connect_tcp(self, host, port, **_kwargs):
            self.host = host
            return (host, port)

        async def sleep(self, _seconds):
            return None

    async def run():
        backend = Backend()
        pinned = url_fetch._PinnedNetworkBackend("example.com", "93.184.216.34")
        pinned._backend = backend
        await pinned.connect_tcp("example.com", 443)
        assert backend.host == "93.184.216.34"

        try:
            await pinned.connect_tcp("attacker.example", 443)
        except httpcore.ConnectError:
            pass
        else:
            raise AssertionError("Unexpected host must be rejected before connecting.")

    asyncio.run(run())


def test_pinned_transport_reaches_only_the_resolved_local_test_server():
    async def run():
        received_headers = []

        async def handler(reader, writer):
            request = await reader.readuntil(b"\r\n\r\n")
            received_headers.append(request)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            transport = url_fetch._PinnedHTTPTransport("example.com", "127.0.0.1")
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                trust_env=False,
            ) as client:
                response = await client.get(f"http://example.com:{port}/probe")
            assert response.status_code == 200
            assert received_headers
            assert b"Host: example.com" in received_headers[0]
        finally:
            server.close()
            await server.wait_closed()

    asyncio.run(run())


def test_get_fallback_uses_range_and_does_not_read_response_body(monkeypatch):
    async def run():
        captured_headers = {}

        async def handler(request):
            captured_headers.update(request.headers)
            return httpx.Response(200, content=b"page body must not be read")

        monkeypatch.setattr(
            url_fetch,
            "_PinnedHTTPTransport",
            lambda _hostname, _address: httpx.MockTransport(handler),
        )
        status, _location = await url_fetch._probe(
            "https://example.com/",
            "GET",
            "93.184.216.34",
        )
        assert status == 200
        assert captured_headers["range"] == "bytes=0-0"

    asyncio.run(run())
