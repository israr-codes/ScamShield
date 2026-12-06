import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx
from fastapi import HTTPException

from app.validation import normalize_url

MAX_REDIRECT_HOPS = 5
DNS_TIMEOUT_SECONDS = 3.0
CONNECT_TIMEOUT_SECONDS = 3.0
READ_TIMEOUT_SECONDS = 4.0
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
REDIRECT_USER_AGENT = "ScamShield-URL-Reputation-Scanner/1.0"

REDIRECT_ERRORS = {
    "non_public_ip": "Private, reserved, and local IP destinations are blocked.",
    "non_public_domain": "Local and internal hostnames are blocked.",
    "invalid_url": "Only valid absolute HTTP and HTTPS destinations are allowed.",
    "dns_resolution_failed": "The destination hostname could not be resolved.",
    "dns_resolution_timeout": "The destination hostname resolution timed out.",
    "non_public_destination": "Redirects to private, reserved, or internal addresses are blocked.",
    "unsupported_port": "Redirect expansion is limited to standard HTTP and HTTPS ports.",
    "invalid_redirect": "The server returned an invalid or unsupported redirect destination.",
    "missing_location": "The server returned a redirect without a Location header.",
    "redirect_loop": "A redirect loop was detected.",
    "too_many_redirects": "The URL exceeded the five-hop redirect limit.",
    "method_not_supported": "The destination rejected both HEAD and the bounded GET fallback.",
    "timeout": "The destination did not respond within the scanner timeout.",
    "connection_failed": "The destination could not be reached safely.",
    "redirect_error": "Redirect expansion could not be completed.",
}


@dataclass(frozen=True)
class URLExpansion:
    final_url: str
    redirected: bool
    hops: int
    status: str
    error: dict[str, str] | None = None
    resolved_ip: str | None = None


class _PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, hostname: str, address: str) -> None:
        self._hostname = hostname.lower().rstrip(".")
        self._address = address
        self._backend = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        if host.lower().rstrip(".") != self._hostname:
            raise httpcore.ConnectError("The connection host did not match the validated destination.")
        return await self._backend.connect_tcp(
            self._address,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.UnsupportedProtocol("Unix sockets are not supported for URL expansion.")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class _CoreResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self):
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedHTTPTransport(httpx.AsyncBaseTransport):
    def __init__(self, hostname: str, address: str) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            max_connections=1,
            max_keepalive_connections=0,
            network_backend=_PinnedNetworkBackend(hostname, address),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            response = await self._pool.handle_async_request(core_request)
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc), request=request) from exc
        except httpcore.NetworkError as exc:
            raise httpx.NetworkError(str(exc), request=request) from exc
        except httpcore.UnsupportedProtocol as exc:
            raise httpx.UnsupportedProtocol(str(exc), request=request) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.ProtocolError(str(exc), request=request) from exc

        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_CoreResponseStream(response.stream),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def _error(code: str) -> dict[str, str]:
    return {"code": code, "message": REDIRECT_ERRORS.get(code, REDIRECT_ERRORS["redirect_error"])}


async def _resolve_public_address(hostname: str) -> tuple[str | None, str | None]:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        if literal.is_global:
            return str(literal), None
        return None, "non_public_destination"

    try:
        records = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(
                hostname,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            ),
            timeout=DNS_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        return None, "dns_resolution_timeout"
    except OSError:
        return None, "dns_resolution_failed"

    addresses: set[str] = set()
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0].split("%", 1)[0])
        except (IndexError, TypeError, ValueError):
            continue
        if not address.is_global:
            return None, "non_public_destination"
        addresses.add(str(address))

    if not addresses:
        return None, "dns_resolution_failed"
    return sorted(
        addresses,
        key=lambda address: (ipaddress.ip_address(address).version, address),
    )[0], None


async def _probe(url: str, method: str, address: str) -> tuple[int, str | None]:
    parsed = urlsplit(url)
    hostname = parsed.hostname
    if hostname is None:
        raise ValueError("A validated destination must have a hostname.")

    timeout = httpx.Timeout(
        connect=CONNECT_TIMEOUT_SECONDS,
        read=READ_TIMEOUT_SECONDS,
        write=CONNECT_TIMEOUT_SECONDS,
        pool=CONNECT_TIMEOUT_SECONDS,
    )
    transport = _PinnedHTTPTransport(hostname, address)
    async with httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        headers = {"User-Agent": REDIRECT_USER_AGENT}
        if method == "GET":
            headers["Range"] = "bytes=0-0"
        async with client.stream(method, url, headers=headers) as response:
            return response.status_code, response.headers.get("location")


async def expand_url(
    submitted_url: str,
    *,
    resolver=_resolve_public_address,
    probe=_probe,
) -> URLExpansion:
    try:
        initial = normalize_url(submitted_url).value
    except HTTPException as exc:
        return URLExpansion(
            final_url=submitted_url,
            redirected=False,
            hops=0,
            status="blocked",
            error=_error(exc.detail.get("code", "invalid_redirect")),
        )

    current = initial
    visited = {current}
    hops = 0

    while True:
        parsed = urlsplit(current)
        hostname = parsed.hostname
        if hostname is None:
            return URLExpansion(current, hops > 0, hops, "blocked", _error("invalid_redirect"))
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if (parsed.scheme == "http" and port != 80) or (parsed.scheme == "https" and port != 443):
            return URLExpansion(current, hops > 0, hops, "blocked", _error("unsupported_port"))

        address, resolve_error = await resolver(hostname)
        if resolve_error or address is None:
            code = resolve_error or "dns_resolution_failed"
            status = "blocked" if code == "non_public_destination" else "unavailable"
            return URLExpansion(current, hops > 0, hops, status, _error(code))
        try:
            resolved_ip = (
                address
                if ipaddress.ip_address(address).version == 4
                else None
            )
        except ValueError:
            return URLExpansion(
                current,
                hops > 0,
                hops,
                "unavailable",
                _error("dns_resolution_failed"),
            )

        try:
            response_status, location = await probe(current, "HEAD", address)
            if response_status in {405, 501}:
                response_status, location = await probe(current, "GET", address)
        except (httpx.TimeoutException, TimeoutError):
            return URLExpansion(
                current,
                hops > 0,
                hops,
                "unavailable",
                _error("timeout"),
                resolved_ip,
            )
        except (httpx.HTTPError, OSError, httpcore.NetworkError, httpcore.ProtocolError):
            return URLExpansion(
                current,
                hops > 0,
                hops,
                "unavailable",
                _error("connection_failed"),
                resolved_ip,
            )

        if response_status in {405, 501}:
            return URLExpansion(
                current,
                hops > 0,
                hops,
                "unavailable",
                _error("method_not_supported"),
                resolved_ip,
            )
        if response_status not in REDIRECT_STATUS_CODES:
            return URLExpansion(
                current,
                hops > 0,
                hops,
                "complete",
                resolved_ip=resolved_ip,
            )
        if not location:
            return URLExpansion(
                current,
                True,
                hops,
                "unavailable",
                _error("missing_location"),
                resolved_ip,
            )

        destination = urljoin(current, location)
        try:
            next_url = normalize_url(destination).value
        except (HTTPException, ValueError) as exc:
            error_code = (
                exc.detail.get("code")
                if isinstance(exc, HTTPException) and isinstance(exc.detail, dict)
                else None
            )
            if error_code in {"non_public_ip", "non_public_domain"}:
                try:
                    parsed_destination = urlsplit(destination)
                    can_report_destination = (
                        parsed_destination.scheme.lower() in {"http", "https"}
                        and bool(parsed_destination.netloc)
                        and parsed_destination.hostname is not None
                        and parsed_destination.username is None
                        and parsed_destination.password is None
                    )
                except ValueError:
                    can_report_destination = False
                return URLExpansion(
                    destination if can_report_destination else current,
                    True,
                    hops,
                    "blocked",
                    _error("non_public_destination"),
                )
            return URLExpansion(
                current,
                True,
                hops,
                "blocked",
                _error("invalid_redirect"),
            )

        if next_url in visited:
            return URLExpansion(next_url, True, hops, "blocked", _error("redirect_loop"))
        if hops >= MAX_REDIRECT_HOPS:
            next_parts = urlsplit(next_url)
            next_hostname = next_parts.hostname
            if next_hostname is None:
                return URLExpansion(next_url, True, hops, "blocked", _error("invalid_redirect"))
            next_port = next_parts.port or (443 if next_parts.scheme == "https" else 80)
            if (
                (next_parts.scheme == "http" and next_port != 80)
                or (next_parts.scheme == "https" and next_port != 443)
            ):
                return URLExpansion(next_url, True, hops, "blocked", _error("unsupported_port"))
            _address, next_error = await resolver(next_hostname)
            if next_error or _address is None:
                code = next_error or "dns_resolution_failed"
                status = "blocked" if code == "non_public_destination" else "unavailable"
                return URLExpansion(next_url, True, hops, status, _error(code))
            return URLExpansion(
                next_url,
                True,
                hops,
                "incomplete",
                _error("too_many_redirects"),
                _address if ipaddress.ip_address(_address).version == 4 else None,
            )

        visited.add(next_url)
        current = next_url
        hops += 1
