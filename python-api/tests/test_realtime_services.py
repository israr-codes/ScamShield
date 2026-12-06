import asyncio
import base64
import json
from urllib.parse import parse_qs

import httpx

from app.config import Settings
from app.quota import ScanQuota
from app.services import google_safe_browsing, virustotal


def test_google_safe_browsing_match_and_request_payload():
    async def run():
        safe_browsing_test_url = "http://testsafebrowsing.appspot.com/s/phishing.html"

        async def handler(request):
            assert request.url.host == "safebrowsing.googleapis.com"
            assert request.url.params["key"] == "private-test-key"
            payload = json.loads(request.content)
            assert payload["threatInfo"]["threatEntries"] == [{"url": safe_browsing_test_url}]
            assert "MALWARE" in payload["threatInfo"]["threatTypes"]
            return httpx.Response(
                200,
                json={
                    "matches": [
                        {
                            "threatType": "SOCIAL_ENGINEERING",
                            "threat": {"url": safe_browsing_test_url},
                        }
                    ]
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await google_safe_browsing.scan(
                safe_browsing_test_url,
                client,
                "private-test-key",
            )
        assert result["status"] == "detected"
        assert result["threatMatch"] is True
        assert result["threatTypes"] == ["SOCIAL_ENGINEERING"]
        assert result["matchedUrl"] == safe_browsing_test_url
        assert "private-test-key" not in json.dumps(result)

    asyncio.run(run())


def test_google_safe_browsing_distinguishes_no_match_timeout_and_rate_limit():
    async def run():
        async def no_match_handler(_request):
            return httpx.Response(200, json={})

        async with httpx.AsyncClient(transport=httpx.MockTransport(no_match_handler)) as client:
            clean = await google_safe_browsing.scan("https://example.com/", client, "test-key")
        assert clean["status"] == "no_match"
        assert clean["threatMatch"] is False

        async def timeout_handler(_request):
            raise httpx.ReadTimeout("mock provider timeout")

        async with httpx.AsyncClient(transport=httpx.MockTransport(timeout_handler)) as client:
            timed_out = await google_safe_browsing.scan("https://example.com/", client, "test-key")
        assert timed_out["status"] == "unavailable"
        assert timed_out["error"]["code"] == "timeout"
        assert timed_out["threatMatch"] is None

        async def limited_handler(_request):
            return httpx.Response(429, json={"error": "quota"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(limited_handler)) as client:
            limited = await google_safe_browsing.scan("https://example.com/", client, "test-key")
        assert limited["status"] == "unavailable"
        assert limited["error"]["code"] == "rate_limited"

    asyncio.run(run())


def test_google_safe_browsing_key_is_loaded_from_environment(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_KEY", "environment-test-key")
    assert Settings(_env_file=None).google_safe_browsing_key == "environment-test-key"


def test_virustotal_uses_urlsafe_identifier_submits_and_polls(monkeypatch):
    async def run():
        url = "https://example.com/path?next=https%3A%2F%2Fexample.net"
        expected_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        calls = []
        monkeypatch.setattr(virustotal, "request_quota", ScanQuota())

        async def no_sleep(_seconds):
            return None

        monkeypatch.setattr(virustotal.asyncio, "sleep", no_sleep)

        async def handler(request):
            calls.append((request.method, request.url.path))
            if request.method == "GET" and request.url.path == f"/api/v3/urls/{expected_id}":
                return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
            if request.method == "POST" and request.url.path == "/api/v3/urls":
                form = parse_qs(request.content.decode())
                assert form["url"] == [url]
                assert request.headers["x-apikey"] == "private-test-key"
                return httpx.Response(200, json={"data": {"id": "analysis-123"}})
            if request.url.path == "/api/v3/analyses/analysis-123":
                if sum(path.endswith("/analysis-123") for _method, path in calls) == 1:
                    return httpx.Response(
                        200,
                        json={"data": {"attributes": {"status": "queued"}}},
                    )
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "attributes": {
                                "status": "completed",
                                "stats": {
                                    "malicious": 2,
                                    "suspicious": 1,
                                    "harmless": 12,
                                    "undetected": 5,
                                },
                            }
                        }
                    },
                )
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await virustotal.scan_url_realtime(
                url,
                client,
                "private-test-key",
                license_confirmed=True,
            )
        assert result["status"] == "detected"
        assert result["scanStatus"] == "completed"
        assert result["statistics"]["malicious"] == 2
        assert result["statistics"]["total"] == 20
        assert len(calls) == 4
        assert "private-test-key" not in json.dumps(result)

    asyncio.run(run())


def test_virustotal_pending_analysis_is_not_a_clean_result(monkeypatch):
    async def run():
        url = "https://unknown.example/"
        resource_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        monkeypatch.setattr(virustotal, "request_quota", ScanQuota())

        async def no_sleep(_seconds):
            return None

        monkeypatch.setattr(virustotal.asyncio, "sleep", no_sleep)

        async def handler(request):
            if request.method == "GET" and request.url.path == f"/api/v3/urls/{resource_id}":
                return httpx.Response(404, json={"error": {"code": "NotFoundError"}})
            if request.method == "POST":
                return httpx.Response(200, json={"data": {"id": "analysis-pending"}})
            return httpx.Response(
                200,
                json={"data": {"attributes": {"status": "queued"}}},
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await virustotal.scan_url_realtime(
                url,
                client,
                "private-test-key",
                license_confirmed=True,
            )
        assert result["status"] == "pending"
        assert result["available"] is True
        assert result["scanStatus"] == "pending"
        assert result["statistics"] is None
        assert result["error"] is None

    asyncio.run(run())


def test_virustotal_rate_limit_is_unavailable_not_clean(monkeypatch):
    async def run():
        monkeypatch.setattr(virustotal, "request_quota", ScanQuota())

        async def rate_limited(_request):
            return httpx.Response(429, json={"error": "quota"})

        async with httpx.AsyncClient(transport=httpx.MockTransport(rate_limited)) as client:
            result = await virustotal.scan_url_realtime(
                "https://example.com/",
                client,
                "private-test-key",
                license_confirmed=True,
            )
        assert result["status"] == "unavailable"
        assert result["error"]["code"] == "rate_limited"
        assert result["scanStatus"] == "unavailable"

    asyncio.run(run())
