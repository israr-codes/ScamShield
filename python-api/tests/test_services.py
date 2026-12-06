import asyncio
import base64
import json
from urllib.parse import parse_qs

import httpx

from app.services import abuseipdb, otx, threatfox, urlhaus, virustotal


def run_service(service, kind, indicator, handler, key="test-key", **options):
    async def execute():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await service.scan(kind, indicator, client, key, **options)

    return asyncio.run(execute())


def test_urlhaus_normalizes_url_match_and_authenticates():
    def handler(request):
        assert request.url.host == "urlhaus-api.abuse.ch"
        assert request.url.path == "/v1/url/"
        assert request.method == "POST"
        assert request.headers["Auth-Key"] == "test-key"
        assert request.headers["content-type"].startswith("application/x-www-form-urlencoded")
        assert parse_qs(request.content.decode()) == {"url": ["https://example.com/bad"]}
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "url": "https://example.com/bad",
                "threat": "malware_download",
                "tags": ["test"],
            },
        )

    result = run_service(urlhaus, "url", "https://example.com/bad", handler)
    assert result["status"] == "detected"
    assert result["findings"][0]["severity"] == "malicious"
    assert result["findings"][0]["risk_points"] == 90


def test_urlhaus_host_match_is_not_assigned_exact_url_weight():
    def handler(_request):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "urls": [
                    {
                        "url": "https://example.com/bad",
                        "threat": "malware_download",
                        "tags": [],
                    }
                ],
            },
        )

    result = run_service(urlhaus, "domain", "example.com", handler)
    assert result["status"] == "detected"
    assert result["findings"][0]["risk_points"] == 45
    assert "does not establish" in result["findings"][0]["description"]


def test_threatfox_searches_exact_ioc():
    def handler(request):
        assert request.url.host == "threatfox-api.abuse.ch"
        assert request.method == "POST"
        assert request.headers["Auth-Key"] == "test-key"
        assert request.headers["content-type"].startswith("application/json")
        assert json.loads(request.content) == {
            "query": "search_ioc",
            "search_term": "bad.example",
            "exact_match": True,
        }
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "ioc": "bad.example",
                        "threat_type": "botnet_cc",
                        "malware": "example-malware",
                        "confidence_level": 80,
                    }
                ],
            },
        )

    result = run_service(
        threatfox,
        "domain",
        "bad.example",
        handler,
        terms_confirmed=True,
    )
    assert result["status"] == "detected"
    assert result["details"]["query_status"] == "ok"
    assert result["findings"][0]["severity"] == "malicious"
    assert result["findings"][0]["risk_points"] == 85


def test_threatfox_rejects_out_of_range_confidence():
    def handler(_request):
        return httpx.Response(
            200,
            json={
                "query_status": "ok",
                "data": [
                    {
                        "ioc": "bad.example",
                        "confidence_level": 101,
                    }
                ],
            },
        )

    result = run_service(
        threatfox,
        "domain",
        "bad.example",
        handler,
        terms_confirmed=True,
    )
    assert result["status"] == "unavailable"
    assert result["error"]["code"] == "invalid_response"


def test_otx_reads_pulse_count():
    def handler(request):
        assert request.url.path.endswith("/indicators/domain/example.com/general")
        assert request.headers["X-OTX-API-KEY"] == "test-key"
        return httpx.Response(
            200,
            json={
                "pulse_info": {
                    "count": 2,
                    "pulses": [
                        {
                            "name": "Example threat pulse",
                            "author_name": "Analyst",
                            "modified": "2026-01-02T03:04:05",
                            "tags": ["malware", "phishing"],
                        }
                    ],
                }
            },
        )

    result = run_service(otx, "domain", "example.com", handler)
    assert result["status"] == "detected"
    assert result["findings"][0]["pulse_count"] == 2
    assert result["findings"][0]["severity"] == "informational"
    assert result["findings"][0]["risk_points"] == 10
    assert result["details"]["pulses"][0]["name"] == "Example threat pulse"
    assert result["details"]["threat_tags"] == ["malware", "phishing"]
    assert result["findings"][0]["threat_tags"] == ["malware", "phishing"]


def test_abuseipdb_uses_check_endpoint_and_normalizes_score():
    def handler(request):
        assert request.url.path == "/api/v2/check"
        assert request.headers["Key"] == "test-key"
        assert request.url.params["ipAddress"] == "8.8.8.8"
        assert request.url.params["maxAgeInDays"] == "90"
        return httpx.Response(
            200,
            json={
                "data": {
                    "abuseConfidenceScore": 82,
                    "totalReports": 7,
                    "countryCode": "US",
                    "isp": "Example Network",
                }
            },
        )

    result = run_service(abuseipdb, "ip", "8.8.8.8", handler)
    assert result["status"] == "detected"
    assert result["findings"][0]["severity"] == "suspicious"
    assert result["findings"][0]["risk_points"] == 57
    assert result["details"]["country_code"] == "US"
    assert result["details"]["isp"] == "Example Network"


def test_provider_authentication_errors_are_unavailable_not_clean():
    def rejected(_request):
        return httpx.Response(403, json={"message": "invalid credential"})

    result = run_service(urlhaus, "url", "https://example.com/", rejected)
    assert result["status"] == "unavailable"
    assert result["error"]["code"] == "authentication_failed"


def test_abuseipdb_zero_confidence_is_not_a_threat_match_even_with_old_reports():
    def handler(_request):
        return httpx.Response(
            200,
            json={"data": {"abuseConfidenceScore": 0, "totalReports": 242, "countryCode": "US"}},
        )

    result = run_service(abuseipdb, "ip", "8.8.8.8", handler)
    assert result["status"] == "no_match"
    assert result["details"]["total_reports"] == 242


def test_virustotal_gets_a_url_report_without_submitting_or_fetching_the_url():
    expected_id = base64.urlsafe_b64encode(b"https://example.com/").decode("ascii").rstrip("=")

    def handler(request):
        assert request.url.host == "www.virustotal.com"
        assert request.url.path == f"/api/v3/urls/{expected_id}"
        assert request.headers["x-apikey"] == "test-key"
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 1,
                            "suspicious": 0,
                            "harmless": 60,
                            "undetected": 10,
                        },
                    }
                }
            },
        )

    result = run_service(
        virustotal,
        "url",
        "https://example.com/",
        handler,
        license_confirmed=True,
    )
    assert result["status"] == "detected"
    assert result["details"]["malicious_engines"] == 1
    assert result["findings"][0]["severity"] == "informational"
    assert result["findings"][0]["risk_points"] == 15


def test_virustotal_requires_multiple_engine_consensus_for_malicious():
    def handler(_request):
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 6,
                            "suspicious": 0,
                            "harmless": 30,
                            "undetected": 4,
                        }
                    }
                }
            },
        )

    result = run_service(
        virustotal,
        "domain",
        "example.com",
        handler,
        license_confirmed=True,
    )
    assert result["findings"][0]["severity"] == "malicious"
    assert result["findings"][0]["risk_points"] == 85
    assert result["details"]["total_engines"] == 40


def test_rate_limit_and_timeout_are_reported_as_unavailable():
    def limited(_request):
        return httpx.Response(429, json={"error": "quota exceeded"})

    limited_result = run_service(abuseipdb, "ip", "8.8.8.8", limited)
    assert limited_result["status"] == "unavailable"
    assert limited_result["error"]["code"] == "rate_limited"

    def timed_out(_request):
        raise httpx.ReadTimeout("sensitive request context")

    timeout_result = run_service(otx, "domain", "example.com", timed_out)
    assert timeout_result["status"] == "unavailable"
    assert timeout_result["error"]["code"] == "timeout"


def test_missing_provider_reports_are_not_reported_as_clean():
    def missing_report(_request):
        return httpx.Response(404, json={"error": "not found"})

    providers = [
        (urlhaus, "url", "https://example.com/", {}),
        (threatfox, "domain", "example.com", {"terms_confirmed": True}),
        (otx, "domain", "example.com", {}),
        (virustotal, "domain", "example.com", {"license_confirmed": True}),
    ]
    for service, kind, indicator, options in providers:
        result = run_service(service, kind, indicator, missing_report, **options)
        assert result["status"] == "unavailable"
        assert result["error"]["code"] == "not_found"


def test_licensed_provider_calls_require_explicit_terms_confirmation():
    def unexpected_request(_request):
        raise AssertionError("Provider should not be called without terms confirmation.")

    threatfox_result = run_service(threatfox, "ip", "8.8.8.8", unexpected_request)
    virustotal_result = run_service(virustotal, "ip", "8.8.8.8", unexpected_request)
    assert threatfox_result["error"]["code"] == "terms_not_confirmed"
    assert virustotal_result["error"]["code"] == "terms_not_confirmed"


def test_env_example_placeholders_are_not_sent_as_credentials():
    def unexpected_request(_request):
        raise AssertionError("Placeholder credentials must not trigger provider calls.")

    result = run_service(
        urlhaus,
        "url",
        "https://example.com/",
        unexpected_request,
        key="replace_with_urlhaus_key",
    )
    assert result["status"] == "unavailable"
    assert result["error"]["code"] == "not_configured"

