from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.main import app
from app.quota import ScanQuota
from app.services import scanner, url_scan
from app.services.common import no_match
from app.services.url_fetch import URLExpansion


def test_realtime_scan_endpoint_returns_camel_case_contract_without_live_calls(monkeypatch):
    settings = Settings(
        urlhaus_auth_key="secret-urlhaus-test-value",
        threatfox_auth_key="secret-threatfox-test-value",
        otx_api_key="secret-otx-test-value",
        abuseipdb_api_key="secret-abuseipdb-test-value",
        threatfox_terms_confirmed=True,
    )
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: settings)
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    monkeypatch.setattr(url_scan, "reserve_scan_quota", lambda _settings: None)
    monkeypatch.setattr(
        url_scan,
        "expand_url",
        lambda value: _completed_expansion(value),
    )

    async def no_match_providers(indicator, _client, _settings, **_options):
        return {
            "providers": {
                "urlhaus": no_match("URLhaus"),
                "threatfox": no_match("ThreatFox"),
                "otx": no_match("AlienVault OTX"),
                "abuseipdb": no_match("AbuseIPDB"),
            },
            "evidence": [],
        }

    monkeypatch.setattr(url_scan, "scan_indicator", no_match_providers)

    with TestClient(app) as client:
        response = client.post("/api/scan", json={"url": "https://example.com"})

    assert response.status_code == 200
    result = response.json()
    assert result["submittedUrl"] == "https://example.com"
    assert result["finalUrl"] == "https://example.com/"
    assert result["redirected"] is False
    assert result["resolvedIp"] == "93.184.216.34"
    assert result["verdict"] == "Safe"
    assert result["riskScore"] == 5
    assert "scanTimestamp" in result
    assert set(result["sources"]) == {
        "redirects",
        "urlhaus",
        "threatfox",
        "alienvault_otx",
        "abuseipdb",
        "heuristics",
        "riskAnalysis",
        "errors",
    }
    assert result["sources"]["riskAnalysis"]["thresholds"] == {
        "suspicious": 30,
        "malicious": 80,
    }
    assert "risk_score" not in result
    for secret in (
        "secret-urlhaus-test-value",
        "secret-threatfox-test-value",
        "secret-otx-test-value",
        "secret-abuseipdb-test-value",
    ):
        assert secret not in response.text


def test_realtime_scan_rejects_localhost_before_expansion():
    with TestClient(app) as client:
        response = client.post("/api/scan", json={"url": "http://localhost/admin"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "non_public_domain"


async def _completed_expansion(value):
    return URLExpansion(value, False, 0, "complete", resolved_ip="93.184.216.34")
