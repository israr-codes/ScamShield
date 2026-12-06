from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.quota import ScanQuota
from app.services import scanner
from app.services.common import no_match
from app.main import app


def test_health_and_scan_contract_without_provider_keys(monkeypatch):
    monkeypatch.setitem(
        app.dependency_overrides,
        get_settings,
        lambda: Settings(
            urlhaus_auth_key="",
            threatfox_auth_key="",
            otx_api_key="",
            abuseipdb_api_key="",
            virustotal_api_key="",
        ),
    )
    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        response = client.post("/api/scan/url", json={"url": "https://example.com"})
        assert response.status_code == 200
        result = response.json()
        assert result["submitted_indicator"]["value"] == "https://example.com/"
        assert result["risk_classification"] == "INCONCLUSIVE"
        assert len(result["providers"]) == 4
        assert len(result["unavailable_services"]) == 4
        assert result["recommendations"]
        assert result["providers"]["abuseipdb"]["status"] == "unavailable"
        assert all(
            provider["status"] == "unavailable"
            for provider in result["providers"].values()
        )
        assert result["risk_score"] == 5
        assert result["risk_classification"] == "INCONCLUSIVE"


def test_rejects_local_ip_and_incorrect_domain_shape():
    with TestClient(app) as client:
        local_ip = client.post("/api/scan/ip", json={"ip": "127.0.0.1"})
        assert local_ip.status_code == 422
        assert local_ip.json()["error"]["code"] == "non_public_ip"

        invalid_domain = client.post("/api/scan/domain", json={"domain": "https://example.com"})
        assert invalid_domain.status_code == 422
        assert invalid_domain.json()["error"]["code"] == "invalid_domain"


def test_domain_and_ip_scan_routes_return_consistent_contract(monkeypatch):
    monkeypatch.setitem(
        app.dependency_overrides,
        get_settings,
        lambda: Settings(
            urlhaus_auth_key="",
            threatfox_auth_key="",
            otx_api_key="",
            abuseipdb_api_key="",
            virustotal_api_key="",
        ),
    )
    with TestClient(app) as client:
        domain_result = client.post("/api/scan/domain", json={"domain": "Example.COM."})
        ip_result = client.post("/api/scan/ip", json={"ip": "8.8.8.8"})

    assert domain_result.status_code == 200
    assert domain_result.json()["submitted_indicator"]["value"] == "example.com"
    assert domain_result.json()["risk_classification"] == "INCONCLUSIVE"
    assert ip_result.status_code == 200
    assert ip_result.json()["submitted_indicator"]["type"] == "ip"
    assert ip_result.json()["risk_classification"] == "INCONCLUSIVE"


def test_url_route_accepts_no_known_threats_result(monkeypatch):
    settings = Settings(
        urlhaus_auth_key="one",
        threatfox_auth_key="two",
        otx_api_key="three",
        abuseipdb_api_key="four",
        virustotal_api_key="five",
        threatfox_terms_confirmed=True,
        virustotal_license_confirmed=True,
    )
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: settings)

    async def no_match_scan(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    monkeypatch.setattr(scanner.urlhaus, "scan", no_match_scan)
    monkeypatch.setattr(scanner.threatfox, "scan", no_match_scan)
    monkeypatch.setattr(scanner.otx, "scan", no_match_scan)
    monkeypatch.setattr(scanner.abuseipdb, "scan", no_match_scan)

    async def forbidden_virustotal_call(*_args, **_kwargs):
        raise AssertionError("VirusTotal must not be called by the URL scan route.")

    monkeypatch.setattr(scanner.virustotal, "scan", forbidden_virustotal_call)

    async def resolve_public(_hostname):
        return "8.8.8.8", None

    monkeypatch.setattr(scanner, "_resolve_public_ip", resolve_public)
    with TestClient(app) as client:
        response = client.post("/api/scan/url", json={"url": "https://example.com"})

    assert response.status_code == 200
    assert response.json()["risk_classification"] == "NO_KNOWN_THREATS"
    assert response.json()["risk_score"] == 5
    assert set(response.json()["providers"]) == {
        "urlhaus",
        "threatfox",
        "otx",
        "abuseipdb",
    }


def test_scan_quota_applies_when_no_provider_keys_are_configured(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    settings = Settings(
        urlhaus_auth_key="",
        threatfox_auth_key="",
        otx_api_key="",
        abuseipdb_api_key="",
        virustotal_api_key="",
        scan_rate_per_minute=1,
    )
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: settings)

    with TestClient(app) as client:
        first = client.post("/api/scan/url", json={"url": "https://example.com"})
        second = client.post("/api/scan/url", json={"url": "https://example.com"})

    assert first.status_code == 200
    assert second.status_code == 429
    assert second.json()["error"]["code"] == "rate_limited"

