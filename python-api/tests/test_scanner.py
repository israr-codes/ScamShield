import asyncio

import pytest

from app.config import Settings
from app.quota import ScanQuota
from app.services import scanner
from app.services.common import detected, no_match, not_applicable, unavailable
from app.validation import normalize_url


@pytest.fixture(autouse=True)
def mock_dns_resolution(monkeypatch):
    set_dns_resolution(monkeypatch)


def set_dns_resolution(monkeypatch, ip=None, error_code="dns_resolution_failed"):
    async def resolve_public(_hostname):
        return ip, None if ip else error_code

    monkeypatch.setattr(scanner, "_resolve_public_ip", resolve_public)


def configured_settings():
    return Settings(
        urlhaus_auth_key="one",
        threatfox_auth_key="two",
        otx_api_key="three",
        abuseipdb_api_key="four",
        virustotal_api_key="five",
        threatfox_terms_confirmed=True,
        virustotal_license_confirmed=True,
    )


def test_deduplicates_same_threat_indicator_across_providers(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    def threat_match(provider_name):
        async def scan(_kind, _value, _client, _key, **_options):
            return detected(
                provider_name,
                [
                    {
                        "indicator": "https://example.com/bad",
                        "category": "malware",
                        "severity": "malicious",
                        "description": "Threat intelligence match.",
                        "risk_points": 90,
                    }
                ],
            )

        return scan

    async def clean(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    async def not_for_ip(_kind, _value, _client, _key, **_options):
        return not_applicable("Provider")

    set_dns_resolution(monkeypatch, "8.8.8.8")
    monkeypatch.setattr(scanner.urlhaus, "scan", threat_match("URLhaus"))
    monkeypatch.setattr(scanner.threatfox, "scan", threat_match("ThreatFox"))
    monkeypatch.setattr(scanner.otx, "scan", clean)
    monkeypatch.setattr(scanner.abuseipdb, "scan", not_for_ip)
    monkeypatch.setattr(scanner.virustotal, "scan", clean)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com/bad"),
            object(),
            configured_settings(),
        )
    )

    assert result["risk_classification"] == "MALICIOUS"
    assert len(result["evidence"]) == 1
    assert set(result["evidence"][0]["source_providers"]) == {"URLhaus", "ThreatFox"}
    assert result["risk_score"] == 90
    assert result["scoring"]["method"] == "scamshield-evidence-v2"


def test_single_otx_pulse_is_informational_and_does_not_force_suspicious_score(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def clean(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    async def otx_pulse(_kind, value, _client, _key, **_options):
        return detected(
            "AlienVault OTX",
            [
                {
                    "indicator": value,
                    "category": "otx_pulse_match",
                    "severity": "informational",
                    "description": "Pulse association only.",
                    "risk_points": 10,
                }
            ],
        )

    set_dns_resolution(monkeypatch)
    monkeypatch.setattr(scanner.urlhaus, "scan", clean)
    monkeypatch.setattr(scanner.threatfox, "scan", clean)
    monkeypatch.setattr(scanner.otx, "scan", otx_pulse)
    monkeypatch.setattr(scanner.virustotal, "scan", clean)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com"),
            object(),
            configured_settings(),
        )
    )

    assert result["risk_score"] == 10
    assert result["risk_classification"] == "INCONCLUSIVE"
    assert result["evidence"][0]["severity"] == "informational"
    assert "OTX pulse" in result["scoring"]["explanation"]


def test_unavailable_providers_add_no_risk_points(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def failed(provider_name):
        return unavailable(provider_name, "provider_error")

    async def unavailable_scan(_kind, _value, _client, _key, **_options):
        return await failed("Provider")

    set_dns_resolution(monkeypatch)
    monkeypatch.setattr(scanner.urlhaus, "scan", unavailable_scan)
    monkeypatch.setattr(scanner.threatfox, "scan", unavailable_scan)
    monkeypatch.setattr(scanner.otx, "scan", unavailable_scan)
    monkeypatch.setattr(scanner.virustotal, "scan", unavailable_scan)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com"),
            object(),
            configured_settings(),
        )
    )

    assert result["risk_score"] == 5
    assert result["risk_classification"] == "INCONCLUSIVE"
    assert len(result["unavailable_services"]) == 5


def test_unavailable_check_prevents_no_known_threats_classification(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def no_match_scan(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    set_dns_resolution(monkeypatch)
    monkeypatch.setattr(scanner.urlhaus, "scan", no_match_scan)
    monkeypatch.setattr(scanner.threatfox, "scan", no_match_scan)
    monkeypatch.setattr(scanner.otx, "scan", no_match_scan)
    monkeypatch.setattr(scanner.virustotal, "scan", no_match_scan)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com"),
            object(),
            configured_settings(),
        )
    )

    assert result["risk_score"] == 5
    assert result["risk_classification"] == "INCONCLUSIVE"
    assert result["providers"]["abuseipdb"]["status"] == "unavailable"
    assert result["providers"]["abuseipdb"]["error"]["code"] == "dns_resolution_failed"


def test_complete_no_match_is_not_mislabeled_safe(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def no_match_scan(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    set_dns_resolution(monkeypatch, "8.8.8.8")
    monkeypatch.setattr(scanner.urlhaus, "scan", no_match_scan)
    monkeypatch.setattr(scanner.threatfox, "scan", no_match_scan)
    monkeypatch.setattr(scanner.otx, "scan", no_match_scan)
    monkeypatch.setattr(scanner.abuseipdb, "scan", no_match_scan)
    monkeypatch.setattr(scanner.virustotal, "scan", no_match_scan)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://docs.virustotal.com/reference/overview"),
            object(),
            configured_settings(),
        )
    )

    assert result["risk_score"] == 5
    assert result["risk_classification"] == "NO_KNOWN_THREATS"
    assert "not a safety guarantee" in " ".join(result["recommendations"])


@pytest.mark.parametrize(
    ("url", "expected_score", "expected_classification"),
    [
        ("https://www.google.com", 5, "NO_KNOWN_THREATS"),
        ("https://docs.virustotal.com/reference/overview", 5, "NO_KNOWN_THREATS"),
        ("https://paypal-security-verification.example.com/login", 8, "INCONCLUSIVE"),
    ],
)
def test_requested_urls_get_conservative_fixture_results(
    monkeypatch,
    url,
    expected_score,
    expected_classification,
):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    set_dns_resolution(monkeypatch, "8.8.8.8")

    async def no_match_scan(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    for service in (scanner.urlhaus, scanner.threatfox, scanner.otx, scanner.abuseipdb, scanner.virustotal):
        monkeypatch.setattr(service, "scan", no_match_scan)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url(url),
            object(),
            configured_settings(),
        )
    )

    assert result["submitted_indicator"]["value"] == normalize_url(url).value
    assert result["risk_score"] == expected_score
    assert result["risk_classification"] == expected_classification
    assert all(provider["status"] == "no_match" for provider in result["providers"].values())
    if "paypal-security-verification" in url:
        assert any(item["category"] == "account_verification_language" for item in result["evidence"])


def test_suspicious_url_characteristics_are_explained_without_provider_matches(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    indicator = normalize_url(
        "http://a.b.c.xn--e1afmkfd.example.com:8080/"
        + ("longpath" * 25)
        + "?next=/"
    )

    result = asyncio.run(scanner.scan_indicator(indicator, object(), Settings()))

    assert result["risk_score"] == 30
    assert result["risk_classification"] == "SUSPICIOUS"
    categories = {item["category"] for item in result["evidence"]}
    assert {
        "unencrypted_http",
        "nonstandard_port",
        "long_url",
        "redirect_parameter",
        "internationalized_hostname",
        "many_subdomains",
    }.issubset(categories)


def test_host_ip_reputation_is_labeled_and_cannot_confirm_host_maliciousness(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def clean(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    async def abuse_match(kind, value, _client, _key, **_options):
        assert kind == "ip"
        assert value == "93.184.216.34"
        return detected(
            "AbuseIPDB",
            [
                {
                    "indicator": value,
                    "category": "abuseipdb_report",
                    "severity": "malicious",
                    "description": "High IP abuse score.",
                    "risk_points": 80,
                }
            ],
        )

    set_dns_resolution(monkeypatch, "93.184.216.34")
    monkeypatch.setattr(scanner.urlhaus, "scan", clean)
    monkeypatch.setattr(scanner.threatfox, "scan", clean)
    monkeypatch.setattr(scanner.otx, "scan", clean)
    monkeypatch.setattr(scanner.abuseipdb, "scan", abuse_match)
    monkeypatch.setattr(scanner.virustotal, "scan", clean)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com"),
            object(),
            configured_settings(),
        )
    )

    provider = result["providers"]["abuseipdb"]
    assert provider["details"]["checked_ip"] == "93.184.216.34"
    assert provider["findings"][0]["severity"] == "informational"
    assert provider["findings"][0]["risk_points"] == 20
    assert result["risk_score"] == 20
    assert result["risk_classification"] == "INCONCLUSIVE"


def test_abuseipdb_is_supporting_evidence_for_raw_ip_urls(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())

    async def clean_provider(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    async def abuse_match(kind, value, _client, _key, **_options):
        assert kind == "ip"
        assert value == "8.8.8.8"
        return detected(
            "AbuseIPDB",
            [
                {
                    "indicator": value,
                    "category": "abuseipdb_report",
                    "severity": "malicious",
                    "description": "High IP abuse score.",
                    "risk_points": 90,
                }
            ],
        )

    set_dns_resolution(monkeypatch, "8.8.8.8")
    monkeypatch.setattr(scanner.urlhaus, "scan", clean_provider)
    monkeypatch.setattr(scanner.threatfox, "scan", clean_provider)
    monkeypatch.setattr(scanner.otx, "scan", clean_provider)
    monkeypatch.setattr(scanner.abuseipdb, "scan", abuse_match)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://8.8.8.8/"),
            object(),
            configured_settings(),
            include_virustotal=False,
            resolved_ip="8.8.8.8",
            use_resolved_ip=True,
        )
    )

    finding = result["providers"]["abuseipdb"]["findings"][0]
    assert finding["severity"] == "informational"
    assert finding["risk_points"] == 20
    assert result["risk_classification"] != "MALICIOUS"


def test_url_provider_calls_use_final_url_hostname_and_pinned_ipv4(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    observed = {}

    def record(provider_name):
        async def scan(kind, value, *_args, **_options):
            observed[provider_name] = (kind, value)
            return no_match(provider_name)

        return scan

    monkeypatch.setattr(scanner.urlhaus, "scan", record("URLhaus"))
    monkeypatch.setattr(scanner.threatfox, "scan", record("ThreatFox"))
    monkeypatch.setattr(scanner.otx, "scan", record("AlienVault OTX"))

    async def abuseipdb_scan(kind, value, *_args, **_options):
        observed["AbuseIPDB"] = (kind, value)
        return no_match("AbuseIPDB")

    monkeypatch.setattr(scanner.abuseipdb, "scan", abuseipdb_scan)
    monkeypatch.setattr(scanner.virustotal, "scan", record("VirusTotal"))

    url = "https://shop.example.com/checkout"
    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url(url),
            object(),
            configured_settings(),
            resolved_ip="93.184.216.34",
            use_resolved_ip=True,
        )
    )

    assert observed == {
        "URLhaus": ("url", url),
        "ThreatFox": ("domain", "shop.example.com"),
        "AlienVault OTX": ("domain", "shop.example.com"),
        "AbuseIPDB": ("ip", "93.184.216.34"),
        "VirusTotal": ("url", url),
    }
    abuse_details = result["providers"]["abuseipdb"]["details"]
    assert abuse_details["checked_ip"] == "93.184.216.34"
    assert "shared hosting" in abuse_details["scope_note"]

    observed.clear()
    ip_url = "https://8.8.8.8/"
    asyncio.run(
        scanner.scan_indicator(
            normalize_url(ip_url),
            object(),
            configured_settings(),
            resolved_ip="8.8.8.8",
            use_resolved_ip=True,
        )
    )
    assert observed["ThreatFox"] == ("ip", "8.8.8.8")
    assert observed["AlienVault OTX"] == ("ip", "8.8.8.8")


def test_provider_exception_does_not_discard_other_concurrent_results(monkeypatch):
    monkeypatch.setattr(scanner, "scan_quota", ScanQuota())
    set_dns_resolution(monkeypatch, "93.184.216.34")

    async def failing_urlhaus(*_args, **_kwargs):
        raise RuntimeError("mock provider failure")

    async def clean(_kind, _value, _client, _key, **_options):
        return no_match("Provider")

    monkeypatch.setattr(scanner.urlhaus, "scan", failing_urlhaus)
    monkeypatch.setattr(scanner.threatfox, "scan", clean)
    monkeypatch.setattr(scanner.otx, "scan", clean)
    monkeypatch.setattr(scanner.abuseipdb, "scan", clean)
    monkeypatch.setattr(scanner.virustotal, "scan", clean)

    result = asyncio.run(
        scanner.scan_indicator(
            normalize_url("https://example.com/"),
            object(),
            configured_settings(),
        )
    )

    assert result["providers"]["urlhaus"]["status"] == "unavailable"
    assert result["providers"]["urlhaus"]["error"]["code"] == "provider_error"
    assert result["providers"]["threatfox"]["status"] == "no_match"
    assert result["providers"]["otx"]["status"] == "no_match"
