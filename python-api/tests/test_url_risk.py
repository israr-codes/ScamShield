import pytest

from app.services.url_risk import calculate_url_risk


def clean_sources():
    return {
        "redirects": {"status": "complete", "redirected": False},
        "urlhaus": {"status": "no_match", "available": True, "findings": []},
        "threatfox": {"status": "no_match", "available": True, "findings": []},
        "alienvault_otx": {"status": "no_match", "available": True, "findings": []},
        "abuseipdb": {"status": "no_match", "available": True, "findings": []},
        "heuristics": {"score": 0, "findings": []},
    }


def test_safe_verdict_requires_all_four_providers_and_complete_redirect_analysis():
    result = calculate_url_risk(clean_sources(), "complete")
    assert result["verdict"] == "Safe"
    assert result["riskScore"] == 5

    sources = clean_sources()
    sources["threatfox"] = {"status": "unavailable", "available": False}
    assert calculate_url_risk(sources, "complete")["verdict"] == "Inconclusive"


def test_provider_findings_and_weak_heuristics_prevent_safe_verdict():
    sources = clean_sources()
    sources["alienvault_otx"] = {
        "provider": "AlienVault OTX",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "example.com",
                "severity": "informational",
                "risk_points": 10,
            }
        ],
    }
    assert calculate_url_risk(sources, "complete")["verdict"] == "Inconclusive"

    sources = clean_sources()
    sources["heuristics"] = {"score": 14, "findings": [{"category": "weak"}]}
    assert calculate_url_risk(sources, "complete")["verdict"] == "Inconclusive"


def test_confirmed_urlhaus_or_threatfox_evidence_can_support_malicious_verdict():
    sources = clean_sources()
    sources["urlhaus"] = {
        "provider": "URLhaus",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "https://example.com/malware",
                "severity": "malicious",
                "risk_points": 90,
            }
        ],
    }
    result = calculate_url_risk(sources, "complete")
    assert result["verdict"] == "Malicious"
    assert result["riskScore"] == 90

    sources = clean_sources()
    sources["threatfox"] = {
        "provider": "ThreatFox",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "example.com",
                "severity": "malicious",
                "risk_points": 85,
            }
        ],
    }
    assert calculate_url_risk(sources, "complete")["verdict"] == "Malicious"


def test_shared_ip_reputation_cannot_confirm_url_maliciousness():
    sources = clean_sources()
    sources["abuseipdb"] = {
        "provider": "AbuseIPDB",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "8.8.8.8",
                "severity": "informational",
                "risk_points": 20,
            }
        ],
    }
    result = calculate_url_risk(sources, "complete")
    assert result["verdict"] == "Inconclusive"
    assert result["riskScore"] == 20
    assert result["confirmedSources"] == []


def test_duplicate_normalized_indicators_use_the_strongest_provider_signal():
    sources = clean_sources()
    sources["urlhaus"] = {
        "provider": "URLhaus",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "https://example.com:443/bad",
                "severity": "malicious",
                "risk_points": 90,
            }
        ],
    }
    sources["threatfox"] = {
        "provider": "ThreatFox",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "https://EXAMPLE.com/bad",
                "severity": "malicious",
                "risk_points": 85,
            }
        ],
    }
    result = calculate_url_risk(sources, "complete")
    assert result["components"]["providerEvidence"] == 90
    assert result["components"]["corroboration"] == 5
    assert result["riskScore"] == 95


def test_verdict_thresholds_are_configurable_and_explained():
    sources = clean_sources()
    sources["urlhaus"] = {
        "provider": "URLhaus",
        "status": "detected",
        "available": True,
        "findings": [
            {
                "indicator": "https://example.com/bad",
                "severity": "malicious",
                "risk_points": 90,
            }
        ],
    }

    result = calculate_url_risk(
        sources,
        "complete",
        suspicious_threshold=25,
        malicious_threshold=95,
    )
    assert result["verdict"] == "Suspicious"
    assert result["thresholds"] == {"suspicious": 25, "malicious": 95}
    assert "25" in result["explanation"]
    assert "95" in result["explanation"]
    with pytest.raises(ValueError):
        calculate_url_risk(
            sources,
            "complete",
            suspicious_threshold=90,
            malicious_threshold=80,
        )


def test_blocked_redirect_is_suspicious_and_unavailable_data_is_not_clean():
    sources = clean_sources()
    sources["redirects"] = {"status": "blocked", "redirected": True}
    result = calculate_url_risk(sources, "blocked")
    assert result["verdict"] == "Suspicious"
    assert result["riskScore"] >= 20

    sources = clean_sources()
    sources["urlhaus"] = {"status": "unavailable", "available": False}
    assert calculate_url_risk(sources, "incomplete")["verdict"] == "Inconclusive"
