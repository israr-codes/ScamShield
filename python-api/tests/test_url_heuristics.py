from app.services.url_heuristics import analyze_url
from app.validation import normalize_url


def test_legitimate_looking_url_has_no_heuristic_findings():
    result = analyze_url(normalize_url("https://www.google.com/search?q=security"))
    assert result == {"score": 0, "findings": []}


def test_suspicious_host_and_account_language_are_explained_but_not_confirmed():
    result = analyze_url(
        normalize_url("http://paypal-security-verification.example.com/login")
    )
    categories = {finding["category"] for finding in result["findings"]}
    assert {
        "missing_https",
        "brand_impersonation_pattern",
        "sensitive_action_path",
    }.issubset(categories)
    assert result["score"] <= 30
    assert all(finding["severity"] in {"low", "medium", "high"} for finding in result["findings"])


def test_suspicious_tld_subdomains_and_punycode_are_reported():
    result = analyze_url(
        normalize_url("https://a.b.c.xn--e1afmkfd.click/path%zz")
    )
    categories = {finding["category"] for finding in result["findings"]}
    assert {
        "suspicious_tld",
        "excessive_subdomains",
        "punycode_hostname",
        "malformed_percent_encoding",
    }.issubset(categories)


def test_raw_public_ip_is_a_weak_characteristic_not_a_threat_match():
    result = analyze_url(normalize_url("https://8.8.8.8/"))
    assert result["score"] == 12
    assert result["findings"][0]["category"] == "raw_ip_host"


def test_typo_brand_and_deceptive_domain_structure_are_reported_as_heuristics():
    typo = analyze_url(normalize_url("https://paypa1-login.example.com/login"))
    assert "brand_typosquatting_pattern" in {
        finding["category"] for finding in typo["findings"]
    }

    deceptive = analyze_url(normalize_url("https://paypal.com.evil.example.net/"))
    categories = {finding["category"] for finding in deceptive["findings"]}
    assert {
        "brand_impersonation_pattern",
        "misleading_hostname_structure",
    }.issubset(categories)


def test_punycode_unicode_brand_lookalike_is_decoded_and_flagged():
    url = "https://\u0430\u0440\u0440\u04cf\u0435.com/"
    result = analyze_url(normalize_url(url))
    categories = {finding["category"] for finding in result["findings"]}
    assert "unicode_homoglyph" in categories
    assert result["score"] <= 30


def test_encoded_paths_and_query_values_are_analyzed_after_bounded_decoding():
    result = analyze_url(
        normalize_url(
            "https://example.com/%256c%256f%2567%2569%256e"
            "?continue=%252Faccount%252Fverify"
        )
    )
    categories = {finding["category"] for finding in result["findings"]}
    assert {
        "sensitive_action_path",
        "redirect_parameter",
        "double_url_encoding",
    }.issubset(categories)
    assert result["score"] <= 30
