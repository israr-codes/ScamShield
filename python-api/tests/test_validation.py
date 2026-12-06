import pytest
from fastapi import HTTPException

from app.validation import normalize_domain, normalize_ip, normalize_url


def test_normalizes_public_url_and_removes_fragment():
    indicator = normalize_url(" HTTPS://Example.COM:443/path#section ")
    assert indicator.value == "https://example.com/path"
    assert indicator.hostname == "example.com"
    assert indicator.ip is None


def test_url_with_literal_public_ip_exposes_ip_indicator():
    indicator = normalize_url("https://8.8.8.8/dns-query")
    assert indicator.hostname == "8.8.8.8"
    assert indicator.ip == "8.8.8.8"


@pytest.mark.parametrize(
    "value",
    [
        "file:///etc/passwd",
        "http://127.0.0.1/",
        "http://[::1]/",
        "https://user:pass@example.com/",
        "http://intranet/",
        "https://example.local/",
    ],
)
def test_rejects_non_web_local_and_credentialed_urls(value):
    with pytest.raises(HTTPException):
        normalize_url(value)


def test_validates_domain_and_ip_indicator_inputs():
    assert normalize_domain("Example.COM.").value == "example.com"
    assert normalize_ip("8.8.8.8").value == "8.8.8.8"
    with pytest.raises(HTTPException):
        normalize_domain("http://example.com")
    with pytest.raises(HTTPException):
        normalize_ip("192.168.1.1")

