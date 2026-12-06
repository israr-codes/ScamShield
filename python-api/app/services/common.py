from typing import Any

import httpx

ERROR_MESSAGES = {
    "not_configured": "Provider credentials are not configured.",
    "rate_limited": "The provider rate limit was reached.",
    "timeout": "The provider request timed out.",
    "authentication_failed": "The provider rejected its configured credentials.",
    "not_found": "The provider has no report available for this indicator.",
    "terms_not_confirmed": "Provider terms or licensing have not been confirmed for this deployment.",
    "dns_resolution_failed": "The hostname could not be resolved.",
    "dns_resolution_timeout": "Hostname resolution timed out.",
    "non_public_resolution": "The hostname did not resolve to a public IP address eligible for AbuseIPDB.",
    "ipv4_resolution_failed": "A public IPv4 address could not be resolved for AbuseIPDB.",
    "provider_error": "The provider request failed.",
    "invalid_response": "The provider returned an invalid response.",
}


def key_is_configured(api_key: str) -> bool:
    value = api_key.strip()
    return bool(value) and not value.lower().startswith("replace_with_")


def unavailable(provider: str, code: str) -> dict[str, Any]:
    return {
        "provider": provider,
        "status": "unavailable",
        "available": False,
        "detections": 0,
        "findings": [],
        "details": {},
        "error": {"code": code, "message": ERROR_MESSAGES.get(code, ERROR_MESSAGES["provider_error"])},
    }


def not_applicable(provider: str) -> dict[str, Any]:
    return {
        "provider": provider,
        "status": "not_applicable",
        "available": None,
        "detections": 0,
        "findings": [],
        "details": {},
        "error": None,
    }


def no_match(provider: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "provider": provider,
        "status": "no_match",
        "available": True,
        "detections": 0,
        "findings": [],
        "details": details or {},
        "error": None,
    }


def detected(
    provider: str,
    findings: list[dict[str, Any]],
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "provider": provider,
        "status": "detected",
        "available": True,
        "detections": len(findings),
        "findings": findings,
        "details": details or {},
        "error": None,
    }


async def get_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    json: dict[str, Any] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        response = await client.request(
            method,
            url,
            headers=headers,
            params=params,
            data=data,
            json=json,
            follow_redirects=False,
        )
    except httpx.TimeoutException:
        return None, "timeout"
    except httpx.RequestError:
        return None, "provider_error"

    if response.status_code == 429:
        return None, "rate_limited"
    if response.status_code in {401, 403}:
        return None, "authentication_failed"
    if response.status_code == 404:
        return None, "not_found"
    if not 200 <= response.status_code < 300:
        return None, "provider_error"
    try:
        payload = response.json()
    except ValueError:
        return None, "invalid_response"
    if not isinstance(payload, dict):
        return None, "invalid_response"
    return payload, None
