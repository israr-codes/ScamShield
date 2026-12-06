from typing import Any

import httpx

from app.services.common import detected, get_json, key_is_configured, no_match, unavailable

URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"
PROVIDER = "URLhaus"


async def scan(
    kind: str,
    indicator: str,
    client: httpx.AsyncClient,
    api_key: str,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")
    is_url = kind == "url"
    payload, error = await get_json(
        client,
        "POST",
        URL_ENDPOINT if is_url else HOST_ENDPOINT,
        headers={"Auth-Key": api_key},
        data={"url" if is_url else "host": indicator},
    )
    if error:
        return unavailable(PROVIDER, error)

    query_status = payload.get("query_status")
    if query_status in {"no_results", "no_result"}:
        return no_match(PROVIDER, {"query_status": query_status})
    if query_status != "ok":
        return unavailable(PROVIDER, "invalid_response")

    entries = [payload] if is_url else payload.get("urls")
    if not isinstance(entries, list):
        return unavailable(PROVIDER, "invalid_response")

    findings = []
    for entry in entries[:20]:
        if not isinstance(entry, dict):
            return unavailable(PROVIDER, "invalid_response")
        url_value = entry.get("url")
        if not isinstance(url_value, str):
            return unavailable(PROVIDER, "invalid_response")
        raw_tags = entry.get("tags")
        tags = raw_tags if isinstance(raw_tags, list) else []
        findings.append(
            {
                "indicator": url_value[:2048],
                "category": str(entry.get("threat") or "malware"),
                "severity": "malicious",
                "description": (
                    "URLhaus lists this URL as a malware or phishing distribution indicator."
                    if is_url
                    else "URLhaus lists this URL under the submitted host; this does not establish that every resource on the host is malicious."
                ),
                "risk_points": 90 if is_url else 45,
                "tags": [tag[:120] for tag in tags if isinstance(tag, str)][:10],
            }
        )
    if not findings:
        return no_match(PROVIDER, {"query_status": "ok"})
    return detected(PROVIDER, findings, {"query_status": "ok"})
