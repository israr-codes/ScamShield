from typing import Any

import httpx

from app.services.common import detected, get_json, key_is_configured, no_match, unavailable

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
PROVIDER = "Google Safe Browsing"
THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]


async def scan(
    url: str,
    client: httpx.AsyncClient,
    api_key: str,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")

    payload, error = await get_json(
        client,
        "POST",
        ENDPOINT,
        params={"key": api_key},
        json={
            "client": {"clientId": "scamshield", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        },
    )
    if error:
        result = unavailable(PROVIDER, error)
        result.update(
            {
                "threatMatch": None,
                "threatTypes": [],
                "matchedUrl": None,
                "checkedUrl": url,
            }
        )
        return result

    raw_matches = payload.get("matches", [])
    if not isinstance(raw_matches, list):
        result = unavailable(PROVIDER, "invalid_response")
        result.update(
            {
                "threatMatch": None,
                "threatTypes": [],
                "matchedUrl": None,
                "checkedUrl": url,
            }
        )
        return result

    findings = []
    for match in raw_matches:
        if not isinstance(match, dict):
            return unavailable(PROVIDER, "invalid_response")
        threat = match.get("threat")
        threat_type = match.get("threatType")
        if (
            not isinstance(threat, dict)
            or not isinstance(threat.get("url"), str)
            or threat_type not in THREAT_TYPES
        ):
            result = unavailable(PROVIDER, "invalid_response")
            result.update(
                {
                    "threatMatch": None,
                    "threatTypes": [],
                    "matchedUrl": None,
                    "checkedUrl": url,
                }
            )
            return result
        findings.append(
            {
                "indicator": threat["url"][:2048],
                "category": str(threat_type).lower(),
                "severity": "malicious",
                "description": f"Google Safe Browsing matched this URL as {threat_type}.",
                "risk_points": 95,
                "threat_type": threat_type,
                "matched_url": threat["url"][:2048],
            }
        )

    if not findings:
        result = no_match(PROVIDER, {"checked_url": url, "threat_types": THREAT_TYPES})
        result.update(
            {
                "threatMatch": False,
                "threatTypes": [],
                "matchedUrl": None,
                "checkedUrl": url,
            }
        )
        return result

    threat_types = sorted({finding["threat_type"] for finding in findings})
    matched_url = findings[0]["matched_url"]
    result = detected(
        PROVIDER,
        findings,
        {
            "checked_url": url,
            "threat_types": threat_types,
            "matched_url": matched_url,
        },
    )
    result.update(
        {
            "threatMatch": True,
            "threatTypes": threat_types,
            "matchedUrl": matched_url,
            "checkedUrl": url,
        }
    )
    return result
