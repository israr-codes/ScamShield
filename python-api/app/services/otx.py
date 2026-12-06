from typing import Any
from urllib.parse import quote

import httpx

from app.services.common import detected, get_json, key_is_configured, no_match, unavailable

ENDPOINT = "https://otx.alienvault.com/api/v1/indicators"
PROVIDER = "AlienVault OTX"


def _indicator_path(kind: str, indicator: str) -> str:
    if kind == "url":
        indicator_type = "url"
    elif kind == "domain":
        indicator_type = "domain"
    else:
        indicator_type = "IPv6" if ":" in indicator else "IPv4"
    return f"{ENDPOINT}/{indicator_type}/{quote(indicator, safe='')}/general"


async def scan(
    kind: str,
    indicator: str,
    client: httpx.AsyncClient,
    api_key: str,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")
    payload, error = await get_json(
        client,
        "GET",
        _indicator_path(kind, indicator),
        headers={"X-OTX-API-KEY": api_key},
    )
    if error:
        return unavailable(PROVIDER, error)

    pulse_info = payload.get("pulse_info")
    if not isinstance(pulse_info, dict) or type(pulse_info.get("count")) is not int:
        return unavailable(PROVIDER, "invalid_response")
    count = pulse_info["count"]
    if count < 0:
        return unavailable(PROVIDER, "invalid_response")
    raw_pulses = pulse_info.get("pulses", [])
    if not isinstance(raw_pulses, list):
        return unavailable(PROVIDER, "invalid_response")
    pulses = []
    threat_tags: set[str] = set()
    for pulse in raw_pulses[:10]:
        if not isinstance(pulse, dict):
            continue
        raw_tags = pulse.get("tags", [])
        tags = [
            tag[:120]
            for tag in raw_tags[:20]
            if isinstance(tag, str)
        ] if isinstance(raw_tags, list) else []
        threat_tags.update(tags)
        pulse_detail = {
            key: pulse[key][:240]
            for key in ("name", "author_name", "modified")
            if isinstance(pulse.get(key), str)
        }
        pulse_detail["tags"] = tags
        pulses.append(pulse_detail)
    details = {
        "pulse_count": count,
        "pulses": pulses,
        "threat_tags": sorted(threat_tags),
    }
    if count == 0:
        return no_match(PROVIDER, details)

    finding = {
        "indicator": indicator,
        "category": "otx_pulse_match",
        "severity": "informational",
        "description": (
            f"AlienVault OTX associates this indicator with {count} threat-intelligence pulse(s). "
            "Pulse association alone is not a verified malicious finding."
        ),
        "risk_points": 10,
        "pulse_count": count,
        "threat_tags": details["threat_tags"],
    }
    return detected(PROVIDER, [finding], details)
