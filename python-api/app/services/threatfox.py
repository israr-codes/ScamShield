from typing import Any

import httpx

from app.services.common import detected, get_json, key_is_configured, no_match, unavailable

ENDPOINT = "https://threatfox-api.abuse.ch/api/v1/"
PROVIDER = "ThreatFox"


async def scan(
    kind: str,
    indicator: str,
    client: httpx.AsyncClient,
    api_key: str,
    terms_confirmed: bool = False,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")
    if not terms_confirmed:
        return unavailable(PROVIDER, "terms_not_confirmed")
    payload, error = await get_json(
        client,
        "POST",
        ENDPOINT,
        headers={"Auth-Key": api_key},
        json={"query": "search_ioc", "search_term": indicator, "exact_match": True},
    )
    if error:
        return unavailable(PROVIDER, error)

    query_status = payload.get("query_status")
    if query_status in {"no_result", "no_results"}:
        return no_match(PROVIDER, {"query_status": query_status})
    entries = payload.get("data")
    if query_status != "ok" or not isinstance(entries, list):
        return unavailable(PROVIDER, "invalid_response")

    findings = []
    for entry in entries[:20]:
        if not isinstance(entry, dict) or not isinstance(entry.get("ioc"), str):
            return unavailable(PROVIDER, "invalid_response")
        confidence = entry.get("confidence_level")
        if confidence is not None and (
            type(confidence) is not int or not 0 <= confidence <= 100
        ):
            return unavailable(PROVIDER, "invalid_response")
        if confidence is None:
            severity = "suspicious"
            risk_points = 45
            confidence_description = "No confidence level was supplied"
        elif confidence >= 80:
            severity = "malicious"
            risk_points = 85
            confidence_description = f"ThreatFox confidence level is {confidence}/100"
        elif confidence >= 50:
            severity = "suspicious"
            risk_points = 50
            confidence_description = f"ThreatFox confidence level is {confidence}/100"
        else:
            severity = "informational"
            risk_points = 15
            confidence_description = f"ThreatFox confidence level is low ({confidence}/100)"
        findings.append(
            {
                "indicator": entry["ioc"][:2048],
                "category": str(entry.get("threat_type") or "malware"),
                "severity": severity,
                "description": (
                    "ThreatFox lists this exact indicator in its threat-intelligence database. "
                    f"{confidence_description}."
                ),
                "risk_points": risk_points,
                "malware": str(entry.get("malware") or "")[:120],
                "confidence_level": confidence,
            }
        )
    if not findings:
        return unavailable(PROVIDER, "invalid_response")
    return detected(PROVIDER, findings, {"query_status": "ok"})
