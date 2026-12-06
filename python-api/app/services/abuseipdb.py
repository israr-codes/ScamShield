from typing import Any

import httpx

from app.services.common import (
    detected,
    get_json,
    key_is_configured,
    no_match,
    not_applicable,
    unavailable,
)

ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
PROVIDER = "AbuseIPDB"


async def scan(
    kind: str,
    indicator: str,
    client: httpx.AsyncClient,
    api_key: str,
) -> dict[str, Any]:
    if kind != "ip":
        return not_applicable(PROVIDER)
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")

    payload, error = await get_json(
        client,
        "GET",
        ENDPOINT,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": indicator, "maxAgeInDays": "90"},
    )
    if error:
        return unavailable(PROVIDER, error)

    data = payload.get("data")
    if not isinstance(data, dict):
        return unavailable(PROVIDER, "invalid_response")
    confidence = data.get("abuseConfidenceScore")
    reports = data.get("totalReports")
    if (
        type(confidence) is not int
        or not 0 <= confidence <= 100
        or type(reports) is not int
        or reports < 0
    ):
        return unavailable(PROVIDER, "invalid_response")
    details = {
        "abuse_confidence_score": confidence,
        "total_reports": reports,
        "country_code": data.get("countryCode") if isinstance(data.get("countryCode"), str) else None,
        "isp": data.get("isp") if isinstance(data.get("isp"), str) else None,
    }
    if confidence <= 0:
        return no_match(PROVIDER, details)

    if confidence >= 90 and reports >= 10:
        severity = "malicious"
        risk_points = 80
    elif confidence >= 50:
        severity = "suspicious"
        risk_points = min(70, max(35, confidence * 7 // 10))
    else:
        severity = "informational"
        risk_points = max(10, confidence // 2)
    finding = {
        "indicator": indicator,
        "category": "abuseipdb_report",
        "severity": severity,
        "description": f"AbuseIPDB reports an abuse confidence score of {confidence} from {reports} report(s).",
        "risk_points": risk_points,
        **details,
    }
    return detected(PROVIDER, [finding], details)
