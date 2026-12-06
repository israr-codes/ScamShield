import asyncio
import base64
from typing import Any
from urllib.parse import quote

import httpx

from app.quota import ScanQuota
from app.services.common import detected, get_json, key_is_configured, no_match, unavailable

ENDPOINT = "https://www.virustotal.com/api/v3"
PROVIDER = "VirusTotal"
URL_POLL_ATTEMPTS = 2
URL_POLL_INTERVAL_SECONDS = 1.0
REQUESTS_PER_MINUTE = 4
REQUESTS_PER_DAY = 500
request_quota = ScanQuota()


def _reserve_request() -> bool:
    return request_quota.reserve(REQUESTS_PER_MINUTE, REQUESTS_PER_DAY) is None


def _resource_path(kind: str, indicator: str) -> str:
    if kind == "url":
        return f"{ENDPOINT}/urls/{_url_id(indicator)}"
    if kind == "domain":
        return f"{ENDPOINT}/domains/{quote(indicator, safe='')}"
    return f"{ENDPOINT}/ip_addresses/{quote(indicator, safe='')}"


def _url_id(indicator: str) -> str:
    return base64.urlsafe_b64encode(indicator.encode("utf-8")).decode("ascii").rstrip("=")


def _unavailable_url(error: str, url: str) -> dict[str, Any]:
    result = unavailable(PROVIDER, error)
    result.update(
        {
            "checkedUrl": url,
            "scanStatus": "unavailable",
            "statistics": None,
        }
    )
    return result


def _parse_url_statistics(
    stats: Any,
    url: str,
    scan_status: str,
) -> dict[str, Any] | None:
    if not isinstance(stats, dict) or not stats:
        return None
    counts: dict[str, int] = {}
    for key, value in stats.items():
        if type(value) is not int or value < 0:
            return None
        counts[str(key)] = value
    for key in ("malicious", "suspicious", "harmless", "undetected"):
        counts.setdefault(key, 0)
    counts["total"] = sum(
        value for key, value in counts.items() if key != "total"
    )

    findings: list[dict[str, Any]] = []
    malicious = counts["malicious"]
    suspicious = counts["suspicious"]
    total = counts["total"]
    malicious_ratio = malicious / total if total else 0
    suspicious_ratio = suspicious / total if total else 0
    if malicious:
        if malicious >= 5 and malicious_ratio >= 0.10:
            severity, risk_points = "malicious", 85
        elif malicious >= 2 and malicious_ratio >= 0.05:
            severity, risk_points = "suspicious", 55
        else:
            severity, risk_points = "informational", 20
        findings.append(
            {
                "indicator": url,
                "category": "virustotal_malicious",
                "severity": severity,
                "description": f"{malicious} of {total} VirusTotal engines flagged this URL as malicious.",
                "risk_points": risk_points,
            }
        )
    if suspicious:
        if suspicious >= 3 and suspicious_ratio >= 0.05:
            severity, risk_points = "suspicious", 45
        else:
            severity, risk_points = "informational", 15
        findings.append(
            {
                "indicator": url,
                "category": "virustotal_suspicious",
                "severity": severity,
                "description": f"{suspicious} of {total} VirusTotal engines flagged this URL as suspicious.",
                "risk_points": risk_points,
            }
        )

    status = "detected" if findings else "no_match"
    result = detected(PROVIDER, findings, {}) if findings else no_match(PROVIDER)
    result.update(
        {
            "checkedUrl": url,
            "scanStatus": scan_status,
            "statistics": counts,
            "details": {
                "malicious_ratio": round(malicious_ratio, 4),
                "suspicious_ratio": round(suspicious_ratio, 4),
            },
            "status": status,
        }
    )
    return result


def _analysis_data(payload: dict[str, Any]) -> tuple[str | None, Any]:
    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attributes, dict):
        return None, None
    status = attributes.get("status")
    if not isinstance(status, str):
        return None, None
    return status.lower(), attributes.get("stats")


async def scan_url_realtime(
    url: str,
    client: httpx.AsyncClient,
    api_key: str,
    license_confirmed: bool = False,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return _unavailable_url("not_configured", url)
    if not license_confirmed:
        return _unavailable_url("terms_not_confirmed", url)
    if not _reserve_request():
        return _unavailable_url("rate_limited", url)

    resource_id = _url_id(url)
    payload, error = await get_json(
        client,
        "GET",
        f"{ENDPOINT}/urls/{resource_id}",
        headers={"x-apikey": api_key},
    )
    if error == "not_found":
        if not _reserve_request():
            return _unavailable_url("rate_limited", url)
        payload, error = await get_json(
            client,
            "POST",
            f"{ENDPOINT}/urls",
            headers={"x-apikey": api_key},
            data={"url": url},
        )
        if error:
            return _unavailable_url(error, url)
        data = payload.get("data")
        analysis_id = data.get("id") if isinstance(data, dict) else None
        if not isinstance(analysis_id, str) or not analysis_id:
            return _unavailable_url("invalid_response", url)

        for attempt in range(URL_POLL_ATTEMPTS):
            if not _reserve_request():
                return _unavailable_url("rate_limited", url)
            analysis, error = await get_json(
                client,
                "GET",
                f"{ENDPOINT}/analyses/{quote(analysis_id, safe='')}",
                headers={"x-apikey": api_key},
            )
            if error:
                return _unavailable_url(error, url)
            status, stats = _analysis_data(analysis)
            if status is None:
                return _unavailable_url("invalid_response", url)
            if status == "completed":
                result = _parse_url_statistics(stats, url, status)
                return result or _unavailable_url("invalid_response", url)
            if attempt < URL_POLL_ATTEMPTS - 1:
                await asyncio.sleep(URL_POLL_INTERVAL_SECONDS)

        result = unavailable(PROVIDER, "analysis_pending")
        result.update(
            {
                "checkedUrl": url,
                "scanStatus": "pending",
                "statistics": None,
            }
        )
        result["status"] = "pending"
        result["available"] = True
        result["error"] = None
        return result

    if error:
        return _unavailable_url(error, url)

    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    if not isinstance(attributes, dict):
        return _unavailable_url("invalid_response", url)
    stats = attributes.get("last_analysis_stats")
    if stats is None:
        return _unavailable_url("invalid_response", url)
    result = _parse_url_statistics(stats, url, "completed")
    return result or _unavailable_url("invalid_response", url)


async def scan(
    kind: str,
    indicator: str,
    client: httpx.AsyncClient,
    api_key: str,
    license_confirmed: bool = False,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable(PROVIDER, "not_configured")
    if not license_confirmed:
        return unavailable(PROVIDER, "terms_not_confirmed")
    if not _reserve_request():
        return unavailable(PROVIDER, "rate_limited")

    payload, error = await get_json(
        client,
        "GET",
        _resource_path(kind, indicator),
        headers={"x-apikey": api_key},
    )
    if error:
        return unavailable(PROVIDER, error)

    attributes = payload.get("data", {}).get("attributes")
    stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
    if not isinstance(stats, dict):
        return unavailable(PROVIDER, "invalid_response")
    malicious = stats.get("malicious")
    suspicious = stats.get("suspicious")
    if (
        type(malicious) is not int
        or malicious < 0
        or type(suspicious) is not int
        or suspicious < 0
    ):
        return unavailable(PROVIDER, "invalid_response")

    engine_counts = {}
    for key in ("malicious", "suspicious", "harmless", "undetected", "timeout", "confirmed-timeout", "failure"):
        value = stats.get(key, 0)
        if type(value) is not int or value < 0:
            return unavailable(PROVIDER, "invalid_response")
        engine_counts[key] = value
    total_engines = sum(engine_counts.values())
    malicious_ratio = malicious / total_engines if total_engines else 0
    suspicious_ratio = suspicious / total_engines if total_engines else 0
    details = {
        "malicious_engines": malicious,
        "suspicious_engines": suspicious,
        "harmless_engines": stats.get("harmless") if type(stats.get("harmless")) is int else 0,
        "undetected_engines": stats.get("undetected") if type(stats.get("undetected")) is int else 0,
        "total_engines": total_engines,
        "malicious_ratio": round(malicious_ratio, 4),
        "suspicious_ratio": round(suspicious_ratio, 4),
    }
    findings = []
    if malicious:
        if malicious >= 5 and malicious_ratio >= 0.10:
            severity = "malicious"
            risk_points = 85
        elif malicious >= 2 and malicious_ratio >= 0.05:
            severity = "suspicious"
            risk_points = 55
        else:
            severity = "informational"
            risk_points = 15
        findings.append(
            {
                "indicator": indicator,
                "category": "virustotal_malicious",
                "severity": severity,
                "description": (
                    f"{malicious} of {total_engines} VirusTotal engine(s) flagged this indicator as malicious."
                ),
                "risk_points": risk_points,
            }
        )
    if suspicious:
        if suspicious >= 3 and suspicious_ratio >= 0.05:
            severity = "suspicious"
            risk_points = 45
        else:
            severity = "informational"
            risk_points = 15
        findings.append(
            {
                "indicator": indicator,
                "category": "virustotal_suspicious",
                "severity": severity,
                "description": (
                    f"{suspicious} of {total_engines} VirusTotal engine(s) flagged this indicator as suspicious."
                ),
                "risk_points": risk_points,
            }
        )
    if not findings:
        return no_match(PROVIDER, details)
    return detected(PROVIDER, findings, details)
