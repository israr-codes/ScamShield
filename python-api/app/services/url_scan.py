from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import Settings
from app.services.common import unavailable
from app.services.scanner import reserve_scan_quota, scan_indicator
from app.services.url_fetch import URLExpansion, expand_url
from app.services.url_heuristics import analyze_url
from app.services.url_risk import calculate_url_risk
from app.validation import normalize_url


def _redirect_source(expansion: URLExpansion) -> dict[str, Any]:
    return {
        "status": expansion.status,
        "finalUrl": expansion.final_url,
        "redirected": expansion.redirected,
        "hops": expansion.hops,
        "error": expansion.error,
    }


def _merge_heuristics(submitted: str, final: str, redirected: bool) -> dict[str, Any]:
    urls = [submitted]
    if redirected and final != submitted:
        urls.append(final)

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for url in urls:
        indicator = normalize_url(url)
        analysis = analyze_url(indicator)
        for finding in analysis["findings"]:
            key = ((indicator.hostname or "").casefold(), finding["category"])
            if key in seen:
                continue
            seen.add(key)
            findings.append({**finding, "url": url})

    return {
        "status": "complete",
        "score": min(sum(int(item["points"]) for item in findings), 30),
        "findings": findings,
    }


def _provider_errors(sources: dict[str, Any]) -> list[dict[str, str]]:
    errors = []
    for key, provider in sources.items():
        if not isinstance(provider, dict):
            continue
        error = provider.get("error")
        if isinstance(error, dict) and isinstance(error.get("code"), str):
            errors.append(
                {
                    "source": key,
                    "code": error["code"],
                    "message": str(error.get("message", "The provider did not return a result.")),
                }
            )
    return errors


async def scan_url(
    submitted_url: str,
    client: httpx.AsyncClient,
    settings: Settings,
) -> dict[str, Any]:
    submitted_indicator = normalize_url(submitted_url)
    reserve_scan_quota(settings)

    expansion = await expand_url(submitted_indicator.value)
    provider_url = (
        expansion.final_url
        if expansion.status in {"complete", "incomplete"}
        else submitted_indicator.value
    )
    provider_indicator = normalize_url(provider_url)

    legacy_result = await scan_indicator(
        provider_indicator,
        client,
        settings,
        include_virustotal=False,
        reserve_quota=False,
        resolved_ip=expansion.resolved_ip,
        use_resolved_ip=True,
    )

    heuristic_source = _merge_heuristics(
        submitted_indicator.value,
        provider_url,
        expansion.redirected,
    )
    sources: dict[str, Any] = {
        "redirects": _redirect_source(expansion),
        "urlhaus": legacy_result["providers"].get("urlhaus", unavailable("URLhaus", "provider_error")),
        "threatfox": legacy_result["providers"].get("threatfox", unavailable("ThreatFox", "provider_error")),
        "alienvault_otx": legacy_result["providers"].get(
            "otx",
            unavailable("AlienVault OTX", "provider_error"),
        ),
        "abuseipdb": legacy_result["providers"].get("abuseipdb", unavailable("AbuseIPDB", "provider_error")),
        "heuristics": heuristic_source,
    }
    assessment = calculate_url_risk(
        sources,
        expansion.status,
        suspicious_threshold=settings.suspicious_score_threshold,
        malicious_threshold=settings.malicious_score_threshold,
    )
    sources["riskAnalysis"] = {
        "reasons": assessment["reasons"],
        "confirmedSources": assessment["confirmedSources"],
        "components": assessment["components"],
        "thresholds": assessment["thresholds"],
        "method": assessment["method"],
        "explanation": assessment["explanation"],
    }
    sources["errors"] = _provider_errors(sources)

    return {
        "submittedUrl": submitted_url.strip(),
        "finalUrl": expansion.final_url,
        "redirected": expansion.redirected,
        "resolvedIp": expansion.resolved_ip,
        "verdict": assessment["verdict"],
        "riskScore": assessment["riskScore"],
        "sources": sources,
        "scanTimestamp": datetime.now(timezone.utc).isoformat(),
    }
