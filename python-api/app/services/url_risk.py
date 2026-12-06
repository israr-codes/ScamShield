from typing import Any

from fastapi import HTTPException

from app.validation import normalize_domain, normalize_url

URL_PROVIDER_KEYS = ("urlhaus", "threatfox", "alienvault_otx", "abuseipdb")
CONFIRMING_PROVIDER_KEYS = {"urlhaus", "threatfox"}


def _indicator_key(value: str) -> str:
    try:
        return normalize_url(value).value.casefold().rstrip("/")
    except HTTPException:
        try:
            return normalize_domain(value).value.casefold().rstrip(".")
        except HTTPException:
            return value.strip().casefold().rstrip("/")


def _provider_findings(sources: dict[str, Any]) -> tuple[dict[str, int], set[str]]:
    scores_by_indicator: dict[str, int] = {}
    confirmed_sources: set[str] = set()

    for key in URL_PROVIDER_KEYS:
        provider = sources.get(key, {})
        findings = provider.get("findings", [])
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            indicator = finding.get("indicator")
            points = finding.get("risk_points")
            if not isinstance(indicator, str) or type(points) is not int or points <= 0:
                continue

            normalized = _indicator_key(indicator)
            scores_by_indicator[normalized] = max(scores_by_indicator.get(normalized, 0), points)
            if (
                key in CONFIRMING_PROVIDER_KEYS
                and finding.get("severity") == "malicious"
                and points >= 80
            ):
                confirmed_sources.add(provider.get("provider", key))

    return scores_by_indicator, confirmed_sources


def calculate_url_risk(
    sources: dict[str, Any],
    redirect_status: str,
    *,
    suspicious_threshold: int = 30,
    malicious_threshold: int = 80,
) -> dict[str, Any]:
    if not 1 <= suspicious_threshold < malicious_threshold <= 100:
        raise ValueError("Risk thresholds must satisfy 1 <= suspicious < malicious <= 100.")

    scores_by_indicator, confirmed_sources = _provider_findings(sources)
    provider_scores = sorted(scores_by_indicator.values(), reverse=True)
    provider_score = min(
        100,
        (provider_scores[0] if provider_scores else 0)
        + sum(score // 4 for score in provider_scores[1:]),
    )
    heuristics = sources.get("heuristics", {})
    heuristic_score = heuristics.get("score", 0)
    if type(heuristic_score) is not int:
        heuristic_score = 0
    heuristic_score = min(max(heuristic_score, 0), 30)

    redirects = sources.get("redirects", {})
    redirect_penalty = 5 if redirects.get("redirected") else 0
    blocked_redirect = redirect_status == "blocked"
    if blocked_redirect:
        redirect_penalty = max(redirect_penalty, 20)

    corroboration_points = 5 if len(confirmed_sources) > 1 else 0
    risk_score = min(
        100,
        max(5, provider_score + corroboration_points + heuristic_score + redirect_penalty),
    )
    all_providers_no_match = all(
        isinstance(sources.get(key), dict)
        and sources[key].get("available") is True
        and sources[key].get("status") == "no_match"
        for key in URL_PROVIDER_KEYS
    )

    if confirmed_sources and provider_score >= malicious_threshold:
        verdict = "Malicious"
    elif blocked_redirect or risk_score >= suspicious_threshold:
        verdict = "Suspicious"
    elif (
        redirect_status == "complete"
        and all_providers_no_match
        and heuristic_score == 0
    ):
        verdict = "Safe"
    else:
        verdict = "Inconclusive"

    reasons = [
        f"Threat-intelligence evidence contributes {provider_score} points.",
        f"Local URL characteristics contribute {heuristic_score} points.",
        f"Redirect behavior contributes {redirect_penalty} points.",
    ]
    if corroboration_points:
        reasons.append("Independent URLhaus and ThreatFox matches corroborate the threat.")
    if not confirmed_sources:
        reasons.append("No high-confidence URLhaus or ThreatFox match was returned.")
    if verdict == "Safe":
        reasons.append(
            "All four providers returned no known match, redirect analysis completed, "
            "and no local heuristic findings were identified; this is not a safety guarantee."
        )
    elif verdict == "Inconclusive":
        reasons.append(
            "Available evidence is insufficient for a safe, suspicious, or malicious classification."
        )
    if blocked_redirect:
        reasons.append("The redirect destination was blocked by the scanner's network safety checks.")

    return {
        "riskScore": risk_score,
        "verdict": verdict,
        "reasons": reasons,
        "method": "four-provider-weighted-evidence-v2",
        "explanation": (
            "URLhaus and high-confidence ThreatFox matches can support a malicious verdict; "
            "AlienVault OTX pulse associations and AbuseIPDB IP reputation are supporting "
            "signals only. Findings for the same normalized indicator use the strongest score; "
            "each distinct additional indicator contributes 25% of its score. Heuristics are "
            "capped at 30 points, redirects add 5 points (20 when blocked for network safety), "
            "and a 5-point uncertainty floor is used. Suspicious verdicts start at "
            f"{suspicious_threshold}; Malicious requires a confirming URLhaus or ThreatFox "
            f"finding and a score of at least {malicious_threshold}. Safe requires all four "
            "providers to return no known match, completed redirect analysis, and no heuristic "
            "findings. Unavailable providers are never treated as clean."
        ),
        "confirmedSources": sorted(confirmed_sources),
        "components": {
            "providerEvidence": provider_score,
            "heuristics": heuristic_score,
            "redirects": redirect_penalty,
            "corroboration": corroboration_points,
        },
        "thresholds": {
            "suspicious": suspicious_threshold,
            "malicious": malicious_threshold,
        },
    }
