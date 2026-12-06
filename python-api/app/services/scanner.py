import asyncio
import ipaddress
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import httpx
from fastapi import HTTPException

from app.config import Settings
from app.quota import scan_quota
from app.services import abuseipdb, otx, threatfox, urlhaus, virustotal
from app.services.common import key_is_configured, unavailable
from app.validation import Indicator

logger = logging.getLogger("scamshield.scanner")
DNS_RESOLUTION_TIMEOUT_SECONDS = 2.0
EVIDENCE_SEVERITY_RANK = {"informational": 0, "suspicious": 1, "malicious": 2}

PROVIDER_CONFIG = (
    ("urlhaus", urlhaus, "urlhaus_auth_key"),
    ("threatfox", threatfox, "threatfox_auth_key"),
    ("otx", otx, "otx_api_key"),
    ("abuseipdb", abuseipdb, "abuseipdb_api_key"),
    ("virustotal", virustotal, "virustotal_api_key"),
)


def _heuristics(indicator: Indicator) -> tuple[int, list[dict[str, Any]]]:
    if indicator.kind == "ip":
        return 0, []

    host = indicator.hostname or indicator.value
    score = 0
    evidence: list[dict[str, Any]] = []

    def add(code: str, points: int, description: str) -> None:
        nonlocal score
        score += points
        evidence.append(
            {
                "indicator": indicator.value,
                "category": code,
                "severity": "suspicious",
                "description": description,
                "points": points,
                "risk_points": points,
                "source_providers": ["ScamShield URL heuristics"],
            }
        )

    if indicator.kind == "url":
        parsed = urlsplit(indicator.value)
        if parsed.scheme == "http":
            add("unencrypted_http", 8, "The URL uses HTTP rather than HTTPS.")
        if parsed.port:
            add("nonstandard_port", 5, "The URL uses a non-default network port.")
        if len(indicator.value) > 180:
            add("long_url", 5, "The URL is unusually long.")
        url_tokens = set(re.findall(r"[a-z0-9]+", f"{parsed.hostname or ''}{parsed.path}".lower()))
        if url_tokens.intersection(
            {"account", "authenticate", "authentication", "login", "password", "security", "signin", "verify", "verification"}
        ):
            add(
                "account_verification_language",
                8,
                "The URL uses account-access or verification wording. This is a weak contextual signal, not proof of abuse.",
            )
        if any(
            key.lower() in {"redirect", "redirect_url", "return", "returnto", "continue", "next", "target"}
            for key, _value in parse_qsl(parsed.query)
        ):
            add("redirect_parameter", 5, "The URL includes a parameter commonly used to redirect to another destination.")
    if any(label.startswith("xn--") for label in host.split(".")):
        add("internationalized_hostname", 15, "The hostname contains an internationalized (punycode) label.")
    if len(host.split(".")) > 4:
        add("many_subdomains", 8, "The hostname contains an unusually high number of subdomains.")
    return min(score, 30), evidence


async def _resolve_public_ip(hostname: str) -> tuple[str | None, str | None]:
    try:
        records = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(
                hostname,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            ),
            timeout=DNS_RESOLUTION_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        return None, "dns_resolution_timeout"
    except OSError:
        return None, "dns_resolution_failed"

    return _select_public_ip(records)


def _select_public_ip(records: list[tuple[Any, ...]]) -> tuple[str | None, str | None]:
    public_addresses = set()
    saw_non_public_address = False
    for record in records:
        try:
            address = ipaddress.ip_address(record[4][0].split("%", 1)[0])
        except (IndexError, TypeError, ValueError):
            continue
        if address.is_global:
            public_addresses.add(str(address))
        else:
            saw_non_public_address = True

    if not public_addresses:
        error = "non_public_resolution" if saw_non_public_address else "dns_resolution_failed"
        return None, error
    return sorted(public_addresses)[0], None


def _merge_findings(providers: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for result in providers.values():
        for finding in result.get("findings", []):
            indicator = finding.get("indicator")
            category = finding.get("severity")
            if not isinstance(indicator, str) or category not in EVIDENCE_SEVERITY_RANK:
                continue
            finding_points = finding.get("risk_points", 0)
            if type(finding_points) is not int:
                finding_points = 0
            key = indicator.casefold().rstrip("/")
            if key not in merged:
                merged[key] = {
                    **finding,
                    "risk_points": finding_points,
                    "source_providers": [result["provider"]],
                    "categories": [finding["category"]],
                }
                continue
            existing = merged[key]
            if result["provider"] not in existing["source_providers"]:
                existing["source_providers"].append(result["provider"])
            if finding["category"] not in existing["categories"]:
                existing["categories"].append(finding["category"])
            if EVIDENCE_SEVERITY_RANK[category] > EVIDENCE_SEVERITY_RANK[existing["severity"]]:
                existing["severity"] = category
                existing["description"] = finding.get("description", existing["description"])
            existing["risk_points"] = max(
                existing.get("risk_points", 0),
                finding_points,
            )
    return list(merged.values())


async def _scan_abuseipdb(
    indicator: Indicator,
    client: httpx.AsyncClient,
    api_key: str,
    *,
    resolved_ip: str | None = None,
    use_resolved_ip: bool = False,
) -> dict[str, Any]:
    if not key_is_configured(api_key):
        return unavailable("AbuseIPDB", "not_configured")

    if indicator.kind == "ip":
        return await abuseipdb.scan("ip", indicator.value, client, api_key)

    hostname = indicator.hostname
    if not hostname:
        return unavailable("AbuseIPDB", "dns_resolution_failed")
    if use_resolved_ip:
        if not resolved_ip:
            return unavailable("AbuseIPDB", "ipv4_resolution_failed")
        ip_to_check = resolved_ip
    elif indicator.ip:
        ip_to_check = indicator.ip
    else:
        ip_to_check, resolution_error = await _resolve_public_ip(hostname)
        if resolution_error or not ip_to_check:
            return unavailable("AbuseIPDB", resolution_error or "dns_resolution_failed")

    try:
        resolved_address = ipaddress.ip_address(ip_to_check)
    except ValueError:
        return unavailable("AbuseIPDB", "ipv4_resolution_failed")
    if not resolved_address.is_global or resolved_address.version != 4:
        return unavailable("AbuseIPDB", "ipv4_resolution_failed")

    resolved_ip = str(resolved_address)
    result = await abuseipdb.scan("ip", resolved_ip, client, api_key)
    details = result.setdefault("details", {})
    details.update(
        {
            "resolved_hostname": hostname,
            "checked_ip": resolved_ip,
            "scope_note": "IP reputation is for a resolved address and may reflect shared hosting, not the submitted host alone.",
        }
    )
    for finding in result.get("findings", []):
        finding["ip_reputation_severity"] = finding.get("severity")
        finding["severity"] = "informational"
        finding["risk_points"] = min(finding.get("risk_points", 0), 20)
        finding["description"] = (
            f"Resolved {hostname} to {resolved_ip}. {finding.get('description', '')} "
            "This is IP-level reputation for a possibly shared address, not proof that the submitted host is malicious."
        )
    return result


def _provider_risk_score(evidence: list[dict[str, Any]]) -> int:
    points_by_indicator: dict[str, int] = {}
    for item in evidence:
        indicator = item.get("indicator")
        points = item.get("risk_points")
        if not isinstance(indicator, str) or type(points) is not int or points <= 0:
            continue
        key = indicator.casefold().rstrip("/")
        points_by_indicator[key] = max(points_by_indicator.get(key, 0), points)

    scores = sorted(points_by_indicator.values(), reverse=True)
    if not scores:
        return 0
    return min(100, scores[0] + sum(points // 4 for points in scores[1:]))


async def scan_indicator(
    indicator: Indicator,
    client: httpx.AsyncClient,
    settings: Settings,
    *,
    include_virustotal: bool = True,
    reserve_quota: bool = True,
    resolved_ip: str | None = None,
    use_resolved_ip: bool = False,
) -> dict[str, Any]:
    if reserve_quota:
        reserve_scan_quota(settings)

    provider_jobs: list[tuple[str, Any]] = []
    for key, service, setting_name in PROVIDER_CONFIG:
        if key == "virustotal" and not include_virustotal:
            continue
        api_key = getattr(settings, setting_name)
        service_options = {}
        if key == "threatfox":
            service_options["terms_confirmed"] = settings.threatfox_terms_confirmed
        elif key == "virustotal":
            service_options["license_confirmed"] = settings.virustotal_license_confirmed
        if key == "abuseipdb":
            operation = _scan_abuseipdb(
                indicator,
                client,
                api_key,
                resolved_ip=resolved_ip,
                use_resolved_ip=use_resolved_ip,
            )
        else:
            provider_kind = indicator.kind
            provider_value = indicator.value
            if key in {"threatfox", "otx"} and indicator.kind == "url":
                if indicator.ip:
                    provider_kind = "ip"
                    provider_value = indicator.ip
                else:
                    provider_kind = "domain"
                    provider_value = indicator.hostname or indicator.value
            operation = service.scan(
                provider_kind,
                provider_value,
                client,
                api_key,
                **service_options,
            )
        provider_jobs.append((key, operation))

    raw_results = await asyncio.gather(
        *(operation for _key, operation in provider_jobs),
        return_exceptions=True,
    )
    providers: dict[str, dict[str, Any]] = {}
    for (provider_key, _operation), result in zip(
        provider_jobs,
        raw_results,
        strict=True,
    ):
        if isinstance(result, asyncio.CancelledError):
            raise result
        if isinstance(result, Exception):
            logger.warning(
                "Threat provider adapter failed",
                extra={"provider": provider_key, "error_type": type(result).__name__},
            )
            result = unavailable(provider_key, "provider_error")
        providers[provider_key] = result

    provider_evidence = _merge_findings(providers)
    heuristic_score, heuristic_evidence = _heuristics(indicator)
    evidence = provider_evidence + heuristic_evidence
    provider_score = _provider_risk_score(provider_evidence)
    risk_score = min(100, provider_score + heuristic_score)
    uncertainty_floor_applied = indicator.kind == "url" and risk_score == 0
    if uncertainty_floor_applied:
        risk_score = 5
    has_confirmed_malicious = any(
        item["severity"] == "malicious" and item.get("risk_points", 0) >= 80
        for item in provider_evidence
    )

    if has_confirmed_malicious:
        classification = "MALICIOUS"
    elif risk_score >= 30:
        classification = "SUSPICIOUS"
    else:
        applicable_provider_results = [
            result for result in providers.values() if result["status"] != "not_applicable"
        ]
        complete_no_match = (
            any(result["status"] == "no_match" for result in applicable_provider_results)
            and all(result["status"] == "no_match" for result in applicable_provider_results)
            and heuristic_score == 0
        )
        classification = "NO_KNOWN_THREATS" if complete_no_match else "INCONCLUSIVE"

    api_errors = [
        {"provider": result["provider"], "code": result["error"]["code"], "message": result["error"]["message"]}
        for result in providers.values()
        if result["status"] == "unavailable" and result.get("error")
    ]
    unavailable_services = [error["provider"] for error in api_errors]
    evidence_contributions = [
        f"{item['indicator']} ({', '.join(item['source_providers'])}): {item.get('risk_points', 0)}"
        for item in provider_evidence
        if item.get("risk_points", 0) > 0
    ]
    heuristic_contributions = [
        f"{item['category']}: +{item['points']}" for item in heuristic_evidence
    ]
    scan_timestamp = datetime.now(timezone.utc).isoformat()
    return {
        "submitted_indicator": {
            "type": indicator.kind,
            "value": indicator.value,
            "hostname": indicator.hostname,
            "ip": indicator.ip,
        },
        "risk_score": risk_score,
        "risk_classification": classification,
        "providers": providers,
        "evidence": evidence,
        "scan_timestamp": scan_timestamp,
        "api_errors": api_errors,
        "unavailable_services": unavailable_services,
        "recommendations": _recommendations(classification),
        "scoring": {
            "method": "scamshield-evidence-v2",
            "explanation": (
                f"Risk score {risk_score}/100 = provider evidence {provider_score}/100 plus URL "
                f"heuristics {heuristic_score}/30, capped at 100, with a 5-point URL uncertainty "
                f"floor applied: {uncertainty_floor_applied}. For each normalized indicator, "
                "duplicate provider reports contribute only the strongest signal; each additional "
                "distinct indicator contributes 25% of its signal (rounded down). Provider signals: "
                f"{'; '.join(evidence_contributions) if evidence_contributions else 'none'}. "
                f"Heuristics: {'; '.join(heuristic_contributions) if heuristic_contributions else 'none'}. "
                "Signal weights are deterministic evidence strengths, not probabilities. Only evidence "
                "weighted at 80 or above from a high-confidence provider can establish MALICIOUS; "
                "weak associations such as an OTX pulse are informational. No-match and unavailable "
                "checks add no evidence points; a no-match is not confirmation of safety."
            ),
        },
    }


def reserve_scan_quota(settings: Settings) -> None:
    quota_error = scan_quota.reserve(
        settings.scan_rate_per_minute,
        settings.daily_scan_limit,
    )
    if quota_error:
        message = (
            "The daily scan allowance is exhausted."
            if quota_error == "daily_quota_exceeded"
            else "Too many scans were requested. Please try again later."
        )
        raise HTTPException(
            status_code=429,
            detail={"code": quota_error, "message": message},
        )


def _recommendations(classification: str) -> list[str]:
    if classification == "MALICIOUS":
        return [
            "Do not open the indicator or enter information on the associated site.",
            "If you interacted with it, secure affected accounts through their official websites.",
            "Report the indicator to the platform or organization that sent it.",
        ]
    if classification == "SUSPICIOUS":
        return [
            "Avoid interacting with the indicator until you independently verify it.",
            "Contact the relevant organization using a trusted phone number or official website.",
            "Never share passwords, payment details, or verification codes.",
        ]
    if classification == "NO_KNOWN_THREATS":
        return [
            "No known threat match was returned by all applicable providers; this is not a safety guarantee.",
            "Verify the destination through an independent trusted channel before interacting with it.",
        ]
    return [
        "The scan is inconclusive; absence of a match does not establish that the indicator is safe.",
        "Verify the destination through an independent trusted channel before interacting with it.",
    ]
