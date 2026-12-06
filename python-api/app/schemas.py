from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class URLScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str = Field(min_length=1, max_length=2048)


class DomainScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    domain: str = Field(min_length=1, max_length=253)


class IPScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    ip: str = Field(min_length=1, max_length=45)


class ScanResponse(BaseModel):
    submitted_indicator: dict[str, str | None]
    risk_score: int = Field(ge=0, le=100)
    risk_classification: Literal[
        "MALICIOUS",
        "SUSPICIOUS",
        "NO_KNOWN_THREATS",
        "INCONCLUSIVE",
    ]
    providers: dict[str, dict[str, Any]]
    evidence: list[dict[str, Any]]
    scan_timestamp: str
    api_errors: list[dict[str, str]]
    unavailable_services: list[str]
    recommendations: list[str]
    scoring: dict[str, str]


class URLAnalysisResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    submitted_url: str = Field(alias="submittedUrl")
    final_url: str = Field(alias="finalUrl")
    redirected: bool
    resolved_ip: str | None = Field(alias="resolvedIp")
    verdict: Literal["Safe", "Suspicious", "Malicious", "Inconclusive"]
    risk_score: int = Field(alias="riskScore", ge=0, le=100)
    sources: dict[str, Any]
    scan_timestamp: str = Field(alias="scanTimestamp")
