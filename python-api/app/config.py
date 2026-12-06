from functools import lru_cache
from pathlib import Path

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT_DIR = Path(__file__).resolve().parents[1]


class Settings(BaseSettings):
    urlhaus_auth_key: str = Field(default="", validation_alias="URLHAUS_AUTH_KEY")
    threatfox_auth_key: str = Field(default="", validation_alias="THREATFOX_AUTH_KEY")
    otx_api_key: str = Field(default="", validation_alias="OTX_API_KEY")
    abuseipdb_api_key: str = Field(default="", validation_alias="ABUSEIPDB_API_KEY")
    virustotal_api_key: str = Field(default="", validation_alias="VIRUSTOTAL_API_KEY")
    google_safe_browsing_key: str = Field(
        default="",
        validation_alias="GOOGLE_SAFE_BROWSING_KEY",
    )
    threatfox_terms_confirmed: bool = Field(
        default=False,
        validation_alias="THREATFOX_TERMS_CONFIRMED",
    )
    virustotal_license_confirmed: bool = Field(
        default=False,
        validation_alias="VIRUSTOTAL_LICENSE_CONFIRMED",
    )
    scan_rate_per_minute: int = Field(
        default=4,
        ge=1,
        le=500,
        validation_alias="SCAMSHIELD_RATE_LIMIT_PER_MINUTE",
    )
    daily_scan_limit: int = Field(
        default=500,
        ge=1,
        le=100000,
        validation_alias="SCAMSHIELD_DAILY_SCAN_LIMIT",
    )
    request_timeout_seconds: float = Field(
        default=8.0,
        ge=1.0,
        le=30.0,
        validation_alias="SCAMSHIELD_REQUEST_TIMEOUT_SECONDS",
    )
    suspicious_score_threshold: int = Field(
        default=30,
        ge=1,
        le=99,
        validation_alias="SCAMSHIELD_SUSPICIOUS_SCORE_THRESHOLD",
    )
    malicious_score_threshold: int = Field(
        default=80,
        ge=2,
        le=100,
        validation_alias="SCAMSHIELD_MALICIOUS_SCORE_THRESHOLD",
    )

    model_config = SettingsConfigDict(
        env_file=ROOT_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    @model_validator(mode="after")
    def validate_score_thresholds(self) -> "Settings":
        if self.suspicious_score_threshold >= self.malicious_score_threshold:
            raise ValueError(
                "The suspicious score threshold must be lower than the malicious score threshold."
            )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
