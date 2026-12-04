"""Application configuration, loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- runtime ---
    environment: Literal["development", "staging", "production", "test"] = "development"
    log_level: str = "INFO"
    api_v1_prefix: str = "/api/v1"
    project_name: str = "SafeLink PH"

    # --- persistence ---
    database_url: str = "postgresql+asyncpg://safelink:safelink_dev_pw@localhost:5432/safelink"
    redis_url: str = "redis://localhost:6379/0"

    # --- threat intel ---
    safe_browsing_api_key: str | None = None
    virustotal_api_key: str | None = None
    threat_intel_timeout_seconds: float = 6.0

    # --- scan policy ---
    scan_cache_ttl_safe_seconds: int = 6 * 60 * 60
    scan_cache_ttl_malicious_seconds: int = 24 * 60 * 60
    redirect_max_hops: int = Field(default=5, ge=1, le=10)
    redirect_timeout_seconds: float = Field(default=5.0, gt=0, le=30)
    whois_min_domain_age_days: int = Field(default=30, ge=0)
    max_url_length: int = 2048

    # --- rate limits ---
    rate_limit_scan_per_minute: int = 30
    rate_limit_report_per_hour: int = 10
    trust_proxy_headers: bool = False

    # --- privacy ---
    # Dedicated salt for the reporter IP fingerprint. Never reuse an API key
    # here: rotating it would break dedupe, and a known default makes the hash
    # trivially reversible. Production refuses to boot with the dev default.
    report_fingerprint_salt: str = "safelink-ph-report-salt-dev"

    # --- scoring thresholds ---
    verdict_suspicious_threshold: int = 40
    verdict_dangerous_threshold: int = 70

    @field_validator("safe_browsing_api_key", "virustotal_api_key", mode="before")
    @classmethod
    def _blank_to_none(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("report_fingerprint_salt", mode="before")
    @classmethod
    def _strip_salt(cls, value: object) -> object:
        return value.strip() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _require_production_secrets(self) -> Settings:
        if self.is_production and self.report_fingerprint_salt in (
            "",
            "safelink-ph-report-salt-dev",
        ):
            raise ValueError(
                "REPORT_FINGERPRINT_SALT must be set to a unique value in production."
            )
        return self

    @property
    def threat_intel_enabled(self) -> bool:
        return bool(self.safe_browsing_api_key or self.virustotal_api_key)

    @property
    def is_production(self) -> bool:
        return self.environment == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
