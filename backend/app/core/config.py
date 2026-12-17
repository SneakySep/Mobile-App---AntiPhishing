"""Application configuration, loaded from environment variables."""

from __future__ import annotations

import ipaddress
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

    # --- community reports ---
    # How often to fold confirmed reports into the scanner blocklist. 0 disables
    # the in-process scheduler (run `python -m app.seed.promote` from cron
    # instead). Without one of the two, reports are accepted and never actioned.
    promote_reports_interval_seconds: int = Field(default=900, ge=0)
    promote_min_reporters: int = Field(default=3, ge=1)

    # --- rate limits ---
    rate_limit_scan_per_minute: int = 30
    rate_limit_report_per_hour: int = 10
    # Trust `X-Forwarded-For` at all. Only meaningful behind a proxy; on its own
    # this is not enough, see `trusted_proxies` below.
    trust_proxy_headers: bool = False
    # Peer addresses allowed to supply `X-Forwarded-For`. Accepts exact IPs,
    # CIDR blocks, or "*" for "any peer" (only safe where nothing can reach the
    # app except the proxy, e.g. a private Docker network).
    trusted_proxies: str = "*"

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

    @property
    def trusted_proxy_networks(self) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Parsed `TRUSTED_PROXIES` value.

        An invalid entry is a configuration error, not something to paper over:
        silently trusting nothing (or everything) would either break rate
        limiting or remove it, depending on the mistake.
        """
        raw = self.trusted_proxies.strip()
        if not raw or raw == "*":
            return ()
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for item in raw.split(","):
            candidate = item.strip()
            if not candidate:
                continue
            try:
                networks.append(ipaddress.ip_network(candidate, strict=False))
            except ValueError as exc:
                raise ValueError(
                    f"TRUSTED_PROXIES contains an invalid entry: {candidate!r}"
                ) from exc
        return tuple(networks)


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
