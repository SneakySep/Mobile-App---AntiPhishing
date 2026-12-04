"""Pydantic v2 request/response contracts.

The scan request schema is intentionally minimal: `url` plus optional
corroborating context. There is no `message` field and there never will be —
the client strips message text on-device before calling.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.config import settings


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str = Field(
        ...,
        min_length=4,
        max_length=settings.max_url_length,
        description="The single normalized URL to scan. Never the surrounding message.",
        examples=["https://bit.ly/3xYzAbC"],
    )
    urgency_hits: list[str] = Field(
        default_factory=list,
        description=(
            "Optional on-device urgency phrases detected in the message "
            "(e.g. 'na-suspend'). Phrase fragments only, never the message body."
        ),
    )
    client_verdict: Literal["SAFE", "SUSPICIOUS", "DANGEROUS"] | None = Field(
        default=None,
        description="The on-device verdict, for corroboration and telemetry.",
    )
    platform: Literal["android", "ios", "web", "cli", "unknown"] = "unknown"

    @field_validator("url")
    @classmethod
    def _no_whitespace(cls, value: str) -> str:
        if any(ch.isspace() for ch in value):
            raise ValueError("URL must not contain whitespace.")
        return value

    @field_validator("urgency_hits")
    @classmethod
    def _trim_hits(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for hit in value:
            trimmed = hit.strip()
            # Defensive: a client bug must not turn this field into a message dump.
            if trimmed and len(trimmed) <= 60 and trimmed not in cleaned:
                cleaned.append(trimmed)
        return cleaned[:8]


class SignalOut(BaseModel):
    code: str
    weight: int
    reason: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    category: str
    # Structured brand, when the signal identifies one, so the client can
    # localise the chip ("Impersonates GCASH") instead of parsing the reason.
    brand: str | None = None


class ScanDetails(BaseModel):
    model_config = ConfigDict(extra="allow")

    redirect: dict | None = None
    whois: dict | None = None
    tls: dict | None = None
    safe_browsing: dict | None = None
    virustotal: dict | None = None
    ssrf_blocked: str | None = None
    unresolvable: str | None = None


class ScanResponse(BaseModel):
    url: str = Field(description="The normalized URL that was analysed.")
    final_url: str = Field(description="Landing URL after redirect expansion.")
    final_domain: str
    verdict: Literal["SAFE", "SUSPICIOUS", "DANGEROUS"]
    risk_score: int = Field(ge=0, le=100)
    reasons: list[str]
    signals: list[SignalOut]
    allowlisted_institution: str | None = None
    brand_impersonated: str | None = None
    redirect_chain: list[str] = Field(default_factory=list)
    cache_hit: bool = False
    deep_analysis: bool = False
    intel_checked: bool = False
    elapsed_ms: int = 0
    details: ScanDetails = Field(default_factory=ScanDetails)
    ntc_hotline: str = "1555"
    ntc_report_url: str = "https://ntc.gov.ph/consumer-complaints/"


class ReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    url: str | None = Field(default=None, max_length=settings.max_url_length)
    sender_id: str | None = Field(
        default=None, max_length=64,
        description="The SMS sender ID or phone number, e.g. 'GLOBE' or '+639171234567'.",
    )
    brand_targeted: str | None = Field(default=None, max_length=80)
    category: Literal[
        "smishing", "phishing", "quishing", "vishing", "investment_scam", "other"
    ] = "smishing"
    description: str | None = Field(
        default=None, max_length=500,
        description="Optional free-text note. Warn the user not to include OTPs.",
    )

    @model_validator(mode="after")
    def _require_a_target(self) -> ReportRequest:
        if not self.url and not self.sender_id:
            raise ValueError("Provide at least one of: url, sender_id.")
        return self


class ReportResponse(BaseModel):
    report_id: str
    status: Literal["pending", "confirmed", "rejected"]
    message: str
    ntc_hotline: str = "1555"
    ntc_report_url: str = "https://ntc.gov.ph/consumer-complaints/"


class AllowlistEntryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    domain: str
    institution: str
    category: str
    is_verified: bool


class AllowlistResponse(BaseModel):
    version: str
    count: int
    entries: list[AllowlistEntryOut]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    version: str
    database: bool
    cache: bool
    threat_intel: bool
    intel_version: str
    timestamp: datetime
