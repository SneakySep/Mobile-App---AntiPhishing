"""SQLAlchemy models for SafeLink PH.

Design notes
------------
* `scan_logs` is deliberately anonymised: it stores a SHA-256 of the URL, the
  registrable domain, the verdict and signal codes. No full URL, no IP, no
  message text. This is what makes aggregate reporting possible without
  turning the database into a surveillance log.
* `allowlist_domains` holds exact registrable domains only. Subdomain trust is
  derived at query time (`*.gcash.com` matches `gcash.com`), never stored as a
  wildcard string, because wildcard matching is where allowlist bypasses live.
* `scam_domains` is the promotion target for confirmed community reports; the
  scanner reads it as a hard block signal.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Enum,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class AllowlistDomain(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Verified Philippine institution domains. Exact registrable domain match."""

    __tablename__ = "allowlist_domains"

    domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True, index=True)
    institution: Mapped[str] = mapped_column(String(160), nullable=False)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="bank")
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    source: Mapped[str] = mapped_column(String(120), nullable=False, default="manual")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (Index("ix_allowlist_category", "category"),)


class ScamDomain(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """Confirmed malicious domains, promoted from community reports or intel."""

    __tablename__ = "scam_domains"

    domain: Mapped[str] = mapped_column(String(253), nullable=False, unique=True, index=True)
    brand_targeted: Mapped[str | None] = mapped_column(String(80), nullable=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="phishing")
    confidence: Mapped[int] = mapped_column(Integer, nullable=False, default=80)
    report_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class ScanLog(Base, UUIDPrimaryKeyMixin):
    """Anonymised scan telemetry. No URL, no IP, no message body."""

    __tablename__ = "scan_logs"

    url_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    registrable_domain: Mapped[str | None] = mapped_column(String(253), nullable=True, index=True)
    verdict: Mapped[str] = mapped_column(
        Enum("SAFE", "SUSPICIOUS", "DANGEROUS", name="verdict_enum"),
        nullable=False,
        index=True,
    )
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    signal_codes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    source: Mapped[str] = mapped_column(String(24), nullable=False, default="api")
    # The on-device verdict, when the client sent one. Used to measure how often
    # the two engines disagree; null when the client stayed silent.
    client_verdict: Mapped[str | None] = mapped_column(String(16), nullable=True)
    country: Mapped[str] = mapped_column(String(2), nullable=False, default="PH")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False, index=True
    )

    __table_args__ = (
        Index("ix_scan_logs_verdict_created", "verdict", "created_at"),
        Index("ix_scan_logs_domain_created", "registrable_domain", "created_at"),
    )


class ScamReport(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    """User-submitted scam URL / sender ID report awaiting review."""

    __tablename__ = "scam_reports"

    url_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    normalized_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(253), nullable=True, index=True)
    sender_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    brand_targeted: Mapped[str | None] = mapped_column(String(80), nullable=True)
    category: Mapped[str] = mapped_column(String(40), nullable=False, default="smishing")
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    reporter_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(
        Enum("pending", "confirmed", "rejected", name="report_status_enum"),
        nullable=False,
        default="pending",
        index=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        UniqueConstraint("url_hash", "reporter_fingerprint", name="uq_report_url_reporter"),
        Index("ix_scam_reports_status_created", "status", "created_at"),
    )


__all__ = ["AllowlistDomain", "ScamDomain", "ScamReport", "ScanLog"]
