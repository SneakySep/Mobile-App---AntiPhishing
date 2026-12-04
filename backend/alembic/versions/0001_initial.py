"""initial schema

Revision ID: 0001_initial
Revises:
Create Date: 2026-11-27
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0001_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

verdict_enum = postgresql.ENUM(
    "SAFE", "SUSPICIOUS", "DANGEROUS", name="verdict_enum", create_type=False
)
report_status_enum = postgresql.ENUM(
    "pending", "confirmed", "rejected", name="report_status_enum", create_type=False
)


def upgrade() -> None:
    bind = op.get_bind()
    verdict_enum.create(bind, checkfirst=True)
    report_status_enum.create(bind, checkfirst=True)

    op.create_table(
        "allowlist_domains",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("domain", sa.String(253), nullable=False, unique=True),
        sa.Column("institution", sa.String(160), nullable=False),
        sa.Column("category", sa.String(40), nullable=False, server_default="bank"),
        sa.Column("is_verified", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("source", sa.String(120), nullable=False, server_default="manual"),
        sa.Column("notes", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_allowlist_domains_domain", "allowlist_domains", ["domain"])
    op.create_index("ix_allowlist_category", "allowlist_domains", ["category"])

    op.create_table(
        "scam_domains",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("domain", sa.String(253), nullable=False, unique=True),
        sa.Column("brand_targeted", sa.String(80), nullable=True),
        sa.Column("category", sa.String(40), nullable=False, server_default="phishing"),
        sa.Column("confidence", sa.Integer, nullable=False, server_default="80"),
        sa.Column("report_count", sa.Integer, nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("is_active", sa.Boolean, nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_scam_domains_domain", "scam_domains", ["domain"])

    op.create_table(
        "scan_logs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("url_hash", sa.String(64), nullable=False),
        sa.Column("registrable_domain", sa.String(253), nullable=True),
        sa.Column("verdict", verdict_enum, nullable=False),
        sa.Column("risk_score", sa.Integer, nullable=False),
        sa.Column("signal_codes", postgresql.JSONB, nullable=False,
                  server_default=sa.text("'[]'::jsonb")),
        sa.Column("source", sa.String(24), nullable=False, server_default="api"),
        sa.Column("country", sa.String(2), nullable=False, server_default="PH"),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_scan_logs_url_hash", "scan_logs", ["url_hash"])
    op.create_index("ix_scan_logs_registrable_domain", "scan_logs", ["registrable_domain"])
    op.create_index("ix_scan_logs_verdict", "scan_logs", ["verdict"])
    op.create_index("ix_scan_logs_created_at", "scan_logs", ["created_at"])
    op.create_index("ix_scan_logs_verdict_created", "scan_logs", ["verdict", "created_at"])
    op.create_index("ix_scan_logs_domain_created", "scan_logs",
                    ["registrable_domain", "created_at"])

    op.create_table(
        "scam_reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("url_hash", sa.String(64), nullable=True),
        sa.Column("normalized_url", sa.Text, nullable=True),
        sa.Column("domain", sa.String(253), nullable=True),
        sa.Column("sender_id", sa.String(64), nullable=True),
        sa.Column("brand_targeted", sa.String(80), nullable=True),
        sa.Column("category", sa.String(40), nullable=False, server_default="smishing"),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("reporter_fingerprint", sa.String(64), nullable=False),
        sa.Column("status", report_status_enum, nullable=False, server_default="pending"),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("url_hash", "reporter_fingerprint", name="uq_report_url_reporter"),
    )
    op.create_index("ix_scam_reports_url_hash", "scam_reports", ["url_hash"])
    op.create_index("ix_scam_reports_domain", "scam_reports", ["domain"])
    op.create_index("ix_scam_reports_sender_id", "scam_reports", ["sender_id"])
    op.create_index("ix_scam_reports_status", "scam_reports", ["status"])
    op.create_index("ix_scam_reports_status_created", "scam_reports", ["status", "created_at"])


def downgrade() -> None:
    op.drop_table("scam_reports")
    op.drop_table("scan_logs")
    op.drop_table("scam_domains")
    op.drop_table("allowlist_domains")

    bind = op.get_bind()
    report_status_enum.drop(bind, checkfirst=True)
    verdict_enum.drop(bind, checkfirst=True)
