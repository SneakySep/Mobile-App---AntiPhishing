"""add client_verdict to scan_logs

Revision ID: 0002_scan_log_client_verdict
Revises: 0001_initial
Create Date: 2026-12-04
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0002_scan_log_client_verdict"
down_revision: str | None = "0001_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "scan_logs",
        sa.Column("client_verdict", sa.String(16), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("scan_logs", "client_verdict")
