"""Promote community reports into the scanner's blocklist.

Community reporting was write-only: reports were accepted and stored, but
nothing ever moved them into `scam_domains`, so reporting had no effect on
future verdicts.

This job groups non-rejected reports by registrable domain and promotes any
domain with at least N distinct reporters. Promotion is idempotent: running it
twice updates the existing `scam_domains` row rather than duplicating it.

Usage::

    python -m app.seed.promote --min-reporters 3
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import UTC, datetime

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.logging import configure_logging, get_logger
from app.db.models import ScamDomain, ScamReport
from app.db.session import SessionFactory, dispose_engine

log = get_logger(__name__)


async def _promote(session: AsyncSession, min_reporters: int) -> dict[str, int]:
    promoted = 0
    updated = 0
    confirmed_reports = 0
    now = datetime.now(UTC)

    rows = await session.execute(
        select(
            ScamReport.domain,
            func.count(func.distinct(ScamReport.reporter_fingerprint)).label("reporters"),
            func.min(ScamReport.category).label("category"),
            func.max(ScamReport.brand_targeted).label("brand"),
        )
        .where(
            ScamReport.domain.is_not(None),
            ScamReport.status != "rejected",
        )
        .group_by(ScamReport.domain)
        .having(
            func.count(func.distinct(ScamReport.reporter_fingerprint)) >= min_reporters
        )
    )

    for domain, reporters, category, brand in rows:
        if not domain:
            continue
        reporters = int(reporters)

        existing = (
            await session.execute(
                select(ScamDomain).where(ScamDomain.domain == domain)
            )
        ).scalar_one_or_none()

        if existing is None:
            session.add(ScamDomain(
                domain=domain,
                brand_targeted=brand,
                category=category or "phishing",
                confidence=min(95, 60 + reporters * 5),
                report_count=reporters,
                first_seen=now,
                last_seen=now,
                is_active=True,
            ))
            promoted += 1
        else:
            existing.report_count = max(existing.report_count, reporters)
            existing.brand_targeted = brand or existing.brand_targeted
            existing.category = category or existing.category
            existing.confidence = min(95, max(existing.confidence, 60 + reporters * 5))
            existing.last_seen = now
            existing.is_active = True
            updated += 1

        result = await session.execute(
            update(ScamReport)
            .where(
                ScamReport.domain == domain,
                ScamReport.status == "pending",
            )
            .values(status="confirmed", reviewed_at=now)
        )
        confirmed_reports += result.rowcount or 0

    return {
        "promoted": promoted,
        "updated": updated,
        "confirmed_reports": confirmed_reports,
    }


async def promote(
    min_reporters: int = 3,
    *,
    session: AsyncSession | None = None,
) -> dict[str, int]:
    """Promote qualifying domains. Returns counts.

    When `session` is supplied (tests, or a caller with its own transaction) the
    work runs on it and the caller controls the commit.
    """
    if session is not None:
        return await _promote(session, min_reporters)

    async with SessionFactory() as own:
        summary = await _promote(own, min_reporters)
        await own.commit()

    log.info("reports_promoted", **summary)
    return summary


async def _main(min_reporters: int) -> None:
    configure_logging()
    try:
        await promote(min_reporters)
    finally:
        await dispose_engine()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--min-reporters",
        type=int,
        default=3,
        help="Distinct reporters required before a domain is blocked (default: 3).",
    )
    args = parser.parse_args()
    if args.min_reporters < 1:
        parser.error("--min-reporters must be at least 1")
    asyncio.run(_main(args.min_reporters))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
