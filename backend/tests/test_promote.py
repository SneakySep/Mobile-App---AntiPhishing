"""Promotion of community reports into the scanner's blocklist."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ScamDomain, ScamReport
from app.seed.promote import promote


async def _report(session: AsyncSession, domain: str, fingerprint: str, index: int) -> None:
    session.add(ScamReport(
        url_hash=f"hash-{domain}-{index}",
        domain=domain,
        reporter_fingerprint=fingerprint,
        category="smishing",
    ))


@pytest.mark.asyncio
async def test_promotes_domain_with_enough_distinct_reporters(session: AsyncSession):
    for i in range(3):
        await _report(session, "scam-phish.xyz", f"fingerprint-{i}", i)
    await session.flush()

    summary = await promote(3, session=session)

    assert summary["promoted"] == 1
    row = (
        await session.execute(
            select(ScamDomain).where(ScamDomain.domain == "scam-phish.xyz")
        )
    ).scalar_one()
    assert row.report_count == 3
    assert row.is_active is True

    statuses = (
        await session.execute(
            select(ScamReport.status).where(ScamReport.domain == "scam-phish.xyz")
        )
    ).scalars().all()
    assert set(statuses) == {"confirmed"}


@pytest.mark.asyncio
async def test_does_not_promote_below_threshold(session: AsyncSession):
    await _report(session, "barely-reported.xyz", "only-fingerprint", 0)
    await session.flush()

    summary = await promote(3, session=session)

    assert summary["promoted"] == 0
    row = (
        await session.execute(
            select(ScamDomain).where(ScamDomain.domain == "barely-reported.xyz")
        )
    ).scalar_one_or_none()
    assert row is None


@pytest.mark.asyncio
async def test_promotion_is_idempotent(session: AsyncSession):
    for i in range(3):
        await _report(session, "dup.xyz", f"f-{i}", i)
    await session.flush()

    first = await promote(3, session=session)
    second = await promote(3, session=session)

    assert first["promoted"] == 1
    assert second["promoted"] == 0
    assert second["updated"] == 1
