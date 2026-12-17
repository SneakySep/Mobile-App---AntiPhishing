"""Promotion of community reports into the scanner's blocklist."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ScamDomain, ScamReport
from app.jobs import promote_reports
from app.jobs.promote_reports import ReportPromotionScheduler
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


class TestSchedulerRunsTheJob:
    """Reporting used to be write-only: nothing ever invoked `promote`."""

    @pytest.mark.asyncio
    async def test_scheduler_invokes_promote_repeatedly(self, monkeypatch):
        calls: list[int] = []

        async def _fake_promote(min_reporters: int) -> dict[str, int]:
            calls.append(min_reporters)
            return {"promoted": 0, "updated": 0, "confirmed_reports": 0}

        monkeypatch.setattr(promote_reports, "promote", _fake_promote)

        scheduler = ReportPromotionScheduler(interval_seconds=1, min_reporters=2)
        scheduler.start()
        try:
            # Two ticks: the first after the interval, the second after another.
            for _ in range(40):
                if len(calls) >= 1:
                    break
                await asyncio.sleep(0.1)
        finally:
            await scheduler.stop()

        assert calls and calls[0] == 2
        assert scheduler.running is False

    @pytest.mark.asyncio
    async def test_a_failing_tick_does_not_kill_the_loop(self, monkeypatch):
        attempts: list[int] = []

        async def _boom(min_reporters: int) -> dict[str, int]:
            attempts.append(min_reporters)
            raise RuntimeError("database is down")

        monkeypatch.setattr(promote_reports, "promote", _boom)

        scheduler = ReportPromotionScheduler(interval_seconds=1, min_reporters=3)
        scheduler.start()
        try:
            for _ in range(40):
                if len(attempts) >= 1:
                    break
                await asyncio.sleep(0.1)
            assert scheduler.running is True
        finally:
            await scheduler.stop()

        assert attempts

    @pytest.mark.asyncio
    async def test_interval_zero_disables_the_scheduler(self):
        scheduler = ReportPromotionScheduler(interval_seconds=0, min_reporters=3)
        scheduler.start()
        assert scheduler.running is False
        await scheduler.stop()
