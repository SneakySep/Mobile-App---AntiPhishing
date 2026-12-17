"""Periodic community-report promotion.

Reports are accepted by `POST /api/v1/report` and stored as `pending`. They only
affect future verdicts once `app.seed.promote` moves a domain into
`scam_domains`. Previously that job existed but nothing invoked it, so reporting
was write-only: the API said "our team reviews reports within 24 hours" and no
code ever did.

This scheduler runs the same function on an interval. It is deliberately small
and dependency-free: no Redis lock, no Celery, no APScheduler. Two trade-offs
that are fine at this project's scale and documented so they can be revisited:

  * If several API replicas run, each promotes on its own schedule. The job is
    idempotent (upserts by unique domain), so the work is duplicated, not wrong.
  * Set `PROMOTE_REPORTS_INTERVAL_SECONDS=0` to disable it and drive the job
    from an external cron instead.
"""

from __future__ import annotations

import asyncio
import contextlib

from app.core.config import settings
from app.core.logging import configure_logging, get_logger
from app.db.session import dispose_engine
from app.seed.promote import promote

log = get_logger(__name__)


class ReportPromotionScheduler:
    """Runs `promote()` every N seconds until stopped."""

    def __init__(self, interval_seconds: int, min_reporters: int) -> None:
        self._interval = interval_seconds
        self._min_reporters = min_reporters
        self._task: asyncio.Task[None] | None = None
        self._stopping = asyncio.Event()

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start(self) -> None:
        if self._interval <= 0 or self.running:
            return
        self._task = asyncio.create_task(self._run(), name="promote-reports")

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None

    async def _run(self) -> None:
        log.info(
            "report_promotion_started",
            interval_seconds=self._interval,
            min_reporters=self._min_reporters,
        )
        while not self._stopping.is_set():
            try:
                # Wait first: a fresh deployment has no reports yet, and a scan
                # storm at boot should not compete with a promotion pass.
                await asyncio.wait_for(
                    self._stopping.wait(), timeout=self._interval
                )
                return
            except TimeoutError:
                pass

            try:
                summary = await promote(self._min_reporters)
                if any(summary.values()):
                    log.info("reports_promoted", **summary)
            except Exception as exc:  # noqa: BLE001 - a failed tick must not kill the loop
                log.error("report_promotion_failed", error=str(exc))


async def _main() -> None:
    """Run the scheduler standalone (`python -m app.jobs.promote_reports`)."""
    configure_logging()
    scheduler = ReportPromotionScheduler(
        settings.promote_reports_interval_seconds,
        settings.promote_min_reporters,
    )
    if not scheduler.running:
        scheduler.start()
    try:
        # Run until cancelled by the supervisor (SIGINT/SIGTERM).
        await asyncio.Event().wait()
    finally:
        await scheduler.stop()
        await dispose_engine()


if __name__ == "__main__":
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_main())
