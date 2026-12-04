"""POST /api/v1/report — community scam reporting."""

from __future__ import annotations

import hashlib

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import InvalidURLError
from app.core.logging import get_logger
from app.core.rate_limit import client_ip, enforce_rate_limit
from app.db.models import ScamReport
from app.db.session import get_session
from app.schemas.scan import ReportRequest, ReportResponse
from app.services.ph_intel import load_intel
from app.services.url_utils import normalize_url

log = get_logger(__name__)
router = APIRouter(tags=["report"])


def _reporter_fingerprint(request: Request) -> str:
    """Stable, non-reversible reporter identity for dedupe.

    A salted hash of the IP: enough to stop one device inflating a report count,
    not enough to identify anyone. The salt is per-deployment and dedicated to
    this purpose — never an API key that might rotate.
    """
    salt = settings.report_fingerprint_salt
    return hashlib.sha256(f"{salt}:{client_ip(request)}".encode()).hexdigest()[:32]


@router.post(
    "/report",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Report a scam URL or sender ID",
)
async def report(
    payload: ReportRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> ReportResponse:
    await enforce_rate_limit(
        request,
        bucket="report",
        limit=settings.rate_limit_report_per_hour,
        window_seconds=3600,
    )

    normalized_url: str | None = None
    domain: str | None = None
    url_hash: str | None = None

    if payload.url:
        try:
            parsed = normalize_url(payload.url)
        except InvalidURLError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc
        normalized_url = parsed.normalized
        domain = parsed.registrable_domain
        url_hash = parsed.url_hash

    fingerprint = _reporter_fingerprint(request)
    intel = load_intel()

    async def _existing() -> ScamReport | None:
        result = await session.execute(
            select(ScamReport).where(
                ScamReport.url_hash == url_hash,
                ScamReport.reporter_fingerprint == fingerprint,
            )
        )
        return result.scalar_one_or_none()

    # Idempotent: one device reporting the same URL twice is a no-op, not a 500.
    if url_hash is not None:
        found = await _existing()
        if found is not None:
            return ReportResponse(
                report_id=str(found.id),
                status=found.status,  # type: ignore[arg-type]
                message="You already reported this. Thank you — it is queued for review.",
                ntc_hotline=intel.ntc_hotline,
                ntc_report_url=intel.ntc_url,
            )

    report = ScamReport(
        url_hash=url_hash,
        normalized_url=normalized_url,
        domain=domain,
        sender_id=payload.sender_id,
        brand_targeted=payload.brand_targeted,
        category=payload.category,
        description=payload.description,
        reporter_fingerprint=fingerprint,
        status="pending",
    )

    # Savepoint guards the concurrent-duplicate race without poisoning the
    # outer transaction.
    try:
        async with session.begin_nested():
            session.add(report)
            await session.flush()
    except IntegrityError:
        found = await _existing()
        if found is None:
            raise
        return ReportResponse(
            report_id=str(found.id),
            status=found.status,  # type: ignore[arg-type]
            message="You already reported this. Thank you — it is queued for review.",
            ntc_hotline=intel.ntc_hotline,
            ntc_report_url=intel.ntc_url,
        )

    log.info(
        "scam_report_received",
        report_id=str(report.id),
        domain=domain,
        has_sender=bool(payload.sender_id),
        category=payload.category,
    )

    return ReportResponse(
        report_id=str(report.id),
        status="pending",
        message=(
            "Report received. Our team reviews reports within 24 hours. "
            "You can also forward the message to 7726 or call NTC 1555."
        ),
        ntc_hotline=intel.ntc_hotline,
        ntc_report_url=intel.ntc_url,
    )


__all__ = ["router"]
