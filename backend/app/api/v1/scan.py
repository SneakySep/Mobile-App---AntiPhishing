"""POST /api/v1/scan — the core analysis endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.rate_limit import enforce_rate_limit
from app.db.session import get_session
from app.schemas.scan import ScanRequest, ScanResponse, SignalOut
from app.services.ph_intel import load_intel
from app.services.scanner import scan_url

router = APIRouter(tags=["scan"])


@router.post(
    "/scan",
    response_model=ScanResponse,
    summary="Analyse a single URL",
    response_description="Risk score, verdict, and human-readable reasons.",
)
async def scan(
    payload: ScanRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> ScanResponse:
    await enforce_rate_limit(
        request,
        bucket="scan",
        limit=settings.rate_limit_scan_per_minute,
        window_seconds=60,
    )

    outcome = await scan_url(
        payload.url,
        session=session,
        source=payload.platform,
        urgency_hits=payload.urgency_hits,
        client_verdict=payload.client_verdict,
    )

    intel = load_intel()
    return ScanResponse(
        url=outcome.parsed.normalized,
        final_url=outcome.final_url,
        final_domain=outcome.final_domain,
        verdict=outcome.breakdown.verdict.value,
        risk_score=outcome.breakdown.score,
        reasons=outcome.breakdown.reasons,
        signals=[
            SignalOut(
                code=s.code,
                weight=s.weight,
                reason=s.reason,
                severity=s.severity.value,
                category=s.category,
                brand=s.brand,
            )
            for s in outcome.breakdown.signals
        ],
        allowlisted_institution=outcome.breakdown.allowlisted_institution,
        brand_impersonated=outcome.breakdown.brand_impersonated,
        redirect_chain=outcome.redirect_chain,
        cache_hit=outcome.cache_hit,
        deep_analysis=outcome.deep_analysis,
        intel_checked=outcome.intel_checked,
        elapsed_ms=outcome.elapsed_ms,
        details=outcome.details,
        ntc_hotline=intel.ntc_hotline,
        ntc_report_url=intel.ntc_url,
    )
