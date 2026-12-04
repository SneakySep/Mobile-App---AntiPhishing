"""GET /api/v1/health — liveness and dependency status."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.core.config import settings
from app.core.redis import ping as redis_ping
from app.db.session import get_session
from app.schemas.scan import HealthResponse
from app.services.ph_intel import load_intel

router = APIRouter(tags=["health"])


async def _db_ok(session: AsyncSession) -> bool:
    try:
        await session.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001
        return False


@router.get("/health", response_model=HealthResponse)
async def health(
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> HealthResponse:
    db_ok = await _db_ok(session)
    cache_ok = await redis_ping()
    intel = load_intel()

    # Readiness, not just liveness: an orchestrator must not route traffic to an
    # instance that cannot reach its database.
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return HealthResponse(
        status="ok" if db_ok else "degraded",
        version=__version__,
        database=db_ok,
        cache=cache_ok,
        threat_intel=settings.threat_intel_enabled,
        intel_version=intel.version,
        timestamp=datetime.now(UTC),
    )
