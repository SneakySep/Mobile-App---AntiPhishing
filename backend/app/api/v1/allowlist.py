"""GET /api/v1/allowlist — the verified Philippine institution list.

The mobile client fetches this on first launch and caches it, so the on-device
allowlist can be refreshed without an app-store release.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AllowlistDomain
from app.db.session import get_session
from app.schemas.scan import AllowlistEntryOut, AllowlistResponse
from app.services.ph_intel import load_intel

router = APIRouter(tags=["allowlist"])


@router.get("/allowlist", response_model=AllowlistResponse)
async def get_allowlist(
    session: AsyncSession = Depends(get_session),
) -> AllowlistResponse:
    intel = load_intel()

    result = await session.execute(
        select(AllowlistDomain)
        .where(AllowlistDomain.is_verified.is_(True))
        .order_by(AllowlistDomain.institution)
    )
    rows = result.scalars().all()

    if rows:
        entries = [
            AllowlistEntryOut(
                domain=row.domain,
                institution=row.institution,
                category=row.category,
                is_verified=row.is_verified,
            )
            for row in rows
        ]
    else:
        # DB not seeded yet: serve the bundled JSON so the client is never empty.
        entries = [
            AllowlistEntryOut(
                domain=entry.domain,
                institution=entry.institution,
                category=entry.category,
                is_verified=True,
            )
            for entry in sorted(intel.allowlist.values(), key=lambda e: e.institution)
        ]

    return AllowlistResponse(version=intel.version, count=len(entries), entries=entries)
