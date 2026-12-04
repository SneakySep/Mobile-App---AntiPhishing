"""Seed the allowlist table from shared/ph_intel.json.

Idempotent: safe to run on every container start.
"""

from __future__ import annotations

import asyncio

from sqlalchemy import select

from app.core.logging import configure_logging, get_logger
from app.db.models import AllowlistDomain
from app.db.session import SessionFactory, dispose_engine
from app.services.ph_intel import load_intel

log = get_logger(__name__)


async def load() -> int:
    """Upsert the bundled allowlist and deactivate anything removed from it.

    Insert-only seeding meant a domain deleted from `ph_intel.json` stayed
    trusted forever, and an institution rename never reached the database. Both
    are trust-relevant, so the seed is now a full reconciliation.

    Rows are never deleted: reports and audit history may reference them, and an
    operator may need to see what used to be trusted. `is_verified = False` is
    enough to stop the scanner honouring the entry.
    """
    intel = load_intel()
    inserted = updated = deactivated = 0
    source = f"ph_intel.json@{intel.version}"

    async with SessionFactory() as session:
        result = await session.execute(select(AllowlistDomain))
        existing = {row.domain: row for row in result.scalars().all()}

        for entry in intel.allowlist.values():
            row = existing.pop(entry.domain, None)
            if row is None:
                session.add(AllowlistDomain(
                    domain=entry.domain,
                    institution=entry.institution,
                    category=entry.category,
                    is_verified=True,
                    source=source,
                ))
                inserted += 1
                continue

            changed = False
            if row.institution != entry.institution:
                row.institution = entry.institution
                changed = True
            if row.category != entry.category:
                row.category = entry.category
                changed = True
            if not row.is_verified:
                row.is_verified = True
                changed = True
            if row.source != source:
                row.source = source
                changed = True
            if changed:
                updated += 1

        for stale in existing.values():
            if stale.is_verified:
                stale.is_verified = False
                deactivated += 1

        await session.commit()

    log.info(
        "allowlist_seeded",
        inserted=inserted,
        updated=updated,
        deactivated=deactivated,
        total=len(intel.allowlist),
    )
    return inserted


async def _main() -> None:
    configure_logging()
    try:
        await load()
    finally:
        await dispose_engine()


if __name__ == "__main__":
    asyncio.run(_main())
