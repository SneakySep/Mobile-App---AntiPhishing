"""WHOIS domain-age inspection.

Domain age is one of the strongest single signals for smishing infrastructure:
a domain registered two days ago cannot be a legitimate BDO portal.

`python-whois` is synchronous and can block for seconds, so it runs in a thread
with a hard timeout. A WHOIS failure is *not* treated as "safe" — it returns
`unknown`, and the scorer applies a small neutral penalty rather than a bonus.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.config import settings
from app.core.logging import get_logger

log = get_logger(__name__)

_WHOIS_TIMEOUT_SECONDS = 6.0

_DATE_KEYS = (
    "creation_date",
    "created",
    "created_date",
    "registration_date",
    "registered",
    "domain_registration_date",
)

_EXPIRY_KEYS = ("expiration_date", "expiry_date", "expires", "paid-till")

_REGISTRAR_KEYS = ("registrar", "sponsoring_registrar")


@dataclass(slots=True)
class WhoisResult:
    domain: str
    available: bool
    age_days: int | None = None
    created_at: datetime | None = None
    expires_at: datetime | None = None
    registrar: str | None = None
    registrant_country: str | None = None
    error: str | None = None

    @property
    def is_newly_registered(self) -> bool:
        return self.age_days is not None and self.age_days < settings.whois_min_domain_age_days

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        return self.expires_at < datetime.now(UTC)


def _first_date(record: dict, keys: tuple[str, ...]) -> datetime | None:
    for key in keys:
        value = record.get(key)
        if not value:
            continue
        candidates = value if isinstance(value, list) else [value]
        parsed: list[datetime] = []
        for item in candidates:
            if isinstance(item, datetime):
                parsed.append(item)
            elif isinstance(item, str):
                for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d", "%d-%b-%Y"):
                    try:
                        parsed.append(datetime.strptime(item.strip(), fmt))
                        break
                    except ValueError:
                        continue
        if parsed:
            chosen = min(parsed)
            return chosen if chosen.tzinfo else chosen.replace(tzinfo=UTC)
    return None


def _first_str(record: dict, keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = record.get(key)
        if isinstance(value, list) and value:
            return str(value[0])
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _lookup_sync(domain: str) -> WhoisResult:
    try:
        import whois  # python-whois
    except ImportError:  # pragma: no cover - dependency is declared
        return WhoisResult(domain=domain, available=False, error="whois_not_installed")

    try:
        record = whois.whois(domain)
    except Exception as exc:  # noqa: BLE001 - WHOIS is unreliable by nature
        return WhoisResult(domain=domain, available=False, error=type(exc).__name__)

    if record is None:
        return WhoisResult(domain=domain, available=False, error="no_record")

    data = dict(record) if not isinstance(record, dict) else record
    created = _first_date(data, _DATE_KEYS)
    expires = _first_date(data, _EXPIRY_KEYS)

    age_days: int | None = None
    if created is not None:
        age_days = max(0, (datetime.now(UTC) - created).days)

    if created is None and not data.get("domain_name"):
        return WhoisResult(domain=domain, available=False, error="no_creation_date")

    return WhoisResult(
        domain=domain,
        available=True,
        age_days=age_days,
        created_at=created,
        expires_at=expires,
        registrar=_first_str(data, _REGISTRAR_KEYS),
        registrant_country=_first_str(data, ("country", "registrant_country")),
    )


async def lookup_domain_age(domain: str) -> WhoisResult:
    """WHOIS lookup with a hard timeout; never raises."""
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_lookup_sync, domain),
            timeout=_WHOIS_TIMEOUT_SECONDS,
        )
    except TimeoutError:
        log.warning("whois_timeout", domain=domain)
        return WhoisResult(domain=domain, available=False, error="timeout")
    except Exception as exc:  # noqa: BLE001
        log.warning("whois_failed", domain=domain, error=str(exc))
        return WhoisResult(domain=domain, available=False, error=type(exc).__name__)
