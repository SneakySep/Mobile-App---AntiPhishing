"""Google Safe Browsing v4 Lookup API client."""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from app.core.config import settings
from app.core.logging import get_logger

log = get_logger(__name__)

_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]

_PLATFORMS = ["ANY_PLATFORM"]

# Human-readable mapping for the reasons we surface to users.
_THREAT_LABELS = {
    "MALWARE": "Hosts malware",
    "SOCIAL_ENGINEERING": "Known phishing page",
    "UNWANTED_SOFTWARE": "Distributes unwanted software",
    "POTENTIALLY_HARMFUL_APPLICATION": "Potentially harmful app download",
}


@dataclass(slots=True)
class SafeBrowsingResult:
    checked: bool
    matched: bool = False
    threat_types: list[str] = field(default_factory=list)
    platform_types: list[str] = field(default_factory=list)
    cache_hit: str | None = None
    error: str | None = None

    @property
    def reasons(self) -> list[str]:
        return [_THREAT_LABELS.get(t, f"Threat: {t}") for t in self.threat_types]


async def check_safe_browsing(url: str) -> SafeBrowsingResult:
    """Query Safe Browsing for a single URL. Never raises."""
    if not settings.safe_browsing_api_key:
        return SafeBrowsingResult(checked=False, error="no_api_key")

    payload = {
        "client": {"clientId": "safelink-ph", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": _THREAT_TYPES,
            "platformTypes": _PLATFORMS,
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        async with httpx.AsyncClient(
            timeout=settings.threat_intel_timeout_seconds, trust_env=False
        ) as client:
            response = await client.post(
                _ENDPOINT,
                params={"key": settings.safe_browsing_api_key},
                json=payload,
            )
    except httpx.HTTPError as exc:
        log.warning("safe_browsing_request_failed", error=str(exc))
        return SafeBrowsingResult(checked=False, error=type(exc).__name__)

    if response.status_code == 204:
        return SafeBrowsingResult(checked=True, matched=False)

    if response.status_code != 200:
        log.warning("safe_browsing_bad_status", status=response.status_code)
        return SafeBrowsingResult(checked=False, error=f"http_{response.status_code}")

    try:
        body = response.json()
    except ValueError:
        return SafeBrowsingResult(checked=False, error="bad_json")

    matches = body.get("matches") or []
    if not matches:
        return SafeBrowsingResult(checked=True, matched=False)

    threat_types = sorted({m.get("threatType", "") for m in matches if m.get("threatType")})
    platforms = sorted({m.get("platformType", "") for m in matches if m.get("platformType")})
    return SafeBrowsingResult(
        checked=True,
        matched=True,
        threat_types=threat_types,
        platform_types=platforms,
    )
