"""VirusTotal v3 URL reputation client."""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from app.core.config import settings
from app.core.logging import get_logger

log = get_logger(__name__)

_ENDPOINT = "https://www.virustotal.com/api/v3/urls"


@dataclass(slots=True)
class VirusTotalResult:
    checked: bool
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int | None = None
    categories: dict[str, str] = field(default_factory=dict)
    permalink: str | None = None
    error: str | None = None

    @property
    def total_engines(self) -> int:
        return self.malicious + self.suspicious + self.harmless + self.undetected

    @property
    def detection_ratio(self) -> float:
        total = self.total_engines
        return (self.malicious + self.suspicious) / total if total else 0.0

    @property
    def reasons(self) -> list[str]:
        out: list[str] = []
        if self.malicious:
            out.append(
                f"Flagged by {self.malicious} of {self.total_engines} VirusTotal engines"
            )
        elif self.suspicious:
            out.append(
                f"Marked suspicious by {self.suspicious} of {self.total_engines} engines"
            )
        return out


async def check_virustotal(url: str) -> VirusTotalResult:
    """Look up a URL's VirusTotal report. Never raises.

    We only *read* reports: submitting unknown URLs for scanning would leak user
    links to a third party and is deliberately not done.
    """
    if not settings.virustotal_api_key:
        return VirusTotalResult(checked=False, error="no_api_key")

    try:
        async with httpx.AsyncClient(
            timeout=settings.threat_intel_timeout_seconds, trust_env=False
        ) as client:
            response = await client.get(
                _ENDPOINT,
                params={"url": url},
                headers={"x-apikey": settings.virustotal_api_key},
            )
    except httpx.HTTPError as exc:
        log.warning("virustotal_request_failed", error=str(exc))
        return VirusTotalResult(checked=False, error=type(exc).__name__)

    if response.status_code == 404:
        # Unknown to VT. Not a clean bill of health — just no data.
        return VirusTotalResult(checked=True, error="not_found")

    if response.status_code == 429:
        return VirusTotalResult(checked=False, error="rate_limited")

    if response.status_code != 200:
        log.warning("virustotal_bad_status", status=response.status_code)
        return VirusTotalResult(checked=False, error=f"http_{response.status_code}")

    try:
        body = response.json()
    except ValueError:
        return VirusTotalResult(checked=False, error="bad_json")

    attributes = (body.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    categories = attributes.get("categories") or {}

    return VirusTotalResult(
        checked=True,
        malicious=int(stats.get("malicious", 0)),
        suspicious=int(stats.get("suspicious", 0)),
        harmless=int(stats.get("harmless", 0)),
        undetected=int(stats.get("undetected", 0)),
        reputation=attributes.get("reputation"),
        categories={str(k): str(v) for k, v in categories.items()},
        permalink=f"https://www.virustotal.com/gui/url/{attributes.get('sha256', '')}"
        if attributes.get("sha256")
        else None,
    )
