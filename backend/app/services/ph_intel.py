"""Philippine brand intelligence loader.

Single source of truth: `shared/ph_intel.json` at the repository root. The Dart
engine (Phase 2) reads the same file, so the allowlist cannot drift between the
on-device scorer and the cloud scorer. That drift is exactly how a link gets
called SAFE on the phone and DANGEROUS in the cloud.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_INTEL_CANDIDATES = (
    Path(__file__).resolve().parents[3] / "shared" / "ph_intel.json",
    Path(__file__).resolve().parents[2] / "shared" / "ph_intel.json",
    Path("/app/shared/ph_intel.json"),
)


@dataclass(frozen=True, slots=True)
class AllowlistEntry:
    domain: str
    institution: str
    category: str
    brands: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PHIntel:
    version: str
    allowlist: dict[str, AllowlistEntry]
    brand_tokens: frozenset[str]
    shorteners: frozenset[str]
    suspicious_tlds: frozenset[str]
    urgency_triggers: dict[str, tuple[str, ...]] = field(default_factory=dict)
    ntc_hotline: str = "1555"
    ntc_url: str = "https://ntc.gov.ph/consumer-complaints/"

    def allowlist_entry(self, host_or_domain: str) -> AllowlistEntry | None:
        """Look up the verified allowlist entry for a host.

        Matches the registrable domain **and its subdomains**, which is what
        "trust exact root domains and verified subdomains" means in practice:
        `accounts.gcash.com` and `www.gov.ph` must be trusted, because the brand
        controls everything under its own domain.

        This does not open a bypass. The check is on the *host*, and a host only
        matches if it genuinely sits under the allowlisted domain. The classic
        attack `gcash.com.verify-login.xyz` has host `gcash.com.verify-login.xyz`,
        which does not end with `.gcash.com` (it ends with `.xyz`), so it misses.

        Public suffixes open to registration (`com.ph`, `ph`) must never be
        allowlisted, or every domain under them would inherit trust. `gov.ph` is
        safe because registration under it is government-controlled.
        """
        target = host_or_domain.lower().strip(".")
        if not target:
            return None
        for domain, entry in self.allowlist.items():
            if target == domain or target.endswith(f".{domain}"):
                return entry
        return None

    def is_allowlisted(self, host_or_domain: str) -> bool:
        return self.allowlist_entry(host_or_domain) is not None

    def brands_in(self, text: str) -> set[str]:
        lowered = text.lower()
        return {token for token in self.brand_tokens if token in lowered}

    def urgency_hits(self, text: str) -> list[str]:
        lowered = text.lower()
        hits: list[str] = []
        for phrases in self.urgency_triggers.values():
            for phrase in phrases:
                if phrase in lowered:
                    hits.append(phrase)
        return hits


def _load_path() -> Path:
    for candidate in _INTEL_CANDIDATES:
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "shared/ph_intel.json not found; expected at repository root ./shared/"
    )


@lru_cache(maxsize=1)
def load_intel() -> PHIntel:
    raw = json.loads(_load_path().read_text(encoding="utf-8"))

    allowlist = {
        entry["domain"].lower(): AllowlistEntry(
            domain=entry["domain"].lower(),
            institution=entry["institution"],
            category=entry["category"],
            brands=tuple(b.lower() for b in entry.get("brands", [])),
        )
        for entry in raw["allowlist"]
    }

    urgency_raw = raw.get("urgency_triggers", {})
    urgency = {
        lang: tuple(phrase.lower() for phrase in phrases)
        for lang, phrases in urgency_raw.items()
    }

    ntc = raw.get("ntc_report", {})

    return PHIntel(
        version=raw.get("version", "unknown"),
        allowlist=allowlist,
        brand_tokens=frozenset(t.lower() for t in raw["brand_tokens"]),
        shorteners=frozenset(s.lower() for s in raw["shorteners"]),
        suspicious_tlds=frozenset(t.lower().lstrip(".") for t in raw["suspicious_tlds"]),
        urgency_triggers=urgency,
        ntc_hotline=ntc.get("hotline", "1555"),
        ntc_url=ntc.get("url", "https://ntc.gov.ph/consumer-complaints/"),
    )
