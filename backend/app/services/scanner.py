"""Scan orchestration: the pipeline behind POST /api/v1/scan.

Order of operations is deliberate:

  1. Normalize + lexical + brand scoring (no network, ~1ms). If the domain is
     allowlisted and nothing contradicts it, we can answer without touching the
     network at all — fast, cheap, and no third party learns the user's link.
  2. Community blocklist lookup (Postgres).
  3. Cache lookup (Redis) keyed on the normalized URL hash.
  4. Network phase, only for URLs that need it: redirect expansion, then WHOIS,
     TLS and threat intel concurrently.
  5. Fuse, cache, log anonymously, return.

The client sends only the URL. There is no field for a message body anywhere in
this pipeline, by design.
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import BlockedTargetError, InvalidURLError, UnresolvableHostError
from app.core.logging import get_logger
from app.core.redis import cache_get_json, cache_set_json
from app.db.models import ScamDomain, ScanLog
from app.services import scoring
from app.services.ph_intel import load_intel
from app.services.redirects import ExpansionResult, expand_redirects
from app.services.safe_browsing import check_safe_browsing
from app.services.scoring import ScoreBreakdown, Signal, Verdict
from app.services.tls_inspect import inspect_tls
from app.services.url_utils import ParsedURL, normalize_url
from app.services.virustotal import check_virustotal
from app.services.whois_lookup import lookup_domain_age

log = get_logger(__name__)

_CACHE_PREFIX = "scan:v1:"


@dataclass(slots=True)
class ScanOutcome:
    parsed: ParsedURL
    breakdown: ScoreBreakdown
    final_url: str
    final_domain: str
    redirect_chain: list[str] = field(default_factory=list)
    cache_hit: bool = False
    deep_analysis: bool = False
    intel_checked: bool = False
    elapsed_ms: int = 0
    details: dict = field(default_factory=dict)


def _cache_key(url_hash: str, context_key: str) -> str:
    return f"{_CACHE_PREFIX}{url_hash}:{context_key}"


def _context_key(urgency_hits: list[str] | None) -> str:
    """Cache partition for request context.

    The score depends on on-device urgency phrases, so a URL scanned with
    ``["na-suspend"]`` must not be served to a caller who sent none. Keying only
    on the URL leaked one caller's context into another's verdict.
    """
    if not urgency_hits:
        return "none"
    joined = "|".join(sorted(urgency_hits))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


def _ttl_for(verdict: Verdict) -> int:
    if verdict is Verdict.SAFE:
        return settings.scan_cache_ttl_safe_seconds
    return settings.scan_cache_ttl_malicious_seconds


def _community_blocked_signal() -> Signal:
    return Signal(
        scoring.SIG_COMMUNITY_BLOCKED, 55,
        "This domain has been reported as a scam by SafeLink PH users.",
        scoring.Severity.CRITICAL, "intel",
    )


def _cache_payload(
    breakdown: ScoreBreakdown,
    *,
    final_url: str,
    final_domain: str,
    redirect_chain: list[str],
    deep_analysis: bool,
    intel_checked: bool,
    details: dict,
) -> dict:
    """Serialise a scan for Redis.

    One function for both the initial write and the blocklist rewrite, so a
    cached entry can never be read back in a shape the writer does not produce.
    """
    return {
        "score": breakdown.score,
        "verdict": breakdown.verdict.value,
        "signals": [
            {
                "code": s.code,
                "weight": s.weight,
                "reason": s.reason,
                "severity": s.severity.value,
                "category": s.category,
                "brand": s.brand,
            }
            for s in breakdown.signals
        ],
        "allowlisted_institution": breakdown.allowlisted_institution,
        "brand_impersonated": breakdown.brand_impersonated,
        "final_url": final_url,
        "final_domain": final_domain,
        "redirect_chain": redirect_chain,
        "deep_analysis": deep_analysis,
        "intel_checked": intel_checked,
        "details": details,
    }


async def _community_blocked(session: AsyncSession, domain: str) -> ScamDomain | None:
    if not domain:
        return None
    result = await session.execute(
        select(ScamDomain).where(
            ScamDomain.domain == domain,
            ScamDomain.is_active.is_(True),
        )
    )
    return result.scalar_one_or_none()


def _local_signals(parsed: ParsedURL) -> tuple[list[Signal], str | None, str | None]:
    intel = load_intel()
    entry = intel.allowlist_entry(parsed.host)

    signals = scoring.score_lexical(parsed, intel)
    signals.extend(scoring.score_brand(parsed, intel))

    brand_impersonated = next(
        (s.brand for s in signals if s.brand is not None),
        None,
    )
    institution = entry.institution if entry else None
    return signals, institution, brand_impersonated


def _needs_network(parsed: ParsedURL, local_score: int, allowlisted: bool) -> bool:
    """Decide whether the cloud deep-analysis phase is warranted."""
    if allowlisted and local_score < settings.verdict_suspicious_threshold:
        return False
    if parsed.is_shortener:
        return True
    return local_score >= 25


async def scan_url(
    raw_url: str,
    *,
    session: AsyncSession,
    source: str = "api",
    urgency_hits: list[str] | None = None,
    client_verdict: str | None = None,
    use_cache: bool = True,
) -> ScanOutcome:
    """Run the full pipeline for one URL."""
    started = time.perf_counter()

    parsed = normalize_url(raw_url)
    signals, institution, brand = _local_signals(parsed)

    if urgency_hits:
        signals.extend(
            scoring.score_context(
                urgency_hits,
                has_non_allowlisted_url=institution is None,
            )
        )

    # --- community blocklist (cheap, authoritative) ---
    blocked = await _community_blocked(session, parsed.registrable_domain)
    if blocked is not None:
        signals.append(_community_blocked_signal())

    local_score = sum(s.weight for s in signals)
    breakdown = scoring.combine(
        signals,
        allowlisted_institution=institution,
        brand_impersonated=brand,
    )

    # --- cache ---
    cache_key = _cache_key(parsed.url_hash, _context_key(urgency_hits))
    if use_cache:
        cached = await cache_get_json(cache_key)
        if cached:
            cached_signals = [
                scoring.Signal(
                    code=item["code"],
                    weight=item["weight"],
                    reason=item["reason"],
                    severity=scoring.Severity(item.get("severity", "medium")),
                    category=item.get("category", "lexical"),
                    brand=item.get("brand"),
                )
                for item in cached.get("signals", [])
            ]

            # The blocklist is live data and must beat the cache. A URL scanned
            # before its domain was promoted was cached as SAFE, and serving
            # that entry kept telling users a known scam was safe for the whole
            # TTL. Merge the block signal in and rewrite the entry so later hits
            # are correct without another scan.
            stale = False
            if blocked is not None and all(
                s.code != scoring.SIG_COMMUNITY_BLOCKED for s in cached_signals
            ):
                cached_signals.append(_community_blocked_signal())
                stale = True

            cached_breakdown = scoring.combine(
                cached_signals,
                allowlisted_institution=cached.get("allowlisted_institution"),
                brand_impersonated=cached.get("brand_impersonated"),
            )

            if stale:
                await cache_set_json(
                    cache_key,
                    _cache_payload(
                        cached_breakdown,
                        final_url=cached.get("final_url", parsed.normalized),
                        final_domain=cached.get("final_domain", parsed.registrable_domain),
                        redirect_chain=cached.get("redirect_chain", []),
                        deep_analysis=cached.get("deep_analysis", False),
                        intel_checked=cached.get("intel_checked", False),
                        details=cached.get("details", {}),
                    ),
                    _ttl_for(cached_breakdown.verdict),
                )

            return ScanOutcome(
                parsed=parsed,
                breakdown=cached_breakdown,
                final_url=cached.get("final_url", parsed.normalized),
                final_domain=cached.get("final_domain", parsed.registrable_domain),
                redirect_chain=cached.get("redirect_chain", []),
                cache_hit=True,
                deep_analysis=cached.get("deep_analysis", False),
                intel_checked=cached.get("intel_checked", False),
                elapsed_ms=int((time.perf_counter() - started) * 1000),
                details=cached.get("details", {}),
            )

    deep = _needs_network(parsed, local_score, institution is not None)
    expansion: ExpansionResult | None = None
    final_parsed = parsed
    redirect_chain: list[str] = []
    intel_checked = False
    details: dict = {}

    if deep:
        try:
            expansion = await expand_redirects(parsed.normalized)
        except BlockedTargetError as exc:
            # The target itself is an SSRF attempt. Score it hard and stop.
            signals.append(scoring.Signal(
                "BLOCKED_TARGET", 60,
                "The link points to a private or internal network address.",
                scoring.Severity.CRITICAL, "infrastructure",
            ))
            details["ssrf_blocked"] = str(exc)
            expansion = None
        except UnresolvableHostError as exc:
            # Dead domain: worth a small signal, but it is not an attack and must
            # not be reported to the user as one.
            signals.append(scoring.Signal(
                scoring.SIG_UNREACHABLE, 10,
                "The domain does not resolve, which is common for scam "
                "sites that have been taken down.",
                scoring.Severity.LOW, "redirect",
            ))
            details["unresolvable"] = str(exc)
            expansion = None

        if expansion is not None:
            final_parsed = expansion.final
            redirect_chain = [hop.url for hop in expansion.hops]
            signals.extend(scoring.score_redirects(
                hop_count=expansion.hop_count,
                start_domain=parsed.registrable_domain,
                final_domain=final_parsed.registrable_domain,
                truncated=expansion.truncated,
                reached=expansion.reached,
            ))
            details["redirect"] = {
                "hop_count": expansion.hop_count,
                "truncated": expansion.truncated,
                "reached": expansion.reached,
                "elapsed_ms": expansion.elapsed_ms,
            }

            # Re-score the landing domain: a shortener to a brand-squat is the
            # whole point of shorteners.
            if final_parsed.registrable_domain != parsed.registrable_domain:
                signals.extend(scoring.score_lexical(final_parsed))
                signals.extend(scoring.score_brand(final_parsed))
                if institution is None:
                    final_entry = load_intel().allowlist_entry(final_parsed.host)
                    if final_entry is not None:
                        institution = final_entry.institution

        target_domain = final_parsed.registrable_domain
        if target_domain and not load_intel().is_allowlisted(final_parsed.host):
            whois_task = lookup_domain_age(target_domain)
            tls_task = inspect_tls(target_domain)
            sb_task = check_safe_browsing(final_parsed.normalized)
            vt_task = check_virustotal(final_parsed.normalized)

            whois_res, tls_res, sb_res, vt_res = await asyncio.gather(
                whois_task, tls_task, sb_task, vt_task, return_exceptions=True
            )

            if not isinstance(whois_res, BaseException):
                signals.extend(scoring.score_infrastructure(
                    whois_age_days=whois_res.age_days,
                    whois_available=whois_res.available,
                    domain_expired=whois_res.is_expired,
                    cert_age_days=None,
                    cert_valid=None,
                    cert_hostname_matches=None,
                    cert_self_signed=None,
                ))
                details["whois"] = {
                    "available": whois_res.available,
                    "age_days": whois_res.age_days,
                    "registrar": whois_res.registrar,
                    "error": whois_res.error,
                }

            if not isinstance(tls_res, BaseException):
                signals.extend(scoring.score_infrastructure(
                    whois_age_days=None,
                    whois_available=True,
                    domain_expired=False,
                    cert_age_days=tls_res.age_days,
                    cert_valid=tls_res.valid,
                    cert_hostname_matches=tls_res.hostname_matches,
                    cert_self_signed=tls_res.self_signed,
                ))
                details["tls"] = {
                    "checked": tls_res.checked,
                    "valid": tls_res.valid,
                    "issuer": tls_res.issuer,
                    "age_days": tls_res.age_days,
                    "days_until_expiry": tls_res.days_until_expiry,
                    "error": tls_res.error,
                }

            sb_matched = False
            sb_types: list[str] = []
            if not isinstance(sb_res, BaseException) and sb_res.checked:
                intel_checked = True
                sb_matched = sb_res.matched
                sb_types = sb_res.threat_types
                details["safe_browsing"] = {
                    "checked": True,
                    "matched": sb_res.matched,
                    "threat_types": sb_res.threat_types,
                }
            else:
                details["safe_browsing"] = {
                    "checked": False,
                    "error": getattr(sb_res, "error", "exception"),
                }

            vt_mal = vt_susp = vt_total = 0
            if not isinstance(vt_res, BaseException) and vt_res.checked:
                intel_checked = True
                vt_mal = vt_res.malicious
                vt_susp = vt_res.suspicious
                vt_total = vt_res.total_engines
                details["virustotal"] = {
                    "checked": True,
                    "malicious": vt_res.malicious,
                    "suspicious": vt_res.suspicious,
                    "total": vt_total,
                    "error": vt_res.error,
                }
            else:
                details["virustotal"] = {
                    "checked": False,
                    "error": getattr(vt_res, "error", "exception"),
                }

            signals.extend(scoring.score_threat_intel(
                safe_browsing_matched=sb_matched,
                safe_browsing_types=sb_types,
                vt_malicious=vt_mal,
                vt_suspicious=vt_susp,
                vt_total=vt_total,
                community_blocked=False,  # already applied above
            ))

    breakdown = scoring.combine(
        signals,
        allowlisted_institution=institution,
        brand_impersonated=brand,
    )

    payload = _cache_payload(
        breakdown,
        final_url=final_parsed.normalized,
        final_domain=final_parsed.registrable_domain,
        redirect_chain=redirect_chain,
        deep_analysis=deep,
        intel_checked=intel_checked,
        details=details,
    )
    await cache_set_json(cache_key, payload, _ttl_for(breakdown.verdict))

    # --- anonymised telemetry ---
    session.add(ScanLog(
        url_hash=parsed.url_hash,
        registrable_domain=final_parsed.registrable_domain,
        verdict=breakdown.verdict.value,
        risk_score=breakdown.score,
        signal_codes=breakdown.signal_codes,
        source=source,
        client_verdict=client_verdict,
    ))

    return ScanOutcome(
        parsed=parsed,
        breakdown=breakdown,
        final_url=final_parsed.normalized,
        final_domain=final_parsed.registrable_domain,
        redirect_chain=redirect_chain,
        cache_hit=False,
        deep_analysis=deep,
        intel_checked=intel_checked,
        elapsed_ms=int((time.perf_counter() - started) * 1000),
        details=details,
    )


__all__ = ["InvalidURLError", "ScanOutcome", "scan_url"]
