"""Regression tests for false positives found during live smoke testing.

Both of these were real defects caught by running the pipeline against actual
DNS rather than only against fixtures, and both would have destroyed user trust:
telling someone their dead link was a server-side attack, and telling them
bit.ly impersonates J&T Express.
"""

from __future__ import annotations

import pytest

from app.core.errors import BlockedTargetError, UnresolvableHostError
from app.services import scoring
from app.services.ph_intel import load_intel
from app.services.url_utils import normalize_url


class TestUnresolvableIsNotAnAttack:
    def test_error_types_are_distinct(self):
        assert not issubclass(UnresolvableHostError, BlockedTargetError)
        assert not issubclass(BlockedTargetError, UnresolvableHostError)

    @pytest.mark.asyncio
    async def test_nonexistent_domain_raises_unresolvable(self, monkeypatch):
        """Hermetic: no real DNS, so the suite does not depend on the network."""
        import socket

        import dns.resolver

        from app.services import ssrf

        class _NxResolver:
            timeout = 0.0
            lifetime = 0.0

            async def resolve(self, *_args, **_kwargs):
                raise dns.resolver.NXDOMAIN

        monkeypatch.setattr(ssrf.dns.asyncresolver, "Resolver", _NxResolver)
        monkeypatch.setattr(
            ssrf.socket, "getaddrinfo",
            lambda *_a, **_k: (_ for _ in ()).throw(socket.gaierror()),
        )

        with pytest.raises(UnresolvableHostError):
            await ssrf.resolve_host("this-domain-definitely-does-not-exist.invalid")

    @pytest.mark.asyncio
    async def test_private_ip_still_raises_blocked(self):
        from app.services.ssrf import resolve_host

        with pytest.raises(BlockedTargetError):
            await resolve_host("127.0.0.1")


class TestShortenerIsNotBrandImpersonation:
    @pytest.mark.parametrize("url", [
        "https://bit.ly/3xYzAbC",
        "https://tinyurl.com/abc123",
        "https://cutt.ly/xyz",
        "https://t.co/abc",
        "https://goo.gl/maps",
        "https://is.gd/abc",
    ])
    def test_shorteners_are_not_brand_squats(self, url):
        parsed = normalize_url(url)
        intel = load_intel()
        signals = scoring.score_brand(parsed, intel)
        codes = [s.code for s in signals]
        assert scoring.SIG_BRAND_IMPERSONATION not in codes, (
            f"{url} falsely flagged as impersonation: {[s.reason for s in signals]}"
        )

    def test_short_brand_does_not_match_short_word(self):
        """'bit' is two edits from 'jnt'; short brands must not typosquat-match."""
        intel = load_intel()
        assert scoring._looks_like_brand("bit", intel) is None
        assert scoring._looks_like_brand("abc", intel) is None

    def test_real_typosquats_still_caught(self):
        intel = load_intel()
        # 5+ character brands keep the edit-distance check.
        assert scoring._looks_like_brand("gcsh", intel) == "gcash"
        assert scoring._looks_like_brand("gcas", intel) == "gcash"
        assert scoring._looks_like_brand("mayaa", intel) == "maya"


class TestCacheKeyIncludesContext:
    def test_different_urgency_hits_partition_the_cache(self):
        from app.services.scanner import _context_key

        assert _context_key(None) == _context_key([])
        assert _context_key(["na-suspend"]) != _context_key(None)
        assert _context_key(["na-suspend"]) != _context_key(["mag-verify"])

    def test_urgency_order_does_not_matter(self):
        from app.services.scanner import _context_key

        assert _context_key(["a", "b"]) == _context_key(["b", "a"])


class TestAllowlistCreditCannotCancelThreat:
    def test_threat_survives_allowlist_credit(self):
        parsed = normalize_url("https://gcash.com/login")
        intel = load_intel()
        signals = scoring.score_brand(parsed, intel)  # includes -40 ALLOWLISTED
        signals.extend(scoring.score_threat_intel(
            safe_browsing_matched=True, safe_browsing_types=["SOCIAL_ENGINEERING"],
            vt_malicious=0, vt_suspicious=0, vt_total=0, community_blocked=False,
        ))
        result = scoring.combine(signals, allowlisted_institution="GCash")
        assert result.verdict == scoring.Verdict.DANGEROUS
        assert result.score >= 70

    def test_clean_allowlisted_stays_safe(self):
        parsed = normalize_url("https://gcash.com/login")
        intel = load_intel()
        signals = scoring.score_brand(parsed, intel)
        result = scoring.combine(signals, allowlisted_institution="GCash")
        assert result.verdict == scoring.Verdict.SAFE
        assert result.score <= 15
