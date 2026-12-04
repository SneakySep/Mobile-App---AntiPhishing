"""Scoring engine tests, built on real Philippine smishing patterns."""

from __future__ import annotations

import pytest

from app.services import scoring
from app.services.ph_intel import load_intel
from app.services.url_utils import normalize_url


def score(url: str, **kwargs):
    parsed = normalize_url(url)
    signals, institution, brand = [], None, None

    intel = load_intel()
    entry = intel.allowlist_entry(parsed.registrable_domain)
    institution = entry.institution if entry else None

    signals.extend(scoring.score_lexical(parsed, intel))
    signals.extend(scoring.score_brand(parsed, intel))
    if kwargs.get("urgency"):
        signals.extend(scoring.score_context(
            kwargs["urgency"], has_non_allowlisted_url=institution is None
        ))
    return scoring.combine(signals, allowlisted_institution=institution, brand_impersonated=brand)


class TestAllowlist:
    @pytest.mark.parametrize("url", [
        "https://gcash.com/login",
        "https://www.gcash.com/login",
        "https://accounts.gcash.com/verify",
        "https://bdo.com.ph/online-banking",
        "https://www.bpi.com.ph/",
        "https://sss.gov.ph/member",
        "https://www.philhealth.gov.ph/",
        "https://lto.gov.ph/license",
        "https://jtexpress.ph/track",
        "https://lbcx.ph/track",
    ])
    def test_official_domains_are_safe(self, url):
        result = score(url)
        assert result.verdict == scoring.Verdict.SAFE, (
            f"{url} scored {result.score}: {result.reasons}"
        )
        assert result.allowlisted_institution is not None

    @pytest.mark.parametrize("url", [
        "https://gcash.com.verify-login.xyz/account",
        "https://gcash.com.security-check.top/login",
        "https://bdo.com.ph.secure-verify.click/",
        "https://sss-gov-ph.xyz/claim",
    ])
    def test_brand_subdomain_on_foreign_domain_fails(self, url):
        result = score(url)
        assert result.verdict != scoring.Verdict.SAFE
        assert result.score >= 40, f"{url} only scored {result.score}"

    def test_allowlist_does_not_shield_confirmed_threat(self):
        """A compromised official domain must not be whitelisted into safety."""
        parsed = normalize_url("https://gcash.com/login")
        intel = load_intel()
        signals = scoring.score_lexical(parsed, intel) + scoring.score_brand(parsed, intel)
        signals.extend(scoring.score_threat_intel(
            safe_browsing_matched=True,
            safe_browsing_types=["SOCIAL_ENGINEERING"],
            vt_malicious=0, vt_suspicious=0, vt_total=0,
            community_blocked=False,
        ))
        result = scoring.combine(signals, allowlisted_institution="GCash")
        assert result.verdict == scoring.Verdict.DANGEROUS


class TestAllowlistSubdomains:
    """Trusting subdomains of verified domains must not open a bypass."""

    @pytest.mark.parametrize("url", [
        "https://accounts.gcash.com/verify",
        "https://www.gov.ph/",
        "https://www.bdo.com.ph/online-banking",
        "https://member.sss.gov.ph/",
    ])
    def test_verified_subdomains_are_trusted(self, url):
        result = score(url)
        assert result.verdict == scoring.Verdict.SAFE, (
            f"{url} scored {result.score}: {result.reasons}"
        )

    @pytest.mark.parametrize("url", [
        "https://gcash.com.verify-login.xyz/account",
        "https://gcash.com.evil.xyz/login",
        "https://notgcash.com/login",
        "https://gcash.com.evil.com/",
    ])
    def test_lookalike_hosts_are_not_trusted(self, url):
        result = score(url)
        assert result.verdict != scoring.Verdict.SAFE, (
            f"{url} was wrongly trusted: {result.reasons}"
        )

    def test_subdomains_of_government_suffix_are_trusted_by_design(self):
        """`evil.gov.ph` is trusted, and that is correct.

        Registration under `gov.ph` is government-controlled, so a host under it
        cannot be registered by an attacker the way `evil.com.ph` can. This is
        the same trust model as `accounts.gcash.com`.

        The residual risk is subdomain *takeover*: a dangling CNAME on a gov.ph
        host could be claimed by a third party. That is a different threat class
        from name squatting, it applies equally to bank subdomains, and it is
        mitigated by the threat-intel signals (Safe Browsing, VirusTotal,
        community reports) which can still override the allowlist. Documented in
        docs/ARCHITECTURE.md.
        """
        result = score("https://evil.gov.ph/")
        assert result.verdict == scoring.Verdict.SAFE
        assert result.allowlisted_institution is not None


class TestBrandImpersonation:
    @pytest.mark.parametrize("url,brand", [
        ("https://gcash-verify.xyz/login", "gcash"),
        ("https://gc4sh-login.top/", "gcash"),
        ("https://gcashh.com.ph/", "gcash"),
        ("https://mayaph-login.xyz/", "maya"),
        ("https://bdo-secure.click/", "bdo"),
        ("https://bpi-verify.online/", "bpi"),
        ("https://sss-claim.icu/", "sss"),
        ("https://pagibig-loan.top/", "pagibig"),
        ("https://lbc-tracking.xyz/", "lbc"),
        ("https://jnt-delivery.click/", "jnt"),
        ("https://philpost-parcel.top/", "philpost"),
    ])
    def test_impersonation_flagged(self, url, brand):
        result = score(url)
        codes = result.signal_codes
        assert (
            scoring.SIG_BRAND_IMPERSONATION in codes
            or scoring.SIG_BRAND_IN_SUBDOMAIN in codes
        ), f"{url} missed brand signal: {codes}"
        assert result.verdict != scoring.Verdict.SAFE

    def test_typosquat_single_edit(self):
        result = score("https://gcsh-login.xyz/")
        assert result.verdict != scoring.Verdict.SAFE

    def test_legitimate_unrelated_domain_not_flagged(self):
        result = score("https://jollibee.com.ph/stores")
        assert scoring.SIG_BRAND_IMPERSONATION not in result.signal_codes


class TestLexical:
    def test_ip_host_scores_high(self):
        result = score("http://203.177.42.10/login")
        assert scoring.SIG_IP_HOST in result.signal_codes
        assert result.score >= 35

    def test_punycode_flagged(self):
        result = score("https://xn--gcsh-9qa.com/login")
        assert scoring.SIG_PUNYCODE in result.signal_codes

    def test_suspicious_tld(self):
        result = score("https://randomshop.xyz/")
        assert scoring.SIG_SUSPICIOUS_TLD in result.signal_codes

    def test_at_symbol_redirect(self):
        result = score("https://gcash.com@evil-host.top/login")
        assert scoring.SIG_AT_REDIRECT in result.signal_codes

    def test_excess_subdomains(self):
        result = score("https://a.b.c.d.example.com/x")
        assert scoring.SIG_EXCESS_SUBDOMAINS in result.signal_codes

    def test_shortener_flagged(self):
        result = score("https://bit.ly/3xYzAbC")
        assert scoring.SIG_SHORTENER in result.signal_codes

    def test_clean_unknown_domain_is_safe(self):
        result = score("https://someblog.wordpress.com/post")
        assert result.verdict == scoring.Verdict.SAFE

    def test_clean_platform_with_query_params_is_safe(self):
        """A YouTube watch URL carries v/list/index and is still ordinary.

        Pinned to the Dart corpus in tool/parity_check.dart so the two engines
        cannot drift on it.
        """
        result = score("https://www.youtube.com/watch?v=m8Our96BbVY&list=WL&index=1")
        assert result.verdict == scoring.Verdict.SAFE
        assert result.score == 0
        assert result.signal_codes == []


class TestUrgencyContext:
    def test_taglish_urgency_boosts(self):
        result = score(
            "https://gcash-verify.xyz/login",
            urgency=["na-suspend", "mag-verify"],
        )
        assert scoring.SIG_URGENCY_TAGLISH in result.signal_codes

    def test_english_urgency_boosts(self):
        result = score(
            "https://parcel-track.xyz/",
            urgency=["delivery failed"],
        )
        assert scoring.SIG_URGENCY_CONTEXT in result.signal_codes

    def test_urgency_on_allowlisted_domain_ignored(self):
        result = score("https://gcash.com/promo", urgency=["claim your reward"])
        assert scoring.SIG_URGENCY_CONTEXT not in result.signal_codes
        assert scoring.SIG_URGENCY_TAGLISH not in result.signal_codes
        assert result.verdict == scoring.Verdict.SAFE


class TestInfrastructure:
    def test_brand_new_domain_is_dangerous(self):
        signals = scoring.score_infrastructure(
            whois_age_days=2, whois_available=True, domain_expired=False,
            cert_age_days=None, cert_valid=None,
            cert_hostname_matches=None, cert_self_signed=None,
        )
        assert any(s.code == scoring.SIG_VERY_NEW_DOMAIN for s in signals)

    def test_young_domain(self):
        signals = scoring.score_infrastructure(
            whois_age_days=20, whois_available=True, domain_expired=False,
            cert_age_days=None, cert_valid=None,
            cert_hostname_matches=None, cert_self_signed=None,
        )
        assert any(s.code == scoring.SIG_NEW_DOMAIN for s in signals)

    def test_established_domain_no_signal(self):
        signals = scoring.score_infrastructure(
            whois_age_days=3000, whois_available=True, domain_expired=False,
            cert_age_days=200, cert_valid=True,
            cert_hostname_matches=True, cert_self_signed=False,
        )
        assert signals == []

    def test_self_signed_cert(self):
        signals = scoring.score_infrastructure(
            whois_age_days=None, whois_available=True, domain_expired=False,
            cert_age_days=None, cert_valid=False,
            cert_hostname_matches=None, cert_self_signed=True,
        )
        assert any(s.code == scoring.SIG_SELF_SIGNED for s in signals)

    def test_cert_hostname_mismatch(self):
        signals = scoring.score_infrastructure(
            whois_age_days=None, whois_available=True, domain_expired=False,
            cert_age_days=None, cert_valid=True,
            cert_hostname_matches=False, cert_self_signed=False,
        )
        assert any(s.code == scoring.SIG_CERT_MISMATCH for s in signals)


class TestThreatIntel:
    def test_safe_browsing_hit_alone_is_dangerous(self):
        signals = scoring.score_threat_intel(
            safe_browsing_matched=True,
            safe_browsing_types=["SOCIAL_ENGINEERING"],
            vt_malicious=0, vt_suspicious=0, vt_total=0,
            community_blocked=False,
        )
        result = scoring.combine(signals)
        assert result.verdict == scoring.Verdict.DANGEROUS

    def test_virustotal_high_detection(self):
        signals = scoring.score_threat_intel(
            safe_browsing_matched=False, safe_browsing_types=[],
            vt_malicious=12, vt_suspicious=1, vt_total=90,
            community_blocked=False,
        )
        assert any(s.code == scoring.SIG_VIRUSTOTAL for s in signals)

    def test_clean_intel_no_signals(self):
        signals = scoring.score_threat_intel(
            safe_browsing_matched=False, safe_browsing_types=[],
            vt_malicious=0, vt_suspicious=0, vt_total=90,
            community_blocked=False,
        )
        assert signals == []


class TestVerdictThresholds:
    def test_zero_is_safe(self):
        assert scoring.verdict_for(0) == scoring.Verdict.SAFE

    def test_boundary_suspicious(self):
        assert scoring.verdict_for(39) == scoring.Verdict.SAFE
        assert scoring.verdict_for(40) == scoring.Verdict.SUSPICIOUS

    def test_boundary_dangerous(self):
        assert scoring.verdict_for(69) == scoring.Verdict.SUSPICIOUS
        assert scoring.verdict_for(70) == scoring.Verdict.DANGEROUS

    def test_score_clamped(self):
        signals = [scoring.Signal("X", 500, "over", scoring.Severity.CRITICAL, "intel")]
        assert scoring.combine(signals).score == 100

    def test_negative_clamped(self):
        signals = [scoring.Signal("Y", -500, "under", scoring.Severity.INFO, "brand")]
        assert scoring.combine(signals).score == 0


class TestRealWorldPatterns:
    """Messages actually seen in PH smishing campaigns."""

    def test_gcash_suspension_scam(self):
        result = score(
            "https://gcash-account-verify.xyz/login",
            urgency=["na-suspend", "mag-verify"],
        )
        assert result.verdict == scoring.Verdict.DANGEROUS
        assert result.score >= 70

    def test_parcel_redelivery_scam(self):
        result = score(
            "https://jnt-redelivery.top/pay",
            urgency=["delivery failed", "padala"],
        )
        assert result.verdict == scoring.Verdict.DANGEROUS

    def test_sss_loan_scam(self):
        result = score(
            "https://sss-loan-approve.click/claim",
            urgency=["loan approved", "claim your reward"],
        )
        assert result.verdict == scoring.Verdict.DANGEROUS

    def test_legit_gcash_notification(self):
        result = score(
            "https://gcash.com/promos",
            urgency=["claim your reward"],
        )
        assert result.verdict == scoring.Verdict.SAFE
