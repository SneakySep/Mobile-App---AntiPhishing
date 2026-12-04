"""Risk scoring engine.

Design
------
Signals are emitted as `Signal` records with a code, weight and human reason.
The final score is a bounded sum, then clamped to 0-100. Every signal is
explainable: the user sees the reasons, not just a number. A verdict the user
cannot understand is a verdict they will ignore.

Weights are tuned so that:
  * an allowlisted domain cannot be scored above SAFE unless threat intel
    independently flags it (allowlist is a floor, not a shield);
  * a confirmed threat-intel hit alone is DANGEROUS;
  * a brand impersonation on a suspicious TLD alone is DANGEROUS;
  * a single weak lexical signal is not enough to alarm anyone.

The Dart engine (Phase 2) mirrors these codes 1:1 so the on-device verdict and
the cloud verdict agree on the same evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from app.core.config import settings
from app.services.ph_intel import PHIntel, load_intel
from app.services.url_utils import ParsedURL


class Verdict(StrEnum):
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    DANGEROUS = "DANGEROUS"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Signal:
    code: str
    weight: int
    reason: str
    severity: Severity = Severity.MEDIUM
    category: str = "lexical"
    # Structured field for the impersonated brand. Previously callers parsed the
    # brand out of `reason` with split("'"), which broke on any wording change.
    brand: str | None = None


@dataclass(slots=True)
class ScoreBreakdown:
    score: int
    verdict: Verdict
    signals: list[Signal] = field(default_factory=list)
    allowlisted_institution: str | None = None
    brand_impersonated: str | None = None

    @property
    def reasons(self) -> list[str]:
        return [s.reason for s in self.signals]

    @property
    def signal_codes(self) -> list[str]:
        return [s.code for s in self.signals]


# ---------------------------------------------------------------------------
# Signal catalogue. Codes are stable API surface — the mobile app maps them to
# localised strings, so do not rename them without a client release.
# ---------------------------------------------------------------------------

S = Signal  # shorthand

# Lexical / structural
SIG_IP_HOST = "IP_HOST"
SIG_PUNYCODE = "PUNYCODE"
SIG_AT_REDIRECT = "AT_REDIRECT"
SIG_USERINFO = "USERINFO"
SIG_SUSPICIOUS_TLD = "SUSPICIOUS_TLD"
SIG_EXCESS_SUBDOMAINS = "EXCESS_SUBDOMAINS"
SIG_LONG_URL = "LONG_URL"
SIG_HYPHEN_STUFFED = "HYPHEN_STUFFED"
SIG_HIGH_ENTROPY = "HIGH_ENTROPY"
SIG_DIGIT_HEAVY = "DIGIT_HEAVY"
SIG_NON_STANDARD_PORT = "NON_STANDARD_PORT"
SIG_SHORTENER = "SHORTENER"
SIG_ENCODED_PAYLOAD = "ENCODED_PAYLOAD"
SIG_KEYWORD_PATH = "KEYWORD_PATH"

# Brand / allowlist
SIG_ALLOWLISTED = "ALLOWLISTED"
SIG_BRAND_IMPERSONATION = "BRAND_IMPERSONATION"
SIG_BRAND_IN_SUBDOMAIN = "BRAND_IN_SUBDOMAIN"
SIG_BRAND_IN_PATH = "BRAND_IN_PATH"
SIG_LOOKALIKE = "LOOKALIKE_DOMAIN"

# Infrastructure
SIG_NEW_DOMAIN = "NEW_DOMAIN"
SIG_VERY_NEW_DOMAIN = "VERY_NEW_DOMAIN"
SIG_WHOIS_UNKNOWN = "WHOIS_UNKNOWN"
SIG_EXPIRED_DOMAIN = "EXPIRED_DOMAIN"
SIG_NEW_CERT = "NEW_CERT"
SIG_BAD_CERT = "BAD_CERT"
SIG_CERT_MISMATCH = "CERT_HOSTNAME_MISMATCH"
SIG_SELF_SIGNED = "SELF_SIGNED"

# Redirects
SIG_REDIRECT_CHAIN = "REDIRECT_CHAIN"
SIG_REDIRECT_TO_NEW_DOMAIN = "REDIRECT_TO_NEW_DOMAIN"
SIG_REDIRECT_LOOP = "REDIRECT_LOOP"
SIG_UNREACHABLE = "UNREACHABLE"

# Threat intel
SIG_SAFE_BROWSING = "SAFE_BROWSING_HIT"
SIG_VIRUSTOTAL = "VIRUSTOTAL_HIT"
SIG_VIRUSTOTAL_SUSPICIOUS = "VIRUSTOTAL_SUSPICIOUS"
SIG_COMMUNITY_BLOCKED = "COMMUNITY_BLOCKED"

# Context (message-level, computed on-device; accepted by API for corroboration)
SIG_URGENCY_CONTEXT = "URGENCY_CONTEXT"
SIG_URGENCY_TAGLISH = "URGENCY_TAGLISH"


_LOOKALIKE_MAP = {
    # digit/letter substitutions seen in real PH smishing
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "rn": "m", "vv": "w", "cl": "d", "ii": "u",
}

_KEYWORD_PATH_TOKENS = (
    "login", "signin", "sign-in", "verify", "verification", "validate",
    "secure", "security", "account", "update", "confirm", "unlock", "reset",
    "password", "otp", "claim", "reward", "refund", "billing", "payment",
    "wallet", "auth", "session", "recover", "suspended",
)


def _deleet(value: str) -> str:
    out = value.lower()
    for src, dst in _LOOKALIKE_MAP.items():
        out = out.replace(src, dst)
    return out


def _levenshtein(a: str, b: str, *, cap: int = 3) -> int:
    """Bounded edit distance; returns cap+1 once it exceeds the cap."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        current = [i]
        row_min = i
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost)
            current.append(value)
            row_min = min(row_min, value)
        if row_min > cap:
            return cap + 1
        previous = current
    return previous[-1]


def _brand_hits(text: str, intel: PHIntel) -> set[str]:
    lowered = text.lower()
    return {token for token in intel.brand_tokens if token in lowered}


def _looks_like_brand(domain_label: str, intel: PHIntel) -> str | None:
    """Detect a brand squatted in a single domain label.

    Catches `gcash-login`, `gc4sh`, `gcashh`, `gcsh` (one-char typo), `mayaph`.
    Hyphenated labels are split first: `gcsh-login` is a typo of `gcash` in its
    first segment, and comparing the whole label against the brand would miss it.
    """
    label = domain_label.lower()
    segments = [seg for seg in label.split("-") if seg] or [label]

    # Iterate deterministically, shortest token first, so the canonical brand
    # ('gcash') wins over its hyphenated alias ('g-cash') and the reported
    # brand name is stable across runs.
    for token in sorted(intel.brand_tokens, key=lambda t: (len(t), t)):
        if len(token) < 3:
            continue
        token_deleeted = _deleet(token)

        for segment in segments:
            segment_deleeted = _deleet(segment)

            if token in segment or token_deleeted in segment_deleeted:
                return token

            # Typosquat by edit distance. Two guards, both learned from real
            # false positives:
            #   * brands of 5+ characters only — short brands collide with
            #     ordinary words ('bit' is two edits from 'jnt');
            #   * length difference of at most 1 — without this, 'shop' is two
            #     edits from 'shopee' and every e-commerce mention gets flagged.
            if (
                len(token) >= 5
                and len(segment) >= 3
                and abs(len(segment) - len(token)) <= 1
                and _levenshtein(segment_deleeted, token_deleeted) <= 2
            ):
                return token

            # brand as a prefix/suffix of a longer segment, e.g. "gcashph", "phbdo"
            if len(token) >= 4 and (segment.startswith(token) or segment.endswith(token)):
                return token

    return None


def score_lexical(parsed: ParsedURL, intel: PHIntel | None = None) -> list[Signal]:
    """Structural signals that need no network access."""
    intel = intel or load_intel()
    signals: list[Signal] = []

    if parsed.is_ip_host:
        signals.append(S(
            SIG_IP_HOST, 35,
            "The link points to a raw IP address instead of a domain name.",
            Severity.HIGH, "lexical",
        ))

    if parsed.is_punycode:
        signals.append(S(
            SIG_PUNYCODE, 30,
            "The domain uses punycode encoding, a common homoglyph trick.",
            Severity.HIGH, "lexical",
        ))

    if parsed.has_at_in_authority:
        signals.append(S(
            SIG_AT_REDIRECT, 30,
            "The link hides its real destination behind an '@' symbol.",
            Severity.HIGH, "lexical",
        ))

    if parsed.has_userinfo and not parsed.has_at_in_authority:
        signals.append(S(
            SIG_USERINFO, 20,
            "The link embeds credentials in the URL.",
            Severity.MEDIUM, "lexical",
        ))

    if parsed.suffix and parsed.suffix.lower() in intel.suspicious_tlds:
        signals.append(S(
            SIG_SUSPICIOUS_TLD, 22,
            f"The '.{parsed.suffix}' domain ending is heavily used for scam sites.",
            Severity.MEDIUM, "lexical",
        ))

    if parsed.subdomain_depth >= 3:
        signals.append(S(
            SIG_EXCESS_SUBDOMAINS, 18,
            f"The link stacks {parsed.subdomain_depth} subdomains to look official.",
            Severity.MEDIUM, "lexical",
        ))
    elif parsed.subdomain_depth == 2:
        signals.append(S(
            SIG_EXCESS_SUBDOMAINS, 8,
            "The link uses an unusually deep subdomain chain.",
            Severity.LOW, "lexical",
        ))

    if parsed.url_length > 120:
        signals.append(S(
            SIG_LONG_URL, 12,
            f"The URL is unusually long ({parsed.url_length} characters).",
            Severity.LOW, "lexical",
        ))

    if parsed.hyphen_count >= 3:
        signals.append(S(
            SIG_HYPHEN_STUFFED, 12,
            "The domain is stuffed with hyphens to mimic an official name.",
            Severity.LOW, "lexical",
        ))

    if parsed.domain_entropy >= 3.6 and parsed.registrable_domain:
        signals.append(S(
            SIG_HIGH_ENTROPY, 15,
            "The domain name looks randomly generated.",
            Severity.MEDIUM, "lexical",
        ))

    if parsed.digit_ratio >= 0.25 and parsed.registrable_domain:
        signals.append(S(
            SIG_DIGIT_HEAVY, 12,
            "The domain mixes in many digits, typical of throwaway scam hosts.",
            Severity.LOW, "lexical",
        ))

    if parsed.port is not None and parsed.port not in (80, 443):
        signals.append(S(
            SIG_NON_STANDARD_PORT, 10,
            f"The link uses an unusual port ({parsed.port}).",
            Severity.LOW, "lexical",
        ))

    if parsed.is_shortener:
        signals.append(S(
            SIG_SHORTENER, 10,
            "The link is shortened, so its real destination is hidden.",
            Severity.LOW, "lexical",
        ))

    combined = f"{parsed.path}?{parsed.query}".lower()
    if "%25" in combined or "%2f%2f" in combined:
        signals.append(S(
            SIG_ENCODED_PAYLOAD, 15,
            "The link contains double-encoded characters to hide its target.",
            Severity.MEDIUM, "lexical",
        ))

    path_hits = [t for t in _KEYWORD_PATH_TOKENS if t in combined]
    if len(path_hits) >= 2:
        signals.append(S(
            SIG_KEYWORD_PATH, 10,
            f"The link path uses credential-harvesting words ({', '.join(sorted(path_hits)[:3])}).",
            Severity.LOW, "lexical",
        ))

    return signals


def score_brand(parsed: ParsedURL, intel: PHIntel | None = None) -> list[Signal]:
    """Allowlist and brand-impersonation signals."""
    intel = intel or load_intel()
    signals: list[Signal] = []

    entry = intel.allowlist_entry(parsed.host)
    if entry is not None:
        signals.append(S(
            SIG_ALLOWLISTED, -40,
            f"Verified official domain of {entry.institution}.",
            Severity.INFO, "brand",
        ))
        return signals

    label = parsed.registrable_domain.split(".")[0] if parsed.registrable_domain else ""
    squatted = _looks_like_brand(label, intel)
    if squatted:
        signals.append(S(
            SIG_BRAND_IMPERSONATION, 50,
            f"The domain imitates '{squatted.upper()}' but is not its official site.",
            Severity.CRITICAL, "brand", squatted,
        ))
    else:
        # brand present in the subdomain of a non-allowlisted domain:
        # gcash.com.verify-login.xyz
        sub_hits = _brand_hits(parsed.subdomain, intel) if parsed.subdomain else set()
        if sub_hits:
            sub_brand = sorted(sub_hits)[0]
            signals.append(S(
                SIG_BRAND_IN_SUBDOMAIN, 40,
                f"The subdomain name-drops '{sub_brand.upper()}' "
                "on a domain it does not own.",
                Severity.CRITICAL, "brand", sub_brand,
            ))

    path_hits = _brand_hits(parsed.path, intel)
    if path_hits and not squatted:
        path_brand = sorted(path_hits)[0]
        signals.append(S(
            SIG_BRAND_IN_PATH, 12,
            f"The link path references '{path_brand.upper()}'.",
            Severity.LOW, "brand", path_brand,
        ))

    return signals


def score_infrastructure(
    *,
    whois_age_days: int | None,
    whois_available: bool,
    domain_expired: bool,
    cert_age_days: int | None,
    cert_valid: bool | None,
    cert_hostname_matches: bool | None,
    cert_self_signed: bool | None,
) -> list[Signal]:
    signals: list[Signal] = []
    threshold = settings.whois_min_domain_age_days

    if whois_available and whois_age_days is not None:
        if whois_age_days <= 7:
            signals.append(S(
                SIG_VERY_NEW_DOMAIN, 40,
                f"The domain was registered {whois_age_days} day(s) ago.",
                Severity.CRITICAL, "infrastructure",
            ))
        elif whois_age_days < threshold:
            signals.append(S(
                SIG_NEW_DOMAIN, 28,
                f"The domain is only {whois_age_days} days old.",
                Severity.HIGH, "infrastructure",
            ))
    elif not whois_available:
        signals.append(S(
            SIG_WHOIS_UNKNOWN, 8,
            "The domain's registration details could not be verified.",
            Severity.LOW, "infrastructure",
        ))

    if domain_expired:
        signals.append(S(
            SIG_EXPIRED_DOMAIN, 25,
            "The domain registration has expired.",
            Severity.HIGH, "infrastructure",
        ))

    if cert_self_signed:
        signals.append(S(
            SIG_SELF_SIGNED, 25,
            "The site uses a self-signed certificate.",
            Severity.HIGH, "infrastructure",
        ))
    elif cert_valid is False:
        signals.append(S(
            SIG_BAD_CERT, 20,
            "The site's security certificate is invalid or expired.",
            Severity.MEDIUM, "infrastructure",
        ))

    if cert_hostname_matches is False:
        signals.append(S(
            SIG_CERT_MISMATCH, 30,
            "The security certificate does not match this domain.",
            Severity.HIGH, "infrastructure",
        ))

    if cert_age_days is not None and cert_age_days <= 3 and not cert_self_signed:
        signals.append(S(
            SIG_NEW_CERT, 10,
            f"The security certificate was issued {cert_age_days} day(s) ago.",
            Severity.LOW, "infrastructure",
        ))

    return signals


def score_redirects(
    *,
    hop_count: int,
    start_domain: str,
    final_domain: str,
    truncated: bool,
    reached: bool,
) -> list[Signal]:
    signals: list[Signal] = []

    if hop_count >= 4 or truncated:
        signals.append(S(
            SIG_REDIRECT_CHAIN, 18,
            f"The link bounces through {hop_count} redirects before landing.",
            Severity.MEDIUM, "redirect",
        ))

    if start_domain and final_domain and start_domain != final_domain:
        signals.append(S(
            SIG_REDIRECT_TO_NEW_DOMAIN, 15,
            f"The link redirects from {start_domain} to a different domain ({final_domain}).",
            Severity.MEDIUM, "redirect",
        ))

    if not reached and hop_count > 0:
        signals.append(S(
            SIG_UNREACHABLE, 10,
            "The destination could not be reached, which is common for "
            "scam sites taken down quickly.",
            Severity.LOW, "redirect",
        ))

    return signals


def score_threat_intel(
    *,
    safe_browsing_matched: bool,
    safe_browsing_types: list[str],
    vt_malicious: int,
    vt_suspicious: int,
    vt_total: int,
    community_blocked: bool,
) -> list[Signal]:
    signals: list[Signal] = []

    if community_blocked:
        signals.append(S(
            SIG_COMMUNITY_BLOCKED, 55,
            "This domain has been reported as a scam by SafeLink PH users.",
            Severity.CRITICAL, "intel",
        ))

    if safe_browsing_matched:
        label = ", ".join(safe_browsing_types) if safe_browsing_types else "a known threat"
        signals.append(S(
            SIG_SAFE_BROWSING, 70,
            f"Google Safe Browsing flags this link ({label}).",
            Severity.CRITICAL, "intel",
        ))

    if vt_malicious >= 3:
        signals.append(S(
            SIG_VIRUSTOTAL, 65,
            f"{vt_malicious} of {vt_total} VirusTotal engines flag this link as malicious.",
            Severity.CRITICAL, "intel",
        ))
    elif vt_malicious >= 1:
        signals.append(S(
            SIG_VIRUSTOTAL, 40,
            f"{vt_malicious} of {vt_total} VirusTotal engines flag this link.",
            Severity.HIGH, "intel",
        ))
    elif vt_suspicious >= 2:
        signals.append(S(
            SIG_VIRUSTOTAL_SUSPICIOUS, 25,
            f"{vt_suspicious} of {vt_total} VirusTotal engines mark this link suspicious.",
            Severity.MEDIUM, "intel",
        ))

    return signals


def score_context(urgency_hits: list[str], *, has_non_allowlisted_url: bool) -> list[Signal]:
    """Message-level urgency. Computed on-device; accepted here for corroboration.

    Only counts when the message also carries a non-allowlisted link — urgency
    alone ("your order shipped") is normal marketing.
    """
    if not urgency_hits or not has_non_allowlisted_url:
        return []

    taglish = any(
        any(marker in hit for marker in ("na-", "mag-", "i-", "nag-", "po", "mo", "agad"))
        for hit in urgency_hits
    )
    weight = 18 if taglish else 12
    code = SIG_URGENCY_TAGLISH if taglish else SIG_URGENCY_CONTEXT
    sample = ", ".join(f'"{h}"' for h in urgency_hits[:3])
    return [S(
        code, weight,
        f"The message pressures you to act ({sample}).",
        Severity.MEDIUM, "context",
    )]


def verdict_for(score: int) -> Verdict:
    if score >= settings.verdict_dangerous_threshold:
        return Verdict.DANGEROUS
    if score >= settings.verdict_suspicious_threshold:
        return Verdict.SUSPICIOUS
    return Verdict.SAFE


def combine(
    signals: list[Signal],
    *,
    allowlisted_institution: str | None = None,
    brand_impersonated: str | None = None,
) -> ScoreBreakdown:
    """Sum weights, clamp, and derive the verdict.

    Allowlist handling: an allowlisted domain is capped at SAFE *unless* an
    independent threat-intel or infrastructure signal contradicts it. A
    compromised official domain is a real scenario, and the allowlist must not
    be able to hide it.
    """
    independent_critical = any(
        signal.severity is Severity.CRITICAL and signal.category in {"intel", "infrastructure"}
        for signal in signals
    )

    if allowlisted_institution and independent_critical:
        # A confirmed threat on an allowlisted domain means the official site is
        # compromised or the allowlist is stale. Drop the allowlist credit so it
        # cannot arithmetically cancel out the threat-intel weight.
        effective = [s for s in signals if s.code != SIG_ALLOWLISTED]
    else:
        effective = signals

    raw = sum(signal.weight for signal in effective)
    score = max(0, min(100, raw))

    if allowlisted_institution and not independent_critical:
        score = min(score, 15)

    # Order signals by weight descending so the UI shows the strongest first.
    ordered = sorted(signals, key=lambda s: (-abs(s.weight), s.code))
    return ScoreBreakdown(
        score=score,
        verdict=verdict_for(score),
        signals=ordered,
        allowlisted_institution=allowlisted_institution,
        brand_impersonated=brand_impersonated,
    )
