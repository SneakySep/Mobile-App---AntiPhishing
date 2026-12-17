"""URL normalization and structural analysis.

This module is the backend's mirror of the Dart lexical engine. It must agree
with the client on what a "registrable domain" is, otherwise a link the phone
calls `gcash.com` could be judged by a different domain in the cloud.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

import tldextract

from app.core.config import settings
from app.core.errors import InvalidURLError

# tldextract with the bundled snapshot: no network call at request time.
_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_ALLOWED_SCHEMES = {"http", "https"}
_DEFAULT_PORTS = {"http": 80, "https": 443}
_IP_HOST_RE = re.compile(r"^\[?[0-9a-fA-F:.]+\]?$")
# A DNS hostname label, after IDN conversion. Strict on purpose: anything the
# browsers would reinterpret (backslash, percent-encoding, control chars) must
# never reach the allowlist comparison or the socket.
_DNS_HOST_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9._-]*[a-z0-9_])?$")
# Separators that end the authority (scheme://AUTHORITY). Backslash is
# deliberately absent: browsers treat it as a slash while urllib does not, so
# `https://host\@evil` must keep the backslash visible to be rejected.
_AUTHORITY_TERMINATORS = "/?#"
_MAX_DECODED_HOST_ROUNDS = 2
# Unicode categories that render as nothing or reorder text. A hostname can
# never legitimately contain them: IDNA drops some, so they survive to the
# display layer while the resolver sees a different name.
_INVISIBLE_CATEGORIES = frozenset({"Cf", "Cc", "Cs", "Co", "Cn", "Zl", "Zp"})
_TRACKING_PARAMS = {
    "fbclid", "gclid", "utm_source", "utm_medium", "utm_campaign", "utm_term",
    "utm_content", "utm_id", "mc_cid", "mc_eid", "_ga", "ref", "referrer",
}


@dataclass(frozen=True, slots=True)
class ParsedURL:
    original: str
    normalized: str
    scheme: str
    host: str
    registrable_domain: str
    subdomain: str
    suffix: str
    path: str
    query: str
    port: int | None
    is_ip_host: bool
    is_punycode: bool
    is_shortener: bool
    has_userinfo: bool
    url_length: int
    subdomain_depth: int
    domain_entropy: float
    digit_ratio: float
    hyphen_count: int
    has_at_in_authority: bool

    @property
    def url_hash(self) -> str:
        return hashlib.sha256(self.normalized.encode("utf-8")).hexdigest()


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_like_ip(host: str) -> bool:
    """True for any spelling a browser treats as an IPv4/IPv6 literal.

    `ipaddress` only accepts dotted-quad, but browsers (WHATWG URL) also accept
    `2130706433`, `0x7f000001` and `127.1` and navigate to the same address.
    Treating those as domain names let them skip the IP/literal signals and the
    SSRF blocklist, so they are parsed here too.
    """
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return _parse_numeric_ipv4(candidate) is not None


def _parse_numeric_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse the non-dotted spellings browsers accept (WHATWG URL §4.4).

    Accepts ``2130706433``, ``0x7f000001``, ``0177.0.0.1`` and ``127.1``.
    Returns None for anything that is not unambiguously such a literal.
    """
    candidate = host.strip("[]").lower()
    if not candidate or not re.fullmatch(r"[0-9a-fx.]+", candidate):
        return None
    parts = candidate.split(".")
    if len(parts) > 4:
        return None

    numbers: list[int] = []
    for part in parts:
        if not part:
            return None
        try:
            if part.startswith("0x"):
                numbers.append(int(part[2:] or "0", 16))
            elif len(part) > 1 and part.startswith("0"):
                numbers.append(int(part, 8))
            else:
                numbers.append(int(part, 10))
        except ValueError:
            return None

    if len(numbers) == 1:
        value = numbers[0]
    else:
        if any(number > 255 for number in numbers[:-1]):
            return None
        value = sum(
            number * (256 ** (3 - index))
            for index, number in enumerate(numbers[:-1])
        ) + numbers[-1]

    if value >= 2**32:
        return None
    return ipaddress.IPv4Address(value)


def _raw_authority(candidate: str) -> str:
    """Return the raw ``authority`` substring, exactly as the user wrote it.

    ``urlsplit`` is deliberately not used here: it silently strips userinfo and
    tolerates characters browsers treat differently. This walks the string so
    the caller can inspect what was *actually* between ``//`` and the first
    path/query/fragment separator (or backslash — see `_AUTHORITY_TERMINATORS`).
    """
    scheme_end = candidate.find("://")
    if scheme_end == -1:
        return ""
    start = scheme_end + 3
    end = len(candidate)
    for separator in _AUTHORITY_TERMINATORS:
        index = candidate.find(separator, start)
        if index != -1:
            end = min(end, index)
    return candidate[start:end]


def _host_for_browser(authority: str) -> str:
    """The host a browser would navigate to, computed independently of urllib.

    Browsers (WHATWG URL) normalise ``\\`` to ``/`` before parsing, so
    ``https://gcash.com\\@evil.xyz/`` navigates to ``evil.xyz`` while Python's
    ``urlsplit`` reports ``gcash.com`` with userinfo ``gcash.com\\``. When the
    two disagree the URL is ambiguous, and an ambiguous URL must never be
    trusted — the fix upstream is to reject it in `normalize_url`.
    """
    normalised = authority.replace("\\", "/")
    if "@" in normalised:
        normalised = normalised.rsplit("@", 1)[-1]
    if normalised.startswith("["):
        # IPv6 literal: the host is inside the brackets; urlsplit also reports
        # it unbracketed, so unbracket here for the comparison.
        return normalised.split("]")[0].removeprefix("[").strip().lower()
    host = normalised
    if ":" in host:
        host = host.rsplit(":", 1)[0]
    return host.strip().lower().rstrip(".")


def _validate_host(host: str) -> None:
    """Reject hosts that are not a plain DNS name or an IP literal.

    Three distinct escapes this closes:

    * ``%2e`` / ``%2f`` left encoded in the host. A browser or an upstream proxy
      may decode them, so the allowlist could match a domain that the connection
      then does not go to. Encoded separators inside a hostname have no
      legitimate use.
    * Invisible characters (zero-width space, bidi controls, control codes).
      IDNA silently drops some of them, so ``gcash.com`` + U+200B + ``.evil.xyz``
      renders as a trusted domain but resolves as an attacker's.
    * Anything outside ``[a-z0-9._-]`` after IDNA, including a stray backslash
      smuggled through a percent-escape.
    """
    if _looks_like_ip(host):
        return
    if "%" in host:
        raise InvalidURLError("Hostname contains percent-encoded characters.")
    if any(unicodedata.category(ch) in _INVISIBLE_CATEGORIES for ch in host):
        raise InvalidURLError("Hostname contains invisible characters.")
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise InvalidURLError("Hostname is not a valid internationalised domain.") from exc
    if not _DNS_HOST_RE.match(ascii_host):
        raise InvalidURLError("Hostname contains invalid characters.")


def normalize_url(raw: str) -> ParsedURL:
    """Validate and canonicalise a URL, returning structural features.

    Canonicalisation rules (must match the Dart client):
      * scheme lowercased, host lowercased, trailing dot stripped
      * default ports removed
      * fragment dropped
      * tracking query params dropped
      * path kept verbatim (case-sensitive on real servers)
    """
    if not isinstance(raw, str):
        raise InvalidURLError("URL must be a string.")

    candidate = raw.strip()
    try:
        # e.g. a lone surrogate from a broken client: it cannot be sent on the
        # wire, and every downstream stage assumes a well-formed string.
        candidate = candidate.encode("utf-8").decode("utf-8")
    except UnicodeError as exc:
        raise InvalidURLError("URL contains invalid characters.") from exc
    if not candidate:
        raise InvalidURLError("URL is empty.")

    if len(candidate) > settings.max_url_length:
        raise InvalidURLError(f"URL exceeds {settings.max_url_length} characters.")

    # A bare "gcash.com/login" is a real thing users paste. Assume https.
    if "://" not in candidate:
        candidate = f"https://{candidate.lstrip('/')}"

    try:
        parts = urlsplit(candidate)
    except ValueError as exc:
        raise InvalidURLError(f"Malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise InvalidURLError(
            f"Unsupported scheme '{scheme}'. Only http and https are scanned."
        )

    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise InvalidURLError("URL has no hostname.")

    # The raw authority is authoritative, not urlsplit's interpretation of it.
    # Browsers rewrite '\' to '/' (WHATWG), so any backslash in the authority, or
    # any disagreement about which host is being addressed, means the URL means
    # two different things depending on who parses it. Refuse to guess:
    # `https://evil.example\@gcash.com/login` must never resolve to a trusted
    # domain, because a browser goes to evil.example.
    authority = _raw_authority(candidate)
    if "\\" in authority:
        raise InvalidURLError("URL authority contains a backslash.")
    if _host_for_browser(authority) != host:
        raise InvalidURLError("URL authority is ambiguous and was rejected.")

    _validate_host(host)

    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("URL has an invalid port.") from exc

    has_userinfo = bool(parts.username or parts.password)
    # `https://gcash.com@evil.xyz/` — urlsplit puts evil.xyz in hostname, but the
    # raw authority still contains '@'. Flag it: it is a classic confusion trick.
    has_at_in_authority = "@" in parts.netloc

    extracted = _extract(host)
    registrable = extracted.registered_domain or host
    subdomain = extracted.subdomain or ""
    suffix = extracted.suffix or ""

    is_ip = _looks_like_ip(host)
    is_punycode = "xn--" in host

    from app.services.ph_intel import load_intel  # local import avoids a cycle

    intel = load_intel()
    is_shortener = registrable in intel.shorteners or host in intel.shorteners

    query_pairs = [
        (k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in _TRACKING_PARAMS
    ]
    clean_query = "&".join(f"{k}={v}" if v else k for k, v in query_pairs)

    netloc = f"[{host}]" if is_ip and ":" in host else host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{netloc}:{port}"

    normalized = urlunsplit((scheme, netloc, parts.path or "/", clean_query, ""))

    label_for_entropy = registrable.split(".")[0] if registrable else host
    digits = sum(ch.isdigit() for ch in registrable)

    return ParsedURL(
        original=raw,
        normalized=normalized,
        scheme=scheme,
        host=host,
        registrable_domain=registrable,
        subdomain=subdomain,
        suffix=suffix,
        path=parts.path or "/",
        query=clean_query,
        port=port,
        is_ip_host=is_ip,
        is_punycode=is_punycode,
        is_shortener=is_shortener,
        has_userinfo=has_userinfo,
        url_length=len(normalized),
        subdomain_depth=len([s for s in subdomain.split(".") if s]) if subdomain else 0,
        domain_entropy=round(_shannon_entropy(label_for_entropy), 3),
        digit_ratio=round(digits / len(registrable), 3) if registrable else 0.0,
        hyphen_count=registrable.count("-"),
        has_at_in_authority=has_at_in_authority,
    )


def extract_urls(text: str) -> list[str]:
    """Extract candidate URLs from a blob of text.

    Used by the offline extraction tests. The mobile client does its own
    extraction on-device and never sends the surrounding text, so this is not
    an API surface.
    """
    pattern = re.compile(
        r"""(?xi)
        \b(?:
            (?:https?://|www\.)[^\s<>"'`]+
          | (?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}
            (?:/[^\s<>"'`]*)?
        )
        """,
    )
    found: list[str] = []
    for match in pattern.finditer(text or ""):
        value = match.group(0).rstrip(".,;:!?)]}\"'")
        if value and value not in found:
            found.append(value)
    return found


def safe_unquote(value: str, max_rounds: int = 3) -> str:
    """Repeatedly percent-decode, capped, to catch double-encoded payloads."""
    current = value
    for _ in range(max_rounds):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current
