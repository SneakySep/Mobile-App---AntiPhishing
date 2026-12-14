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
    candidate = host.strip("[]")
    try:
        ipaddress.ip_address(candidate)
        return True
    except ValueError:
        return False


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

    netloc = host
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        netloc = f"{host}:{port}"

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
