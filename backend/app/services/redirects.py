"""SSRF-safe redirect expansion ("unshortening").

Threat model
------------
A shortened link is an attacker-controlled pointer. Following it naively from
the backend means the attacker chooses which host our server connects to, which
is a server-side request forgery primitive: `http://127.0.0.1:6379/`,
`http://169.254.169.254/latest/meta-data/`, `http://10.0.0.5/admin`.

Defences applied on **every hop**, not just the first:
  1. Scheme restricted to http/https.
  2. Hostname rejected if it is a literal IP, `localhost`, or an internal suffix.
  3. Hostname resolved (A + AAAA) and *every* answer checked against the blocked
     network table in `app.services.ssrf`.
  4. No connection reuse between hops (`max_keepalive_connections=0`), so a
     validated address cannot be swapped for a poisoned one on a pooled socket.
  5. Bodies are never read: the request is a streaming GET and only the status
     line and headers are consumed, so a hostile page cannot force the worker to
     buffer a large body.
  6. Hop count and total wall-clock are both capped.

Residual risk: a DNS-rebinding attacker could return a public IP for our lookup
and a private IP for the connection, inside the check-to-connect window. That
window is now closed at the socket layer: `PinnedNetworkBackend` (in
`app.services.ssrf`) forces every connection for a host to the exact IP we
validated, so httpcore never re-resolves the hostname. See
docs/ARCHITECTURE.md.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.config import settings
from app.core.errors import BlockedTargetError, UnresolvableHostError, UpstreamError
from app.core.logging import get_logger
from app.services.ssrf import (
    PinnedNetworkBackend,
    resolve_and_validate,
    validate_hostname,
)
from app.services.url_utils import ParsedURL, normalize_url

log = get_logger(__name__)

_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0 Mobile Safari/537.36 SafeLinkPH/1.0"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-PH,en;q=0.9,tl;q=0.8",
    "Accept-Encoding": "identity",   # no compression: we only read headers
}


@dataclass(slots=True)
class RedirectHop:
    url: str
    status_code: int | None
    location: str | None = None
    error: str | None = None


@dataclass(slots=True)
class ExpansionResult:
    start_url: str
    final_url: str
    final: ParsedURL
    hops: list[RedirectHop] = field(default_factory=list)
    hop_count: int = 0
    truncated: bool = False
    elapsed_ms: int = 0
    reached: bool = False

    @property
    def changed(self) -> bool:
        return self.final_url != self.start_url


def _client(backend: PinnedNetworkBackend) -> httpx.AsyncClient:
    transport = httpx.AsyncHTTPTransport(
        trust_env=False,  # ignore HTTP_PROXY etc: they bypass our validation
        limits=httpx.Limits(
            max_connections=4,
            max_keepalive_connections=0,  # no reuse across hops (see module doc)
        ),
    )
    # Pin the socket layer to the validated IP. Without this, httpcore resolves
    # the hostname again when it opens the connection, which is the rebinding
    # window (see app.services.ssrf.PinnedNetworkBackend). The pool attribute is
    # private but is the only seam httpcore exposes for this; it is covered by a
    # test that asserts the backend is attached.
    transport._pool._network_backend = backend
    return httpx.AsyncClient(
        transport=transport,
        follow_redirects=False,
        timeout=httpx.Timeout(settings.redirect_timeout_seconds),
        headers=_HEADERS,
    )


async def _validate_hop_target(url: str) -> tuple[ParsedURL, str]:
    """Normalize and SSRF-validate one hop, returning the URL and its IP."""
    parsed = normalize_url(url)
    validate_hostname(parsed.host)
    ip = await resolve_and_validate(
        parsed.host, timeout=min(3.0, settings.redirect_timeout_seconds)
    )
    return parsed, ip


async def expand_redirects(start_url: str) -> ExpansionResult:
    """Follow redirects from `start_url`, validating every hop.

    Never raises for ordinary network failure: an unreachable host is a signal,
    not an error, and the caller scores it. Raises only when the *target itself*
    is an SSRF attempt, because that is worth surfacing distinctly.
    """
    started = time.perf_counter()
    current, ip = await _validate_hop_target(start_url)
    backend = PinnedNetworkBackend()
    hops: list[RedirectHop] = []
    truncated = False
    reached = False

    async with _client(backend) as client:
        for hop_index in range(settings.redirect_max_hops + 1):
            # Pin this hop's host to the IP we just validated, then request.
            backend.pin(current.host, ip)
            try:
                # Streaming GET, and the body is never read: `client.get` would
                # buffer the entire response in memory, so a hostile landing page
                # could make one scan cost gigabytes. Leaving the `stream`
                # context closes the connection after the headers.
                async with client.stream("GET", current.normalized) as response:
                    location = response.headers.get("location")
                    status_code = response.status_code
            except httpx.TimeoutException:
                hops.append(RedirectHop(url=current.normalized, status_code=None,
                                        error="timeout"))
                break
            except httpx.HTTPError as exc:
                hops.append(RedirectHop(url=current.normalized, status_code=None,
                                        error=type(exc).__name__))
                break

            hops.append(
                RedirectHop(
                    url=current.normalized,
                    status_code=status_code,
                    location=location,
                )
            )

            if status_code not in _REDIRECT_CODES or not location:
                reached = True
                break

            if hop_index >= settings.redirect_max_hops:
                truncated = True
                break

            next_url = urljoin(current.normalized, location.strip())
            try:
                current, ip = await _validate_hop_target(next_url)
            except BlockedTargetError:
                # A redirect into private space is an attack, not a dead link.
                hops.append(
                    RedirectHop(url=next_url, status_code=None, error="blocked_target")
                )
                raise
            except UnresolvableHostError:
                # Dead landing page: a signal, not an attack.
                hops.append(
                    RedirectHop(url=next_url, status_code=None, error="unresolvable_host")
                )
                break
            except Exception as exc:  # noqa: BLE001 - malformed Location header
                hops.append(
                    RedirectHop(url=next_url, status_code=None, error=type(exc).__name__)
                )
                break

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    return ExpansionResult(
        start_url=start_url,
        final_url=current.normalized,
        final=current,
        hops=hops,
        hop_count=len(hops),
        truncated=truncated,
        elapsed_ms=elapsed_ms,
        reached=reached,
    )


async def expand_many(urls: list[str], *, concurrency: int = 4) -> list[ExpansionResult]:
    """Expand several URLs with bounded concurrency."""
    semaphore = asyncio.Semaphore(concurrency)

    async def _one(url: str) -> ExpansionResult:
        async with semaphore:
            try:
                return await expand_redirects(url)
            except BlockedTargetError:
                raise
            except UnresolvableHostError:
                parsed = normalize_url(url)
                return ExpansionResult(
                    start_url=url,
                    final_url=parsed.normalized,
                    final=parsed,
                    hops=[RedirectHop(url=url, status_code=None, error="unresolvable_host")],
                    hop_count=1,
                )
            except Exception as exc:  # noqa: BLE001
                parsed = normalize_url(url)
                return ExpansionResult(
                    start_url=url,
                    final_url=parsed.normalized,
                    final=parsed,
                    hops=[RedirectHop(url=url, status_code=None, error=str(exc))],
                    hop_count=1,
                )

    return list(await asyncio.gather(*(_one(u) for u in urls)))


__all__ = [
    "ExpansionResult",
    "RedirectHop",
    "UpstreamError",
    "expand_many",
    "expand_redirects",
    "urlsplit",
]
