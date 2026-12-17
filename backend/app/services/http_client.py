"""Shared outbound HTTP client for threat-intel lookups.

Safe Browsing and VirusTotal are called once per deep scan, each previously
creating its own `httpx.AsyncClient`. That meant two fresh TLS handshakes per
scan against the same two hosts. Connection pooling is safe here because these
calls go to third-party APIs we trust with the *normalized URL* only, and the
URL never appears in the connection metadata.

`trust_env=False` is kept: an ambient `HTTP(S)_PROXY` would silently route
threat-intel lookups (and the URLs in their query strings) through a proxy.
"""

from __future__ import annotations

import contextlib

import httpx

from app.core.config import settings

_client: httpx.AsyncClient | None = None


def get_http_client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        _client = httpx.AsyncClient(
            timeout=settings.threat_intel_timeout_seconds,
            trust_env=False,
            limits=httpx.Limits(
                max_connections=20,
                max_keepalive_connections=10,
                keepalive_expiry=30.0,
            ),
        )
    return _client


async def close_http_client() -> None:
    global _client
    if _client is not None:
        with contextlib.suppress(Exception):
            # Shutdown must not mask other errors.
            await _client.aclose()
        _client = None


__all__ = ["close_http_client", "get_http_client"]
