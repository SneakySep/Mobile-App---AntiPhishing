"""Redis-backed fixed-window rate limiting.

Implemented directly against Redis (INCR + EXPIRE) rather than a middleware so
the limit can be applied per route with different windows, and so the failure
mode is explicit: if Redis is down we fail closed in production and fail open
in development (so local work is never blocked by a missing container).
"""

from __future__ import annotations

import time

from fastapi import HTTPException, Request, status

from app.core.config import settings
from app.core.logging import get_logger
from app.core.redis import get_redis

log = get_logger(__name__)


def client_ip(request: Request) -> str:
    """Resolve the caller IP, honouring X-Forwarded-For only when configured."""
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    if request.client is None:
        return "unknown"
    return request.client.host


async def enforce_rate_limit(
    request: Request,
    *,
    bucket: str,
    limit: int,
    window_seconds: int,
) -> None:
    """Raise 429 when the caller exceeded `limit` in the current window."""
    identity = client_ip(request)
    window = int(time.time()) // window_seconds
    key = f"rl:{bucket}:{identity}:{window}"

    try:
        client = get_redis()
        pipe = client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_seconds + 1)
        count, _ = await pipe.execute()
    except Exception:  # noqa: BLE001
        if settings.is_production:
            log.error("rate_limit_backend_unavailable", bucket=bucket)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiter unavailable, try again shortly.",
            ) from None
        log.warning("rate_limit_bypassed", bucket=bucket)
        return

    if int(count) > limit:
        retry_after = window_seconds - (int(time.time()) % window_seconds)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many requests. Please slow down.",
            headers={"Retry-After": str(retry_after)},
        )
