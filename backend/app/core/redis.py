"""Redis connection management.

The cache is optional at runtime: if Redis is unreachable the API degrades to
uncached operation instead of failing closed. Rate limiting, however, fails
closed in production (see app.core.rate_limit).
"""

from __future__ import annotations

from typing import Any

import redis.asyncio as aioredis

from app.core.config import settings
from app.core.logging import get_logger

log = get_logger(__name__)

_client: aioredis.Redis | None = None


def get_redis() -> aioredis.Redis:
    global _client
    if _client is None:
        _client = aioredis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
        )
    return _client


async def ping() -> bool:
    try:
        return bool(await get_redis().ping())
    except Exception:  # noqa: BLE001 - health probe must never raise
        return False


async def close_redis() -> None:
    global _client
    if _client is not None:
        try:
            await _client.aclose()
        except Exception:  # noqa: BLE001
            log.warning("redis_close_failed")
        _client = None


async def cache_get_json(key: str) -> dict[str, Any] | None:
    import json

    try:
        raw = await get_redis().get(key)
    except Exception:  # noqa: BLE001 - cache miss on failure
        log.warning("cache_get_failed", key=key)
        return None
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


async def cache_set_json(key: str, value: dict[str, Any], ttl_seconds: int) -> None:
    import json

    try:
        await get_redis().set(key, json.dumps(value), ex=ttl_seconds)
    except Exception:  # noqa: BLE001
        log.warning("cache_set_failed", key=key)
