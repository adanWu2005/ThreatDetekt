"""Denial-of-wallet protection (PRD 5.6): Redis cache, sliding-window rate limiter, daily quotas."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as aioredis

RedisClient = aioredis.Redis


class UpstreamError(RuntimeError):
    """An external intelligence source failed (never contains credentials)."""


class NotConfigured(UpstreamError):
    """The source needs an API key that is not set; reported explicitly, never faked."""


class RateLimited(UpstreamError):
    pass


class QuotaExceeded(UpstreamError):
    pass


class OsintCache:
    """osint:{kind}:{value} -> JSON, TTL 12h. The 2nd..Nth lookup of an indicator is a Redis hit."""

    def __init__(self, redis: RedisClient, ttl_seconds: int) -> None:
        self.redis = redis
        self.ttl = ttl_seconds
        self._locks: dict[str, asyncio.Lock] = {}

    @staticmethod
    def key(kind: str, value: str) -> str:
        return f"osint:{kind}:{value}"

    async def get_or_fetch(
        self, kind: str, value: str, fetch: Callable[[], Awaitable[dict[str, Any]]]
    ) -> tuple[dict[str, Any], bool]:
        key = self.key(kind, value)
        hit = await self.redis.get(key)
        if hit is not None:
            return json.loads(hit), True
        lock = self._locks.setdefault(key, asyncio.Lock())
        async with lock:
            hit = await self.redis.get(key)  # another coroutine may have filled it meanwhile
            if hit is not None:
                return json.loads(hit), True
            data = await fetch()
            await self.redis.set(key, json.dumps(data), ex=self.ttl)
            self._locks.pop(key, None)
            return data, False


_SLIDING_WINDOW_LUA = """
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], 0, now - window)
if redis.call('ZCARD', KEYS[1]) < limit then
  redis.call('ZADD', KEYS[1], now, ARGV[4])
  redis.call('PEXPIRE', KEYS[1], window)
  return 0
end
local oldest = redis.call('ZRANGE', KEYS[1], 0, 0, 'WITHSCORES')
return tonumber(oldest[2]) + window - now
"""


class RateLimiter:
    """Atomic sliding-window limiter shared by every API worker through Redis."""

    def __init__(self, redis: RedisClient) -> None:
        self.redis = redis

    async def acquire(
        self, name: str, *, limit: int, window_seconds: float, max_wait_seconds: float = 90.0
    ) -> None:
        deadline = time.monotonic() + max_wait_seconds
        window_ms = int(window_seconds * 1000)
        while True:
            wait_ms = await self.redis.eval(
                _SLIDING_WINDOW_LUA,
                1,
                f"ratelimit:{name}",
                int(time.time() * 1000),
                window_ms,
                limit,
                uuid.uuid4().hex,
            )
            if int(wait_ms) <= 0:
                return
            sleep_for = int(wait_ms) / 1000 + 0.05
            if time.monotonic() + sleep_for > deadline:
                raise RateLimited(f"{name}: rate limit ({limit}/{window_seconds:g}s) would block too long")
            await asyncio.sleep(sleep_for)


class DailyQuota:
    """Hard daily ceiling per paid/limited API so a flood cannot exhaust the plan."""

    def __init__(self, redis: RedisClient) -> None:
        self.redis = redis

    async def consume(self, service: str, limit: int) -> None:
        day = datetime.now(UTC).strftime("%Y%m%d")
        key = f"quota:{service}:{day}"
        used = int(await self.redis.incr(key))
        if used == 1:
            await self.redis.expire(key, 60 * 60 * 26)
        if used > limit:
            raise QuotaExceeded(f"{service}: daily budget of {limit} lookups is used up")
