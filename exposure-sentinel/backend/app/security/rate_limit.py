"""Per-user and per-organization rate limiting backed by Redis.

Implements a fixed-window counter per (principal, action) and per org.
Returns 429 with ``Retry-After`` when exceeded.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from fastapi import HTTPException, Request, status

from app.config import get_settings


@dataclass
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class RateLimiter:
    def __init__(self, redis) -> None:  # redis: redis.asyncio.Redis
        self._r = redis

    async def check(self, key: str, limit: int, window_seconds: int = 60) -> RateLimitDecision:
        import time
        now = int(time.time())
        bucket = now - (now % window_seconds)
        redis_key = f"rl:{key}:{bucket}"
        count = await self._r.incr(redis_key)
        if count == 1:
            await self._r.expire(redis_key, window_seconds)
        remaining = max(0, limit - count)
        retry_after = window_seconds - (now - bucket) if count > limit else 0
        return RateLimitDecision(
            allowed=count <= limit,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
        )


_limiter: Optional[RateLimiter] = None


async def get_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        import redis.asyncio as aioredis
        settings = get_settings()
        r = aioredis.from_url(settings.redis_url, decode_responses=True)
        _limiter = RateLimiter(r)
    return _limiter


async def enforce_rate_limit(request: Request, principal_key: str, org_key: str) -> None:
    settings = get_settings()
    limiter = await get_limiter()
    user_dec = await limiter.check(
        f"user:{principal_key}", settings.rate_limit_per_user_per_minute
    )
    if not user_dec.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Per-user rate limit exceeded",
            headers={"Retry-After": str(user_dec.retry_after_seconds)},
        )
    org_dec = await limiter.check(f"org:{org_key}", settings.rate_limit_per_org_per_minute)
    if not org_dec.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Per-organization rate limit exceeded",
            headers={"Retry-After": str(org_dec.retry_after_seconds)},
        )
