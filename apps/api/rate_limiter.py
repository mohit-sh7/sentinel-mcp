"""Distributed Redis Rate Limiter for horizontally scaled SentinelMCP API pods."""
from __future__ import annotations

import os
import time
from collections import defaultdict
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, Response, status

from apps.api.authx_middleware import AuthContext, get_auth_context


@dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    reset_after_seconds: int


class DistributedRateLimiter:
    """Redis-backed fixed-window counter with in-memory fallback for unit tests."""

    def __init__(self) -> None:
        self._memory_counts: dict[str, tuple[int, float]] = defaultdict(lambda: (0, 0.0))

    async def check(self, key: str, limit: int, window_seconds: int) -> RateLimitResult:
        redis_url = os.getenv("SENTINEL_REDIS_URL")
        if redis_url:
            try:
                import redis.asyncio as aioredis

                client = aioredis.from_url(redis_url, decode_responses=True)
                try:
                    window_id = int(time.time() // window_seconds)
                    redis_key = f"rl:{key}:{window_id}"
                    pipe = client.pipeline()
                    pipe.incr(redis_key)
                    pipe.expire(redis_key, window_seconds)
                    count, _ = await pipe.execute()
                    count_int = int(count)
                    remaining = max(0, limit - count_int)
                    reset_after = int(window_seconds - (time.time() % window_seconds)) or 1
                    return RateLimitResult(
                        allowed=count_int <= limit,
                        limit=limit,
                        remaining=remaining,
                        reset_after_seconds=reset_after,
                    )
                finally:
                    await client.aclose()
            except Exception:
                # Fall back to local counter if Redis is temporarily unavailable
                pass

        now = time.time()
        window_start = now - (now % window_seconds)
        count, stored_start = self._memory_counts[key]
        if stored_start != window_start:
            count = 0
            stored_start = window_start
        count += 1
        self._memory_counts[key] = (count, stored_start)
        remaining = max(0, limit - count)
        reset_after = max(1, int(window_seconds - (now - window_start)))
        return RateLimitResult(
            allowed=count <= limit,
            limit=limit,
            remaining=remaining,
            reset_after_seconds=reset_after,
        )


_limiter = DistributedRateLimiter()


def _extract_client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "unknown"


def rate_limit(*, key_prefix: str, limit: int, window_seconds: int = 60):
    async def _dependency(
        request: Request,
        response: Response,
        ctx: AuthContext = Depends(get_auth_context),
    ) -> AuthContext:
        ip = _extract_client_ip(request)
        key = f"{key_prefix}:{ctx.tenant_id}:{ip}"
        res = await _limiter.check(key=key, limit=limit, window_seconds=window_seconds)
        response.headers["X-RateLimit-Limit"] = str(res.limit)
        response.headers["X-RateLimit-Remaining"] = str(res.remaining)
        response.headers["X-RateLimit-Reset"] = str(res.reset_after_seconds)
        if not res.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="RATE_LIMIT_EXCEEDED",
                headers={"Retry-After": str(res.reset_after_seconds)},
            )
        return ctx

    return _dependency
