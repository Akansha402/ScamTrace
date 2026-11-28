from __future__ import annotations

import hashlib
import json
import os
import time
from typing import Any, Optional

try:
    import redis.asyncio as aioredis
except ImportError:  # pragma: no cover
    aioredis = None


class CacheManager:
    """Async Redis cache with automatic in-memory TTL fallback."""

    def __init__(self, ttl_seconds: int = 600) -> None:
        self.ttl_seconds = ttl_seconds
        self.redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
        self._redis: Any = None
        self._redis_available = False
        self._memory_store: dict[str, tuple[float, str]] = {}

    async def connect(self) -> None:
        if aioredis is None:
            self._redis_available = False
            return
        try:
            client = aioredis.from_url(
                self.redis_url,
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=0.5,
                socket_timeout=0.5,
            )
            await client.ping()
            self._redis = client
            self._redis_available = True
        except Exception:
            self._redis = None
            self._redis_available = False

    async def close(self) -> None:
        if self._redis is not None:
            try:
                await self._redis.aclose()
            except Exception:
                pass
            self._redis = None
            self._redis_available = False

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis_available else "memory_fallback"

    @staticmethod
    def make_key(prefix: str, *parts: str) -> str:
        raw = "|".join(p.strip().lower() for p in parts)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]
        return f"scamtrace:{prefix}:{digest}"

    async def get_json(self, key: str) -> Optional[dict[str, Any]]:
        if self._redis_available and self._redis is not None:
            try:
                raw = await self._redis.get(key)
                if raw:
                    return json.loads(raw)
            except Exception:
                self._redis_available = False

        entry = self._memory_store.get(key)
        if not entry:
            return None
        expires_at, raw = entry
        if time.time() > expires_at:
            self._memory_store.pop(key, None)
            return None
        return json.loads(raw)

    async def set_json(self, key: str, value: dict[str, Any], ttl: Optional[int] = None) -> None:
        ttl_val = ttl or self.ttl_seconds
        payload = json.dumps(value)
        if self._redis_available and self._redis is not None:
            try:
                await self._redis.setex(key, ttl_val, payload)
                return
            except Exception:
                self._redis_available = False

        # Cap in-memory store size
        if len(self._memory_store) > 500:
            oldest_key = next(iter(self._memory_store))
            self._memory_store.pop(oldest_key, None)
        self._memory_store[key] = (time.time() + ttl_val, payload)
