"""Redis cache with an in-process fallback so the platform still runs without Redis."""

from __future__ import annotations

import json
import logging
import time

from app.config import settings

logger = logging.getLogger(__name__)


class Cache:
    def __init__(self) -> None:
        self._memory: dict[str, tuple[float, str]] = {}
        self._redis = None
        if settings.redis_url:
            try:
                import redis

                client = redis.Redis.from_url(settings.redis_url, socket_timeout=2, decode_responses=True)
                client.ping()
                self._redis = client
            except Exception:
                logger.warning("Redis is not reachable. Caching in process memory.")
                self._redis = None

    def get_json(self, key: str):
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                if raw:
                    return json.loads(raw)
            except Exception:
                logger.warning("Redis read failed for %s", key, exc_info=True)
        item = self._memory.get(key)
        if not item:
            return None
        expires, raw = item
        if expires < time.time():
            self._memory.pop(key, None)
            return None
        return json.loads(raw)

    def set_json(self, key: str, value, ttl: int) -> None:
        raw = json.dumps(value, default=str)
        self._memory[key] = (time.time() + ttl, raw)
        if self._redis is not None:
            try:
                self._redis.setex(key, ttl, raw)
            except Exception:
                logger.warning("Redis write failed for %s", key, exc_info=True)

    def delete_prefix(self, prefix: str) -> None:
        for key in list(self._memory):
            if key.startswith(prefix):
                self._memory.pop(key, None)
        if self._redis is None:
            return
        try:
            for key in self._redis.scan_iter(f"{prefix}*", count=100):
                self._redis.delete(key)
        except Exception:
            logger.warning("Redis delete failed for prefix %s", prefix, exc_info=True)

    def acquire_lock(self, name: str, ttl: int) -> bool:
        key = f"lock:{name}"
        if self._redis is not None:
            try:
                return bool(self._redis.set(key, "1", nx=True, ex=ttl))
            except Exception:
                logger.warning("Redis lock failed for %s", name)
        now = time.time()
        current = self._memory.get(key)
        if current and current[0] > now:
            return False
        self._memory[key] = (now + ttl, "1")
        return True

    def release_lock(self, name: str) -> None:
        key = f"lock:{name}"
        self._memory.pop(key, None)
        if self._redis is None:
            return
        try:
            self._redis.delete(key)
        except Exception:
            logger.warning("Redis unlock failed for %s", name)

    @property
    def backend(self) -> str:
        return "redis" if self._redis is not None else "memory"


cache = Cache()
