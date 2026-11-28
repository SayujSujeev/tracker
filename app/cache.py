"""Redis cache with an in-process fallback so the platform still runs without Redis."""

from __future__ import annotations

import json
import logging
import time

from app.config import settings

LOCK_PREFIX = "lock:"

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

    def _lock_payload(self, owner: str) -> str:
        return json.dumps({"owner": owner or "legacy", "heartbeat": time.time()})

    def _lock_owner(self, raw: str) -> tuple[str, float]:
        try:
            payload = json.loads(raw)
        except Exception:
            return "legacy", 0.0
        if not isinstance(payload, dict):
            return "legacy", 0.0
        return str(payload.get("owner") or "legacy"), float(payload.get("heartbeat") or 0)

    def acquire_lock(self, name: str, ttl: int, owner: str | None = None) -> bool:
        key = f"{LOCK_PREFIX}{name}"
        token = owner or "legacy"
        raw = self._lock_payload(token)
        if self._redis is not None:
            try:
                return bool(self._redis.set(key, raw, nx=True, ex=ttl))
            except Exception:
                logger.warning("Redis lock failed for %s", name)
        now = time.time()
        current = self._memory.get(key)
        if current and current[0] > now:
            return False
        self._memory[key] = (now + ttl, raw)
        return True

    def heartbeat_lock(self, name: str, owner: str, ttl: int) -> bool:
        key = f"{LOCK_PREFIX}{name}"
        raw = self._read_lock(key)
        if raw is None:
            return False
        current, beat = self._lock_owner(raw)
        if owner and current not in {owner, "legacy"}:
            return False
        payload = self._lock_payload(owner or current)
        if self._redis is not None:
            try:
                self._redis.set(key, payload, ex=ttl)
            except Exception:
                logger.warning("Redis heartbeat failed for %s", name)
        self._memory[key] = (time.time() + ttl, payload)
        return True

    def release_lock(self, name: str, owner: str | None = None) -> None:
        key = f"{LOCK_PREFIX}{name}"
        if owner:
            raw = self._read_lock(key)
            if raw is not None:
                current, _beat = self._lock_owner(raw)
                if current not in {owner, "legacy"}:
                    return
        self._memory.pop(key, None)
        if self._redis is None:
            return
        try:
            self._redis.delete(key)
        except Exception:
            logger.warning("Redis unlock failed for %s", name)

    def _read_lock(self, key: str) -> str | None:
        if self._redis is not None:
            try:
                raw = self._redis.get(key)
                if raw:
                    return raw
            except Exception:
                logger.warning("Redis lock read failed for %s", key)
        item = self._memory.get(key)
        if not item:
            return None
        expires, raw = item
        if expires < time.time():
            self._memory.pop(key, None)
            return None
        return raw

    def clear_locks_for_role(self, role: str) -> int:
        """Drop locks left by a dead process of this role. A live owner keeps its lock."""
        prefix = f"{role}:"
        removed = 0
        keys = [key for key in list(self._memory) if key.startswith(LOCK_PREFIX)]
        if self._redis is not None:
            try:
                keys.extend(list(self._redis.scan_iter(f"{LOCK_PREFIX}*", count=200)))
            except Exception:
                logger.warning("Redis lock scan failed")
        seen = set()
        for key in keys:
            if key in seen:
                continue
            seen.add(key)
            raw = self._read_lock(key)
            if raw is None:
                continue
            owner, beat = self._lock_owner(raw)
            stale = beat and (time.time() - beat) > 45
            if owner.startswith(prefix) or owner == "legacy" or stale:
                name = key[len(LOCK_PREFIX) :]
                self.release_lock(name)
                removed += 1
        if removed:
            logger.info("Cleared %s stale lock(s) for %s", removed, role)
        return removed

    @property
    def backend(self) -> str:
        return "redis" if self._redis is not None else "memory"


cache = Cache()
