"""Redis-backed rate limiting, blast-radius caps, approval locks, and caching."""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, Protocol
from uuid import uuid4

from redis.asyncio import Redis

from shadow_mcp_bouncer.models.policy import BlastRadiusConfig, PolicyDocument, RateLimitConfig

# Atomic sliding-window check across both per-session and per-server sorted sets.
_SLIDING_WINDOW_LUA = """
local session_key = KEYS[1]
local server_key = KEYS[2]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local session_limit = tonumber(ARGV[3])
local server_limit = tonumber(ARGV[4])
local member = ARGV[5]

local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', session_key, '-inf', cutoff)
redis.call('ZREMRANGEBYSCORE', server_key, '-inf', cutoff)

local s_count = redis.call('ZCARD', session_key)
local srv_count = redis.call('ZCARD', server_key)

if s_count >= session_limit then
    local oldest = redis.call('ZRANGE', session_key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] then
        retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    return {0, 'session', s_count, srv_count, retry_ms}
end

if srv_count >= server_limit then
    local oldest = redis.call('ZRANGE', server_key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] then
        retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
    end
    return {0, 'server', s_count, srv_count, retry_ms}
end

redis.call('ZADD', session_key, now_ms, member)
redis.call('ZADD', server_key, now_ms, member)
local ttl_sec = math.max(1, math.ceil(window_ms / 1000) + 1)
redis.call('EXPIRE', session_key, ttl_sec)
redis.call('EXPIRE', server_key, ttl_sec)
return {1, 'ok', s_count + 1, srv_count + 1, 0}
"""

# Atomic per-session blast-radius check & reservation.
_BLAST_RADIUS_LUA = """
local key = KEYS[1]
local max_calls = tonumber(ARGV[1])
local max_high_risk = tonumber(ARGV[2])
local max_risk_sum = tonumber(ARGV[3])
local inc_high_risk = tonumber(ARGV[4])
local risk_delta = tonumber(ARGV[5])
local ttl_sec = tonumber(ARGV[6])

local calls = tonumber(redis.call('HGET', key, 'calls') or '0')
local high_risk = tonumber(redis.call('HGET', key, 'high_risk_calls') or '0')
local risk_sum = tonumber(redis.call('HGET', key, 'cumulative_risk') or '0')

if (calls + 1) > max_calls then
    return {0, 'max_tool_calls', calls, high_risk, risk_sum}
end
if (high_risk + inc_high_risk) > max_high_risk then
    return {0, 'max_high_risk_calls', calls, high_risk, risk_sum}
end
if (risk_sum + risk_delta) > max_risk_sum then
    return {0, 'max_cumulative_risk', calls, high_risk, risk_sum}
end

calls = redis.call('HINCRBY', key, 'calls', 1)
if inc_high_risk > 0 then
    high_risk = redis.call('HINCRBY', key, 'high_risk_calls', inc_high_risk)
end
if risk_delta > 0 then
    risk_sum = redis.call('HINCRBY', key, 'cumulative_risk', risk_delta)
end
redis.call('EXPIRE', key, ttl_sec)
return {1, 'ok', calls, high_risk, risk_sum}
"""

_RELEASE_LOCK_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"""


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    """Result of checking sliding-window rate limits."""

    allowed: bool
    scope: str  # "ok" | "session" | "server"
    session_count: int
    server_count: int
    retry_after_seconds: float


@dataclass(frozen=True, slots=True)
class BlastRadiusResult:
    """Result of checking and reserving session blast-radius budget."""

    allowed: bool
    breached_cap: str  # "ok" | "max_tool_calls" | "max_high_risk_calls" | "max_cumulative_risk"
    calls: int
    high_risk_calls: int
    cumulative_risk: int


class StateStore(Protocol):
    """Protocol implemented by RedisStateStore and InMemoryStateStore."""

    async def check_rate_limit(
        self,
        *,
        session_id: str,
        server_id: str,
        config: RateLimitConfig,
        server_max_calls_per_minute: int | None = None,
    ) -> RateLimitResult: ...

    async def check_and_reserve_blast_radius(
        self,
        *,
        session_id: str,
        config: BlastRadiusConfig,
        is_high_risk: bool,
        risk_score: int,
    ) -> BlastRadiusResult: ...

    async def acquire_approval_lock(
        self, approval_id: str, ttl_seconds: int = 30
    ) -> str | None: ...

    async def release_approval_lock(self, approval_id: str, token: str) -> None: ...

    async def set_pending_approval(
        self, approval_id: str, session_id: str, ttl_seconds: int
    ) -> None: ...

    async def delete_pending_approval(self, approval_id: str) -> None: ...

    async def get_cached_policy(self) -> PolicyDocument | None: ...

    async def set_cached_policy(self, policy: PolicyDocument, ttl_seconds: int = 60) -> None: ...

    async def invalidate_policy_cache(self) -> None: ...

    async def get_cached_tool_pin(self, server_id: str, tool_name: str) -> str | None: ...

    async def set_cached_tool_pin(
        self,
        server_id: str,
        tool_name: str,
        fingerprint: str,
        ttl_seconds: int = 300,
    ) -> None: ...

    async def ping(self) -> bool: ...

    async def close(self) -> None: ...


class RedisStateStore:
    """Production Redis implementation using atomic Lua scripts."""

    def __init__(self, redis_url: str, *, key_prefix: str = "smb", client: Any = None) -> None:
        self._prefix = key_prefix
        self._client: Any = (
            client if client is not None else Redis.from_url(redis_url, decode_responses=True)
        )

    def _key(self, *parts: str) -> str:
        return ":".join((self._prefix, *parts))

    async def check_rate_limit(
        self,
        *,
        session_id: str,
        server_id: str,
        config: RateLimitConfig,
        server_max_calls_per_minute: int | None = None,
    ) -> RateLimitResult:
        now_ms = int(time.time() * 1000)
        window_ms = config.window_seconds * 1000
        server_limit = config.max_requests_per_server
        if server_max_calls_per_minute is not None:
            scaled = max(1, round(server_max_calls_per_minute * (config.window_seconds / 60.0)))
            server_limit = min(server_limit, scaled)
        member = f"{now_ms}:{uuid4().hex[:12]}"
        raw = await self._client.eval(
            _SLIDING_WINDOW_LUA,
            2,
            self._key("rl", "session", session_id),
            self._key("rl", "server", server_id),
            now_ms,
            window_ms,
            config.max_requests_per_session,
            server_limit,
            member,
        )
        return RateLimitResult(
            allowed=bool(int(raw[0])),
            scope=str(raw[1]),
            session_count=int(raw[2]),
            server_count=int(raw[3]),
            retry_after_seconds=round(float(raw[4]) / 1000.0, 2),
        )

    async def check_and_reserve_blast_radius(
        self,
        *,
        session_id: str,
        config: BlastRadiusConfig,
        is_high_risk: bool,
        risk_score: int,
    ) -> BlastRadiusResult:
        raw = await self._client.eval(
            _BLAST_RADIUS_LUA,
            1,
            self._key("br", session_id),
            config.max_tool_calls_per_session,
            config.max_high_risk_calls_per_session,
            config.max_cumulative_risk_per_session,
            1 if is_high_risk else 0,
            max(0, risk_score),
            config.session_ttl_seconds,
        )
        return BlastRadiusResult(
            allowed=bool(int(raw[0])),
            breached_cap=str(raw[1]),
            calls=int(raw[2]),
            high_risk_calls=int(raw[3]),
            cumulative_risk=int(raw[4]),
        )

    async def acquire_approval_lock(self, approval_id: str, ttl_seconds: int = 30) -> str | None:
        token = uuid4().hex
        acquired = await self._client.set(
            self._key("lock", "approval", approval_id),
            token,
            nx=True,
            ex=ttl_seconds,
        )
        return token if acquired else None

    async def release_approval_lock(self, approval_id: str, token: str) -> None:
        await self._client.eval(
            _RELEASE_LOCK_LUA,
            1,
            self._key("lock", "approval", approval_id),
            token,
        )

    async def set_pending_approval(
        self, approval_id: str, session_id: str, ttl_seconds: int
    ) -> None:
        await self._client.set(
            self._key("approval", "pending", approval_id),
            session_id,
            ex=ttl_seconds,
        )

    async def delete_pending_approval(self, approval_id: str) -> None:
        await self._client.delete(self._key("approval", "pending", approval_id))

    async def get_cached_policy(self) -> PolicyDocument | None:
        raw = await self._client.get(self._key("cache", "active_policy"))
        if not raw:
            return None
        return PolicyDocument.model_validate_json(raw)

    async def set_cached_policy(self, policy: PolicyDocument, ttl_seconds: int = 60) -> None:
        await self._client.set(
            self._key("cache", "active_policy"),
            policy.model_dump_json(),
            ex=ttl_seconds,
        )

    async def invalidate_policy_cache(self) -> None:
        await self._client.delete(self._key("cache", "active_policy"))

    async def get_cached_tool_pin(self, server_id: str, tool_name: str) -> str | None:
        raw = await self._client.get(self._key("pin", server_id, tool_name))
        return str(raw) if raw is not None else None

    async def set_cached_tool_pin(
        self,
        server_id: str,
        tool_name: str,
        fingerprint: str,
        ttl_seconds: int = 300,
    ) -> None:
        await self._client.set(
            self._key("pin", server_id, tool_name),
            fingerprint,
            ex=ttl_seconds,
        )

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception:
            return False

    async def close(self) -> None:
        await self._client.aclose()


class InMemoryStateStore:
    """Asyncio-locked in-memory StateStore mirroring RedisStateStore semantics for unit tests."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._rl_session: dict[str, deque[float]] = {}
        self._rl_server: dict[str, deque[float]] = {}
        self._blast: dict[str, tuple[int, int, int, float]] = {}
        self._locks: dict[str, tuple[str, float]] = {}
        self._pending: dict[str, tuple[str, float]] = {}
        self._policy_cache: tuple[str, float] | None = None
        self._pins: dict[tuple[str, str], tuple[str, float]] = {}

    async def check_rate_limit(
        self,
        *,
        session_id: str,
        server_id: str,
        config: RateLimitConfig,
        server_max_calls_per_minute: int | None = None,
    ) -> RateLimitResult:
        async with self._lock:
            now = time.monotonic()
            cutoff = now - config.window_seconds
            s_q = self._rl_session.setdefault(session_id, deque())
            srv_q = self._rl_server.setdefault(server_id, deque())
            while s_q and s_q[0] <= cutoff:
                s_q.popleft()
            while srv_q and srv_q[0] <= cutoff:
                srv_q.popleft()

            server_limit = config.max_requests_per_server
            if server_max_calls_per_minute is not None:
                scaled = max(1, round(server_max_calls_per_minute * (config.window_seconds / 60.0)))
                server_limit = min(server_limit, scaled)

            if len(s_q) >= config.max_requests_per_session:
                retry = max(1.0, (s_q[0] + config.window_seconds) - now)
                return RateLimitResult(False, "session", len(s_q), len(srv_q), round(retry, 2))
            if len(srv_q) >= server_limit:
                retry = max(1.0, (srv_q[0] + config.window_seconds) - now)
                return RateLimitResult(False, "server", len(s_q), len(srv_q), round(retry, 2))

            s_q.append(now)
            srv_q.append(now)
            return RateLimitResult(True, "ok", len(s_q), len(srv_q), 0.0)

    async def check_and_reserve_blast_radius(
        self,
        *,
        session_id: str,
        config: BlastRadiusConfig,
        is_high_risk: bool,
        risk_score: int,
    ) -> BlastRadiusResult:
        async with self._lock:
            now = time.monotonic()
            existing = self._blast.get(session_id)
            if existing is None or existing[3] <= now:
                calls, high_risk, risk_sum = 0, 0, 0
            else:
                calls, high_risk, risk_sum = existing[0], existing[1], existing[2]

            inc_hr = 1 if is_high_risk else 0
            delta = max(0, risk_score)
            if calls + 1 > config.max_tool_calls_per_session:
                return BlastRadiusResult(False, "max_tool_calls", calls, high_risk, risk_sum)
            if high_risk + inc_hr > config.max_high_risk_calls_per_session:
                return BlastRadiusResult(False, "max_high_risk_calls", calls, high_risk, risk_sum)
            if risk_sum + delta > config.max_cumulative_risk_per_session:
                return BlastRadiusResult(False, "max_cumulative_risk", calls, high_risk, risk_sum)

            calls += 1
            high_risk += inc_hr
            risk_sum += delta
            self._blast[session_id] = (calls, high_risk, risk_sum, now + config.session_ttl_seconds)
            return BlastRadiusResult(True, "ok", calls, high_risk, risk_sum)

    async def acquire_approval_lock(self, approval_id: str, ttl_seconds: int = 30) -> str | None:
        async with self._lock:
            now = time.monotonic()
            existing = self._locks.get(approval_id)
            if existing is not None and existing[1] > now:
                return None
            token = uuid4().hex
            self._locks[approval_id] = (token, now + ttl_seconds)
            return token

    async def release_approval_lock(self, approval_id: str, token: str) -> None:
        async with self._lock:
            existing = self._locks.get(approval_id)
            if existing is not None and existing[0] == token:
                del self._locks[approval_id]

    async def set_pending_approval(
        self, approval_id: str, session_id: str, ttl_seconds: int
    ) -> None:
        async with self._lock:
            self._pending[approval_id] = (session_id, time.monotonic() + ttl_seconds)

    async def delete_pending_approval(self, approval_id: str) -> None:
        async with self._lock:
            self._pending.pop(approval_id, None)

    async def get_cached_policy(self) -> PolicyDocument | None:
        async with self._lock:
            if self._policy_cache is None or self._policy_cache[1] <= time.monotonic():
                self._policy_cache = None
                return None
            return PolicyDocument.model_validate(json.loads(self._policy_cache[0]))

    async def set_cached_policy(self, policy: PolicyDocument, ttl_seconds: int = 60) -> None:
        async with self._lock:
            self._policy_cache = (policy.model_dump_json(), time.monotonic() + ttl_seconds)

    async def invalidate_policy_cache(self) -> None:
        async with self._lock:
            self._policy_cache = None

    async def get_cached_tool_pin(self, server_id: str, tool_name: str) -> str | None:
        async with self._lock:
            entry = self._pins.get((server_id, tool_name))
            if entry is None or entry[1] <= time.monotonic():
                self._pins.pop((server_id, tool_name), None)
                return None
            return entry[0]

    async def set_cached_tool_pin(
        self,
        server_id: str,
        tool_name: str,
        fingerprint: str,
        ttl_seconds: int = 300,
    ) -> None:
        async with self._lock:
            self._pins[(server_id, tool_name)] = (fingerprint, time.monotonic() + ttl_seconds)

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        return None
