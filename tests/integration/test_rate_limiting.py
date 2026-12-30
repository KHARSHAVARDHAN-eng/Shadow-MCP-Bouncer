"""Integration tests for sliding-window rate limiting, blast-radius caps, and RedisStateStore."""

from __future__ import annotations

import os
from uuid import uuid4

import pytest
from tests.conftest import AppHarness

from shadow_mcp_bouncer.models.policy import (
    BlastRadiusConfig,
    PolicyCreateRequest,
    PolicyRules,
    RateLimitConfig,
    ServerRegistration,
)
from shadow_mcp_bouncer.storage.redis_state import RedisStateStore


@pytest.mark.integration
async def test_session_rate_limit_blocks_burst_requests(harness: AppHarness) -> None:
    await harness.client.post(
        "/policies",
        json=PolicyCreateRequest(
            name="tight-rl",
            activate=True,
            rules=PolicyRules(
                rate_limits=RateLimitConfig(
                    window_seconds=60,
                    max_requests_per_session=2,
                    max_requests_per_server=100,
                ),
                servers=[
                    ServerRegistration(
                        server_id="docs-tools",
                        endpoint_url="mock://docs-tools",
                        transport_type="mock",
                        trusted=True,
                    )
                ],
            ),
        ).model_dump(mode="json"),
    )

    headers = {"X-Session-Id": "sess-rl-burst", "X-Server-Id": "docs-tools"}
    payload = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "tools/call",
        "params": {"name": "math.add", "arguments": {"a": 1, "b": 2}},
    }
    r1 = await harness.client.post("/mcp/proxy", headers=headers, json=payload)
    r2 = await harness.client.post("/mcp/proxy", headers=headers, json=payload)
    r3 = await harness.client.post("/mcp/proxy", headers=headers, json=payload)

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert r3.json()["error"]["code"] == -32029


@pytest.mark.integration
async def test_blast_radius_caps_total_session_tool_calls(harness: AppHarness) -> None:
    await harness.client.post(
        "/policies",
        json=PolicyCreateRequest(
            name="tight-blast-radius",
            activate=True,
            rules=PolicyRules(
                blast_radius=BlastRadiusConfig(
                    max_tool_calls_per_session=2,
                    max_high_risk_calls_per_session=1,
                    max_cumulative_risk_per_session=100,
                ),
                servers=[
                    ServerRegistration(
                        server_id="docs-tools",
                        endpoint_url="mock://docs-tools",
                        transport_type="mock",
                        trusted=True,
                    )
                ],
            ),
        ).model_dump(mode="json"),
    )

    headers = {"X-Session-Id": "sess-br", "X-Server-Id": "docs-tools"}
    payload = {
        "jsonrpc": "2.0",
        "id": "1",
        "method": "tools/call",
        "params": {"name": "math.add", "arguments": {"a": 2, "b": 3}},
    }
    assert (
        await harness.client.post("/mcp/proxy", headers=headers, json=payload)
    ).status_code == 200
    assert (
        await harness.client.post("/mcp/proxy", headers=headers, json=payload)
    ).status_code == 200
    r3 = await harness.client.post("/mcp/proxy", headers=headers, json=payload)
    assert r3.status_code == 429
    assert "blast-radius" in r3.json()["error"]["message"].lower()


@pytest.mark.live_services
@pytest.mark.integration
async def test_redis_state_store_lua_scripts_against_live_redis() -> None:
    redis_url = os.getenv("TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("TEST_REDIS_URL not set; skipping live Redis Lua verification")

    prefix = f"smb_live_{uuid4().hex[:8]}"
    store = RedisStateStore(redis_url, key_prefix=prefix)
    try:
        assert await store.ping() is True
        cfg = RateLimitConfig(
            window_seconds=60,
            max_requests_per_session=2,
            max_requests_per_server=10,
        )
        r1 = await store.check_rate_limit(session_id="s1", server_id="srv1", config=cfg)
        r2 = await store.check_rate_limit(session_id="s1", server_id="srv1", config=cfg)
        r3 = await store.check_rate_limit(session_id="s1", server_id="srv1", config=cfg)
        assert (r1.allowed, r2.allowed, r3.allowed) == (True, True, False)
        assert r3.scope == "session"

        br_cfg = BlastRadiusConfig(
            max_tool_calls_per_session=2,
            max_high_risk_calls_per_session=1,
            max_cumulative_risk_per_session=60,
        )
        b1 = await store.check_and_reserve_blast_radius(
            session_id="s2", config=br_cfg, is_high_risk=True, risk_score=50
        )
        b2 = await store.check_and_reserve_blast_radius(
            session_id="s2", config=br_cfg, is_high_risk=True, risk_score=10
        )
        assert b1.allowed is True
        assert b2.allowed is False
        assert b2.breached_cap == "max_high_risk_calls"

        tok1 = await store.acquire_approval_lock("apr_1")
        tok2 = await store.acquire_approval_lock("apr_1")
        assert tok1 is not None
        assert tok2 is None
        await store.release_approval_lock("apr_1", tok1)
        tok3 = await store.acquire_approval_lock("apr_1")
        assert tok3 is not None
        await store.release_approval_lock("apr_1", tok3)
    finally:
        await store.close()


@pytest.mark.integration
async def test_redis_state_store_cache_and_locks_with_fakeredis() -> None:
    fakeredis_aioredis = pytest.importorskip("fakeredis.aioredis")
    from shadow_mcp_bouncer.models.policy import PolicyDocument

    fake_client = fakeredis_aioredis.FakeRedis(decode_responses=True)
    store = RedisStateStore("redis://unused", key_prefix="smb_fake", client=fake_client)
    try:
        assert await store.ping() is True
        pol = PolicyDocument(
            policy_id="pol_test",
            name="fake",
            version=1,
            rules=PolicyRules(),
        )
        await store.set_cached_policy(pol, ttl_seconds=30)
        loaded = await store.get_cached_policy()
        assert loaded is not None and loaded.policy_id == "pol_test"
        await store.invalidate_policy_cache()
        assert await store.get_cached_policy() is None

        await store.set_cached_tool_pin("srv", "tool", "abc123", ttl_seconds=30)
        assert await store.get_cached_tool_pin("srv", "tool") == "abc123"

        await store.set_pending_approval("apr_x", "sess_x", ttl_seconds=30)
        await store.delete_pending_approval("apr_x")

        tok = await store.acquire_approval_lock("apr_lock", ttl_seconds=30)
        assert tok is not None
        assert await store.acquire_approval_lock("apr_lock", ttl_seconds=30) is None
    finally:
        await store.close()
