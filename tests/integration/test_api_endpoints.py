"""Integration tests for FastAPI endpoints, policy versioning, and API key auth."""

from __future__ import annotations

from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from tests.conftest import AppHarness

from shadow_mcp_bouncer.api.app import create_app
from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.models.policy import PolicyCreateRequest, PolicyRules
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import InMemoryStateStore


@pytest.mark.integration
async def test_health_and_policy_versioning(harness: AppHarness) -> None:
    health = await harness.client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["dependencies"] == {"postgres": "ok", "redis": "ok"}

    p1 = await harness.client.post(
        "/policies",
        json=PolicyCreateRequest(
            name="custom-policy",
            activate=True,
            rules=PolicyRules(),
        ).model_dump(mode="json"),
    )
    assert p1.status_code == 201
    assert p1.json()["version"] == 1

    p2 = await harness.client.post(
        "/policies",
        json=PolicyCreateRequest(
            name="custom-policy",
            activate=True,
            rules=PolicyRules(default_deny_unlisted_tools=True),
        ).model_dump(mode="json"),
    )
    assert p2.status_code == 201
    assert p2.json()["version"] == 2

    listing = await harness.client.get("/policies")
    assert listing.status_code == 200
    assert listing.json()["active_policy_id"] == p2.json()["policy_id"]

    missing_approval = await harness.client.get("/approvals/apr_does_not_exist")
    assert missing_approval.status_code == 404


@pytest.mark.integration
async def test_api_key_auth_enforced_when_configured(tmp_path: Path) -> None:
    db = Database(f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}")
    await db.create_tables()
    state = InMemoryStateStore()
    settings = Settings(
        app_env="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'auth.db'}",
        bouncer_api_key="proxy-secret-key",
        bouncer_admin_api_key="admin-secret-key",
        otel_enabled=False,
    )
    app = create_app(settings=settings, database=db, state_store=state)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.get("/health")).status_code == 200
        assert (await client.get("/policies")).status_code == 401
        assert (
            await client.get("/policies", headers={"X-Admin-API-Key": "admin-secret-key"})
        ).status_code == 200
        assert (
            await client.post(
                "/mcp/proxy",
                json={"jsonrpc": "2.0", "id": "1", "method": "ping", "params": {}},
            )
        ).status_code == 401
        assert (
            await client.post(
                "/mcp/proxy",
                headers={"X-API-Key": "proxy-secret-key"},
                json={"jsonrpc": "2.0", "id": "1", "method": "ping", "params": {}},
            )
        ).status_code == 200
    await db.dispose()


@pytest.mark.integration
async def test_oversized_request_rejected_413(harness: AppHarness) -> None:
    resp = await harness.client.post(
        "/mcp/proxy",
        headers={"Content-Length": str(harness.settings.max_request_bytes + 10)},
        content="{}",
    )
    assert resp.status_code == 413
