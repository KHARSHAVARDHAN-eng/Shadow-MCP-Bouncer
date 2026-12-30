"""Shared pytest fixtures for Shadow-MCP Bouncer unit and integration tests."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import pytest
import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from shadow_mcp_bouncer.api.app import create_app
from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.mock_server.server import MockDownstreamServer
from shadow_mcp_bouncer.models.policy import PolicyCreateRequest, PolicyRules, ServerRegistration
from shadow_mcp_bouncer.proxy.transport import MockDownstreamTransport, TransportRegistry
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import InMemoryStateStore, RedisStateStore, StateStore


@dataclass
class AppHarness:
    app: FastAPI
    client: AsyncClient
    mock_server: MockDownstreamServer
    database: Database
    state_store: StateStore
    span_exporter: InMemorySpanExporter
    settings: Settings


@pytest.fixture(scope="session")
def span_exporter() -> InMemorySpanExporter:
    return InMemorySpanExporter()


@pytest_asyncio.fixture
async def harness(
    tmp_path: Path,
    span_exporter: InMemorySpanExporter,
) -> AsyncIterator[AppHarness]:
    span_exporter.clear()
    db_url = os.getenv("TEST_DATABASE_URL") or f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    redis_url = os.getenv("TEST_REDIS_URL")

    db = Database(db_url)
    await db.create_tables()

    state: StateStore
    if redis_url:
        state = RedisStateStore(redis_url, key_prefix=f"smb_test_{tmp_path.name[-8:]}")
    else:
        state = InMemoryStateStore()

    mock = MockDownstreamServer(server_id="docs-tools")
    transports = TransportRegistry()
    transports.register_override("docs-tools", MockDownstreamTransport(mock))

    settings = Settings(
        app_env="test",
        database_url=db_url,
        redis_url=redis_url or "redis://localhost:6379/0",
        auto_create_tables=False,
        default_downstream_server_id="docs-tools",
        default_downstream_url="mock://docs-tools",
        otel_enabled=True,
        otel_console_export=False,
        approval_ttl_seconds=120,
    )
    app = create_app(
        settings=settings,
        database=db,
        state_store=state,
        transports=transports,
        extra_span_exporters=[span_exporter],
    )

    # Seed clean test policy targeting mock transport.
    await app.state.bouncer.create_policy(
        PolicyCreateRequest(
            name="test-baseline",
            description="Deterministic policy for automated tests.",
            activate=True,
            rules=PolicyRules(
                servers=[
                    ServerRegistration(
                        server_id="docs-tools",
                        endpoint_url="mock://docs-tools",
                        transport_type="mock",
                        trusted=True,
                    )
                ]
            ),
        )
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield AppHarness(
            app=app,
            client=client,
            mock_server=mock,
            database=db,
            state_store=state,
            span_exporter=span_exporter,
            settings=settings,
        )

    await state.close()
    await db.dispose()
    span_exporter.clear()
