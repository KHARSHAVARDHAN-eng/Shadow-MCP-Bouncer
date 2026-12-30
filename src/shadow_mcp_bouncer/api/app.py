"""FastAPI application factory, lifespan wiring, and HTTP hardening middleware."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from opentelemetry.sdk.trace.export import SpanExporter

from shadow_mcp_bouncer.api.routes import router
from shadow_mcp_bouncer.config import Settings, get_settings
from shadow_mcp_bouncer.proxy.bouncer import BouncerService
from shadow_mcp_bouncer.proxy.transport import TransportRegistry
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import RedisStateStore, StateStore
from shadow_mcp_bouncer.telemetry import (
    TelemetryManager,
    bind_log_context,
    configure_logging,
    current_trace_context,
)

logger = logging.getLogger(__name__)


def create_app(
    *,
    settings: Settings | None = None,
    database: Database | None = None,
    state_store: StateStore | None = None,
    transports: TransportRegistry | None = None,
    extra_span_exporters: list[SpanExporter] | None = None,
) -> FastAPI:
    """Construct the Shadow-MCP Bouncer FastAPI application."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)
    telemetry = TelemetryManager(cfg)
    telemetry.configure(extra_exporters=extra_span_exporters)

    db = database or Database(cfg.database_url, echo=cfg.database_echo)
    state: StateStore = state_store or RedisStateStore(
        cfg.redis_url, key_prefix=cfg.redis_key_prefix
    )
    registry = transports or TransportRegistry(timeout_seconds=cfg.downstream_timeout_seconds)
    bouncer = BouncerService(
        settings=cfg,
        database=db,
        state_store=state,
        transports=registry,
    )

    owns_db = database is None
    owns_state = state_store is None

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if cfg.auto_create_tables:
            await db.create_tables()
        try:
            await bouncer.ensure_seed_policy()
        except Exception as exc:
            # Allow container health endpoint to report degraded state if Postgres is not ready.
            logger.warning("seed_policy_skipped", extra={"error": str(exc)})
        logger.info("service_started", extra={"app": cfg.app_name, "env": cfg.app_env})
        try:
            yield
        finally:
            if owns_state:
                await state.close()
            if owns_db:
                await db.dispose()
            telemetry.shutdown()
            logger.info("service_stopped", extra={"app": cfg.app_name})

    app = FastAPI(
        title="Shadow-MCP Bouncer",
        version=cfg.app_version,
        description=(
            "Production-grade security proxy, deterministic policy engine, "
            "Shadow-MCP detector, secret/PII redactor, and HITL quarantine service for MCP."
        ),
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.database = db
    app.state.state_store = state
    app.state.transports = registry
    app.state.bouncer = bouncer
    app.state.telemetry = telemetry

    @app.middleware("http")
    async def request_hardening_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > cfg.max_request_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "detail": f"Request exceeds max size ({cfg.max_request_bytes} bytes)"
                        },
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Invalid Content-Length"})

        req_id = request.headers.get("X-Request-Id") or f"req_{uuid4().hex[:12]}"
        sess_id = request.headers.get("X-Session-Id")
        with bind_log_context(request_id=req_id, session_id=sess_id):
            response = await call_next(request)
            response.headers.setdefault("X-Request-Id", req_id)
            trace_id, _ = current_trace_context()
            if trace_id:
                response.headers.setdefault("X-Trace-Id", trace_id)
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            return response

    app.include_router(router)
    return app


def main() -> None:
    cfg = get_settings()
    uvicorn.run(
        "shadow_mcp_bouncer.api.app:create_app",
        factory=True,
        host=cfg.host,
        port=cfg.port,
        log_level=cfg.log_level.lower(),
    )
