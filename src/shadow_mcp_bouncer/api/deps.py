"""FastAPI dependency providers and optional constant-time API key authentication."""

from __future__ import annotations

import hmac

from fastapi import Header, HTTPException, Request, status

from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.proxy.bouncer import BouncerService
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import StateStore


def get_app_settings(request: Request) -> Settings:
    settings: Settings = request.app.state.settings
    return settings


def get_bouncer(request: Request) -> BouncerService:
    service: BouncerService = request.app.state.bouncer
    return service


def get_database(request: Request) -> Database:
    db: Database = request.app.state.database
    return db


def get_state_store(request: Request) -> StateStore:
    store: StateStore = request.app.state.state_store
    return store


def _verify_key(provided: str | None, expected: str, *, header_name: str) -> None:
    if not expected:
        return
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or missing {header_name}",
        )


def require_proxy_auth(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> None:
    settings = get_app_settings(request)
    _verify_key(x_api_key, settings.bouncer_api_key, header_name="X-API-Key")


def require_admin_auth(
    request: Request,
    x_admin_api_key: str | None = Header(default=None, alias="X-Admin-API-Key"),
) -> None:
    settings = get_app_settings(request)
    _verify_key(x_admin_api_key, settings.bouncer_admin_api_key, header_name="X-Admin-API-Key")
