"""Application configuration loaded via Pydantic Settings v2."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for Shadow-MCP Bouncer."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "shadow-mcp-bouncer"
    app_env: Literal["development", "staging", "production", "test"] = "development"
    app_version: str = "0.1.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    host: str = "0.0.0.0"  # noqa: S104 - containerized service bind address
    port: int = Field(default=8080, ge=1, le=65535)

    # Persistence
    database_url: str = "postgresql+asyncpg://bouncer:bouncer@localhost:5432/shadow_mcp_bouncer"
    database_echo: bool = False
    auto_create_tables: bool = False

    # Redis
    redis_url: str = "redis://localhost:6379/0"
    redis_key_prefix: str = "smb"

    # Auth & hardening
    bouncer_api_key: str = ""
    bouncer_admin_api_key: str = ""
    fail_closed: bool = True
    max_request_bytes: int = Field(default=1_048_576, ge=1024, le=16_777_216)
    max_json_depth: int = Field(default=20, ge=4, le=100)
    downstream_timeout_seconds: float = Field(default=15.0, gt=0.1, le=120.0)

    # HITL approvals
    approval_ttl_seconds: int = Field(default=900, ge=30, le=604_800)

    # Default downstream MCP server (for seed policy bootstrapping)
    default_downstream_server_id: str = "docs-tools"
    default_downstream_url: str = "http://mock-mcp:8090/mcp"

    # OpenTelemetry
    otel_service_name: str = "shadow-mcp-bouncer"
    otel_exporter_otlp_endpoint: str = ""
    otel_console_export: bool = False
    otel_enabled: bool = True

    @field_validator("redis_key_prefix")
    @classmethod
    def _validate_prefix(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or ":" in cleaned:
            raise ValueError("redis_key_prefix must be non-empty and must not contain ':'")
        return cleaned


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings."""
    return Settings()
