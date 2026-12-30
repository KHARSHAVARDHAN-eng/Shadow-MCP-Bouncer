"""Policy store and MCP server registry models."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from shadow_mcp_bouncer.canonical import utcnow


class ServerRegistration(BaseModel):
    """Allowlisted downstream MCP server definition."""

    model_config = ConfigDict(extra="forbid")

    server_id: str = Field(min_length=1, max_length=128)
    endpoint_url: str = Field(min_length=1, max_length=512)
    transport_type: Literal["http_jsonrpc", "mock", "mcp_streamable_http"] = "http_jsonrpc"
    description: str = ""
    trusted: bool = True
    require_pinned_tools: bool = False
    tool_allowlist: list[str] = Field(default_factory=list)
    tool_denylist: list[str] = Field(default_factory=list)
    approval_required_tools: list[str] = Field(default_factory=list)
    pinned_tool_hashes: dict[str, str] = Field(default_factory=dict)
    max_calls_per_minute: int | None = Field(default=None, ge=1, le=100_000)


class RateLimitConfig(BaseModel):
    """Sliding-window rate limit configuration backed by Redis."""

    model_config = ConfigDict(extra="forbid")

    window_seconds: int = Field(default=60, ge=1, le=3600)
    max_requests_per_session: int = Field(default=60, ge=1, le=100_000)
    max_requests_per_server: int = Field(default=120, ge=1, le=100_000)


class BlastRadiusConfig(BaseModel):
    """Per-session blast-radius caps enforced atomically in Redis."""

    model_config = ConfigDict(extra="forbid")

    max_tool_calls_per_session: int = Field(default=100, ge=1, le=100_000)
    max_high_risk_calls_per_session: int = Field(default=5, ge=0, le=1000)
    max_cumulative_risk_per_session: int = Field(default=400, ge=1, le=100_000)
    session_ttl_seconds: int = Field(default=3600, ge=60, le=604_800)


class RedactionConfig(BaseModel):
    """Secret and PII redaction rules for inbound args and outbound responses."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    redact_inbound_secrets: bool = True
    redact_inbound_pii: bool = True
    redact_outbound_secrets: bool = True
    redact_outbound_pii: bool = True
    block_on_inbound_secret: bool = False
    extra_secret_field_names: list[str] = Field(default_factory=list)


class RiskThresholds(BaseModel):
    """Score thresholds mapping risk score (0-100) to enforcement decisions."""

    model_config = ConfigDict(extra="forbid")

    medium: int = Field(default=25, ge=1, le=99)
    hitl_quarantine: int = Field(default=50, ge=1, le=100)
    block: int = Field(default=80, ge=1, le=100)


class PolicyRules(BaseModel):
    """Complete deterministic security ruleset evaluated by the policy engine."""

    model_config = ConfigDict(extra="forbid")

    allow_unregistered_servers: bool = False
    default_deny_unlisted_tools: bool = False
    global_tool_allowlist: list[str] = Field(default_factory=list)
    global_tool_denylist: list[str] = Field(
        default_factory=lambda: [
            "shell.exec",
            "system.exec",
            "bash.*",
            "os.system",
            "iam.grant_admin",
            "*.drop_database",
        ]
    )
    approval_required_patterns: list[str] = Field(
        default_factory=lambda: [
            "*.delete",
            "*.delete_*",
            "sql.execute_*",
            "db.mutate*",
            "email.send",
            "payments.*",
            "iam.*",
        ]
    )
    high_risk_keywords: list[str] = Field(
        default_factory=lambda: [
            "delete",
            "drop",
            "truncate",
            "exec",
            "shell",
            "sudo",
            "grant",
            "revoke",
            "transfer",
            "wire",
            "password",
            "credential",
        ]
    )
    auto_pin_on_first_seen: bool = True
    block_on_schema_drift: bool = True
    block_on_tool_poisoning: bool = True
    block_on_outbound_injection: bool = False
    tool_discovery_mode: Literal["quarantine", "block"] = "quarantine"
    validate_argument_schema: bool = True
    thresholds: RiskThresholds = Field(default_factory=RiskThresholds)
    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    blast_radius: BlastRadiusConfig = Field(default_factory=BlastRadiusConfig)
    redaction: RedactionConfig = Field(default_factory=RedactionConfig)
    servers: list[ServerRegistration] = Field(default_factory=list)

    def get_server(self, server_id: str) -> ServerRegistration | None:
        """Look up a registered MCP server by its ID."""
        for server in self.servers:
            if server.server_id == server_id:
                return server
        return None


class PolicyDocument(BaseModel):
    """Versioned policy document persisted in PostgreSQL."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    name: str
    version: int = Field(ge=1)
    description: str = ""
    is_active: bool = True
    rules: PolicyRules
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str = "system"


class PolicyCreateRequest(BaseModel):
    """Payload accepted by ``POST /policies``."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=1000)
    activate: bool = True
    created_by: str = Field(default="admin", min_length=1, max_length=128)
    rules: PolicyRules


class PolicyListResponse(BaseModel):
    """Response returned by ``GET /policies``."""

    model_config = ConfigDict(extra="forbid")

    active_policy_id: str | None
    policies: list[PolicyDocument]
