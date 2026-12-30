"""Tamper-evident audit ledger models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from shadow_mcp_bouncer.models.security import Decision, RedactionEvent, RiskFactor, ScanFinding


class AuditEvent(BaseModel):
    """Immutable hash-chained audit record persisted in PostgreSQL."""

    model_config = ConfigDict(extra="forbid")

    event_id: str
    sequence_no: int = Field(ge=1)
    session_id: str
    agent_id: str
    server_id: str
    mcp_method: str
    tool_name: str | None = None
    decision: Decision
    risk_score: int = Field(ge=0, le=100)
    risk_tier: str
    reason: str
    trace_id: str = ""
    span_id: str = ""
    request_id: str = ""
    approval_id: str | None = None
    latency_ms: float = Field(default=0.0, ge=0.0)
    redactions: list[RedactionEvent] = Field(default_factory=list)
    risk_factors: list[RiskFactor] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
    sanitized_request: dict[str, Any] = Field(default_factory=dict)
    sanitized_response: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditSummary(BaseModel):
    """Aggregated security metrics for a session audit trail."""

    model_config = ConfigDict(extra="forbid")

    total_events: int
    allowed_count: int
    redacted_allow_count: int
    quarantined_count: int
    blocked_count: int
    total_redactions: int
    max_risk_score: int
    cumulative_risk_score: int


class SessionAuditResponse(BaseModel):
    """Response returned by ``GET /audit/{session_id}``."""

    model_config = ConfigDict(extra="forbid")

    session_id: str
    integrity_valid: bool
    summary: AuditSummary
    events: list[AuditEvent]
