"""Human-in-the-Loop (HITL) quarantine and approval models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from shadow_mcp_bouncer.models.security import RedactionEvent, RiskFactor, ScanFinding


class ApprovalStatus(StrEnum):
    """Lifecycle states for a quarantined MCP tool call."""

    PENDING = "pending"
    APPROVED = "approved"
    DENIED = "denied"
    MODIFIED = "modified"
    EXPIRED = "expired"


class ApprovalDecisionType(StrEnum):
    """Actions a human reviewer can take on a quarantined call."""

    APPROVE = "approve"
    DENY = "deny"
    MODIFY = "modify"


class ApprovalRecord(BaseModel):
    """Persisted approval ticket exposed via ``GET /approvals``."""

    model_config = ConfigDict(extra="forbid")

    approval_id: str
    session_id: str
    agent_id: str
    server_id: str
    tool_name: str
    status: ApprovalStatus
    original_arguments: dict[str, Any]
    redacted_arguments: dict[str, Any]
    modified_arguments: dict[str, Any] | None = None
    redactions: list[RedactionEvent] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100)
    risk_tier: str
    reason: str
    risk_factors: list[RiskFactor] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
    tool_fingerprint: str = ""
    original_trace_id: str = ""
    original_span_id: str = ""
    decision_trace_id: str = ""
    reviewer: str | None = None
    rationale: str | None = None
    execution_result: dict[str, Any] | None = None
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None


class ApprovalListResponse(BaseModel):
    """Paginated approval listing."""

    model_config = ConfigDict(extra="forbid")

    total: int
    approvals: list[ApprovalRecord]


class ApprovalDecisionRequest(BaseModel):
    """Payload accepted by ``POST /approvals/{id}/decision``."""

    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecisionType
    reviewer: str = Field(min_length=1, max_length=128)
    rationale: str = Field(default="", max_length=2000)
    modified_arguments: dict[str, Any] | None = None


class ApprovalDecisionResponse(BaseModel):
    """Response returned after resolving a quarantined tool call."""

    model_config = ConfigDict(extra="forbid")

    approval: ApprovalRecord
    executed: bool
    mcp_result: dict[str, Any] | None = None
    outbound_redactions: list[RedactionEvent] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
