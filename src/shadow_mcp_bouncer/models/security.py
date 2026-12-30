"""Security decision, finding, redaction, and risk scoring models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Decision(StrEnum):
    """Enforcement decision produced by the deterministic policy engine."""

    ALLOW = "allow"
    ALLOW_WITH_REDACTION = "allow_with_redaction"
    QUARANTINE = "quarantine"
    BLOCK = "block"


class RiskTier(StrEnum):
    """Normalized severity band for a computed risk score."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Severity(StrEnum):
    """Finding severity."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingCategory(StrEnum):
    """Machine-readable security finding categories."""

    UNREGISTERED_SERVER = "unregistered_server"
    DENYLIST = "denylist"
    NOT_ALLOWLISTED = "not_allowlisted"
    PROMPT_INJECTION = "prompt_injection"
    TOOL_POISONING = "tool_poisoning"
    SCHEMA_DRIFT = "schema_drift"
    SCHEMA_INVALID = "schema_invalid"
    UNPINNED_TOOL = "unpinned_tool"
    ARGUMENT_INJECTION = "argument_injection"
    SECRET_DETECTED = "secret_detected"  # noqa: S105
    PII_DETECTED = "pii_detected"
    RATE_LIMITED = "rate_limited"
    BLAST_RADIUS_EXCEEDED = "blast_radius_exceeded"
    HIGH_RISK_TOOL = "high_risk_tool"
    REQUIRES_APPROVAL = "requires_approval"
    OUTBOUND_INJECTION = "outbound_injection"
    POLICY_ERROR = "policy_error"


class ScanFinding(BaseModel):
    """Single finding emitted by a deterministic security scanner."""

    model_config = ConfigDict(extra="forbid")

    category: FindingCategory
    severity: Severity
    rule_id: str
    message: str
    location: str = ""
    evidence_excerpt: str = ""
    score_contribution: int = Field(default=0, ge=0, le=100)


class RedactionEvent(BaseModel):
    """Metadata describing a secret or PII redaction (never holds raw secret values)."""

    model_config = ConfigDict(extra="forbid")

    direction: str  # "inbound" | "outbound"
    category: str  # e.g. "aws_access_key", "email", "credit_card"
    kind: str  # "secret" | "pii"
    field_path: str
    count: int = Field(default=1, ge=1)
    placeholder: str


class RiskFactor(BaseModel):
    """Transparent contribution to the overall risk score."""

    model_config = ConfigDict(extra="forbid")

    name: str
    category: FindingCategory
    points: int = Field(ge=0, le=100)
    reason: str


class RiskAssessment(BaseModel):
    """Aggregated policy evaluation and risk score for an MCP call or tool."""

    model_config = ConfigDict(extra="forbid")

    decision: Decision
    score: int = Field(ge=0, le=100)
    tier: RiskTier
    hard_blocked: bool = False
    primary_reason: str
    factors: list[RiskFactor] = Field(default_factory=list)
    findings: list[ScanFinding] = Field(default_factory=list)
