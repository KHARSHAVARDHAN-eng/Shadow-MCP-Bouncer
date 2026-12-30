"""SQLAlchemy 2.0 ORM models for PostgreSQL (also SQLite-compatible for offline tests)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

JsonType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    """Declarative base for all ORM models."""


class PolicyRow(Base):
    """Versioned policy document persisted in the policy store."""

    __tablename__ = "policies"

    policy_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    rules_json: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (UniqueConstraint("name", "version", name="uq_policies_name_version"),)


class ToolPinRow(Base):
    """Pinned canonical SHA-256 fingerprint for rug-pull / schema-drift detection."""

    __tablename__ = "tool_pins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str] = mapped_column(String(256), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    description_snapshot: Mapped[str] = mapped_column(Text, nullable=False, default="")
    input_schema_snapshot: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    pinned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("server_id", "tool_name", name="uq_tool_pins_server_tool"),
        Index("ix_tool_pins_server_tool", "server_id", "tool_name"),
    )


class ApprovalRow(Base):
    """Quarantined high-risk MCP tool call awaiting HITL review."""

    __tablename__ = "approvals"

    approval_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    server_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(String(256), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    original_arguments: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    redacted_arguments: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    modified_arguments: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    redactions_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    risk_factors_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    tool_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    original_trace_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    original_span_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    decision_trace_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    reviewer: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rationale: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_result: Mapped[dict[str, Any] | None] = mapped_column(JsonType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditEventRow(Base):
    """Append-only tamper-evident audit ledger entry with SHA-256 hash chaining."""

    __tablename__ = "audit_events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sequence_no: Mapped[int] = mapped_column(Integer, nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False)
    server_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    mcp_method: Mapped[str] = mapped_column(String(128), nullable=False)
    tool_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    decision: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False)
    risk_tier: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    trace_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    span_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    approval_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    redactions_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    risk_factors_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    findings_json: Mapped[list[dict[str, Any]]] = mapped_column(JsonType, nullable=False)
    sanitized_request: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    sanitized_response: Mapped[dict[str, Any]] = mapped_column(JsonType, nullable=False)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        UniqueConstraint("session_id", "sequence_no", name="uq_audit_session_seq"),
        Index("ix_audit_session_created", "session_id", "created_at"),
    )
