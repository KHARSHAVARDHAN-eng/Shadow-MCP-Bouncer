"""Initial schema for Shadow-MCP Bouncer.

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-30
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _json_type() -> sa.types.TypeEngine[object]:
    return sa.JSON().with_variant(postgresql.JSONB(), "postgresql")  # type: ignore[return-value]


def upgrade() -> None:
    op.create_table(
        "policies",
        sa.Column("policy_id", sa.String(length=64), primary_key=True),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("rules_json", _json_type(), nullable=False),
        sa.Column("created_by", sa.String(length=128), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("name", "version", name="uq_policies_name_version"),
    )
    op.create_index("ix_policies_name", "policies", ["name"])
    op.create_index("ix_policies_is_active", "policies", ["is_active"])

    op.create_table(
        "tool_pins",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("server_id", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=256), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("description_snapshot", sa.Text(), nullable=False, server_default=""),
        sa.Column("input_schema_snapshot", _json_type(), nullable=False),
        sa.Column("pinned_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("server_id", "tool_name", name="uq_tool_pins_server_tool"),
    )
    op.create_index("ix_tool_pins_server_tool", "tool_pins", ["server_id", "tool_name"])

    op.create_table(
        "approvals",
        sa.Column("approval_id", sa.String(length=64), primary_key=True),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("server_id", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=256), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("original_arguments", _json_type(), nullable=False),
        sa.Column("redacted_arguments", _json_type(), nullable=False),
        sa.Column("modified_arguments", _json_type(), nullable=True),
        sa.Column("redactions_json", _json_type(), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_tier", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("risk_factors_json", _json_type(), nullable=False),
        sa.Column("findings_json", _json_type(), nullable=False),
        sa.Column("tool_fingerprint", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("original_trace_id", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("original_span_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("decision_trace_id", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("reviewer", sa.String(length=128), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("execution_result", _json_type(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_approvals_session_id", "approvals", ["session_id"])
    op.create_index("ix_approvals_server_id", "approvals", ["server_id"])
    op.create_index("ix_approvals_status", "approvals", ["status"])
    op.create_index("ix_approvals_expires_at", "approvals", ["expires_at"])

    op.create_table(
        "audit_events",
        sa.Column("event_id", sa.String(length=64), primary_key=True),
        sa.Column("sequence_no", sa.Integer(), nullable=False),
        sa.Column("session_id", sa.String(length=128), nullable=False),
        sa.Column("agent_id", sa.String(length=128), nullable=False),
        sa.Column("server_id", sa.String(length=128), nullable=False),
        sa.Column("mcp_method", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=256), nullable=True),
        sa.Column("decision", sa.String(length=32), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_tier", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("trace_id", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("span_id", sa.String(length=32), nullable=False, server_default=""),
        sa.Column("request_id", sa.String(length=64), nullable=False, server_default=""),
        sa.Column("approval_id", sa.String(length=64), nullable=True),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0"),
        sa.Column("redactions_json", _json_type(), nullable=False),
        sa.Column("risk_factors_json", _json_type(), nullable=False),
        sa.Column("findings_json", _json_type(), nullable=False),
        sa.Column("sanitized_request", _json_type(), nullable=False),
        sa.Column("sanitized_response", _json_type(), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("session_id", "sequence_no", name="uq_audit_session_seq"),
    )
    op.create_index("ix_audit_events_session_id", "audit_events", ["session_id"])
    op.create_index("ix_audit_events_server_id", "audit_events", ["server_id"])
    op.create_index("ix_audit_events_decision", "audit_events", ["decision"])
    op.create_index("ix_audit_events_trace_id", "audit_events", ["trace_id"])
    op.create_index("ix_audit_events_approval_id", "audit_events", ["approval_id"])
    op.create_index("ix_audit_session_created", "audit_events", ["session_id", "created_at"])


def downgrade() -> None:
    op.drop_table("audit_events")
    op.drop_table("approvals")
    op.drop_table("tool_pins")
    op.drop_table("policies")
