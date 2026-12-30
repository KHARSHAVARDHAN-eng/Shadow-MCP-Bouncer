"""Unit tests for deterministic policy evaluation and weighted risk scoring."""

from __future__ import annotations

from shadow_mcp_bouncer.models.mcp import ToolDefinition
from shadow_mcp_bouncer.models.policy import PolicyRules, ServerRegistration
from shadow_mcp_bouncer.models.security import Decision, RedactionEvent
from shadow_mcp_bouncer.security import policy_engine


def _rules(**kwargs: object) -> PolicyRules:
    defaults: dict[str, object] = {
        "servers": [
            ServerRegistration(
                server_id="docs-tools",
                endpoint_url="mock://docs-tools",
                trusted=True,
            )
        ]
    }
    defaults.update(kwargs)
    return PolicyRules.model_validate(defaults)


def test_deny_overrides_allowlist() -> None:
    rules = _rules(
        global_tool_allowlist=["shell.*", "docs.*"],
        global_tool_denylist=["shell.exec"],
    )
    assessment, _ = policy_engine.evaluate_tool_call(
        server_id="docs-tools",
        tool_name="shell.exec",
        raw_arguments={"cmd": "whoami"},
        redacted_arguments={"cmd": "whoami"},
        inbound_redactions=[],
        rules=rules,
    )
    assert assessment.decision == Decision.BLOCK
    assert assessment.hard_blocked is True


def test_unregistered_shadow_server_is_blocked() -> None:
    assessment = policy_engine.evaluate_server_registration(
        server_id="unknown-shadow-server",
        rules=_rules(),
    )
    assert assessment.decision == Decision.BLOCK
    assert assessment.score >= 80


def test_approval_required_tool_quarantines_call() -> None:
    assessment, _ = policy_engine.evaluate_tool_call(
        server_id="docs-tools",
        tool_name="ticket.delete",
        raw_arguments={"ticket_id": "TCK-1"},
        redacted_arguments={"ticket_id": "TCK-1"},
        inbound_redactions=[],
        rules=_rules(),
    )
    assert assessment.decision == Decision.QUARANTINE
    assert 50 <= assessment.score < 80


def test_inbound_redaction_produces_allow_with_redaction() -> None:
    tool = ToolDefinition(
        name="docs.search",
        description="Search docs",
        inputSchema={"type": "object", "properties": {"query": {"type": "string"}}},
    )
    assessment, _ = policy_engine.evaluate_tool_call(
        server_id="docs-tools",
        tool_name="docs.search",
        raw_arguments={"query": "email bob@example.com"},
        redacted_arguments={"query": "email [REDACTED:EMAIL]"},
        inbound_redactions=[
            RedactionEvent(
                direction="inbound",
                category="email",
                kind="pii",
                field_path="$.arguments.query",
                count=1,
                placeholder="[REDACTED:EMAIL]",
            )
        ],
        rules=_rules(),
        tool=tool,
    )
    assert assessment.decision == Decision.ALLOW_WITH_REDACTION
    assert assessment.score == 10
