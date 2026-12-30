"""Tool schema validation and rug-pull / schema-drift guard."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft7Validator, Draft202012Validator
from jsonschema.exceptions import SchemaError

from shadow_mcp_bouncer.canonical import compute_tool_fingerprint
from shadow_mcp_bouncer.models.mcp import ToolDefinition
from shadow_mcp_bouncer.models.security import FindingCategory, ScanFinding, Severity


@dataclass(frozen=True, slots=True)
class PinCheckResult:
    """Outcome of comparing a tool definition against its pinned SHA-256 fingerprint."""

    fingerprint: str
    expected_fingerprint: str | None
    drifted: bool
    should_pin: bool
    findings: list[ScanFinding]


def fingerprint_tool(tool: ToolDefinition) -> str:
    """Return canonical SHA-256 fingerprint of an MCP tool definition."""
    return compute_tool_fingerprint(
        name=tool.name,
        title=tool.title,
        description=tool.description,
        input_schema=tool.inputSchema,
        annotations=tool.annotations,
    )


def evaluate_tool_pin(
    *,
    tool: ToolDefinition,
    policy_pinned_hash: str | None,
    stored_pinned_hash: str | None,
    auto_pin_on_first_seen: bool,
    require_pinned_tools: bool,
    is_poisoned: bool,
) -> PinCheckResult:
    """Compare tool fingerprint against policy and persisted pins."""
    current = fingerprint_tool(tool)
    expected = policy_pinned_hash or stored_pinned_hash
    findings: list[ScanFinding] = []

    if expected is not None:
        if current != expected:
            source = "policy pin" if policy_pinned_hash else "stored schema pin"
            findings.append(
                ScanFinding(
                    category=FindingCategory.SCHEMA_DRIFT,
                    severity=Severity.CRITICAL,
                    rule_id="rug_pull_schema_drift",
                    message=(
                        f"Tool '{tool.name}' fingerprint drifted from {source} "
                        "(possible rug-pull or unauthorized modification)"
                    ),
                    location=f"tool.{tool.name}",
                    evidence_excerpt=f"expected={expected[:12]}... actual={current[:12]}...",
                    score_contribution=90,
                )
            )
            return PinCheckResult(
                fingerprint=current,
                expected_fingerprint=expected,
                drifted=True,
                should_pin=False,
                findings=findings,
            )
        return PinCheckResult(
            fingerprint=current,
            expected_fingerprint=expected,
            drifted=False,
            should_pin=False,
            findings=findings,
        )

    # First time seeing this tool.
    if require_pinned_tools or not auto_pin_on_first_seen:
        findings.append(
            ScanFinding(
                category=FindingCategory.UNPINNED_TOOL,
                severity=Severity.HIGH,
                rule_id="unpinned_tool_blocked",
                message=f"Tool '{tool.name}' is not pinned in the trusted manifest",
                location=f"tool.{tool.name}",
                evidence_excerpt=f"fingerprint={current[:12]}...",
                score_contribution=80,
            )
        )
        return PinCheckResult(
            fingerprint=current,
            expected_fingerprint=None,
            drifted=False,
            should_pin=False,
            findings=findings,
        )

    # Never pin a tool that already failed poisoning checks.
    return PinCheckResult(
        fingerprint=current,
        expected_fingerprint=None,
        drifted=False,
        should_pin=not is_poisoned,
        findings=findings,
    )


def validate_tool_arguments(
    *,
    tool_name: str,
    input_schema: Mapping[str, Any],
    arguments: Mapping[str, Any],
) -> list[ScanFinding]:
    """Validate tool call arguments against the tool's JSON Schema."""
    schema_dict = dict(input_schema)
    schema_uri = str(schema_dict.get("$schema", ""))
    validator_cls = Draft7Validator if "draft-07" in schema_uri.lower() else Draft202012Validator

    try:
        validator_cls.check_schema(schema_dict)
    except SchemaError as exc:
        return [
            ScanFinding(
                category=FindingCategory.SCHEMA_INVALID,
                severity=Severity.HIGH,
                rule_id="invalid_tool_schema",
                message=f"Tool '{tool_name}' declares an invalid JSON Schema: {exc.message}",
                location=f"tool.{tool_name}.inputSchema",
                score_contribution=80,
            )
        ]

    validator = validator_cls(schema_dict)
    errors = sorted(validator.iter_errors(dict(arguments)), key=lambda err: list(err.path))
    findings: list[ScanFinding] = []
    for err in errors[:10]:
        path = ".".join(str(part) for part in err.path) or "$"
        findings.append(
            ScanFinding(
                category=FindingCategory.SCHEMA_INVALID,
                severity=Severity.HIGH,
                rule_id="argument_schema_violation",
                message=f"Argument validation failed at '{path}': {err.message}",
                location=f"arguments.{path}",
                score_contribution=80,
            )
        )
    return findings
