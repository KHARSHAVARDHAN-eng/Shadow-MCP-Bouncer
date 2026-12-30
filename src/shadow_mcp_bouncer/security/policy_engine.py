"""Deterministic policy engine and weighted risk scorer."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from fnmatch import fnmatchcase
from typing import Any

from shadow_mcp_bouncer.models.mcp import ToolDefinition
from shadow_mcp_bouncer.models.policy import PolicyRules, ServerRegistration
from shadow_mcp_bouncer.models.security import (
    Decision,
    FindingCategory,
    RedactionEvent,
    RiskAssessment,
    RiskFactor,
    RiskTier,
    ScanFinding,
    Severity,
)
from shadow_mcp_bouncer.security import arg_inspector, prompt_injection, schema_guard


def _matches_any(value: str, patterns: Sequence[str]) -> bool:
    lowered = value.lower()
    return any(fnmatchcase(lowered, pattern.lower()) for pattern in patterns)


def _score_to_tier(score: int, rules: PolicyRules) -> RiskTier:
    if score >= rules.thresholds.block:
        return RiskTier.CRITICAL
    if score >= rules.thresholds.hitl_quarantine:
        return RiskTier.HIGH
    if score >= rules.thresholds.medium:
        return RiskTier.MEDIUM
    return RiskTier.LOW


def _add_factor(
    factors: list[RiskFactor],
    *,
    name: str,
    category: FindingCategory,
    points: int,
    reason: str,
) -> None:
    if points > 0:
        factors.append(
            RiskFactor(name=name, category=category, points=min(100, points), reason=reason)
        )


def _check_server_and_tool_lists(
    *,
    server_id: str,
    tool_name: str | None,
    rules: PolicyRules,
) -> tuple[ServerRegistration | None, list[ScanFinding], list[RiskFactor], bool, bool]:
    """Return ``(server, findings, factors, hard_block, requires_approval)``."""
    findings: list[ScanFinding] = []
    factors: list[RiskFactor] = []
    hard_block = False
    requires_approval = False

    server = rules.get_server(server_id)
    if server is None or not server.trusted:
        reason = (
            f"Unregistered Shadow-MCP server '{server_id}'"
            if server is None
            else f"Server '{server_id}' is marked untrusted"
        )
        findings.append(
            ScanFinding(
                category=FindingCategory.UNREGISTERED_SERVER,
                severity=Severity.CRITICAL,
                rule_id="shadow_unregistered_server",
                message=reason,
                location=f"server.{server_id}",
                score_contribution=95,
            )
        )
        _add_factor(
            factors,
            name="unregistered_server",
            category=FindingCategory.UNREGISTERED_SERVER,
            points=95 if not rules.allow_unregistered_servers else 55,
            reason=reason,
        )
        if not rules.allow_unregistered_servers:
            hard_block = True

    if tool_name is None:
        return server, findings, factors, hard_block, requires_approval

    # Deny rules always override allow rules.
    if _matches_any(tool_name, rules.global_tool_denylist) or (
        server is not None and _matches_any(tool_name, server.tool_denylist)
    ):
        msg = f"Tool '{tool_name}' is explicitly denied by policy"
        findings.append(
            ScanFinding(
                category=FindingCategory.DENYLIST,
                severity=Severity.CRITICAL,
                rule_id="tool_denylist",
                message=msg,
                location=f"tool.{tool_name}",
                score_contribution=100,
            )
        )
        _add_factor(
            factors,
            name="tool_denylist",
            category=FindingCategory.DENYLIST,
            points=100,
            reason=msg,
        )
        hard_block = True
        return server, findings, factors, hard_block, requires_approval

    # Allowlist checks (global or per-server).
    allowlists_active = bool(rules.global_tool_allowlist) or (
        server is not None and bool(server.tool_allowlist)
    )
    in_global_allow = (
        _matches_any(tool_name, rules.global_tool_allowlist)
        if rules.global_tool_allowlist
        else False
    )
    in_server_allow = (
        _matches_any(tool_name, server.tool_allowlist)
        if (server is not None and server.tool_allowlist)
        else False
    )
    if (allowlists_active and not (in_global_allow or in_server_allow)) or (
        rules.default_deny_unlisted_tools and not allowlists_active
    ):
        msg = f"Tool '{tool_name}' is not in the active allowlist"
        findings.append(
            ScanFinding(
                category=FindingCategory.NOT_ALLOWLISTED,
                severity=Severity.HIGH,
                rule_id="tool_not_allowlisted",
                message=msg,
                location=f"tool.{tool_name}",
                score_contribution=85,
            )
        )
        _add_factor(
            factors,
            name="tool_not_allowlisted",
            category=FindingCategory.NOT_ALLOWLISTED,
            points=85,
            reason=msg,
        )
        hard_block = True

    # Explicit HITL approval requirement.
    if _matches_any(tool_name, rules.approval_required_patterns) or (
        server is not None and _matches_any(tool_name, server.approval_required_tools)
    ):
        requires_approval = True
        msg = f"Tool '{tool_name}' requires Human-in-the-Loop approval"
        findings.append(
            ScanFinding(
                category=FindingCategory.REQUIRES_APPROVAL,
                severity=Severity.MEDIUM,
                rule_id="tool_requires_hitl_approval",
                message=msg,
                location=f"tool.{tool_name}",
                score_contribution=rules.thresholds.hitl_quarantine,
            )
        )
        _add_factor(
            factors,
            name="requires_approval",
            category=FindingCategory.REQUIRES_APPROVAL,
            points=rules.thresholds.hitl_quarantine,
            reason=msg,
        )

    # High-risk keyword heuristic (contributes moderate points, pushing borderline calls up).
    lowered_name = tool_name.lower()
    matched_keywords = [kw for kw in rules.high_risk_keywords if kw.lower() in lowered_name]
    if matched_keywords and not requires_approval:
        pts = min(40, 20 + 5 * (len(matched_keywords) - 1))
        msg = (
            f"Tool name '{tool_name}' contains high-risk keyword(s): {', '.join(matched_keywords)}"
        )
        findings.append(
            ScanFinding(
                category=FindingCategory.HIGH_RISK_TOOL,
                severity=Severity.MEDIUM,
                rule_id="tool_high_risk_keyword",
                message=msg,
                location=f"tool.{tool_name}",
                score_contribution=pts,
            )
        )
        _add_factor(
            factors,
            name="high_risk_keyword",
            category=FindingCategory.HIGH_RISK_TOOL,
            points=pts,
            reason=msg,
        )

    return server, findings, factors, hard_block, requires_approval


def _finalize_assessment(
    *,
    rules: PolicyRules,
    factors: list[RiskFactor],
    findings: list[ScanFinding],
    hard_block: bool,
    requires_approval: bool,
    has_redactions: bool,
) -> RiskAssessment:
    raw_score = sum(factor.points for factor in factors)
    score = min(100, raw_score)
    if hard_block:
        score = max(score, rules.thresholds.block)
    elif requires_approval:
        score = max(score, rules.thresholds.hitl_quarantine)

    tier = _score_to_tier(score, rules)

    if hard_block or score >= rules.thresholds.block:
        decision = Decision.BLOCK
    elif requires_approval or score >= rules.thresholds.hitl_quarantine:
        decision = Decision.QUARANTINE
    elif has_redactions:
        decision = Decision.ALLOW_WITH_REDACTION
    else:
        decision = Decision.ALLOW

    if findings:
        primary_reason = sorted(findings, key=lambda f: f.score_contribution, reverse=True)[
            0
        ].message
    elif has_redactions:
        primary_reason = "Allowed after secret/PII redaction"
    else:
        primary_reason = "Passed all policy and risk checks"

    return RiskAssessment(
        decision=decision,
        score=score,
        tier=tier,
        hard_blocked=hard_block,
        primary_reason=primary_reason,
        factors=factors,
        findings=findings,
    )


def evaluate_server_registration(
    *,
    server_id: str,
    rules: PolicyRules,
) -> RiskAssessment:
    """Evaluate whether a server is registered and trusted for ``tools/list``."""
    _, findings, factors, hard_block, _ = _check_server_and_tool_lists(
        server_id=server_id,
        tool_name=None,
        rules=rules,
    )
    return _finalize_assessment(
        rules=rules,
        factors=factors,
        findings=findings,
        hard_block=hard_block,
        requires_approval=False,
        has_redactions=False,
    )


def evaluate_tool_definition(
    *,
    server_id: str,
    tool: ToolDefinition,
    rules: PolicyRules,
    stored_pinned_hash: str | None,
) -> tuple[RiskAssessment, schema_guard.PinCheckResult]:
    """Evaluate an individual tool discovered during ``tools/list``."""
    server, findings, factors, hard_block, requires_approval = _check_server_and_tool_lists(
        server_id=server_id,
        tool_name=tool.name,
        rules=rules,
    )

    poison_findings = prompt_injection.scan_tool_metadata(
        name=tool.name,
        title=tool.title,
        description=tool.description,
        input_schema=tool.inputSchema,
    )
    is_poisoned = bool(poison_findings)
    if poison_findings:
        findings.extend(poison_findings)
        top = max(f.score_contribution for f in poison_findings)
        _add_factor(
            factors,
            name="tool_poisoning",
            category=FindingCategory.TOOL_POISONING,
            points=top,
            reason=poison_findings[0].message,
        )
        if rules.block_on_tool_poisoning:
            hard_block = True

    policy_pin = server.pinned_tool_hashes.get(tool.name) if server is not None else None
    pin_result = schema_guard.evaluate_tool_pin(
        tool=tool,
        policy_pinned_hash=policy_pin,
        stored_pinned_hash=stored_pinned_hash,
        auto_pin_on_first_seen=rules.auto_pin_on_first_seen,
        require_pinned_tools=(server.require_pinned_tools if server is not None else False),
        is_poisoned=is_poisoned,
    )
    if pin_result.findings:
        findings.extend(pin_result.findings)
        top_pin = max(f.score_contribution for f in pin_result.findings)
        _add_factor(
            factors,
            name="schema_pin_check",
            category=pin_result.findings[0].category,
            points=top_pin,
            reason=pin_result.findings[0].message,
        )
        if (pin_result.drifted and rules.block_on_schema_drift) or any(
            f.category == FindingCategory.UNPINNED_TOOL for f in pin_result.findings
        ):
            hard_block = True

    assessment = _finalize_assessment(
        rules=rules,
        factors=factors,
        findings=findings,
        hard_block=hard_block,
        requires_approval=requires_approval,
        has_redactions=False,
    )
    return assessment, pin_result


def evaluate_tool_call(
    *,
    server_id: str,
    tool_name: str,
    raw_arguments: Mapping[str, Any],
    redacted_arguments: Mapping[str, Any],
    inbound_redactions: Sequence[RedactionEvent],
    rules: PolicyRules,
    tool: ToolDefinition | None = None,
    stored_pinned_hash: str | None = None,
    extra_findings: Sequence[ScanFinding] = (),
    ignore_approval_requirement: bool = False,
) -> tuple[RiskAssessment, schema_guard.PinCheckResult | None]:
    """Evaluate an intercepted ``tools/call`` request deterministically."""
    server, findings, factors, hard_block, requires_approval = _check_server_and_tool_lists(
        server_id=server_id,
        tool_name=tool_name,
        rules=rules,
    )
    if ignore_approval_requirement:
        requires_approval = False
        findings = [f for f in findings if f.category != FindingCategory.REQUIRES_APPROVAL]
        factors = [f for f in factors if f.category != FindingCategory.REQUIRES_APPROVAL]

    for extra in extra_findings:
        findings.append(extra)
        _add_factor(
            factors,
            name=extra.rule_id,
            category=extra.category,
            points=extra.score_contribution,
            reason=extra.message,
        )
        if extra.category in (FindingCategory.RATE_LIMITED, FindingCategory.BLAST_RADIUS_EXCEEDED):
            hard_block = True

    pin_result: schema_guard.PinCheckResult | None = None
    if tool is not None:
        poison_findings = prompt_injection.scan_tool_metadata(
            name=tool.name,
            title=tool.title,
            description=tool.description,
            input_schema=tool.inputSchema,
        )
        is_poisoned = bool(poison_findings)
        if poison_findings:
            findings.extend(poison_findings)
            _add_factor(
                factors,
                name="tool_poisoning",
                category=FindingCategory.TOOL_POISONING,
                points=max(f.score_contribution for f in poison_findings),
                reason=poison_findings[0].message,
            )
            if rules.block_on_tool_poisoning:
                hard_block = True

        policy_pin = server.pinned_tool_hashes.get(tool.name) if server is not None else None
        pin_result = schema_guard.evaluate_tool_pin(
            tool=tool,
            policy_pinned_hash=policy_pin,
            stored_pinned_hash=stored_pinned_hash,
            auto_pin_on_first_seen=rules.auto_pin_on_first_seen,
            require_pinned_tools=(server.require_pinned_tools if server is not None else False),
            is_poisoned=is_poisoned,
        )
        if pin_result.findings:
            findings.extend(pin_result.findings)
            _add_factor(
                factors,
                name="schema_pin_check",
                category=pin_result.findings[0].category,
                points=max(f.score_contribution for f in pin_result.findings),
                reason=pin_result.findings[0].message,
            )
            if (pin_result.drifted and rules.block_on_schema_drift) or any(
                f.category == FindingCategory.UNPINNED_TOOL for f in pin_result.findings
            ):
                hard_block = True

        if rules.validate_argument_schema:
            schema_findings = schema_guard.validate_tool_arguments(
                tool_name=tool.name,
                input_schema=tool.inputSchema,
                arguments=redacted_arguments,
            )
            if schema_findings:
                findings.extend(schema_findings)
                _add_factor(
                    factors,
                    name="schema_validation",
                    category=FindingCategory.SCHEMA_INVALID,
                    points=max(f.score_contribution for f in schema_findings),
                    reason=schema_findings[0].message,
                )
                hard_block = True

    # Scan raw arguments for indirect prompt injection and argument injection.
    pi_arg_findings = prompt_injection.scan_value(
        raw_arguments,
        location="arguments",
        default_category=FindingCategory.PROMPT_INJECTION,
    )
    if pi_arg_findings:
        findings.extend(pi_arg_findings)
        _add_factor(
            factors,
            name="argument_prompt_injection",
            category=FindingCategory.PROMPT_INJECTION,
            points=max(f.score_contribution for f in pi_arg_findings),
            reason=pi_arg_findings[0].message,
        )

    inj_findings = arg_inspector.inspect_arguments(raw_arguments)
    if inj_findings:
        findings.extend(inj_findings)
        _add_factor(
            factors,
            name="argument_injection",
            category=FindingCategory.ARGUMENT_INJECTION,
            points=max(f.score_contribution for f in inj_findings),
            reason=inj_findings[0].message,
        )

    # Account for inbound secret/PII detections (without storing raw values).
    secret_events = [evt for evt in inbound_redactions if evt.kind == "secret"]
    pii_events = [evt for evt in inbound_redactions if evt.kind == "pii"]
    if secret_events:
        cats = ", ".join(sorted({evt.category for evt in secret_events}))
        msg = f"Inbound secret(s) detected and redacted ({cats})"
        findings.append(
            ScanFinding(
                category=FindingCategory.SECRET_DETECTED,
                severity=Severity.HIGH
                if rules.redaction.block_on_inbound_secret
                else Severity.MEDIUM,
                rule_id="inbound_secret_detected",
                message=msg,
                location=", ".join(sorted({evt.field_path for evt in secret_events})[:5]),
                score_contribution=85 if rules.redaction.block_on_inbound_secret else 30,
            )
        )
        _add_factor(
            factors,
            name="inbound_secrets",
            category=FindingCategory.SECRET_DETECTED,
            points=85 if rules.redaction.block_on_inbound_secret else 30,
            reason=msg,
        )
        if rules.redaction.block_on_inbound_secret:
            hard_block = True

    if pii_events:
        cats = ", ".join(sorted({evt.category for evt in pii_events}))
        msg = f"Inbound PII detected and redacted ({cats})"
        findings.append(
            ScanFinding(
                category=FindingCategory.PII_DETECTED,
                severity=Severity.LOW,
                rule_id="inbound_pii_detected",
                message=msg,
                location=", ".join(sorted({evt.field_path for evt in pii_events})[:5]),
                score_contribution=10,
            )
        )
        _add_factor(
            factors,
            name="inbound_pii",
            category=FindingCategory.PII_DETECTED,
            points=10,
            reason=msg,
        )

    assessment = _finalize_assessment(
        rules=rules,
        factors=factors,
        findings=findings,
        hard_block=hard_block,
        requires_approval=requires_approval,
        has_redactions=bool(inbound_redactions),
    )
    return assessment, pin_result
