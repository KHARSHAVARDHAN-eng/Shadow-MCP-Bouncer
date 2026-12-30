"""Core Shadow-MCP Bouncer middleware orchestrating proxy interception and HITL approvals."""

from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any
from uuid import uuid4

from opentelemetry.trace import Status, StatusCode

from shadow_mcp_bouncer.canonical import check_json_depth, utcnow
from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.models.approval import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalDecisionType,
    ApprovalListResponse,
    ApprovalRecord,
    ApprovalStatus,
)
from shadow_mcp_bouncer.models.audit import SessionAuditResponse
from shadow_mcp_bouncer.models.mcp import (
    JsonRpcError,
    JsonRpcRequest,
    JsonRpcResponse,
    ProxyContext,
    ToolDefinition,
)
from shadow_mcp_bouncer.models.policy import (
    PolicyCreateRequest,
    PolicyDocument,
    PolicyListResponse,
    PolicyRules,
    ServerRegistration,
)
from shadow_mcp_bouncer.models.security import (
    Decision,
    FindingCategory,
    RedactionEvent,
    RiskAssessment,
    RiskTier,
    ScanFinding,
    Severity,
)
from shadow_mcp_bouncer.proxy.transport import DownstreamTransportError, TransportRegistry
from shadow_mcp_bouncer.security import policy_engine, prompt_injection, redaction
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import StateStore
from shadow_mcp_bouncer.storage.repositories import (
    ApprovalRepository,
    AuditRepository,
    PolicyRepository,
    ToolPinRepository,
)
from shadow_mcp_bouncer.telemetry import (
    bind_log_context,
    build_span_link,
    current_trace_context,
    get_tracer,
)

logger = logging.getLogger(__name__)

# Custom MCP Bouncer JSON-RPC error codes (-32000..-32099 reserved for server errors).
ERR_UNREGISTERED_SERVER = -32001
ERR_SCHEMA_DRIFT = -32002
ERR_POLICY_BLOCKED = -32003
ERR_HITL_REQUIRED = -32010
ERR_RATE_LIMITED = -32029
ERR_DOWNSTREAM_ERROR = -32050
ERR_INVALID_PARAMS = -32602
ERR_METHOD_NOT_FOUND = -32601


class ApprovalNotFoundError(LookupError):
    """Raised when an approval ticket ID does not exist."""


class ApprovalConflictError(RuntimeError):
    """Raised when an approval cannot transition due to lock, status, or expiry."""


class ApprovalValidationError(ValueError):
    """Raised when a modify/approve decision fails policy or argument validation."""


def default_bootstrap_policy(settings: Settings) -> PolicyCreateRequest:
    """Create the default initial policy registering the configured downstream server."""
    return PolicyCreateRequest(
        name="default-baseline",
        description="Initial zero-trust baseline policy for Shadow-MCP Bouncer.",
        activate=True,
        created_by="system",
        rules=PolicyRules(
            servers=[
                ServerRegistration(
                    server_id=settings.default_downstream_server_id,
                    endpoint_url=settings.default_downstream_url,
                    transport_type="http_jsonrpc",
                    description="Default registered MCP downstream server.",
                    trusted=True,
                )
            ]
        ),
    )


def _rpc_error_code_for_assessment(assessment: RiskAssessment) -> int:
    categories = {f.category for f in assessment.findings}
    if (
        FindingCategory.RATE_LIMITED in categories
        or FindingCategory.BLAST_RADIUS_EXCEEDED in categories
    ):
        return ERR_RATE_LIMITED
    if FindingCategory.UNREGISTERED_SERVER in categories:
        return ERR_UNREGISTERED_SERVER
    if FindingCategory.SCHEMA_DRIFT in categories:
        return ERR_SCHEMA_DRIFT
    return ERR_POLICY_BLOCKED


def _http_status_for_error_code(code: int) -> int:
    if code == ERR_RATE_LIMITED:
        return 429
    if code == ERR_HITL_REQUIRED:
        return 202
    if code == ERR_DOWNSTREAM_ERROR:
        return 502
    if code in (ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND):
        return 400
    return 403


class BouncerService:
    """Coordinates MCP request interception, policy scoring, redaction, HITL, and audit."""

    def __init__(
        self,
        *,
        settings: Settings,
        database: Database,
        state_store: StateStore,
        transports: TransportRegistry,
    ) -> None:
        self._settings = settings
        self._db = database
        self._state = state_store
        self._transports = transports
        self._tracer = get_tracer(settings.otel_service_name)

    async def ensure_seed_policy(self) -> PolicyDocument:
        """Ensure at least one active policy exists in PostgreSQL."""
        async with self._db.session() as session:
            repo = PolicyRepository(session)
            active = await repo.get_active()
            if active is not None:
                await self._state.set_cached_policy(active)
                return active
            created = await repo.create_policy(default_bootstrap_policy(self._settings))
            await self._state.set_cached_policy(created)
            return created

    async def get_active_policy(self) -> PolicyDocument:
        cached = await self._state.get_cached_policy()
        if cached is not None:
            return cached
        async with self._db.session() as session:
            repo = PolicyRepository(session)
            active = await repo.get_active()
        if active is not None:
            await self._state.set_cached_policy(active)
            return active
        # Fail-closed empty policy when none is configured.
        return PolicyDocument(
            policy_id="pol_fallback_empty",
            name="fallback-fail-closed",
            version=1,
            description="Empty fail-closed fallback policy (no active policy in store).",
            is_active=True,
            rules=PolicyRules(allow_unregistered_servers=False, default_deny_unlisted_tools=True),
        )

    async def list_policies(self, *, active_only: bool = False) -> PolicyListResponse:
        async with self._db.session() as session:
            repo = PolicyRepository(session)
            policies = await repo.list_policies(active_only=active_only)
            active = await repo.get_active()
        return PolicyListResponse(
            active_policy_id=active.policy_id if active is not None else None,
            policies=policies,
        )

    async def create_policy(self, req: PolicyCreateRequest) -> PolicyDocument:
        async with self._db.session() as session:
            repo = PolicyRepository(session)
            created = await repo.create_policy(req)
        await self._state.invalidate_policy_cache()
        if created.is_active:
            await self._state.set_cached_policy(created)
        logger.info(
            "policy_created",
            extra={
                "policy_id": created.policy_id,
                "policy_name": created.name,
                "version": created.version,
                "is_active": created.is_active,
            },
        )
        return created

    async def get_session_audit(self, session_id: str) -> SessionAuditResponse:
        async with self._db.session() as session:
            return await AuditRepository(session).get_session_audit(session_id)

    async def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        session_id: str | None = None,
        server_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ApprovalListResponse:
        async with self._db.session() as session:
            total, records = await ApprovalRepository(session).list_approvals(
                status=status,
                session_id=session_id,
                server_id=server_id,
                limit=limit,
                offset=offset,
            )
        return ApprovalListResponse(total=total, approvals=records)

    async def get_approval(self, approval_id: str) -> ApprovalRecord:
        async with self._db.session() as session:
            repo = ApprovalRepository(session)
            record = await repo.get(approval_id)
            if record is None:
                raise ApprovalNotFoundError(f"Approval '{approval_id}' not found")
            if record.status == ApprovalStatus.PENDING and record.expires_at <= utcnow():
                expired = await repo.mark_expired_if_past(approval_id)
                if expired is not None:
                    await self._state.delete_pending_approval(approval_id)
                    return expired
            return record

    async def _get_stored_pin(self, server_id: str, tool_name: str) -> str | None:
        cached = await self._state.get_cached_tool_pin(server_id, tool_name)
        if cached is not None:
            return cached
        async with self._db.session() as session:
            pin = await ToolPinRepository(session).get_pin(server_id, tool_name)
        if pin is not None:
            await self._state.set_cached_tool_pin(server_id, tool_name, pin)
        return pin

    async def _persist_pin(self, server_id: str, tool: ToolDefinition, fingerprint: str) -> None:
        async with self._db.session() as session:
            await ToolPinRepository(session).upsert_pin(
                server_id=server_id,
                tool_name=tool.name,
                fingerprint=fingerprint,
                description_snapshot=tool.description,
                input_schema_snapshot=tool.inputSchema,
            )
        await self._state.set_cached_tool_pin(server_id, tool.name, fingerprint)

    async def _append_audit(
        self,
        *,
        context: ProxyContext,
        mcp_method: str,
        tool_name: str | None,
        assessment: RiskAssessment,
        latency_ms: float,
        redactions: list[RedactionEvent] | None = None,
        sanitized_request: dict[str, Any] | None = None,
        sanitized_response: dict[str, Any] | None = None,
        approval_id: str | None = None,
    ) -> None:
        trace_id, span_id = current_trace_context()
        with self._tracer.start_as_current_span("mcp.audit.append") as span:
            span.set_attribute("mcp.session_id", context.session_id)
            span.set_attribute("mcp.decision", assessment.decision.value)
            span.set_attribute("mcp.risk_score", assessment.score)
            async with self._db.session() as session:
                event = await AuditRepository(session).append(
                    session_id=context.session_id,
                    agent_id=context.agent_id,
                    server_id=context.server_id,
                    mcp_method=mcp_method,
                    tool_name=tool_name,
                    decision=assessment.decision,
                    risk_score=assessment.score,
                    risk_tier=assessment.tier.value,
                    reason=assessment.primary_reason,
                    trace_id=trace_id,
                    span_id=span_id,
                    request_id=context.request_id,
                    approval_id=approval_id,
                    latency_ms=latency_ms,
                    redactions=redactions,
                    risk_factors=assessment.factors,
                    findings=assessment.findings,
                    sanitized_request=sanitized_request,
                    sanitized_response=sanitized_response,
                )
            span.set_attribute("audit.event_id", event.event_id)
            span.set_attribute("audit.sequence_no", event.sequence_no)

    async def _check_rate_limit_finding(
        self,
        *,
        context: ProxyContext,
        rules: PolicyRules,
        server: ServerRegistration | None,
    ) -> ScanFinding | None:
        with self._tracer.start_as_current_span("mcp.rate_limit.check") as span:
            span.set_attribute("mcp.session_id", context.session_id)
            span.set_attribute("mcp.server_id", context.server_id)
            try:
                rl = await self._state.check_rate_limit(
                    session_id=context.session_id,
                    server_id=context.server_id,
                    config=rules.rate_limits,
                    server_max_calls_per_minute=(
                        server.max_calls_per_minute if server is not None else None
                    ),
                )
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, "rate_limit_backend_error"))
                if self._settings.fail_closed:
                    return ScanFinding(
                        category=FindingCategory.RATE_LIMITED,
                        severity=Severity.CRITICAL,
                        rule_id="rate_limit_fail_closed",
                        message="Rate limit backend unavailable (fail-closed enforcement)",
                        score_contribution=100,
                    )
                return None

            span.set_attribute("rate_limit.allowed", rl.allowed)
            span.set_attribute("rate_limit.scope", rl.scope)
            span.set_attribute("rate_limit.session_count", rl.session_count)
            span.set_attribute("rate_limit.server_count", rl.server_count)
            target_id = context.session_id if rl.scope == "session" else context.server_id
            if not rl.allowed:
                return ScanFinding(
                    category=FindingCategory.RATE_LIMITED,
                    severity=Severity.HIGH,
                    rule_id=f"rate_limit_{rl.scope}",
                    message=(
                        f"Rate limit exceeded for {rl.scope}; retry after {rl.retry_after_seconds}s"
                    ),
                    location=f"{rl.scope}.{target_id}",
                    score_contribution=90,
                )
            return None

    async def _check_blast_radius_finding(
        self,
        *,
        context: ProxyContext,
        rules: PolicyRules,
        risk_score: int,
        is_high_risk: bool,
    ) -> ScanFinding | None:
        with self._tracer.start_as_current_span("mcp.blast_radius.check") as span:
            span.set_attribute("mcp.session_id", context.session_id)
            span.set_attribute("blast_radius.is_high_risk", is_high_risk)
            try:
                br = await self._state.check_and_reserve_blast_radius(
                    session_id=context.session_id,
                    config=rules.blast_radius,
                    is_high_risk=is_high_risk,
                    risk_score=risk_score,
                )
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, "blast_radius_backend_error"))
                if self._settings.fail_closed:
                    return ScanFinding(
                        category=FindingCategory.BLAST_RADIUS_EXCEEDED,
                        severity=Severity.CRITICAL,
                        rule_id="blast_radius_fail_closed",
                        message="Blast-radius backend unavailable (fail-closed enforcement)",
                        score_contribution=100,
                    )
                return None

            span.set_attribute("blast_radius.allowed", br.allowed)
            span.set_attribute("blast_radius.calls", br.calls)
            span.set_attribute("blast_radius.cumulative_risk", br.cumulative_risk)
            if not br.allowed:
                return ScanFinding(
                    category=FindingCategory.BLAST_RADIUS_EXCEEDED,
                    severity=Severity.CRITICAL,
                    rule_id=f"blast_radius_{br.breached_cap}",
                    message=f"Per-session blast-radius cap exceeded ({br.breached_cap})",
                    location=f"session.{context.session_id}",
                    score_contribution=95,
                )
            return None

    def _scan_and_redact_outbound(
        self,
        *,
        result: dict[str, Any],
        rules: PolicyRules,
    ) -> tuple[dict[str, Any], list[RedactionEvent], list[ScanFinding]]:
        with self._tracer.start_as_current_span("mcp.redaction.apply") as span:
            span.set_attribute("redaction.direction", "outbound")
            redacted_result, out_redactions = redaction.redact_payload(
                result,
                direction="outbound",
                config=rules.redaction,
                root_path="$.result",
            )
            span.set_attribute("redaction.event_count", len(out_redactions))
            span.set_attribute(
                "redaction.total_replacements", sum(evt.count for evt in out_redactions)
            )
        outbound_findings = prompt_injection.scan_value(
            redacted_result,
            location="response",
            default_category=FindingCategory.OUTBOUND_INJECTION,
        )
        return dict(redacted_result), out_redactions, outbound_findings

    async def handle_request(
        self,
        rpc_request: JsonRpcRequest,
        context: ProxyContext,
    ) -> tuple[int, JsonRpcResponse]:
        """Intercept and enforce security controls on an MCP JSON-RPC 2.0 request."""
        start = time.perf_counter()
        with (
            bind_log_context(request_id=context.request_id, session_id=context.session_id),
            self._tracer.start_as_current_span("mcp.proxy.request") as root_span,
        ):
            root_span.set_attribute("mcp.method", rpc_request.method)
            root_span.set_attribute("mcp.server_id", context.server_id)
            root_span.set_attribute("mcp.session_id", context.session_id)
            root_span.set_attribute("mcp.agent_id", context.agent_id)
            root_span.set_attribute("request.id", context.request_id)
            trace_id, _ = current_trace_context()

            try:
                check_json_depth(rpc_request.params, self._settings.max_json_depth)
            except ValueError as exc:
                return 400, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_INVALID_PARAMS,
                        message=str(exc),
                        data={"trace_id": trace_id},
                    ),
                )

            if rpc_request.method == "initialize":
                return 200, JsonRpcResponse(
                    id=rpc_request.id,
                    result={
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": self._settings.app_name,
                            "version": self._settings.app_version,
                        },
                        "_meta": {
                            "bouncer": {"trace_id": trace_id, "server_id": context.server_id}
                        },
                    },
                )

            if rpc_request.method == "ping":
                return 200, JsonRpcResponse(id=rpc_request.id, result={})

            policy = await self.get_active_policy()
            root_span.set_attribute("policy.id", policy.policy_id)
            root_span.set_attribute("policy.version", policy.version)

            if rpc_request.method == "tools/list":
                status, response = await self._handle_tools_list(
                    rpc_request=rpc_request,
                    context=context,
                    rules=policy.rules,
                    start=start,
                )
            elif rpc_request.method == "tools/call":
                status, response = await self._handle_tools_call(
                    rpc_request=rpc_request,
                    context=context,
                    rules=policy.rules,
                    start=start,
                )
            else:
                status = _http_status_for_error_code(ERR_METHOD_NOT_FOUND)
                response = JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_METHOD_NOT_FOUND,
                        message=f"Unsupported MCP method '{rpc_request.method}'",
                        data={"trace_id": trace_id},
                    ),
                )

            root_span.set_attribute("http.status_code", status)
            if response.error is not None:
                root_span.set_attribute("mcp.error_code", response.error.code)
            return status, response

    async def _handle_tools_list(
        self,
        *,
        rpc_request: JsonRpcRequest,
        context: ProxyContext,
        rules: PolicyRules,
        start: float,
    ) -> tuple[int, JsonRpcResponse]:
        trace_id, _ = current_trace_context()
        server = rules.get_server(context.server_id)

        rl_finding = await self._check_rate_limit_finding(
            context=context,
            rules=rules,
            server=server,
        )
        if rl_finding is not None:
            assessment = RiskAssessment(
                decision=Decision.BLOCK,
                score=max(rl_finding.score_contribution, rules.thresholds.block),
                tier=RiskTier.CRITICAL,
                hard_blocked=True,
                primary_reason=rl_finding.message,
                findings=[rl_finding],
            )
            await self._append_audit(
                context=context,
                mcp_method="tools/list",
                tool_name=None,
                assessment=assessment,
                latency_ms=(time.perf_counter() - start) * 1000,
                sanitized_request={"method": "tools/list"},
            )
            return 429, JsonRpcResponse(
                id=rpc_request.id,
                error=JsonRpcError(
                    code=ERR_RATE_LIMITED,
                    message=rl_finding.message,
                    data={"trace_id": trace_id, "decision": Decision.BLOCK.value},
                ),
            )

        with self._tracer.start_as_current_span("mcp.shadow_detection.scan") as scan_span:
            scan_span.set_attribute("mcp.method", "tools/list")
            scan_span.set_attribute("mcp.server_id", context.server_id)
            server_assessment = policy_engine.evaluate_server_registration(
                server_id=context.server_id,
                rules=rules,
            )
            scan_span.set_attribute("shadow.server_decision", server_assessment.decision.value)

        if server_assessment.decision == Decision.BLOCK:
            await self._append_audit(
                context=context,
                mcp_method="tools/list",
                tool_name=None,
                assessment=server_assessment,
                latency_ms=(time.perf_counter() - start) * 1000,
                sanitized_request={"method": "tools/list"},
            )
            code = _rpc_error_code_for_assessment(server_assessment)
            return _http_status_for_error_code(code), JsonRpcResponse(
                id=rpc_request.id,
                error=JsonRpcError(
                    code=code,
                    message=server_assessment.primary_reason,
                    data={
                        "trace_id": trace_id,
                        "decision": server_assessment.decision.value,
                        "risk_score": server_assessment.score,
                        "findings": [f.model_dump(mode="json") for f in server_assessment.findings],
                    },
                ),
            )

        assert server is not None or rules.allow_unregistered_servers
        if server is None:
            if not context.downstream_url:
                return 403, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_UNREGISTERED_SERVER,
                        message=f"Server '{context.server_id}' has no registered endpoint",
                        data={"trace_id": trace_id},
                    ),
                )
            temp_server = ServerRegistration(
                server_id=context.server_id,
                endpoint_url=context.downstream_url,
                trusted=False,
            )
        else:
            temp_server = server

        with self._tracer.start_as_current_span("mcp.downstream.invoke") as inv_span:
            inv_span.set_attribute("mcp.method", "tools/list")
            inv_span.set_attribute("mcp.server_id", context.server_id)
            try:
                transport = self._transports.resolve(
                    temp_server, override_url=context.downstream_url
                )
                tools = await transport.list_tools()
            except DownstreamTransportError as exc:
                inv_span.record_exception(exc)
                inv_span.set_status(Status(StatusCode.ERROR, str(exc)))
                return 502, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_DOWNSTREAM_ERROR,
                        message=str(exc),
                        data={"trace_id": trace_id},
                    ),
                )

        allowed_tools: list[dict[str, Any]] = []
        filtered_tools: list[dict[str, Any]] = []
        all_findings: list[ScanFinding] = list(server_assessment.findings)
        max_score = server_assessment.score

        with self._tracer.start_as_current_span("mcp.policy.evaluate") as pol_span:
            pol_span.set_attribute("tools.discovered_count", len(tools))
            for tool in tools:
                stored_pin = await self._get_stored_pin(context.server_id, tool.name)
                tool_assessment, pin_result = policy_engine.evaluate_tool_definition(
                    server_id=context.server_id,
                    tool=tool,
                    rules=rules,
                    stored_pinned_hash=stored_pin,
                )
                max_score = max(max_score, tool_assessment.score)
                if tool_assessment.decision == Decision.BLOCK:
                    all_findings.extend(tool_assessment.findings)
                    filtered_tools.append(
                        {
                            "name": tool.name,
                            "reason": tool_assessment.primary_reason,
                            "risk_score": tool_assessment.score,
                            "categories": sorted(
                                {f.category.value for f in tool_assessment.findings}
                            ),
                        }
                    )
                    logger.warning(
                        "tool_filtered_during_discovery",
                        extra={
                            "server_id": context.server_id,
                            "tool_name": tool.name,
                            "risk_score": tool_assessment.score,
                            "reason": tool_assessment.primary_reason,
                        },
                    )
                    continue
                if pin_result.should_pin:
                    await self._persist_pin(context.server_id, tool, pin_result.fingerprint)
                allowed_tools.append(tool.model_dump(exclude_none=True))
            pol_span.set_attribute("tools.allowed_count", len(allowed_tools))
            pol_span.set_attribute("tools.filtered_count", len(filtered_tools))

        overall_decision = Decision.ALLOW
        if filtered_tools and rules.tool_discovery_mode == "block":
            overall_decision = Decision.BLOCK

        overall_assessment = RiskAssessment(
            decision=overall_decision,
            score=max_score,
            tier=(
                RiskTier.CRITICAL
                if max_score >= rules.thresholds.block
                else RiskTier.HIGH
                if max_score >= rules.thresholds.hitl_quarantine
                else RiskTier.MEDIUM
                if max_score >= rules.thresholds.medium
                else RiskTier.LOW
            ),
            hard_blocked=overall_decision == Decision.BLOCK,
            primary_reason=(
                f"Blocked/filtered {len(filtered_tools)} unsafe tool(s) during discovery"
                if filtered_tools
                else "All discovered tools passed security inspection"
            ),
            findings=all_findings,
        )
        await self._append_audit(
            context=context,
            mcp_method="tools/list",
            tool_name=None,
            assessment=overall_assessment,
            latency_ms=(time.perf_counter() - start) * 1000,
            sanitized_request={"method": "tools/list"},
            sanitized_response={
                "allowed_count": len(allowed_tools),
                "filtered_tools": filtered_tools,
            },
        )

        if overall_decision == Decision.BLOCK:
            code = _rpc_error_code_for_assessment(overall_assessment)
            return _http_status_for_error_code(code), JsonRpcResponse(
                id=rpc_request.id,
                error=JsonRpcError(
                    code=code,
                    message=overall_assessment.primary_reason,
                    data={
                        "trace_id": trace_id,
                        "filtered_tools": filtered_tools,
                        "findings": [f.model_dump(mode="json") for f in all_findings],
                    },
                ),
            )

        return 200, JsonRpcResponse(
            id=rpc_request.id,
            result={
                "tools": allowed_tools,
                "_meta": {
                    "bouncer": {
                        "trace_id": trace_id,
                        "decision": overall_decision.value,
                        "risk_score": max_score,
                        "filtered_tools": filtered_tools,
                    }
                },
            },
        )

    async def _handle_tools_call(
        self,
        *,
        rpc_request: JsonRpcRequest,
        context: ProxyContext,
        rules: PolicyRules,
        start: float,
    ) -> tuple[int, JsonRpcResponse]:
        trace_id, span_id = current_trace_context()
        tool_name = rpc_request.params.get("name")
        raw_args = rpc_request.params.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name.strip():
            return 400, JsonRpcResponse(
                id=rpc_request.id,
                error=JsonRpcError(
                    code=ERR_INVALID_PARAMS,
                    message="tools/call requires non-empty string 'params.name'",
                    data={"trace_id": trace_id},
                ),
            )
        if not isinstance(raw_args, dict):
            return 400, JsonRpcResponse(
                id=rpc_request.id,
                error=JsonRpcError(
                    code=ERR_INVALID_PARAMS,
                    message="tools/call 'params.arguments' must be a JSON object",
                    data={"trace_id": trace_id},
                ),
            )

        root_span = self._tracer.start_as_current_span("mcp.tool_call.inspect")
        with root_span as inspect_span:
            inspect_span.set_attribute("mcp.tool_name", tool_name)
            inspect_span.set_attribute("mcp.server_id", context.server_id)
            server = rules.get_server(context.server_id)

            rl_finding = await self._check_rate_limit_finding(
                context=context,
                rules=rules,
                server=server,
            )
            extra_findings: list[ScanFinding] = [rl_finding] if rl_finding is not None else []

            # Redact inbound arguments before logging, persisting, or forwarding.
            with self._tracer.start_as_current_span("mcp.redaction.apply") as red_span:
                red_span.set_attribute("redaction.direction", "inbound")
                redacted_args, inbound_redactions = redaction.redact_payload(
                    raw_args,
                    direction="inbound",
                    config=rules.redaction,
                    root_path="$.arguments",
                )
                red_span.set_attribute("redaction.event_count", len(inbound_redactions))
                red_span.set_attribute(
                    "redaction.total_replacements", sum(evt.count for evt in inbound_redactions)
                )

            # Resolve tool descriptor only when server is trusted & not rate-limited.
            tool_def: ToolDefinition | None = None
            stored_pin: str | None = None
            if rl_finding is None and (server is not None and server.trusted):
                try:
                    transport = self._transports.resolve(
                        server, override_url=context.downstream_url
                    )
                    discovered = await transport.list_tools()
                    for item in discovered:
                        if item.name == tool_name:
                            tool_def = item
                            break
                except DownstreamTransportError as exc:
                    inspect_span.record_exception(exc)
                    return 502, JsonRpcResponse(
                        id=rpc_request.id,
                        error=JsonRpcError(
                            code=ERR_DOWNSTREAM_ERROR,
                            message=str(exc),
                            data={"trace_id": trace_id},
                        ),
                    )
                stored_pin = await self._get_stored_pin(context.server_id, tool_name)

            with self._tracer.start_as_current_span("mcp.policy.evaluate") as pol_span:
                assessment, pin_result = policy_engine.evaluate_tool_call(
                    server_id=context.server_id,
                    tool_name=tool_name,
                    raw_arguments=raw_args,
                    redacted_arguments=dict(redacted_args),
                    inbound_redactions=inbound_redactions,
                    rules=rules,
                    tool=tool_def,
                    stored_pinned_hash=stored_pin,
                    extra_findings=extra_findings,
                )
                pol_span.set_attribute("policy.decision", assessment.decision.value)
                pol_span.set_attribute("policy.risk_score", assessment.score)
                pol_span.set_attribute("policy.risk_tier", assessment.tier.value)

            # Enforce per-session blast-radius budget before allowing execution.
            if assessment.decision in (Decision.ALLOW, Decision.ALLOW_WITH_REDACTION):
                br_finding = await self._check_blast_radius_finding(
                    context=context,
                    rules=rules,
                    risk_score=assessment.score,
                    is_high_risk=assessment.score >= rules.thresholds.hitl_quarantine,
                )
                if br_finding is not None:
                    assessment = RiskAssessment(
                        decision=Decision.BLOCK,
                        score=100,
                        tier=RiskTier.CRITICAL,
                        hard_blocked=True,
                        primary_reason=br_finding.message,
                        factors=assessment.factors,
                        findings=[*assessment.findings, br_finding],
                    )

            if assessment.decision == Decision.BLOCK:
                await self._append_audit(
                    context=context,
                    mcp_method="tools/call",
                    tool_name=tool_name,
                    assessment=assessment,
                    latency_ms=(time.perf_counter() - start) * 1000,
                    redactions=inbound_redactions,
                    sanitized_request={"name": tool_name, "arguments": dict(redacted_args)},
                )
                logger.warning(
                    "tool_call_blocked",
                    extra={
                        "server_id": context.server_id,
                        "tool_name": tool_name,
                        "risk_score": assessment.score,
                        "reason": assessment.primary_reason,
                    },
                )
                code = _rpc_error_code_for_assessment(assessment)
                return _http_status_for_error_code(code), JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=code,
                        message=assessment.primary_reason,
                        data={
                            "trace_id": trace_id,
                            "decision": assessment.decision.value,
                            "risk_score": assessment.score,
                            "risk_tier": assessment.tier.value,
                            "findings": [f.model_dump(mode="json") for f in assessment.findings],
                            "redactions": [r.model_dump(mode="json") for r in inbound_redactions],
                        },
                    ),
                )

            if assessment.decision == Decision.QUARANTINE:
                with self._tracer.start_as_current_span("mcp.hitl.quarantine") as hitl_span:
                    now = utcnow()
                    expires_at = now + timedelta(seconds=self._settings.approval_ttl_seconds)
                    approval_id = f"apr_{uuid4().hex[:16]}"
                    # Persist redacted arguments so raw secrets never land in Postgres.
                    record = ApprovalRecord(
                        approval_id=approval_id,
                        session_id=context.session_id,
                        agent_id=context.agent_id,
                        server_id=context.server_id,
                        tool_name=tool_name,
                        status=ApprovalStatus.PENDING,
                        original_arguments=dict(redacted_args),
                        redacted_arguments=dict(redacted_args),
                        redactions=inbound_redactions,
                        risk_score=assessment.score,
                        risk_tier=assessment.tier.value,
                        reason=assessment.primary_reason,
                        risk_factors=assessment.factors,
                        findings=assessment.findings,
                        tool_fingerprint=(pin_result.fingerprint if pin_result is not None else ""),
                        original_trace_id=trace_id,
                        original_span_id=span_id,
                        created_at=now,
                        expires_at=expires_at,
                    )
                    async with self._db.session() as session:
                        await ApprovalRepository(session).create(record)
                    await self._state.set_pending_approval(
                        approval_id,
                        context.session_id,
                        self._settings.approval_ttl_seconds,
                    )
                    hitl_span.set_attribute("approval.id", approval_id)
                    hitl_span.set_attribute("approval.risk_score", assessment.score)

                await self._append_audit(
                    context=context,
                    mcp_method="tools/call",
                    tool_name=tool_name,
                    assessment=assessment,
                    latency_ms=(time.perf_counter() - start) * 1000,
                    redactions=inbound_redactions,
                    sanitized_request={"name": tool_name, "arguments": dict(redacted_args)},
                    approval_id=approval_id,
                )
                logger.info(
                    "tool_call_quarantined",
                    extra={
                        "approval_id": approval_id,
                        "server_id": context.server_id,
                        "tool_name": tool_name,
                        "risk_score": assessment.score,
                    },
                )
                return 202, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_HITL_REQUIRED,
                        message=f"Tool call quarantined pending HITL approval ({approval_id})",
                        data={
                            "approval_id": approval_id,
                            "status": ApprovalStatus.PENDING.value,
                            "decision": Decision.QUARANTINE.value,
                            "risk_score": assessment.score,
                            "risk_tier": assessment.tier.value,
                            "reason": assessment.primary_reason,
                            "expires_at": expires_at.isoformat(),
                            "trace_id": trace_id,
                        },
                    ),
                )

            # ALLOW or ALLOW_WITH_REDACTION: persist first-seen pin if clean.
            if pin_result is not None and pin_result.should_pin and tool_def is not None:
                await self._persist_pin(context.server_id, tool_def, pin_result.fingerprint)

            if server is None:
                return 403, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_UNREGISTERED_SERVER,
                        message=f"Server '{context.server_id}' is not registered",
                        data={"trace_id": trace_id},
                    ),
                )

            with self._tracer.start_as_current_span("mcp.downstream.invoke") as inv_span:
                inv_span.set_attribute("mcp.method", "tools/call")
                inv_span.set_attribute("mcp.tool_name", tool_name)
                inv_span.set_attribute("mcp.server_id", context.server_id)
                try:
                    transport = self._transports.resolve(
                        server, override_url=context.downstream_url
                    )
                    raw_result = await transport.call_tool(tool_name, dict(redacted_args))
                except DownstreamTransportError as exc:
                    inv_span.record_exception(exc)
                    inv_span.set_status(Status(StatusCode.ERROR, str(exc)))
                    return 502, JsonRpcResponse(
                        id=rpc_request.id,
                        error=JsonRpcError(
                            code=ERR_DOWNSTREAM_ERROR,
                            message=str(exc),
                            data={"trace_id": trace_id},
                        ),
                    )

            redacted_result, outbound_redactions, outbound_findings = (
                self._scan_and_redact_outbound(
                    result=raw_result,
                    rules=rules,
                )
            )
            combined_redactions = [*inbound_redactions, *outbound_redactions]
            combined_findings = [*assessment.findings, *outbound_findings]
            final_decision: Decision = assessment.decision
            final_score = assessment.score
            final_tier = assessment.tier
            final_reason = assessment.primary_reason

            if outbound_findings and rules.block_on_outbound_injection:
                final_decision = Decision.BLOCK
                final_score = 100
                final_tier = RiskTier.CRITICAL
                final_reason = outbound_findings[0].message
            elif outbound_redactions and final_decision == Decision.ALLOW:
                final_decision = Decision.ALLOW_WITH_REDACTION
                final_reason = "Allowed with outbound secret/PII redaction"

            final_assessment = RiskAssessment(
                decision=final_decision,
                score=final_score,
                tier=final_tier,
                hard_blocked=(final_decision == Decision.BLOCK),
                primary_reason=final_reason,
                factors=assessment.factors,
                findings=combined_findings,
            )
            await self._append_audit(
                context=context,
                mcp_method="tools/call",
                tool_name=tool_name,
                assessment=final_assessment,
                latency_ms=(time.perf_counter() - start) * 1000,
                redactions=combined_redactions,
                sanitized_request={"name": tool_name, "arguments": dict(redacted_args)},
                sanitized_response=(
                    redacted_result
                    if final_decision != Decision.BLOCK
                    else {"blocked": True, "reason": final_reason}
                ),
            )

            if final_decision == Decision.BLOCK:
                return 403, JsonRpcResponse(
                    id=rpc_request.id,
                    error=JsonRpcError(
                        code=ERR_POLICY_BLOCKED,
                        message=final_reason,
                        data={
                            "trace_id": trace_id,
                            "findings": [f.model_dump(mode="json") for f in outbound_findings],
                        },
                    ),
                )

            redacted_result["_meta"] = {
                "bouncer": {
                    "trace_id": trace_id,
                    "decision": final_decision.value,
                    "risk_score": final_score,
                    "risk_tier": final_tier.value,
                    "redactions_count": sum(r.count for r in combined_redactions),
                    "outbound_warnings": [f.message for f in outbound_findings],
                }
            }
            return 200, JsonRpcResponse(id=rpc_request.id, result=redacted_result)

    async def decide_approval(
        self,
        *,
        approval_id: str,
        request: ApprovalDecisionRequest,
    ) -> ApprovalDecisionResponse:
        """Resolve a quarantined HITL approval ticket (approve, deny, or modify + replay)."""
        lock_token = await self._state.acquire_approval_lock(approval_id, ttl_seconds=30)
        if lock_token is None:
            raise ApprovalConflictError(
                f"Approval '{approval_id}' is currently being processed by another reviewer"
            )

        try:
            record = await self.get_approval(approval_id)
            if record.status == ApprovalStatus.EXPIRED:
                raise ApprovalConflictError(f"Approval '{approval_id}' has expired")
            if record.status != ApprovalStatus.PENDING:
                raise ApprovalConflictError(
                    f"Approval '{approval_id}' is already resolved ({record.status.value})"
                )

            link = build_span_link(record.original_trace_id, record.original_span_id)
            links = [link] if link is not None else []
            start = time.perf_counter()

            with (
                bind_log_context(request_id=f"hitl_{approval_id}", session_id=record.session_id),
                self._tracer.start_as_current_span("mcp.hitl.decision", links=links) as span,
            ):
                decision_trace_id, _ = current_trace_context()
                span.set_attribute("approval.id", approval_id)
                span.set_attribute("approval.decision", request.decision.value)
                span.set_attribute("approval.reviewer", request.reviewer)
                span.set_attribute("mcp.server_id", record.server_id)
                span.set_attribute("mcp.tool_name", record.tool_name)

                context = ProxyContext(
                    request_id=f"hitl_{approval_id}",
                    session_id=record.session_id,
                    server_id=record.server_id,
                    agent_id=record.agent_id,
                )

                if request.decision == ApprovalDecisionType.DENY:
                    async with self._db.session() as session:
                        updated = await ApprovalRepository(session).transition_decision(
                            approval_id=approval_id,
                            new_status=ApprovalStatus.DENIED,
                            reviewer=request.reviewer,
                            rationale=request.rationale,
                            decision_trace_id=decision_trace_id,
                        )
                    if updated is None:
                        raise ApprovalConflictError(f"Approval '{approval_id}' already resolved")
                    await self._state.delete_pending_approval(approval_id)
                    await self._append_audit(
                        context=context,
                        mcp_method="hitl/decision",
                        tool_name=record.tool_name,
                        assessment=RiskAssessment(
                            decision=Decision.BLOCK,
                            score=record.risk_score,
                            tier=RiskTier(record.risk_tier),
                            hard_blocked=True,
                            primary_reason=(
                                f"Denied by reviewer '{request.reviewer}'"
                                + (f": {request.rationale}" if request.rationale else "")
                            ),
                            factors=record.risk_factors,
                            findings=record.findings,
                        ),
                        latency_ms=(time.perf_counter() - start) * 1000,
                        sanitized_request={"approval_id": approval_id, "decision": "deny"},
                        approval_id=approval_id,
                    )
                    return ApprovalDecisionResponse(approval=updated, executed=False)

                # APPROVE or MODIFY -> re-validate & replay safely.
                if request.decision == ApprovalDecisionType.MODIFY:
                    if request.modified_arguments is None:
                        raise ApprovalValidationError(
                            "'modified_arguments' is required when decision is 'modify'"
                        )
                    candidate_args = request.modified_arguments
                    target_status = ApprovalStatus.MODIFIED
                else:
                    candidate_args = record.redacted_arguments
                    target_status = ApprovalStatus.APPROVED

                policy = await self.get_active_policy()
                rules = policy.rules
                server = rules.get_server(record.server_id)
                if server is None or not server.trusted:
                    raise ApprovalValidationError(
                        f"Server '{record.server_id}' is no longer registered/trusted"
                    )

                redacted_args, inbound_redactions = redaction.redact_payload(
                    candidate_args,
                    direction="inbound",
                    config=rules.redaction,
                    root_path="$.arguments",
                )

                transport = self._transports.resolve(server)
                try:
                    discovered = await transport.list_tools()
                except DownstreamTransportError as exc:
                    raise ApprovalConflictError(
                        f"Downstream MCP server unavailable: {exc}"
                    ) from exc
                tool_def = next((t for t in discovered if t.name == record.tool_name), None)
                stored_pin = await self._get_stored_pin(record.server_id, record.tool_name)

                # Re-run deterministic checks; reviewer approval satisfies REQUIRES_APPROVAL only,
                # never hard blocks like schema drift, denylist, or command injection.
                assessment, pin_result = policy_engine.evaluate_tool_call(
                    server_id=record.server_id,
                    tool_name=record.tool_name,
                    raw_arguments=candidate_args,
                    redacted_arguments=dict(redacted_args),
                    inbound_redactions=inbound_redactions,
                    rules=rules,
                    tool=tool_def,
                    stored_pinned_hash=stored_pin,
                    ignore_approval_requirement=True,
                )
                if assessment.hard_blocked:
                    raise ApprovalValidationError(
                        f"Cannot execute approved call due to hard security violation: "
                        f"{assessment.primary_reason}"
                    )

                if (
                    record.tool_fingerprint
                    and pin_result is not None
                    and pin_result.fingerprint != record.tool_fingerprint
                ):
                    raise ApprovalValidationError(
                        f"Tool '{record.tool_name}' fingerprint changed since quarantine; "
                        "replay blocked"
                    )

                br_finding = await self._check_blast_radius_finding(
                    context=context,
                    rules=rules,
                    risk_score=record.risk_score,
                    is_high_risk=True,
                )
                if br_finding is not None:
                    raise ApprovalValidationError(br_finding.message)

                # Atomically execute downstream tool call and finalize ticket.
                with self._tracer.start_as_current_span("mcp.downstream.invoke") as inv_span:
                    inv_span.set_attribute("mcp.method", "tools/call")
                    inv_span.set_attribute("mcp.replay", True)
                    inv_span.set_attribute("approval.id", approval_id)
                    inv_span.set_attribute("mcp.tool_name", record.tool_name)
                    try:
                        raw_result = await transport.call_tool(
                            record.tool_name, dict(redacted_args)
                        )
                    except DownstreamTransportError as exc:
                        inv_span.record_exception(exc)
                        raise ApprovalConflictError(
                            f"Downstream execution failed during replay: {exc}"
                        ) from exc

                redacted_result, outbound_redactions, outbound_findings = (
                    self._scan_and_redact_outbound(result=raw_result, rules=rules)
                )
                warnings = [f.message for f in outbound_findings]
                if outbound_findings and rules.block_on_outbound_injection:
                    redacted_result = {"blocked": True, "reason": outbound_findings[0].message}

                async with self._db.session() as session:
                    updated = await ApprovalRepository(session).transition_decision(
                        approval_id=approval_id,
                        new_status=target_status,
                        reviewer=request.reviewer,
                        rationale=request.rationale,
                        decision_trace_id=decision_trace_id,
                        modified_arguments=(
                            dict(redacted_args)
                            if request.decision == ApprovalDecisionType.MODIFY
                            else None
                        ),
                        execution_result=redacted_result,
                    )
                if updated is None:
                    raise ApprovalConflictError(f"Approval '{approval_id}' already resolved")
                await self._state.delete_pending_approval(approval_id)

                if pin_result is not None and pin_result.should_pin and tool_def is not None:
                    await self._persist_pin(record.server_id, tool_def, pin_result.fingerprint)

                all_redactions = [*inbound_redactions, *outbound_redactions]
                exec_decision = Decision.ALLOW_WITH_REDACTION if all_redactions else Decision.ALLOW
                await self._append_audit(
                    context=context,
                    mcp_method="hitl/replay",
                    tool_name=record.tool_name,
                    assessment=RiskAssessment(
                        decision=exec_decision,
                        score=record.risk_score,
                        tier=RiskTier(record.risk_tier),
                        primary_reason=(
                            f"Executed after HITL {target_status.value} by '{request.reviewer}'"
                        ),
                        factors=assessment.factors,
                        findings=[*assessment.findings, *outbound_findings],
                    ),
                    latency_ms=(time.perf_counter() - start) * 1000,
                    redactions=all_redactions,
                    sanitized_request={
                        "approval_id": approval_id,
                        "decision": request.decision.value,
                        "arguments": dict(redacted_args),
                    },
                    sanitized_response=redacted_result,
                    approval_id=approval_id,
                )
                return ApprovalDecisionResponse(
                    approval=updated,
                    executed=True,
                    mcp_result=redacted_result,
                    outbound_redactions=outbound_redactions,
                    warnings=warnings,
                )
        finally:
            await self._state.release_approval_lock(approval_id, lock_token)
