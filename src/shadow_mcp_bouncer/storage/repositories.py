"""Async repositories for policies, tool pins, HITL approvals, and tamper-evident audit logs."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, cast
from uuid import uuid4

from sqlalchemy import desc, func, select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from shadow_mcp_bouncer.canonical import compute_audit_entry_hash, utcnow
from shadow_mcp_bouncer.models.approval import ApprovalRecord, ApprovalStatus
from shadow_mcp_bouncer.models.audit import AuditEvent, AuditSummary, SessionAuditResponse
from shadow_mcp_bouncer.models.policy import PolicyCreateRequest, PolicyDocument, PolicyRules
from shadow_mcp_bouncer.models.security import Decision, RedactionEvent, RiskFactor, ScanFinding
from shadow_mcp_bouncer.storage.db_models import ApprovalRow, AuditEventRow, PolicyRow, ToolPinRow

GENESIS_HASH = "0" * 64


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _policy_from_row(row: PolicyRow) -> PolicyDocument:
    return PolicyDocument(
        policy_id=row.policy_id,
        name=row.name,
        version=row.version,
        description=row.description,
        is_active=row.is_active,
        rules=PolicyRules.model_validate(row.rules_json),
        created_at=_ensure_utc(row.created_at),
        created_by=row.created_by,
    )


def _approval_from_row(row: ApprovalRow) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=row.approval_id,
        session_id=row.session_id,
        agent_id=row.agent_id,
        server_id=row.server_id,
        tool_name=row.tool_name,
        status=ApprovalStatus(row.status),
        original_arguments=row.original_arguments,
        redacted_arguments=row.redacted_arguments,
        modified_arguments=row.modified_arguments,
        redactions=[RedactionEvent.model_validate(r) for r in row.redactions_json],
        risk_score=row.risk_score,
        risk_tier=row.risk_tier,
        reason=row.reason,
        risk_factors=[RiskFactor.model_validate(f) for f in row.risk_factors_json],
        findings=[ScanFinding.model_validate(f) for f in row.findings_json],
        tool_fingerprint=row.tool_fingerprint,
        original_trace_id=row.original_trace_id,
        original_span_id=row.original_span_id,
        decision_trace_id=row.decision_trace_id,
        reviewer=row.reviewer,
        rationale=row.rationale,
        execution_result=row.execution_result,
        created_at=_ensure_utc(row.created_at),
        expires_at=_ensure_utc(row.expires_at),
        decided_at=_ensure_utc(row.decided_at) if row.decided_at is not None else None,
    )


def _audit_payload_for_hash(row: AuditEventRow) -> dict[str, Any]:
    return {
        "event_id": row.event_id,
        "sequence_no": row.sequence_no,
        "session_id": row.session_id,
        "agent_id": row.agent_id,
        "server_id": row.server_id,
        "mcp_method": row.mcp_method,
        "tool_name": row.tool_name,
        "decision": row.decision,
        "risk_score": row.risk_score,
        "risk_tier": row.risk_tier,
        "reason": row.reason,
        "trace_id": row.trace_id,
        "span_id": row.span_id,
        "request_id": row.request_id,
        "approval_id": row.approval_id,
        "redactions": row.redactions_json,
        "sanitized_request": row.sanitized_request,
        "sanitized_response": row.sanitized_response,
        "created_at": _ensure_utc(row.created_at).isoformat(),
    }


def _audit_from_row(row: AuditEventRow) -> AuditEvent:
    return AuditEvent(
        event_id=row.event_id,
        sequence_no=row.sequence_no,
        session_id=row.session_id,
        agent_id=row.agent_id,
        server_id=row.server_id,
        mcp_method=row.mcp_method,
        tool_name=row.tool_name,
        decision=Decision(row.decision),
        risk_score=row.risk_score,
        risk_tier=row.risk_tier,
        reason=row.reason,
        trace_id=row.trace_id,
        span_id=row.span_id,
        request_id=row.request_id,
        approval_id=row.approval_id,
        latency_ms=row.latency_ms,
        redactions=[RedactionEvent.model_validate(r) for r in row.redactions_json],
        risk_factors=[RiskFactor.model_validate(f) for f in row.risk_factors_json],
        findings=[ScanFinding.model_validate(f) for f in row.findings_json],
        sanitized_request=row.sanitized_request,
        sanitized_response=row.sanitized_response,
        prev_hash=row.prev_hash,
        entry_hash=row.entry_hash,
        created_at=_ensure_utc(row.created_at),
    )


class PolicyRepository:
    """Data access layer for versioned security policies."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_active(self) -> PolicyDocument | None:
        stmt = (
            select(PolicyRow)
            .where(PolicyRow.is_active.is_(True))
            .order_by(desc(PolicyRow.created_at), desc(PolicyRow.version))
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _policy_from_row(row) if row is not None else None

    async def list_policies(self, *, active_only: bool = False) -> list[PolicyDocument]:
        stmt = select(PolicyRow).order_by(desc(PolicyRow.created_at), desc(PolicyRow.version))
        if active_only:
            stmt = stmt.where(PolicyRow.is_active.is_(True))
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_policy_from_row(row) for row in rows]

    async def create_policy(self, req: PolicyCreateRequest) -> PolicyDocument:
        max_ver_stmt = select(func.max(PolicyRow.version)).where(PolicyRow.name == req.name)
        max_ver = (await self._session.execute(max_ver_stmt)).scalar_one_or_none() or 0
        next_version = int(max_ver) + 1

        if req.activate:
            await self._session.execute(
                update(PolicyRow).where(PolicyRow.is_active.is_(True)).values(is_active=False)
            )

        row = PolicyRow(
            policy_id=f"pol_{uuid4().hex[:16]}",
            name=req.name,
            version=next_version,
            description=req.description,
            is_active=req.activate,
            rules_json=req.rules.model_dump(mode="json"),
            created_by=req.created_by,
            created_at=utcnow(),
        )
        self._session.add(row)
        await self._session.commit()
        await self._session.refresh(row)
        return _policy_from_row(row)


class ToolPinRepository:
    """Data access layer for pinned MCP tool fingerprints."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_pin(self, server_id: str, tool_name: str) -> str | None:
        stmt = select(ToolPinRow.fingerprint).where(
            ToolPinRow.server_id == server_id,
            ToolPinRow.tool_name == tool_name,
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def upsert_pin(
        self,
        *,
        server_id: str,
        tool_name: str,
        fingerprint: str,
        description_snapshot: str,
        input_schema_snapshot: dict[str, Any],
    ) -> None:
        now = utcnow()
        stmt = select(ToolPinRow).where(
            ToolPinRow.server_id == server_id,
            ToolPinRow.tool_name == tool_name,
        )
        existing = (await self._session.execute(stmt)).scalar_one_or_none()
        if existing is None:
            self._session.add(
                ToolPinRow(
                    server_id=server_id,
                    tool_name=tool_name,
                    fingerprint=fingerprint,
                    description_snapshot=description_snapshot,
                    input_schema_snapshot=input_schema_snapshot,
                    pinned_at=now,
                    updated_at=now,
                )
            )
        else:
            existing.fingerprint = fingerprint
            existing.description_snapshot = description_snapshot
            existing.input_schema_snapshot = input_schema_snapshot
            existing.updated_at = now
        await self._session.commit()


class ApprovalRepository:
    """Data access layer for HITL quarantine approval tickets."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, record: ApprovalRecord) -> ApprovalRecord:
        row = ApprovalRow(
            approval_id=record.approval_id,
            session_id=record.session_id,
            agent_id=record.agent_id,
            server_id=record.server_id,
            tool_name=record.tool_name,
            status=record.status.value,
            original_arguments=record.original_arguments,
            redacted_arguments=record.redacted_arguments,
            modified_arguments=record.modified_arguments,
            redactions_json=[r.model_dump(mode="json") for r in record.redactions],
            risk_score=record.risk_score,
            risk_tier=record.risk_tier,
            reason=record.reason,
            risk_factors_json=[f.model_dump(mode="json") for f in record.risk_factors],
            findings_json=[f.model_dump(mode="json") for f in record.findings],
            tool_fingerprint=record.tool_fingerprint,
            original_trace_id=record.original_trace_id,
            original_span_id=record.original_span_id,
            decision_trace_id=record.decision_trace_id,
            reviewer=record.reviewer,
            rationale=record.rationale,
            execution_result=record.execution_result,
            created_at=record.created_at,
            expires_at=record.expires_at,
            decided_at=record.decided_at,
        )
        self._session.add(row)
        await self._session.commit()
        await self._session.refresh(row)
        return _approval_from_row(row)

    async def get(self, approval_id: str) -> ApprovalRecord | None:
        row = await self._session.get(ApprovalRow, approval_id)
        return _approval_from_row(row) if row is not None else None

    async def list_approvals(
        self,
        *,
        status: ApprovalStatus | None = None,
        session_id: str | None = None,
        server_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[int, list[ApprovalRecord]]:
        filters = []
        if status is not None:
            filters.append(ApprovalRow.status == status.value)
        if session_id is not None:
            filters.append(ApprovalRow.session_id == session_id)
        if server_id is not None:
            filters.append(ApprovalRow.server_id == server_id)

        count_stmt = select(func.count()).select_from(ApprovalRow).where(*filters)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        stmt = (
            select(ApprovalRow)
            .where(*filters)
            .order_by(desc(ApprovalRow.created_at))
            .limit(limit)
            .offset(offset)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return total, [_approval_from_row(row) for row in rows]

    async def mark_expired_if_past(self, approval_id: str) -> ApprovalRecord | None:
        now = utcnow()
        await self._session.execute(
            update(ApprovalRow)
            .where(
                ApprovalRow.approval_id == approval_id,
                ApprovalRow.status == ApprovalStatus.PENDING.value,
                ApprovalRow.expires_at <= now,
            )
            .values(status=ApprovalStatus.EXPIRED.value, decided_at=now)
        )
        await self._session.commit()
        return await self.get(approval_id)

    async def transition_decision(
        self,
        *,
        approval_id: str,
        new_status: ApprovalStatus,
        reviewer: str,
        rationale: str,
        decision_trace_id: str,
        modified_arguments: dict[str, Any] | None = None,
        execution_result: dict[str, Any] | None = None,
    ) -> ApprovalRecord | None:
        """Atomically transition a PENDING approval to a terminal decision state."""
        now = utcnow()
        result = await self._session.execute(
            update(ApprovalRow)
            .where(
                ApprovalRow.approval_id == approval_id,
                ApprovalRow.status == ApprovalStatus.PENDING.value,
            )
            .values(
                status=new_status.value,
                reviewer=reviewer,
                rationale=rationale,
                decision_trace_id=decision_trace_id,
                modified_arguments=modified_arguments,
                execution_result=execution_result,
                decided_at=now,
            )
        )
        cursor_result = cast(CursorResult[Any], result)
        if cursor_result.rowcount == 0:
            await self._session.rollback()
            return None
        await self._session.commit()
        return await self.get(approval_id)


class AuditRepository:
    """Append-only hash-chained audit ledger repository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append(
        self,
        *,
        session_id: str,
        agent_id: str,
        server_id: str,
        mcp_method: str,
        tool_name: str | None,
        decision: Decision,
        risk_score: int,
        risk_tier: str,
        reason: str,
        trace_id: str,
        span_id: str,
        request_id: str,
        approval_id: str | None = None,
        latency_ms: float = 0.0,
        redactions: list[RedactionEvent] | None = None,
        risk_factors: list[RiskFactor] | None = None,
        findings: list[ScanFinding] | None = None,
        sanitized_request: dict[str, Any] | None = None,
        sanitized_response: dict[str, Any] | None = None,
    ) -> AuditEvent:
        """Append a new event linked cryptographically to the session's previous hash."""
        prev_stmt = (
            select(AuditEventRow.sequence_no, AuditEventRow.entry_hash)
            .where(AuditEventRow.session_id == session_id)
            .order_by(desc(AuditEventRow.sequence_no))
            .limit(1)
        )
        prev = (await self._session.execute(prev_stmt)).first()
        if prev is None:
            sequence_no = 1
            prev_hash = GENESIS_HASH
        else:
            sequence_no = int(prev[0]) + 1
            prev_hash = str(prev[1])

        now = utcnow()
        row = AuditEventRow(
            event_id=f"aud_{uuid4().hex[:16]}",
            sequence_no=sequence_no,
            session_id=session_id,
            agent_id=agent_id,
            server_id=server_id,
            mcp_method=mcp_method,
            tool_name=tool_name,
            decision=decision.value,
            risk_score=risk_score,
            risk_tier=risk_tier,
            reason=reason,
            trace_id=trace_id,
            span_id=span_id,
            request_id=request_id,
            approval_id=approval_id,
            latency_ms=round(max(0.0, latency_ms), 3),
            redactions_json=[r.model_dump(mode="json") for r in (redactions or [])],
            risk_factors_json=[f.model_dump(mode="json") for f in (risk_factors or [])],
            findings_json=[f.model_dump(mode="json") for f in (findings or [])],
            sanitized_request=sanitized_request or {},
            sanitized_response=sanitized_response or {},
            prev_hash=prev_hash,
            entry_hash="",
            created_at=now,
        )
        row.entry_hash = compute_audit_entry_hash(
            prev_hash=prev_hash,
            payload=_audit_payload_for_hash(row),
        )
        self._session.add(row)
        await self._session.commit()
        await self._session.refresh(row)
        return _audit_from_row(row)

    async def get_session_audit(self, session_id: str) -> SessionAuditResponse:
        stmt = (
            select(AuditEventRow)
            .where(AuditEventRow.session_id == session_id)
            .order_by(AuditEventRow.sequence_no.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()

        integrity_valid = True
        expected_prev = GENESIS_HASH
        events: list[AuditEvent] = []
        for idx, row in enumerate(rows, start=1):
            if row.sequence_no != idx or row.prev_hash != expected_prev:
                integrity_valid = False
            recomputed = compute_audit_entry_hash(
                prev_hash=row.prev_hash,
                payload=_audit_payload_for_hash(row),
            )
            if recomputed != row.entry_hash:
                integrity_valid = False
            expected_prev = row.entry_hash
            events.append(_audit_from_row(row))

        summary = AuditSummary(
            total_events=len(events),
            allowed_count=sum(1 for e in events if e.decision == Decision.ALLOW),
            redacted_allow_count=sum(
                1 for e in events if e.decision == Decision.ALLOW_WITH_REDACTION
            ),
            quarantined_count=sum(1 for e in events if e.decision == Decision.QUARANTINE),
            blocked_count=sum(1 for e in events if e.decision == Decision.BLOCK),
            total_redactions=sum(sum(r.count for r in e.redactions) for e in events),
            max_risk_score=max((e.risk_score for e in events), default=0),
            cumulative_risk_score=sum(e.risk_score for e in events),
        )
        return SessionAuditResponse(
            session_id=session_id,
            integrity_valid=integrity_valid,
            summary=summary,
            events=events,
        )
