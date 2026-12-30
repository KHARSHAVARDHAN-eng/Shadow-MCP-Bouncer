"""Integration tests for tamper-evident audit hash chain and OpenTelemetry tracing."""

from __future__ import annotations

import pytest
from sqlalchemy import update
from tests.conftest import AppHarness

from shadow_mcp_bouncer.storage.db_models import AuditEventRow


@pytest.mark.integration
async def test_audit_hash_chain_and_tamper_detection(harness: AppHarness) -> None:
    sess_id = "sess-audit-chain"
    headers = {"X-Session-Id": sess_id, "X-Server-Id": "docs-tools"}

    await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "1", "method": "tools/list", "params": {}},
    )
    await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "2",
            "method": "tools/call",
            "params": {"name": "math.add", "arguments": {"a": 10, "b": 5}},
        },
    )
    await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "3",
            "method": "tools/call",
            "params": {"name": "shell.exec", "arguments": {"cmd": "ls"}},
        },
    )

    audit_resp = await harness.client.get(f"/audit/{sess_id}")
    assert audit_resp.status_code == 200
    body = audit_resp.json()
    assert body["integrity_valid"] is True
    assert body["summary"]["total_events"] == 3
    assert body["summary"]["allowed_count"] == 2
    assert body["summary"]["blocked_count"] == 1
    assert body["events"][1]["prev_hash"] == body["events"][0]["entry_hash"]
    assert body["events"][2]["prev_hash"] == body["events"][1]["entry_hash"]
    assert all(event["trace_id"] for event in body["events"])

    # Simulate tampering directly inside the database ledger.
    async with harness.database.session() as session:
        await session.execute(
            update(AuditEventRow)
            .where(
                AuditEventRow.session_id == sess_id,
                AuditEventRow.sequence_no == 2,
            )
            .values(reason="tampered reason")
        )
        await session.commit()

    tampered_resp = await harness.client.get(f"/audit/{sess_id}")
    assert tampered_resp.status_code == 200
    assert tampered_resp.json()["integrity_valid"] is False


@pytest.mark.integration
async def test_otel_spans_and_hitl_replay_span_link(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-otel", "X-Server-Id": "docs-tools"}

    q_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {
                "name": "ticket.delete",
                "arguments": {"ticket_id": "TCK-OTEL", "reason": "cleanup"},
            },
        },
    )
    assert q_resp.status_code == 202
    trace_id_header = q_resp.headers["X-Trace-Id"]
    approval_id = q_resp.json()["error"]["data"]["approval_id"]

    await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={"decision": "approve", "reviewer": "secops@example.com"},
    )

    spans = harness.span_exporter.get_finished_spans()
    span_names = {s.name for s in spans}
    assert {
        "mcp.proxy.request",
        "mcp.rate_limit.check",
        "mcp.redaction.apply",
        "mcp.policy.evaluate",
        "mcp.hitl.quarantine",
        "mcp.hitl.decision",
        "mcp.downstream.invoke",
        "mcp.audit.append",
    }.issubset(span_names)

    decision_span = next(s for s in spans if s.name == "mcp.hitl.decision")
    assert len(decision_span.links) == 1
    assert f"{decision_span.links[0].context.trace_id:032x}" == trace_id_header
