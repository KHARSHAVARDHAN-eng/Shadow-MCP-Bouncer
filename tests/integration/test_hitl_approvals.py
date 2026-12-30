"""Integration tests for Human-in-the-Loop quarantine, inspect, approve, deny, and modify flows."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from sqlalchemy import update
from tests.conftest import AppHarness

from shadow_mcp_bouncer.canonical import utcnow
from shadow_mcp_bouncer.storage.db_models import ApprovalRow


@pytest.mark.integration
async def test_hitl_quarantine_approve_and_double_decision_conflict(
    harness: AppHarness,
) -> None:
    headers = {"X-Session-Id": "sess-hitl-approve", "X-Server-Id": "docs-tools"}

    call_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {
                "name": "ticket.delete",
                "arguments": {"ticket_id": "TCK-42", "reason": "duplicate"},
            },
        },
    )
    assert call_resp.status_code == 202
    error_data = call_resp.json()["error"]["data"]
    approval_id = error_data["approval_id"]
    assert error_data["status"] == "pending"
    assert harness.mock_server.call_counts["ticket.delete"] == 0

    listing = await harness.client.get("/approvals", params={"status": "pending"})
    assert listing.status_code == 200
    assert any(a["approval_id"] == approval_id for a in listing.json()["approvals"])

    detail = await harness.client.get(f"/approvals/{approval_id}")
    assert detail.status_code == 200
    assert detail.json()["tool_name"] == "ticket.delete"

    approve_resp = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={
            "decision": "approve",
            "reviewer": "secops@example.com",
            "rationale": "Confirmed duplicate ticket",
        },
    )
    assert approve_resp.status_code == 200
    decided = approve_resp.json()
    assert decided["executed"] is True
    assert decided["approval"]["status"] == "approved"
    assert harness.mock_server.call_counts["ticket.delete"] == 1
    assert "TCK-42" in json.dumps(decided["mcp_result"])

    # Replay/double-approval must fail with 409 Conflict.
    second = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={"decision": "approve", "reviewer": "other@example.com"},
    )
    assert second.status_code == 409
    assert harness.mock_server.call_counts["ticket.delete"] == 1


@pytest.mark.integration
async def test_hitl_deny_prevents_execution(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-hitl-deny", "X-Server-Id": "docs-tools"}
    call_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {"name": "ticket.delete", "arguments": {"ticket_id": "TCK-99"}},
        },
    )
    approval_id = call_resp.json()["error"]["data"]["approval_id"]

    deny_resp = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={
            "decision": "deny",
            "reviewer": "lead@example.com",
            "rationale": "Still referenced by incident",
        },
    )
    assert deny_resp.status_code == 200
    assert deny_resp.json()["executed"] is False
    assert deny_resp.json()["approval"]["status"] == "denied"
    assert harness.mock_server.call_counts["ticket.delete"] == 0


@pytest.mark.integration
async def test_hitl_modify_replays_modified_args_and_rejects_unsafe_override(
    harness: AppHarness,
) -> None:
    headers = {"X-Session-Id": "sess-hitl-mod", "X-Server-Id": "docs-tools"}
    call_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {
                "name": "ticket.delete",
                "arguments": {"ticket_id": "TCK-77", "hard_delete": True},
            },
        },
    )
    approval_id = call_resp.json()["error"]["data"]["approval_id"]

    # Reviewer tries invalid schema override -> rejected (422), ticket remains pending.
    bad_mod = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={
            "decision": "modify",
            "reviewer": "secops@example.com",
            "modified_arguments": {"ticket_id": "TCK-77", "unknown_param": True},
        },
    )
    assert bad_mod.status_code == 422
    assert harness.mock_server.call_counts["ticket.delete"] == 0

    # Safe modification succeeds and replays with soft delete.
    good_mod = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={
            "decision": "modify",
            "reviewer": "secops@example.com",
            "rationale": "Downgrade to soft delete",
            "modified_arguments": {
                "ticket_id": "TCK-77",
                "hard_delete": False,
                "reason": "soft delete requested",
            },
        },
    )
    assert good_mod.status_code == 200
    assert good_mod.json()["executed"] is True
    assert good_mod.json()["approval"]["status"] == "modified"
    _, sent_args = harness.mock_server.call_history[-1]
    assert sent_args["hard_delete"] is False


@pytest.mark.integration
async def test_hitl_expired_approval_cannot_execute(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-hitl-exp", "X-Server-Id": "docs-tools"}
    call_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {"name": "ticket.delete", "arguments": {"ticket_id": "TCK-EXP"}},
        },
    )
    approval_id = call_resp.json()["error"]["data"]["approval_id"]

    async with harness.database.session() as session:
        await session.execute(
            update(ApprovalRow)
            .where(ApprovalRow.approval_id == approval_id)
            .values(expires_at=utcnow() - timedelta(seconds=5))
        )
        await session.commit()

    resp = await harness.client.post(
        f"/approvals/{approval_id}/decision",
        json={"decision": "approve", "reviewer": "secops@example.com"},
    )
    assert resp.status_code == 409
    assert "expired" in resp.json()["detail"].lower()
    assert harness.mock_server.call_counts["ticket.delete"] == 0
