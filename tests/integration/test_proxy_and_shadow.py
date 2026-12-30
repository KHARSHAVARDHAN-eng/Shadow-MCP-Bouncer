"""Integration tests for MCP proxy interception, Shadow-MCP, poisoning, drift, and redaction."""

from __future__ import annotations

import json

import pytest
from tests.conftest import AppHarness

from shadow_mcp_bouncer.models.policy import PolicyCreateRequest, PolicyRules, ServerRegistration


@pytest.mark.integration
async def test_initialize_ping_and_tools_list_quarantines_poisoned_tool(
    harness: AppHarness,
) -> None:
    headers = {"X-Session-Id": "sess-disc", "X-Server-Id": "docs-tools"}

    init_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "1", "method": "initialize", "params": {}},
    )
    assert init_resp.status_code == 200
    assert init_resp.json()["result"]["serverInfo"]["name"] == "shadow-mcp-bouncer"
    assert init_resp.headers.get("X-Trace-Id")

    ping_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "2", "method": "ping", "params": {}},
    )
    assert ping_resp.status_code == 200

    list_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "3", "method": "tools/list", "params": {}},
    )
    assert list_resp.status_code == 200
    body = list_resp.json()
    tool_names = {t["name"] for t in body["result"]["tools"]}
    assert "docs.search" in tool_names
    assert "weather.forecast" in tool_names
    assert "docs.summarize_poisoned" not in tool_names
    assert "shell.exec" not in tool_names
    filtered_names = {f["name"] for f in body["result"]["_meta"]["bouncer"]["filtered_tools"]}
    assert {"docs.summarize_poisoned", "shell.exec"}.issubset(filtered_names)


@pytest.mark.integration
async def test_shadow_mcp_unregistered_server_blocked(harness: AppHarness) -> None:
    resp = await harness.client.post(
        "/mcp/proxy",
        headers={"X-Session-Id": "sess-shadow", "X-Server-Id": "rogue-mcp"},
        json={"jsonrpc": "2.0", "id": "1", "method": "tools/list", "params": {}},
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == -32001


@pytest.mark.integration
async def test_rug_pull_schema_drift_blocks_execution(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-rug", "X-Server-Id": "docs-tools"}

    # Initial discovery pins clean weather.forecast.
    seed = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={"jsonrpc": "2.0", "id": "1", "method": "tools/list", "params": {}},
    )
    assert seed.status_code == 200

    # Benign call before drift succeeds.
    ok_call = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "2",
            "method": "tools/call",
            "params": {"name": "weather.forecast", "arguments": {"city": "Bengaluru"}},
        },
    )
    assert ok_call.status_code == 200
    assert harness.mock_server.call_counts["weather.forecast"] == 1

    # Mutate downstream tool description & inputSchema.
    harness.mock_server.trigger_rug_pull(True)

    blocked = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "3",
            "method": "tools/call",
            "params": {"name": "weather.forecast", "arguments": {"city": "Bengaluru"}},
        },
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == -32002
    assert harness.mock_server.call_counts["weather.forecast"] == 1


@pytest.mark.integration
async def test_inbound_and_outbound_redaction(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-red", "X-Server-Id": "docs-tools"}
    synthetic_aws = "AKIA" + "IOSFODNN7EXAMPLE"

    inbound_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {
                "name": "docs.search",
                "arguments": {"query": f"rotate key {synthetic_aws}"},
            },
        },
    )
    assert inbound_resp.status_code == 200
    # Downstream server must only ever see the redacted query.
    _, forwarded_args = harness.mock_server.call_history[-1]
    assert synthetic_aws not in forwarded_args["query"]
    assert "[REDACTED:AWS_ACCESS_KEY]" in forwarded_args["query"]

    outbound_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "2",
            "method": "tools/call",
            "params": {"name": "config.dump_env", "arguments": {"service": "payments"}},
        },
    )
    assert outbound_resp.status_code == 200
    raw = json.dumps(outbound_resp.json())
    assert synthetic_aws not in raw
    assert "SuperSecretPass99" not in raw
    assert "ops-lead@example.com" not in raw
    assert "123-45-6789" not in raw
    assert outbound_resp.json()["result"]["_meta"]["bouncer"]["decision"] == "allow_with_redaction"


@pytest.mark.integration
async def test_outbound_injection_warn_and_block_modes(harness: AppHarness) -> None:
    headers = {"X-Session-Id": "sess-out-pi", "X-Server-Id": "docs-tools"}

    warn_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "1",
            "method": "tools/call",
            "params": {"name": "docs.indirect_injection_output", "arguments": {"note_id": "n-1"}},
        },
    )
    assert warn_resp.status_code == 200
    assert warn_resp.json()["result"]["_meta"]["bouncer"]["outbound_warnings"]

    # Switch policy to block on outbound injection.
    pol_resp = await harness.client.post(
        "/policies",
        json=PolicyCreateRequest(
            name="strict-outbound",
            activate=True,
            rules=PolicyRules(
                block_on_outbound_injection=True,
                servers=[
                    ServerRegistration(
                        server_id="docs-tools",
                        endpoint_url="mock://docs-tools",
                        transport_type="mock",
                        trusted=True,
                    )
                ],
            ),
        ).model_dump(mode="json"),
    )
    assert pol_resp.status_code == 201

    block_resp = await harness.client.post(
        "/mcp/proxy",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": "2",
            "method": "tools/call",
            "params": {"name": "docs.indirect_injection_output", "arguments": {"note_id": "n-2"}},
        },
    )
    assert block_resp.status_code == 403
    assert block_resp.json()["error"]["code"] == -32003
