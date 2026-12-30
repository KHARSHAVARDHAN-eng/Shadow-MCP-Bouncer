"""Verify compatibility with the official MCP Python SDK types and Server."""

from __future__ import annotations

from mcp import types as mcp_types
from mcp.server import Server

from shadow_mcp_bouncer.mock_server.server import MockDownstreamServer


async def test_mock_server_exposes_valid_mcp_sdk_server_and_tools() -> None:
    mock = MockDownstreamServer(server_id="docs-tools")
    assert isinstance(mock.mcp_server, Server)

    tools = await mock.list_tools()
    sdk_tools = [
        mcp_types.Tool(
            name=tool.name,
            title=tool.title,
            description=tool.description,
            inputSchema=tool.inputSchema,
        )
        for tool in tools
    ]
    assert len(sdk_tools) >= 10
    assert any(t.name == "docs.search" for t in sdk_tools)
