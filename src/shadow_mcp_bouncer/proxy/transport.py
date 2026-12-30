"""Downstream MCP transport adapters (HTTP JSON-RPC, MCP SDK, and offline mock)."""

from __future__ import annotations

from typing import Any, Protocol
from uuid import uuid4

import httpx

from shadow_mcp_bouncer.mock_server.server import MockDownstreamServer
from shadow_mcp_bouncer.models.mcp import ToolDefinition
from shadow_mcp_bouncer.models.policy import ServerRegistration


class DownstreamTransportError(RuntimeError):
    """Raised when communicating with a downstream MCP server fails."""


class DownstreamTransport(Protocol):
    """Minimal async interface for downstream MCP tool discovery and execution."""

    async def list_tools(self) -> list[ToolDefinition]: ...

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]: ...


class MockDownstreamTransport:
    """In-process transport backed by ``MockDownstreamServer``."""

    def __init__(self, server: MockDownstreamServer) -> None:
        self._server = server

    async def list_tools(self) -> list[ToolDefinition]:
        return await self._server.list_tools()

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        try:
            return await self._server.invoke_tool(tool_name, arguments)
        except KeyError as exc:
            raise DownstreamTransportError(str(exc)) from exc


class HttpJsonRpcTransport:
    """HTTP JSON-RPC 2.0 transport for downstream MCP HTTP endpoints."""

    def __init__(
        self,
        endpoint_url: str,
        *,
        timeout_seconds: float = 15.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._endpoint_url = endpoint_url
        self._timeout = timeout_seconds
        self._external_client = client

    async def _post_rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        payload = {
            "jsonrpc": "2.0",
            "id": uuid4().hex[:12],
            "method": method,
            "params": params,
        }
        try:
            if self._external_client is not None:
                resp = await self._external_client.post(
                    self._endpoint_url,
                    json=payload,
                    timeout=self._timeout,
                )
            else:
                async with httpx.AsyncClient(timeout=self._timeout) as client:
                    resp = await client.post(self._endpoint_url, json=payload)
            resp.raise_for_status()
            body: dict[str, Any] = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise DownstreamTransportError(f"Downstream MCP request failed: {exc}") from exc

        if body.get("error"):
            err = body["error"]
            raise DownstreamTransportError(
                f"Downstream MCP error ({err.get('code')}): {err.get('message')}"
            )
        result = body.get("result")
        if not isinstance(result, dict):
            raise DownstreamTransportError("Downstream MCP response missing object 'result'")
        return result

    async def list_tools(self) -> list[ToolDefinition]:
        result = await self._post_rpc("tools/list", {})
        raw_tools = result.get("tools", [])
        if not isinstance(raw_tools, list):
            raise DownstreamTransportError("Downstream tools/list result missing list 'tools'")
        return [ToolDefinition.model_validate(item) for item in raw_tools]

    async def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return await self._post_rpc("tools/call", {"name": tool_name, "arguments": arguments})


class TransportRegistry:
    """Resolves registered MCP server IDs to downstream transports."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 15.0,
        overrides: dict[str, DownstreamTransport] | None = None,
    ) -> None:
        self._timeout = timeout_seconds
        self._overrides: dict[str, DownstreamTransport] = dict(overrides or {})
        self._http_cache: dict[str, HttpJsonRpcTransport] = {}

    def register_override(self, server_id: str, transport: DownstreamTransport) -> None:
        self._overrides[server_id] = transport

    def resolve(
        self,
        server: ServerRegistration,
        *,
        override_url: str | None = None,
    ) -> DownstreamTransport:
        if server.server_id in self._overrides:
            return self._overrides[server.server_id]
        url = override_url or server.endpoint_url
        if url.startswith("mock://"):
            raise DownstreamTransportError(
                f"No mock transport registered for server '{server.server_id}'"
            )
        if url not in self._http_cache:
            self._http_cache[url] = HttpJsonRpcTransport(url, timeout_seconds=self._timeout)
        return self._http_cache[url]
