"""MCP JSON-RPC 2.0 envelope and normalized tool models."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class JsonRpcError(BaseModel):
    """Standard JSON-RPC 2.0 error object."""

    model_config = ConfigDict(extra="forbid")

    code: int
    message: str
    data: dict[str, Any] | None = None


class JsonRpcRequest(BaseModel):
    """Incoming MCP JSON-RPC 2.0 request envelope accepted by ``POST /mcp/proxy``."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    method: str = Field(min_length=1, max_length=128)
    params: dict[str, Any] = Field(default_factory=dict)


class JsonRpcResponse(BaseModel):
    """Outgoing MCP JSON-RPC 2.0 response envelope."""

    model_config = ConfigDict(extra="forbid")

    jsonrpc: Literal["2.0"] = "2.0"
    id: str | int | None = None
    result: dict[str, Any] | None = None
    error: JsonRpcError | None = None


class ToolDefinition(BaseModel):
    """Normalized MCP tool descriptor compatible with ``mcp.types.Tool``."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    title: str | None = None
    description: str = ""
    inputSchema: dict[str, Any] = Field(  # noqa: N815 - matches MCP spec casing
        default_factory=lambda: {"type": "object", "properties": {}}
    )
    annotations: dict[str, Any] | None = None


class ProxyContext(BaseModel):
    """Correlation and identity metadata attached to every proxied MCP call."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    session_id: str = Field(min_length=1, max_length=128)
    server_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(default="default-agent", min_length=1, max_length=128)
    downstream_url: str | None = None
