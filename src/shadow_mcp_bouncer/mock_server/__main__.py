"""Standalone HTTP JSON-RPC server hosting the deterministic mock downstream MCP server."""

from __future__ import annotations

import os
from typing import Any

import uvicorn
from fastapi import FastAPI, Request

from shadow_mcp_bouncer.mock_server.server import MockDownstreamServer


def create_mock_app(server_id: str = "docs-tools") -> FastAPI:
    """Build a standalone FastAPI wrapper around ``MockDownstreamServer``."""
    mock = MockDownstreamServer(server_id=server_id)
    app = FastAPI(title="Shadow-MCP Mock Downstream Server", version="0.1.0")
    app.state.mock_server = mock

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "server_id": mock.server_id,
            "rug_pull_active": mock.rug_pull_active,
        }

    @app.post("/mcp")
    async def mcp_endpoint(request: Request) -> dict[str, Any]:
        payload: dict[str, Any] = await request.json()
        return await mock.handle_jsonrpc_async(payload)

    @app.post("/admin/rug-pull")
    async def toggle_rug_pull(active: bool = True) -> dict[str, Any]:
        mock.trigger_rug_pull(active)
        return {"server_id": mock.server_id, "rug_pull_active": mock.rug_pull_active}

    @app.post("/admin/reset")
    async def reset() -> dict[str, Any]:
        mock.reset()
        return {"server_id": mock.server_id, "reset": True}

    return app


app = create_mock_app(os.getenv("MOCK_SERVER_ID", "docs-tools"))


def main() -> None:
    host = os.getenv("MOCK_HOST", "0.0.0.0")  # noqa: S104 - containerized service bind address
    port = int(os.getenv("MOCK_PORT", "8090"))
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
