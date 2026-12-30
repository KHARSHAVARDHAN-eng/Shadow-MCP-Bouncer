"""FastAPI HTTP endpoints for Shadow-MCP Bouncer."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import JSONResponse

from shadow_mcp_bouncer.api.deps import (
    get_app_settings,
    get_bouncer,
    get_database,
    get_state_store,
    require_admin_auth,
    require_proxy_auth,
)
from shadow_mcp_bouncer.config import Settings
from shadow_mcp_bouncer.models.approval import (
    ApprovalDecisionRequest,
    ApprovalDecisionResponse,
    ApprovalListResponse,
    ApprovalRecord,
    ApprovalStatus,
)
from shadow_mcp_bouncer.models.audit import SessionAuditResponse
from shadow_mcp_bouncer.models.mcp import JsonRpcRequest, ProxyContext
from shadow_mcp_bouncer.models.policy import (
    PolicyCreateRequest,
    PolicyDocument,
    PolicyListResponse,
)
from shadow_mcp_bouncer.proxy.bouncer import (
    ApprovalConflictError,
    ApprovalNotFoundError,
    ApprovalValidationError,
    BouncerService,
)
from shadow_mcp_bouncer.storage.database import Database
from shadow_mcp_bouncer.storage.redis_state import StateStore

router = APIRouter()


@router.get("/health", tags=["system"])
async def health_check(
    settings: Settings = Depends(get_app_settings),
    db: Database = Depends(get_database),
    state: StateStore = Depends(get_state_store),
) -> JSONResponse:
    """Return service liveness and PostgreSQL/Redis readiness status."""
    db_ok = await db.ping()
    redis_ok = await state.ping()
    healthy = db_ok and redis_ok
    payload: dict[str, Any] = {
        "status": "ok" if healthy else "degraded",
        "service": settings.app_name,
        "version": settings.app_version,
        "dependencies": {
            "postgres": "ok" if db_ok else "unreachable",
            "redis": "ok" if redis_ok else "unreachable",
        },
    }
    return JSONResponse(
        content=payload,
        status_code=status.HTTP_200_OK if healthy else status.HTTP_503_SERVICE_UNAVAILABLE,
    )


@router.post("/mcp/proxy", tags=["proxy"], dependencies=[Depends(require_proxy_auth)])
async def mcp_proxy(
    rpc_request: JsonRpcRequest,
    bouncer: BouncerService = Depends(get_bouncer),
    settings: Settings = Depends(get_app_settings),
    x_session_id: str | None = Header(default=None, alias="X-Session-Id"),
    x_server_id: str | None = Header(default=None, alias="X-Server-Id"),
    x_agent_id: str = Header(default="default-agent", alias="X-Agent-Id"),
    x_request_id: str | None = Header(default=None, alias="X-Request-Id"),
    x_downstream_url: str | None = Header(default=None, alias="X-Downstream-Url"),
) -> JSONResponse:
    """Intercept an MCP JSON-RPC 2.0 request (``tools/list``, ``tools/call``, etc.)."""
    session_id = (x_session_id or f"sess_{uuid4().hex[:12]}").strip()
    server_id = (x_server_id or settings.default_downstream_server_id).strip()
    request_id = (x_request_id or f"req_{uuid4().hex[:12]}").strip()
    context = ProxyContext(
        request_id=request_id,
        session_id=session_id,
        server_id=server_id,
        agent_id=x_agent_id.strip() or "default-agent",
        downstream_url=x_downstream_url.strip() if x_downstream_url else None,
    )
    http_status, rpc_response = await bouncer.handle_request(rpc_request, context)
    headers = {"X-Session-Id": session_id, "X-Request-Id": request_id}
    trace_id = ""
    if rpc_response.result and isinstance(rpc_response.result.get("_meta"), dict):
        bouncer_meta = rpc_response.result["_meta"].get("bouncer")
        if isinstance(bouncer_meta, dict):
            trace_id = str(bouncer_meta.get("trace_id", ""))
    elif rpc_response.error and rpc_response.error.data:
        trace_id = str(rpc_response.error.data.get("trace_id", ""))
    if trace_id:
        headers["X-Trace-Id"] = trace_id
    return JSONResponse(
        content=rpc_response.model_dump(exclude_none=True),
        status_code=http_status,
        headers=headers,
    )


@router.get(
    "/policies",
    response_model=PolicyListResponse,
    tags=["policies"],
    dependencies=[Depends(require_admin_auth)],
)
async def list_policies(
    active_only: bool = Query(default=False),
    bouncer: BouncerService = Depends(get_bouncer),
) -> PolicyListResponse:
    """List versioned security policies and identify the active policy."""
    return await bouncer.list_policies(active_only=active_only)


@router.post(
    "/policies",
    response_model=PolicyDocument,
    status_code=status.HTTP_201_CREATED,
    tags=["policies"],
    dependencies=[Depends(require_admin_auth)],
)
async def create_policy(
    req: PolicyCreateRequest,
    bouncer: BouncerService = Depends(get_bouncer),
) -> PolicyDocument:
    """Create a new versioned policy (optionally activating it immediately)."""
    return await bouncer.create_policy(req)


@router.get(
    "/approvals",
    response_model=ApprovalListResponse,
    tags=["approvals"],
    dependencies=[Depends(require_admin_auth)],
)
async def list_approvals(
    approval_status: ApprovalStatus | None = Query(default=None, alias="status"),
    session_id: str | None = Query(default=None),
    server_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    bouncer: BouncerService = Depends(get_bouncer),
) -> ApprovalListResponse:
    """List quarantined HITL approval tickets with optional filtering."""
    return await bouncer.list_approvals(
        status=approval_status,
        session_id=session_id,
        server_id=server_id,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/approvals/{approval_id}",
    response_model=ApprovalRecord,
    tags=["approvals"],
    dependencies=[Depends(require_admin_auth)],
)
async def get_approval(
    approval_id: str,
    bouncer: BouncerService = Depends(get_bouncer),
) -> ApprovalRecord:
    """Inspect a single quarantined HITL approval ticket."""
    try:
        return await bouncer.get_approval(approval_id)
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post(
    "/approvals/{approval_id}/decision",
    response_model=ApprovalDecisionResponse,
    tags=["approvals"],
    dependencies=[Depends(require_admin_auth)],
)
async def decide_approval(
    approval_id: str,
    req: ApprovalDecisionRequest,
    bouncer: BouncerService = Depends(get_bouncer),
) -> ApprovalDecisionResponse:
    """Approve, deny, or modify-and-replay a quarantined MCP tool call."""
    try:
        return await bouncer.decide_approval(approval_id=approval_id, request=req)
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ApprovalValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)
        ) from exc


@router.get(
    "/audit/{session_id}",
    response_model=SessionAuditResponse,
    tags=["audit"],
    dependencies=[Depends(require_admin_auth)],
)
async def get_session_audit(
    session_id: str,
    bouncer: BouncerService = Depends(get_bouncer),
) -> SessionAuditResponse:
    """Return the chronological tamper-evident audit ledger for a session."""
    return await bouncer.get_session_audit(session_id)
