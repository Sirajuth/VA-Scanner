"""MCP tool invocation API (Phase 8).

Exposes the read-only MCP tool allowlist. MCP is independently enabled and does
not depend on AI mode being active. Calls are authorized and audited server-side.
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.ai_deps import require_ai_admin
from app.db.session import get_db
from app.schemas.ai import MCPConfigUpdate
from app.services.ai_service import _public_config_dict, get_or_create_config
from app.services.mcp_service import (
    MCPDisabledError,
    MCPToolError,
    invoke_tool,
    list_tools,
)

router = APIRouter(prefix="/mcp", tags=["mcp"])


class MCPInvokeRequest(BaseModel):
    tool: str = Field(min_length=1, max_length=128)
    arguments: Dict[str, Any] = Field(default_factory=dict)


class MCPToolsResponse(BaseModel):
    mcp_enabled: bool
    read_only: bool = True
    tools: List[Dict[str, Any]]


@router.get("/tools", response_model=MCPToolsResponse)
def get_mcp_tools(db: Session = Depends(get_db)) -> MCPToolsResponse:
    """Return the MCP tool allowlist and enabled state."""

    config = get_or_create_config(db)
    return MCPToolsResponse(mcp_enabled=config.mcp_enabled, tools=list_tools())


@router.post("/invoke")
def invoke_mcp_tool(
    payload: MCPInvokeRequest,
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    """Invoke an allowlisted, read-only MCP tool (audited)."""

    try:
        return invoke_tool(db, tool_name=payload.tool, arguments=payload.arguments, actor="api")
    except MCPDisabledError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except MCPToolError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))


@router.put("/config", response_model=Dict[str, Any])
def set_mcp_config(
    payload: MCPConfigUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> Dict[str, Any]:
    """Independently enable/disable MCP (admin-only, fail-closed)."""

    from app.api.ai import set_mcp_enabled

    response = set_mcp_enabled(payload, db=db, _=None)
    return _public_config_dict(get_or_create_config(db))