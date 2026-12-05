"""AI configuration and analysis API endpoints (Phase 8)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import List, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.ai_deps import require_ai_admin
from app.db.session import get_db
from app.models.ai import AIAnalysisJob, DataCategory
from app.models.finding import Finding
from app.models.report import AuditLog
from app.schemas.ai import (
    AIConfigResponse,
    AIJobCreate,
    AIJobResponse,
    AIJobResultResponse,
    AIModeUpdate,
    AuditEventResponse,
    CloudApprovalUpdate,
    CloudProviderUpdate,
    ConnectionTestResponse,
    DataPolicyUpdate,
    LimitsUpdate,
    LocalProviderUpdate,
    MCPConfigUpdate,
    ProvidersResponse,
    ProviderInfo,
)
from app.services.ai_classification import BlockedCategoryError, CloudNotApprovedError
from app.services.ai_crypto import encrypt_secret, last4
from app.services.ai_providers import get_adapter, list_providers
from app.services.ai_service import (
    AIModeDisabledError,
    AIQuotaError,
    _public_config_dict,
    build_snapshot_for_mode,
    create_analysis_job,
    get_or_create_config,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/ai", tags=["ai"])


def _config_response(db: Session) -> AIConfigResponse:
    config = get_or_create_config(db)
    return AIConfigResponse(**_public_config_dict(config))


# --- Configuration (read) ----------------------------------------------------


@router.get("/config", response_model=AIConfigResponse)
def get_ai_config(db: Session = Depends(get_db)) -> AIConfigResponse:
    """Return the current AI configuration (credentials never included)."""

    return _config_response(db)


@router.get("/providers", response_model=ProvidersResponse)
def list_ai_providers() -> ProvidersResponse:
    """List registered providers and capabilities (no credentials)."""

    return ProvidersResponse(
        providers=[ProviderInfo(**p) for p in list_providers()]
    )


# --- Configuration (mutations; admin-only, fail-closed) ----------------------


@router.put("/config/mode", response_model=AIConfigResponse)
def set_ai_mode(
    payload: AIModeUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Select the AI operating mode. Enabling cloud requires approval (separate)."""

    config = get_or_create_config(db)
    if payload.mode == "cloud":
        # Cloud mode additionally requires explicit enablement+approval.
        if not (config.cloud_enabled and config.cloud_approved):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    "Cloud mode requires explicit administrator enablement AND "
                    "data-processing approval before it can be activated."
                ),
            )
    config.mode = payload.mode
    _audit_config(db, "ai.mode.set", config.id, {"mode": payload.mode})
    db.commit()
    return _config_response(db)


@router.put("/config/local", response_model=AIConfigResponse)
def set_local_provider(
    payload: LocalProviderUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Configure the local/private inference provider."""

    config = get_or_create_config(db)
    config.local_provider = payload.provider
    config.local_base_url = payload.base_url
    config.local_model = payload.model
    config.local_inference_type = payload.inference_type
    config.local_verify_tls = payload.verify_tls
    if payload.allowed_hosts is not None:
        config.local_allowed_hosts = json.dumps(payload.allowed_hosts)
    if payload.api_key:
        config.local_api_key_cipher = encrypt_secret(payload.api_key)
        config.local_api_key_last4 = last4(payload.api_key)
    _audit_config(db, "ai.local_provider.set", config.id, {"provider": payload.provider})
    db.commit()
    return _config_response(db)


@router.put("/config/cloud", response_model=AIConfigResponse)
def set_cloud_provider(
    payload: CloudProviderUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Configure the cloud provider. Configuring a key does NOT approve usage."""

    config = get_or_create_config(db)
    config.cloud_provider = payload.provider
    config.cloud_base_url = payload.base_url
    config.cloud_model = payload.model
    config.cloud_verify_tls = payload.verify_tls
    if payload.api_key:
        config.cloud_api_key_cipher = encrypt_secret(payload.api_key)
        config.cloud_api_key_last4 = last4(payload.api_key)
    _audit_config(db, "ai.cloud_provider.set", config.id, {"provider": payload.provider})
    db.commit()
    return _config_response(db)


@router.put("/config/limits", response_model=AIConfigResponse)
def set_limits(
    payload: LimitsUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Set AI request/token/concurrency limits."""

    config = get_or_create_config(db)
    config.max_context_tokens = payload.max_context_tokens
    config.max_output_tokens = payload.max_output_tokens
    config.timeout_seconds = payload.timeout_seconds
    config.max_active_jobs = payload.max_active_jobs
    _audit_config(db, "ai.limits.set", config.id, payload.model_dump())
    db.commit()
    return _config_response(db)


@router.put("/config/cloud/approval", response_model=AIConfigResponse)
def set_cloud_approval(
    payload: CloudApprovalUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Explicitly enable AND approve cloud data processing.

    Requires the literal ``confirmation == "CONFIRM"``. Approving does not
    automatically allow restricted data categories; those are governed by the
    data-sharing policy endpoint and always-blocked categories are enforced.
    """

    if payload.confirmation != "CONFIRM":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail='Cloud approval requires confirmation == "CONFIRM"',
        )
    # Validate allowed categories against the permitted set (fail closed).
    for category in payload.allowed_categories:
        if category in DataCategory.ALWAYS_BLOCKED:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Category '{category}' is always blocked and cannot be approved",
            )
        if category not in DataCategory.POLICY_ALLOWED:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown data category: {category}",
            )

    config = get_or_create_config(db)
    config.cloud_enabled = payload.enabled
    config.cloud_approved = payload.approved
    config.cloud_approved_at = datetime.now(timezone.utc) if payload.approved else None
    config.cloud_approval_note = payload.note
    config.cloud_allowed_categories = json.dumps(payload.allowed_categories)
    _audit_config(
        db,
        "ai.cloud_approval.set",
        config.id,
        {"enabled": payload.enabled, "approved": payload.approved,
         "allowed_categories": payload.allowed_categories},
    )
    db.commit()
    return _config_response(db)


@router.put("/config/cloud/policy", response_model=AIConfigResponse)
def set_data_policy(
    payload: DataPolicyUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Change the cloud redaction policy and allowed restricted categories."""

    for category in payload.allowed_categories:
        if category in DataCategory.ALWAYS_BLOCKED:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Category '{category}' is always blocked",
            )
        if category not in DataCategory.POLICY_ALLOWED:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown data category: {category}",
            )
    config = get_or_create_config(db)
    config.redaction_policy = payload.redaction_policy
    config.cloud_allowed_categories = json.dumps(payload.allowed_categories)
    _audit_config(db, "ai.data_policy.set", config.id, payload.model_dump())
    db.commit()
    return _config_response(db)


@router.put("/config/mcp", response_model=AIConfigResponse)
def set_mcp_enabled(
    payload: MCPConfigUpdate,
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> AIConfigResponse:
    """Independently enable/disable MCP tool integration."""

    config = get_or_create_config(db)
    config.mcp_enabled = payload.mcp_enabled
    _audit_config(db, "ai.mcp.set", config.id, {"mcp_enabled": payload.mcp_enabled})
    db.commit()
    return _config_response(db)


# --- Connection testing ------------------------------------------------------


@router.post("/config/test", response_model=ConnectionTestResponse)
def test_connection(
    mode: str = Query(..., pattern="^(local|cloud)$"),
    db: Session = Depends(get_db),
    _: None = Depends(require_ai_admin),
) -> ConnectionTestResponse:
    """Test provider connectivity. Cloud test requires approval."""

    config = get_or_create_config(db)
    if mode == "cloud":
        if not (config.cloud_enabled and config.cloud_approved):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cloud connection test requires enablement and approval",
            )
    try:
        snapshot = build_snapshot_for_mode(config, mode)
    except AIModeDisabledError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    adapter = get_adapter(snapshot)
    result = adapter.test_connection()

    config.last_test_status = "ok" if result["ok"] else "failed"
    config.last_test_message = result["message"]
    config.last_test_at = datetime.now(timezone.utc)
    _audit_config(
        db, "ai.connection_test", config.id,
        {"mode": mode, "ok": result["ok"], "http_status": result.get("http_status")},
    )
    db.commit()
    return ConnectionTestResponse(
        ok=result["ok"],
        message=result["message"],
        http_status=result.get("http_status"),
        tested_at=config.last_test_at,
        provider=snapshot.provider,
        model=snapshot.model or None,
    )


# --- Analysis jobs -----------------------------------------------------------


@router.post("/analyze", response_model=AIJobResponse, status_code=status.HTTP_202_ACCEPTED)
def create_job(payload: AIJobCreate, db: Session = Depends(get_db)) -> AIJobResponse:
    """Create an AI analysis job. Returns 202; poll for the result."""

    if payload.finding_id is None and payload.campaign_id is None:
        raise HTTPException(status_code=400, detail="finding_id or campaign_id required")
    try:
        job = create_analysis_job(
            db,
            analysis_type=payload.analysis_type,
            finding_id=payload.finding_id,
            campaign_id=payload.campaign_id,
            requested_by="api",
        )
    except AIModeDisabledError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    except AIQuotaError as exc:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc))
    except CloudNotApprovedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    from app.workers.celery_app import app as celery_app

    celery_app.send_task(
        "app.workers.ai_tasks.run_ai_analysis_task",
        kwargs={"job_id": str(job.id)},
        queue="ai",
    )
    return AIJobResponse.model_validate(job, from_attributes=True)


@router.get("/jobs/{job_id}", response_model=AIJobResponse)
def get_job(job_id: UUID, db: Session = Depends(get_db)) -> AIJobResponse:
    job = db.get(AIAnalysisJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="AI job not found")
    return AIJobResponse.model_validate(job, from_attributes=True)


@router.get("/jobs/{job_id}/result", response_model=AIJobResultResponse)
def get_job_result(job_id: UUID, db: Session = Depends(get_db)) -> AIJobResultResponse:
    job = db.get(AIAnalysisJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="AI job not found")
    return AIJobResultResponse(
        job_id=job.id,
        analysis_type=job.analysis_type,
        status=job.status,
        result=json.loads(job.result_json) if job.result_json else None,
        provenance=json.loads(job.provenance_json) if job.provenance_json else None,
        data_categories=json.loads(job.data_categories_json) if job.data_categories_json else None,
        error_message=job.error_message,
    )


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: UUID, db: Session = Depends(get_db)) -> dict:
    job = db.get(AIAnalysisJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="AI job not found")
    if job.status in ("pending", "queued", "running"):
        job.cancel_requested = True
        db.commit()
    return {"job_id": str(job.id), "status": job.status, "cancel_requested": True}


# --- Audit history -----------------------------------------------------------


@router.get("/audit", response_model=List[AuditEventResponse])
def get_audit_history(
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> List[AuditEventResponse]:
    rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.action.like("ai.%"))
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
    ).all()
    return [AuditEventResponse.model_validate(r, from_attributes=True) for r in rows]


def _audit_config(db: Session, action: str, config_id: UUID, detail: dict) -> None:
    db.add(
        AuditLog(
            actor_id=None,
            action=action,
            resource_type="ai_provider_config",
            resource_id=str(config_id),
            detail=json.dumps(detail),
        )
    )