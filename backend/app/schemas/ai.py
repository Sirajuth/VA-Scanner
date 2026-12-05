"""API schemas for AI configuration and analysis endpoints (Phase 8)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AIConfigResponse(BaseModel):
    """Current AI configuration (never includes credential values)."""

    model_config = ConfigDict(from_attributes=True)

    mode: str
    disabled: bool
    local: Dict[str, Any]
    cloud: Dict[str, Any]
    policy: Dict[str, Any]
    limits: Dict[str, Any]
    mcp_enabled: bool
    capabilities: Optional[Dict[str, Any]] = None
    last_test: Dict[str, Any]


class ProviderInfo(BaseModel):
    provider: str
    is_cloud: bool
    capabilities: Dict[str, Any]


class ProvidersResponse(BaseModel):
    providers: List[ProviderInfo]


class LocalProviderUpdate(BaseModel):
    provider: str = Field(pattern="^(ollama|vllm|openai_compatible)$")
    base_url: str = Field(min_length=1, max_length=1024)
    model: str = Field(min_length=1, max_length=255)
    inference_type: str = Field(pattern="^(same_machine|remote_private)$")
    verify_tls: bool = True
    # Presenting an API key updates the stored credential; empty/omitted keeps it.
    api_key: Optional[str] = Field(default=None, max_length=512)
    allowed_hosts: Optional[List[str]] = None


class CloudProviderUpdate(BaseModel):
    provider: str = Field(pattern="^(openrouter|groq|cloudflare|openai_compatible)$")
    base_url: str = Field(min_length=1, max_length=1024)
    model: str = Field(min_length=1, max_length=255)
    verify_tls: bool = True
    api_key: Optional[str] = Field(default=None, max_length=512)


class AIModeUpdate(BaseModel):
    mode: str = Field(pattern="^(disabled|local|cloud)$")


class LimitsUpdate(BaseModel):
    max_context_tokens: int = Field(default=8000, ge=256, le=200000)
    max_output_tokens: int = Field(default=1200, ge=64, le=8000)
    timeout_seconds: int = Field(default=60, ge=5, le=600)
    max_active_jobs: int = Field(default=2, ge=1, le=10)


class CloudApprovalUpdate(BaseModel):
    """Explicit administrator enablement + approval for cloud processing.

    Both ``enabled`` and ``approved`` must be True to permit cloud data
    processing. The ``confirmation`` string must be the literal ``CONFIRM`` to
    force an explicit, deliberate action (defense against accidental toggles).
    """

    enabled: bool
    approved: bool
    confirmation: str = Field(default="", max_length=32)
    note: Optional[str] = Field(default=None, max_length=1000)
    allowed_categories: List[str] = Field(default_factory=list, max_length=32)


class DataPolicyUpdate(BaseModel):
    redaction_policy: str = Field(pattern="^(redact|block)$")
    allowed_categories: List[str] = Field(default_factory=list, max_length=32)


class MCPConfigUpdate(BaseModel):
    mcp_enabled: bool


class ConnectionTestResponse(BaseModel):
    ok: bool
    message: str
    http_status: Optional[int] = None
    tested_at: datetime
    provider: str
    model: Optional[str] = None


class AIJobCreate(BaseModel):
    analysis_type: str = Field(
        pattern="^(finding_explanation|finding_impact|remediation_assistance|"
        "campaign_summary|executive_summary|prioritization|natural_language_query)$"
    )
    finding_id: Optional[UUID] = None
    campaign_id: Optional[UUID] = None


class AIJobResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    analysis_type: str
    status: str
    finding_id: Optional[UUID] = None
    campaign_id: Optional[UUID] = None
    requested_by: Optional[str] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    result_json: Optional[str] = None
    provenance_json: Optional[str] = None
    data_categories_json: Optional[str] = None
    usage_json: Optional[str] = None
    error_message: Optional[str] = None


class AIJobResultResponse(BaseModel):
    """Structured AI result with mandatory advisory labelling."""

    job_id: UUID
    analysis_type: str
    status: str
    is_ai_generated: bool = True
    advisory_notice: str = (
        "This content is AI-generated and advisory only. It does not modify "
        "authoritative scanner evidence, CVE/CVSS/EPSS/KEV values, or "
        "deterministic severity/risk scores."
    )
    result: Optional[Dict[str, Any]] = None
    provenance: Optional[Dict[str, Any]] = None
    data_categories: Optional[Dict[str, Any]] = None
    error_message: Optional[str] = None


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    detail: Optional[str] = None
    created_at: datetime