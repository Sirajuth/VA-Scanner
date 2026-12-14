"""Pydantic schemas for the reporting API (Phase 9)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field, field_validator

from app.models.report import ReportFormat, ReportStatus, ReportType


class ReportCreateRequest(BaseModel):
    """Request body to create a report generation job."""

    campaign_id: Optional[UUID] = None
    report_type: str = ReportType.CAMPAIGN_ASSESSMENT
    formats: List[str] = Field(default_factory=lambda: [ReportFormat.PDF])
    filters: Dict[str, Any] = Field(default_factory=dict)
    title: Optional[str] = Field(default=None, max_length=255)
    # Scope discriminator. ``campaign`` keeps the legacy behavior; selecting
    # ``individual_assessment`` requires ``assessment_target_id`` and makes the
    # snapshot contain only that target's findings, validated server-side.
    report_scope: Optional[str] = "campaign"
    assessment_target_id: Optional[UUID] = None

    @field_validator("report_scope")
    @classmethod
    def _valid_scope(cls, value: Optional[str]) -> Optional[str]:
        if value in (None, "campaign", "individual_assessment", "findings_export"):
            return value
        raise ValueError(
            "report_scope must be one of campaign, individual_assessment, findings_export"
        )

    @field_validator("report_type")
    @classmethod
    def _valid_type(cls, value: str) -> str:
        if value not in ReportType.ALL:
            raise ValueError(f"report_type must be one of {ReportType.ALL}")
        return value

    @field_validator("formats")
    @classmethod
    def _valid_formats(cls, value: List[str]) -> List[str]:
        if not value:
            raise ValueError("At least one output format is required")
        for fmt in value:
            if fmt not in ReportFormat.ALL:
                raise ValueError(f"Unsupported format: {fmt}")
        return value


class ReportArtifactResponse(BaseModel):
    """A generated output artifact (no internal filesystem paths)."""

    format: str
    file_name: str
    content_type: str
    size_bytes: Optional[int] = None
    checksum: Optional[str] = None


class ReportResponse(BaseModel):
    """Report metadata and status (snapshot/artifact paths excluded)."""

    id: UUID
    campaign_id: Optional[UUID] = None
    name: str
    report_type: str
    version: int
    format: str
    formats: List[str] = []
    status: str
    filters: Dict[str, Any] = {}
    snapshot_meta: Optional[Dict[str, Any]] = None
    summary: Optional[Dict[str, Any]] = None
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    cancel_requested: bool = False
    retry_count: int = 0
    expires_at: Optional[datetime] = None
    error_message: Optional[str] = None
    artifacts: List[ReportArtifactResponse] = []
    created_at: Optional[datetime] = None


class ReportListMeta(BaseModel):
    total: int
    page: int
    per_page: int
    pages: int


class ReportListResponse(BaseModel):
    items: List[ReportResponse]
    meta: ReportListMeta


class ReportDashboardResponse(BaseModel):
    total: int
    queued: int
    processing: int
    completed: int
    failed: int
    cancelled: int


class FormatInfo(BaseModel):
    format: str
    content_type: str
    description: str


class FormatsResponse(BaseModel):
    formats: List[FormatInfo]


class TemplateInfo(BaseModel):
    type: str
    label: str
    description: str


class TemplatesResponse(BaseModel):
    templates: List[TemplateInfo]


class PreviewFinding(BaseModel):
    id: UUID
    title: str
    severity: str
    detection_source: str
    verification_status: str
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    affected_asset: Optional[str] = None
    port: Optional[int] = None


class ReportPreviewResponse(BaseModel):
    report_id: UUID
    generated_at: Optional[str] = None
    report_type: str
    campaign: Optional[Dict[str, Any]] = None
    statistics: Dict[str, Any] = {}
    severity_counts: Dict[str, int] = {}
    targets: List[Dict[str, Any]] = []
    findings: List[PreviewFinding] = []
    findings_total: int = 0
    truncated: bool = False


class SnapshotMetaResponse(BaseModel):
    report_id: UUID
    generated_at: Optional[str] = None
    checksum: Optional[str] = None
    size_bytes: Optional[int] = None
    finding_count: Optional[int] = None
    target_count: Optional[int] = None
    truncated: Optional[bool] = None
    filters: Dict[str, Any] = {}