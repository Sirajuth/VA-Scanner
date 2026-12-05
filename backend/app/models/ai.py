"""Optional AI integration models (Phase 8).

These tables store administrator AI configuration, per-job immutable
configuration snapshots, and analysis results. Provider credentials are stored
encrypted (Fernet) -- never in plaintext. The existing ``ai_analysis_cache`` and
``audit_logs`` tables are reused for caching and auditing.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDMixin


class AIMode:
    """AI operating modes."""

    DISABLED = "disabled"
    LOCAL = "local"
    CLOUD = "cloud"

    ALL = (DISABLED, LOCAL, CLOUD)


class DataCategory:
    """Data categories used for classification and cloud egress policy."""

    # Potentially allowed after policy evaluation (public intelligence).
    PUBLIC_CVE = "public_cve"
    PUBLIC_CWE = "public_cwe"
    PUBLIC_CVSS = "public_cvss"
    PUBLIC_EPSS = "public_epss"
    PUBLIC_KEV = "public_kev"
    PUBLIC_VENDOR_ADVISORY = "public_vendor_advisory"
    PUBLIC_REFERENCES = "public_references"
    PUBLIC_PRODUCT_VERSION = "public_product_version"

    # Restricted by default (redact or block unless explicitly allowed).
    INTERNAL_IP = "internal_ip"
    INTERNAL_HOSTNAME = "internal_hostname"
    INTERNAL_DOMAIN_URL = "internal_domain_url"
    ASSET_IDENTIFIER = "asset_identifier"
    ORG_IDENTIFIER = "org_identifier"
    NETWORK_TOPOLOGY = "network_topology"
    SCAN_METADATA = "scan_metadata"

    # Blocked by default -- never transmitted, regardless of policy.
    RAW_SCANNER_ARTIFACT = "raw_scanner_artifact"
    CREDENTIAL = "credential"
    SECRET = "secret"
    TOKEN = "token"
    SESSION_MATERIAL = "session_material"
    PERSONAL_DATA = "personal_data"

    # Categories that may be permitted (subject to admin policy).
    POLICY_ALLOWED = frozenset({
        PUBLIC_CVE,
        PUBLIC_CWE,
        PUBLIC_CVSS,
        PUBLIC_EPSS,
        PUBLIC_KEV,
        PUBLIC_VENDOR_ADVISORY,
        PUBLIC_REFERENCES,
        PUBLIC_PRODUCT_VERSION,
        INTERNAL_IP,
        INTERNAL_HOSTNAME,
        INTERNAL_DOMAIN_URL,
        ASSET_IDENTIFIER,
        ORG_IDENTIFIER,
        NETWORK_TOPOLOGY,
        SCAN_METADATA,
    })

    # Categories that are ALWAYS blocked even if a cloud policy tried to allow them.
    ALWAYS_BLOCKED = frozenset({
        RAW_SCANNER_ARTIFACT,
        CREDENTIAL,
        SECRET,
        TOKEN,
        SESSION_MATERIAL,
        PERSONAL_DATA,
    })


class AIProviderConfig(UUIDMixin, TimestampMixin, Base):
    """Administrator-managed AI configuration (single active row).

    Holds the active mode, provider/model selection, encrypted credential
    reference, cloud enablement/approval and the data-egress policy. Runtime
    authorization is enforced server-side; environment variables only provide
    bootstrap defaults.
    """

    __tablename__ = "ai_provider_config"

    mode: Mapped[str] = mapped_column(String(32), nullable=False, default=AIMode.DISABLED)

    # --- Local / private inference ---
    local_provider: Mapped[str] = mapped_column(String(64), nullable=False, default="ollama")
    local_base_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    local_model: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    local_inference_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="same_machine"
    )  # same_machine | remote_private
    local_verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    local_api_key_cipher: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    local_api_key_last4: Mapped[Optional[str]] = mapped_column(String(8), nullable=True)
    # Optional allowlist of hosts the local provider may contact (SSRF control).
    local_allowed_hosts: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON array

    # --- Cloud inference ---
    cloud_provider: Mapped[str] = mapped_column(String(64), nullable=False, default="openrouter")
    cloud_base_url: Mapped[Optional[str]] = mapped_column(String(1024), nullable=True)
    cloud_model: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cloud_verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    cloud_api_key_cipher: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    cloud_api_key_last4: Mapped[Optional[str]] = mapped_column(String(8), nullable=True)
    # Explicit administrator enablement and approval for cloud processing.
    cloud_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cloud_approved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    cloud_approved_by: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    cloud_approved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cloud_approval_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    # --- Data egress policy (cloud) ---
    # JSON array of allowed restricted data categories for cloud transmission.
    cloud_allowed_categories: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Redaction policy: "redact" replaces restricted values; "block" aborts.
    redaction_policy: Mapped[str] = mapped_column(String(32), nullable=False, default="redact")

    # --- Shared bounds ---
    max_context_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=8000)
    max_output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=1200)
    timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    max_active_jobs: Mapped[int] = mapped_column(Integer, nullable=False, default=2)
    mcp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # Metadata about the last connection test.
    last_test_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    last_test_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_test_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class AIAnalysisJob(UUIDMixin, TimestampMixin, Base):
    """An asynchronous AI analysis job with an immutable configuration snapshot.

    The snapshot (mode, provider, model, policy version) is captured when the
    job is created so that changing the active provider/mode affects only new
    jobs. AI never mutates authoritative finding fields -- results are stored
    here and clearly labelled advisory.
    """

    __tablename__ = "ai_analysis_jobs"

    __table_args__ = (
        Index("ix_ai_analysis_jobs_status", "status"),
        Index("ix_ai_analysis_jobs_created_at", "created_at"),
    )

    analysis_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")

    # References (nullable, depending on the use case).
    finding_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True, index=True
    )
    campaign_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assessment_campaigns.id", ondelete="SET NULL"),
        nullable=True, index=True,
    )

    # Immutable configuration snapshot (JSON).
    config_snapshot: Mapped[str] = mapped_column(Text, nullable=False)
    policy_snapshot: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON

    # Requesting identity (best-effort; no runtime auth in this deployment).
    requested_by: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)

    # Lifecycle timestamps.
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Result payload (structured JSON, advisory only).
    result_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Provenance metadata: provider, model, generation time, references.
    provenance_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Data categories that were included / redacted / blocked (JSON, for audit).
    data_categories_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Usage/token metadata where available (JSON).
    usage_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    celery_task_id: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class AIMCPCallLog(UUIDMixin, TimestampMixin, Base):
    """Audit record for an MCP tool invocation.

    Records tool name, arguments (redacted), authorization outcome and result
    size. Never stores raw protected payloads.
    """

    __tablename__ = "ai_mcp_call_logs"

    __table_args__ = (
        Index("ix_ai_mcp_call_logs_tool", "tool_name"),
        Index("ix_ai_mcp_call_logs_created_at", "created_at"),
    )

    tool_name: Mapped[str] = mapped_column(String(128), nullable=False)
    actor: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    arguments_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # redacted
    authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    allowed_tools: Mapped[Optional[str]] = mapped_column(Text, nullable=True)  # JSON array
    result_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="ok")
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    # Whether the returned data required redaction / which categories applied.
    data_categories_json: Mapped[Optional[str]] = mapped_column(Text, nullable=True)