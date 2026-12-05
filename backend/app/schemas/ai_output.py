"""Structured Pydantic output schemas for AI analysis (Phase 8).

Every AI result is validated against one of these schemas before persistence
or display. Each result carries provenance and is clearly labelled advisory.
AI must never overwrite authoritative finding fields; these schemas have no
fields for CVE/CVSS/EPSS/KEV/verification state.
"""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator


class AIProvenance(BaseModel):
    """Provenance metadata attached to every AI result."""

    provider: str
    model: str
    generated_at: datetime
    analysis_type: str
    finding_id: Optional[str] = None
    campaign_id: Optional[str] = None
    config_snapshot_id: Optional[str] = None
    policy_version: str = "v1"
    source_references: List[str] = Field(default_factory=list)
    advisory_notice: str = (
        "AI-generated content is advisory only and must not be treated as "
        "authoritative scanner evidence."
    )


class FindingExplanationOutput(BaseModel):
    """Explanation of a finding in understandable technical language."""

    summary: str = Field(..., min_length=10, max_length=2000)
    technical_detail: str = Field(..., max_length=4000)
    potential_impact: str = Field(..., max_length=3000)
    # Advisory remediation grounded in existing intelligence.
    remediation_suggestions: List[str] = Field(default_factory=list, max_length=8)
    # Explicit statement that reproduction was NOT executed.
    reproduction_note: str = Field(
        default=(
            "No reproduction or active testing was performed. Any suggested "
            "verification steps require explicit human authorization."
        )
    )
    confidence: str = Field(default="medium", pattern="^(low|medium|high)$")

    @field_validator("remediation_suggestions")
    @classmethod
    def _bound_suggestions(cls, value: List[str]) -> List[str]:
        return [s[:500] for s in value if s.strip()]


class FindingImpactOutput(BaseModel):
    """Potential impact explanation using known asset/intelligence context."""

    business_impact: str = Field(..., max_length=3000)
    technical_impact: str = Field(..., max_length=3000)
    affected_scope_note: str = Field(..., max_length=1500)
    exploitability_note: str = Field(..., max_length=1500)
    confidence: str = Field(default="low", pattern="^(low|medium|high)$")


class RemediationAssistanceOutput(BaseModel):
    """Remediation guidance grounded in existing vendor/intelligence references."""

    priority_rationale: str = Field(..., max_length=2000)
    immediate_actions: List[str] = Field(default_factory=list, max_length=8)
    short_term_actions: List[str] = Field(default_factory=list, max_length=8)
    verification_steps: List[str] = Field(default_factory=list, max_length=8)
    # References actually used (must come from existing intelligence).
    grounded_references: List[str] = Field(default_factory=list, max_length=10)
    # Advisory priority; never overwrites deterministic severity.
    advisory_priority: str = Field(
        default="unknown", pattern="^(critical|high|medium|low|unknown)$"
    )
    disclaimer: str = Field(
        default="Advisory prioritization only; does not modify deterministic severity."
    )


class CampaignSummaryOutput(BaseModel):
    """Campaign-level summary."""

    executive_summary: str = Field(..., min_length=20, max_length=5000)
    key_risk_themes: List[str] = Field(default_factory=list, max_length=10)
    recommended_focus_areas: List[str] = Field(default_factory=list, max_length=8)
    data_limitations: str = Field(
        default="Summary reflects only the findings included in the analysis context."
    )


class ExecutiveSummaryOutput(BaseModel):
    """Executive (non-technical) summary."""

    headline: str = Field(..., max_length=300)
    overall_posture: str = Field(..., max_length=2000)
    top_risks: List[str] = Field(default_factory=list, max_length=6)
    recommended_next_steps: List[str] = Field(default_factory=list, max_length=6)
    advisory_notice: str = Field(
        default="AI-generated executive summary; advisory only."
    )


class PrioritizationOutput(BaseModel):
    """Advisory remediation prioritization across findings."""

    prioritized_findings: List["PrioritizedFinding"] = Field(default_factory=list, max_length=50)
    rationale: str = Field(..., max_length=3000)
    advisory_notice: str = Field(
        default=(
            "Advisory prioritization only. Deterministic severity, CVSS, EPSS, "
            "KEV and risk scores remain authoritative."
        )
    )


class PrioritizedFinding(BaseModel):
    finding_id: str
    advisory_rank: int = Field(..., ge=1, le=1000)
    rationale: str = Field(..., max_length=1500)


PrioritizationOutput.model_rebuild()


class NaturalLanguageQueryOutput(BaseModel):
    """Read-only natural-language query result (bounded, authorized data only)."""

    answer: str = Field(..., max_length=4000)
    supporting_finding_ids: List[str] = Field(default_factory=list, max_length=50)
    data_scope_note: str = Field(
        default="Answer derived only from authorized VAP data within scope."
    )
    confidence: str = Field(default="low", pattern="^(low|medium|high)$")


# Mapping from analysis type -> expected output schema.
ANALYSIS_OUTPUT_SCHEMAS = {
    "finding_explanation": FindingExplanationOutput,
    "finding_impact": FindingImpactOutput,
    "remediation_assistance": RemediationAssistanceOutput,
    "campaign_summary": CampaignSummaryOutput,
    "executive_summary": ExecutiveSummaryOutput,
    "prioritization": PrioritizationOutput,
    "natural_language_query": NaturalLanguageQueryOutput,
}