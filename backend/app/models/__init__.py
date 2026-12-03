"""SQLAlchemy ORM models for Phase 1-7 foundation."""

from app.models.base import Base, TimestampMixin, UUIDMixin
from app.models.user import User
from app.models.asset import Asset
from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob, ScanEvent
from app.models.nmap import ScanHost, ScanPort, ScanScriptResult, ScanArtifact
from app.models.finding import Finding, FindingEvidence, VulnerabilityReference
from app.models.scanner import ScannerIntegration, ScannerProfile
from app.models.report import Report, AuditLog
from app.models.intelligence import (
    KnowledgeBase,
    AIAnalysisCache,
    CveIntelligence,
    CweCatalog,
    AffectedProduct,
    EpssHistory,
    KevIntelligence,
    IntelligenceSyncHistory,
    FindingEnrichment,
    FindingEnrichmentJob,
)

__all__ = [
    "Base",
    "TimestampMixin",
    "UUIDMixin",
    "User",
    "Asset",
    "AssessmentCampaign",
    "CampaignTarget",
    "ScanJob",
    "ScanEvent",
    "ScanHost",
    "ScanPort",
    "ScanScriptResult",
    "ScanArtifact",
    "Finding",
    "FindingEvidence",
    "VulnerabilityReference",
    "ScannerIntegration",
    "ScannerProfile",
    "Report",
    "AuditLog",
    "KnowledgeBase",
    "AIAnalysisCache",
    "CveIntelligence",
    "CweCatalog",
    "AffectedProduct",
    "EpssHistory",
    "KevIntelligence",
    "IntelligenceSyncHistory",
    "FindingEnrichment",
    "FindingEnrichmentJob",
]
