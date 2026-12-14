"""Scanner applicability and unified scan orchestration (Batch 1).

This module is the single place that decides *which* scanners apply to a target
and turns that decision into persistent scan jobs. It deliberately reuses the
existing Phase 3-6 building blocks:

* :func:`app.services.queue_service.create_job` for persistent job rows,
* :func:`app.services.dispatch_service.dispatch_job` / the transactional outbox
  (``dispatch_state="pending_dispatch"``) for Celery submission,
* :func:`app.services.nmap_service.create_nmap_job`,
  :func:`app.services.nuclei_service.create_nuclei_job` and
  :func:`app.services.zap_service.create_zap_job` for scanner-specific
  authorization/audit job creation.

Jobs are either queued in the transactional outbox (``dispatch=False``) and
drained by the periodic dispatcher -- which is what enforces the global and
per-scanner concurrency limits -- or handed to :func:`dispatch_job` for
immediate execution when the caller explicitly asks for it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.campaign import AssessmentCampaign, CampaignTarget
from app.models.scan import ScanJob
from app.services import zap_url_scope
from app.services.dispatch_service import dispatch_job
from app.services.nmap_service import resolve_campaign_target
from app.services.target_scope import validate_nmap_target
from app.services.validators import classify_target, require_scan_authorization


NMAP = "nmap"
NUCLEI = "nuclei"
ZAP = "zap"

# Human-facing scanner labels (never the internal scanner_type in the UI label).
SCANNER_LABELS = {
    NMAP: "Nmap",
    NUCLEI: "Nuclei",
    ZAP: "ZAP",
}

# Ad-hoc campaigns are created by ``resolve_campaign_target`` to give a single
# asset/individual scan an explicit scope container. They are containers, not
# real assessments, so they must not be treated as a user-facing campaign name.
ADHOC_CAMPAIGN_NAMES = {
    "Ad-hoc Nmap Scans",
    "Ad-hoc Nuclei Scans",
    # Legacy ZAP-only container (created by an older ZAP flow).
    "Ad-hoc ZAP Scans",
    "Individual Assessments",
}

# Ad-hoc campaign that holds manual individual-assessment targets.
INDIVIDUAL_CAMPAIGN_NAME = "Individual Assessments"

logger = logging.getLogger(__name__)


@dataclass
class ScannerApplicability:
    """Whether a scanner applies to a target, and why / why not."""

    scanner_type: str
    applicable: bool
    reason: str = ""


@dataclass
class TargetPlan:
    """The set of scanners that will run for a single target."""

    campaign_target_id: str
    target: str
    title: str
    target_type: str = "unknown"
    scanners: List[str] = field(default_factory=list)
    skipped: List[ScannerApplicability] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


def classify_assessment_target(target: str) -> Tuple[str, str, bool, str]:
    """Classify a target for scanner selection (central, DNS-independent).

    Returns ``(target_type, normalized_target, ok, error)`` where ``target_type``
    is ``"host_network"``, ``"web_application"`` or ``"invalid"``.

    Classification is based on the ORIGINAL target semantics and is never
    affected by DNS resolution:

    * IP address / CIDR            -> ``host_network``
    * domain name / http(s) URL    -> ``web_application`` (bare domains are
      normalised to ``https://`` so the DAST engine receives a proper URL)
    """

    kind, ok, message = classify_target(target)
    if not ok:
        return "invalid", (target or "").strip(), False, message or "Invalid target"

    if kind in ("ip", "cidr"):
        scope = validate_nmap_target(target)
        if not scope.ok:
            return "host_network", target.strip(), False, scope.error or "Target out of scope"
        return "host_network", target.strip(), True, ""

    if kind in ("url", "hostname"):
        normalized = target.strip()
        if "://" not in normalized:
            normalized = "https://" + normalized
        scope = zap_url_scope.validate_web_target(normalized)
        if not scope.ok:
            return "web_application", normalized, False, scope.error or "Web target out of scope"
        return "web_application", normalized, True, ""

    return "invalid", target.strip(), False, "Unrecognised target type"


def determine_applicable_scanners(target: str) -> List[ScannerApplicability]:
    """Determine which scanners apply to ``target`` by its classified type.

    Fixed scanner matrix (never force a scanner onto the wrong target type):

    * Host / Network (IP address, CIDR) -> Nmap + Nuclei  (no ZAP)
    * Web Application (domain, URL)     -> Nuclei + ZAP    (no Nmap)
    """

    ttype, _normalized, ok, error = classify_assessment_target(target)
    if not ok:
        return [
            ScannerApplicability(NMAP, False, error),
            ScannerApplicability(NUCLEI, False, error),
            ScannerApplicability(ZAP, False, error),
        ]

    if ttype == "host_network":
        return [
            ScannerApplicability(NMAP, True),
            ScannerApplicability(NUCLEI, True),
            ScannerApplicability(ZAP, False, "ZAP requires a web application URL"),
        ]

    # web_application
    return [
        ScannerApplicability(NUCLEI, True),
        ScannerApplicability(ZAP, True),
        ScannerApplicability(
            NMAP, False, "Nmap applies to host/network targets, not web applications"
        ),
    ]


def build_target_plan(campaign_target) -> TargetPlan:
    """Build the scanner plan for one campaign target."""

    ttype, _normalized, _ok, _err = classify_assessment_target(campaign_target.target)
    plan = TargetPlan(
        campaign_target_id=str(campaign_target.id),
        target=campaign_target.target,
        title=campaign_target.title,
        target_type=ttype,
    )
    for applicability in determine_applicable_scanners(campaign_target.target):
        if applicability.applicable:
            plan.scanners.append(applicability.scanner_type)
        else:
            plan.skipped.append(applicability)
        # Only record a warning for a scanner that was intentionally skipped.
        if not applicability.applicable and applicability.reason:
            plan.warnings.append(
                f"{applicability.scanner_type}: {applicability.reason}"
            )
    return plan


def create_jobs_for_plan(
    db: Session,
    *,
    campaign_target_id: str,
    scanners: List[str],
    profile: str = "quick",
    config: Optional[Dict[str, Any]] = None,
    authorization_acknowledged: bool = False,
    active_scan_confirmed: bool = False,
    actor: str = "api",
    dispatch: bool = False,
) -> Tuple[List[ScanJob], List[str]]:
    """Create one persistent job per applicable scanner for a target.

    Returns ``(jobs, errors)``. When ``dispatch`` is True each created job is
    handed to Celery immediately through :func:`dispatch_job` (which leaves it in
    a recoverable outbox state if the broker is unavailable). When ``dispatch``
    is False the jobs stay ``pending_dispatch`` and are drained by the periodic
    dispatcher, preserving the configured concurrency limits.
    """

    from app.services.nmap_service import create_nmap_job, validate_scan_request
    from app.services.nuclei_service import create_nuclei_job, validate_nuclei_scan_request
    from app.services.queue_service import create_job
    from app.services.zap_profiles import normalize_zap_config
    from app.services.zap_service import create_zap_job

    # Explicit authorization is required before ANY job is created or
    # dispatched, for every scanner (never only the Nmap branch).
    require_scan_authorization(authorization_acknowledged)

    campaign_target = db.get(CampaignTarget, campaign_target_id)
    if campaign_target is None:
        return [], [f"Campaign target {campaign_target_id} not found"]

    jobs: List[ScanJob] = []
    errors: List[str] = []
    cfg: Dict[str, Any] = dict(config or {})

    for scanner_type in scanners:
        # Independent configuration copy per scanner. ``cfg`` is shared input and
        # is only ever read: a scanner-specific adjustment (e.g. the ZAP
        # passive-only fallback) must never leak into the next scanner in the
        # loop, otherwise the result depends on scanner ordering.
        scanner_cfg: Dict[str, Any] = dict(cfg)
        try:
            if scanner_type == NMAP:
                prepared, prep_errors = validate_scan_request(
                    campaign_target, profile, scanner_cfg, authorization_acknowledged
                )
                if prepared is None:
                    errors.append(f"nmap: {'; '.join(prep_errors)}")
                    continue
                job = create_nmap_job(db, prepared, actor=actor)
            elif scanner_type == NUCLEI:
                prepared, prep_errors = validate_nuclei_scan_request(
                    campaign_target, profile, scanner_cfg, authorization_acknowledged
                )
                if prepared is None:
                    errors.append(f"nuclei: {'; '.join(prep_errors)}")
                    continue
                job = create_nuclei_job(db, prepared, actor=actor)
            elif scanner_type == ZAP:
                normalized, norm_errors, _warnings = normalize_zap_config(
                    profile, scanner_cfg
                )
                if norm_errors:
                    # An invalid ZAP configuration must never create a ZAP job,
                    # and its reasons must reach the caller instead of being
                    # silently discarded. The other scanners still run.
                    errors.append(f"zap: {'; '.join(norm_errors)}")
                    continue
                if normalized.get("enable_active_scan") and not active_scan_confirmed:
                    # Fall back to passive-only rather than refusing the whole
                    # assessment: active scanning stays strictly opt-in. Applied
                    # to this scanner's copy only.
                    scanner_cfg = {
                        **scanner_cfg,
                        "enable_active_scan": False,
                        "scan_mode": "passive",
                    }
                prepared, prep_errors = validate_zap_request(
                    campaign_target, profile, scanner_cfg, authorization_acknowledged
                )
                if prepared is None:
                    errors.append(f"zap: {'; '.join(prep_errors)}")
                    continue
                job = create_zap_job(db, prepared, actor=actor)
            else:
                job = create_job(
                    db,
                    campaign_target_id=campaign_target.id,
                    scanner_type=scanner_type,
                    profile=profile,
                    config=scanner_cfg,
                )
        except Exception:  # pragma: no cover - defensive per-scanner guard
            # Detailed diagnostics stay in the server log. The API caller gets a
            # stable, actionable message rather than exception text, SQL, paths,
            # or broker details.
            logger.exception("Could not create %s job for target %s", scanner_type, campaign_target_id)
            errors.append(f"{scanner_type}: the scan job could not be created")
            continue

        jobs.append(job)
        if dispatch:
            from app.workers.celery_app import app as celery_app

            dispatch_job(db, job, celery_app=celery_app)

    if jobs:
        db.commit()
    return jobs, errors


def validate_zap_request(campaign_target, profile, config, authorization_acknowledged):
    """Thin wrapper so the ZAP validator import stays local to this module."""

    from app.services.zap_service import validate_zap_scan_request

    return validate_zap_scan_request(
        campaign_target, profile, config, authorization_acknowledged
    )


def campaign_display_name(campaign: Optional[AssessmentCampaign]) -> Optional[str]:
    """Return the campaign name to use as a job's primary display label.

    Ad-hoc container campaigns are internal implementation detail and are never
    shown to the user as a job name.
    """

    if campaign is None:
        return None
    if campaign.name in ADHOC_CAMPAIGN_NAMES:
        return None
    return campaign.name


def scanner_label(scanner_type: str) -> str:
    """Return the human-facing scanner name for a job."""

    return SCANNER_LABELS.get((scanner_type or "").lower(), scanner_type or "")


def describe_scan_job(db: Session, job: ScanJob) -> Dict[str, Any]:
    """Return user-facing display metadata for a scan job.

    The primary ``display_name`` is built from the owning campaign (when the job
    belongs to a real, user-created campaign) or a meaningful assessment name for
    individual/ad-hoc scans, with the scanner and target as secondary context.
    Internal UUIDs are never used as the primary label.
    """

    campaign_target = job.campaign_target
    target_value = campaign_target.target if campaign_target else ""
    target_title = campaign_target.title if campaign_target else target_value

    campaign: Optional[AssessmentCampaign] = None
    if campaign_target is not None:
        campaign = db.get(AssessmentCampaign, campaign_target.campaign_id)

    real_campaign_name = campaign_display_name(campaign)
    label_target = target_title or target_value

    if real_campaign_name:
        assessment_name = real_campaign_name
        display_name = f"{real_campaign_name} — {scanner_label(job.scanner_type)} — {target_value}"
    else:
        # Individual / ad-hoc assessment: a meaningful, target-derived name.
        assessment_name = f"Individual assessment — {label_target}"
        display_name = f"{assessment_name} — {scanner_label(job.scanner_type)}"

    return {
        "display_name": display_name,
        "assessment_name": assessment_name,
        "campaign_id": (str(campaign.id) if campaign is not None else None),
        "campaign_name": real_campaign_name,
        "target": target_value,
        "scanner_label": scanner_label(job.scanner_type),
    }


def load_campaign_with_targets(db: Session, campaign_id) -> Optional[AssessmentCampaign]:
    """Return a campaign with its targets loaded, or None."""

    campaign = db.get(AssessmentCampaign, campaign_id)
    if campaign is None:
        return None
    # Force-load the relationship for the caller.
    list(campaign.targets)
    return campaign


def resolve_target_for_assessment(
    db: Session,
    *,
    campaign_target_id=None,
    asset_id=None,
):
    """Resolve a single campaign target for an individual assessment.

    Reuses :func:`app.services.nmap_service.resolve_campaign_target` so an asset
    that is not yet attached to any campaign gets an ad-hoc container, keeping
    scope relationships explicit and auditable.
    """

    return resolve_campaign_target(
        db, campaign_target_id=campaign_target_id, asset_id=asset_id
    )


def resolve_manual_target(
    db: Session,
    *,
    target: str,
    name: Optional[str] = None,
) -> Tuple[Optional[CampaignTarget], Optional[str]]:
    """Resolve (find-or-create) an individual-assessment target for a raw value.

    Allows scanning a target that has NOT been registered as an asset. The target
    is validated against the existing target/scope rules first. A matching
    individual-assessment target already in the ad-hoc ``Individual Assessments``
    campaign is reused so repeated scans of the same value do not create duplicate
    rows. No Asset is created, so the Assets list is not polluted.
    """

    from app.models.asset import AssetType  # noqa: F401 - keep model imports warm

    ttype, normalized, ok, error = classify_assessment_target(target)
    if not ok:
        return None, error or "Invalid target"
    # Individual assessment accepts host/network and web application targets.
    value = normalized.strip()

    existing = db.scalar(
        select(CampaignTarget)
        .join(AssessmentCampaign, AssessmentCampaign.id == CampaignTarget.campaign_id)
        .where(
            AssessmentCampaign.name == INDIVIDUAL_CAMPAIGN_NAME,
            func.lower(CampaignTarget.target) == value.lower(),
            # An archived assessment is not reused: a new run of the same value
            # creates a fresh assessment instead of silently reviving it.
            CampaignTarget.archived_at.is_(None),
        )
    )
    if existing is not None:
        return existing, None

    campaign = db.scalar(
        select(AssessmentCampaign).where(
            AssessmentCampaign.name == INDIVIDUAL_CAMPAIGN_NAME
        )
    )
    if campaign is None:
        campaign = AssessmentCampaign(
            name=INDIVIDUAL_CAMPAIGN_NAME,
            description=(
                "Automatically created container for manual individual assessments "
                "started from the New Assessment form."
            ),
            assessment_type="combined",
        )
        db.add(campaign)
        db.flush()

    new_target = CampaignTarget(
        campaign_id=campaign.id,
        title=(name or "").strip() or _derive_individual_name(value),
        target=value,
        position=0,
    )
    db.add(new_target)
    db.commit()
    db.refresh(new_target)
    return new_target, None


def _derive_individual_name(value: str) -> str:
    """Derive a readable name for a manual individual-assessment target."""

    if "://" in value:
        try:
            from urllib.parse import urlsplit

            return urlsplit(value).hostname or value
        except (ValueError, UnicodeDecodeError):
            return value
    return value


def existing_targets_for_asset(db: Session, asset_id) -> List[Any]:
    from app.models.campaign import CampaignTarget

    return list(
        db.scalars(
            select(CampaignTarget).where(CampaignTarget.asset_id == asset_id)
        )
    )
