"""Conservative cross-scanner finding correlation.

Findings are grouped into correlation clusters ONLY on strong identity evidence:
the same CVE identifier AND the same affected asset identity. This deliberately
avoids false merges driven by similar descriptions, shared CWE, matching
severity, hostname alone, or generic technology names.

The original scanner observations are never mutated; each cluster preserves the
distinct member findings so users can inspect every contributing observation.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.services.intelligence_providers import normalize_cve_id

logger = logging.getLogger(__name__)


@dataclass
class CorrelationCluster:
    """A group of scanner findings that describe the same underlying vulnerability."""

    cluster_id: str
    cve_id: Optional[str]
    asset_identity: Optional[str]
    members: List[Finding] = field(default_factory=list)


def _asset_identity(finding: Finding) -> Optional[str]:
    """Derive a normalized asset identity from a finding (never invent one)."""
    return (finding.affected_asset or "").strip().lower() or None


def correlate_findings(db: Session) -> List[CorrelationCluster]:
    """Group findings into conservative correlation clusters.

    A cluster is formed only when two or more findings share BOTH a valid CVE
    identifier AND the same normalized asset identity. Findings without a CVE
    remain singleton clusters so generic observations (e.g. open ports) are
    never merged into a vulnerability.
    """
    findings = list(db.scalars(select(Finding).order_by(Finding.created_at)))

    clusters: List[CorrelationCluster] = []
    keyed: dict = {}

    for finding in findings:
        cve = normalize_cve_id(finding.cve_id or "") if finding.cve_id else None
        asset = _asset_identity(finding)

        if cve and asset:
            key = (cve, asset)
            if key in keyed:
                keyed[key].members.append(finding)
                continue
            cluster = CorrelationCluster(
                cluster_id=f"{cve}:{asset}",
                cve_id=cve,
                asset_identity=asset,
                members=[finding],
            )
            keyed[key] = cluster
            clusters.append(cluster)
        else:
            # No strong identity -> singleton (never merged).
            clusters.append(
                CorrelationCluster(
                    cluster_id=f"single:{finding.id}",
                    cve_id=cve,
                    asset_identity=asset,
                    members=[finding],
                )
            )

    # Only keep multi-member clusters as true "correlations"; still return singletons
    # so callers can access every original observation.
    return clusters
