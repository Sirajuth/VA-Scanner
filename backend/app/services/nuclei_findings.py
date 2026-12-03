"""Normalisation of Nuclei matches into the existing Finding schema.

Design rules (mirroring Phase 4):

* A Nuclei match is a *detection*, never automatically a confirmed
  vulnerability. The verification status stays ``unverified`` until an operator
  confirms it.
* CVE / CWE / CVSS / references are copied only when present in the template
  output. Nothing is fabricated.
* Scanner provenance is preserved: every finding is tagged ``detection_source =
  "nuclei"``.
* Findings are deduplicated by a stable key derived from the asset, template ID
  and matched endpoint so retries and repeated scans do not create duplicates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.services.nuclei_parser import NucleiResult, NucleiRun

MAX_EVIDENCE_CHARS = 8000
MAX_EVIDENCE_JSON_CHARS = 6000

# Verification status values (mirrors the Finding model constants).
STATUS_UNVERIFIED = "unverified"


def _stable_key(result: NucleiResult, target: str) -> str:
    """Return a stable deduplication key for a Nuclei match.

    Combines the target host, template ID and matched endpoint so two distinct
    vulnerabilities are never merged, while repeated detections of the same
    issue collapse to a single finding.
    """

    endpoint = result.matched_at or result.host or target
    matcher = result.matcher_name or ""
    return f"nuclei:{result.template_id}:{endpoint}:{matcher}".strip(":")


def _evidence_text(result: NucleiResult) -> str:
    lines: List[str] = []
    lines.append(f"Template: {result.template_id}")
    if result.template_name:
        lines.append(f"Name: {result.template_name}")
    lines.append(f"Severity: {result.severity}")
    if result.matched_at:
        lines.append(f"Matched at: {result.matched_at}")
    if result.host:
        lines.append(f"Host: {result.host}")
    if result.ip:
        lines.append(f"IP: {result.ip}")
    if result.matcher_name:
        lines.append(f"Matcher: {result.matcher_name}")
    if result.extracted_results:
        lines.append(f"Extracted: {result.extracted_results}")
    if result.cves:
        lines.append(f"CVEs: {', '.join(result.cves)}")
    if result.cwes:
        lines.append(f"CWEs: {', '.join(result.cwes)}")
    if result.cvss_score is not None:
        lines.append(f"CVSS: {result.cvss_score}")
    if result.tags:
        lines.append(f"Tags: {', '.join(result.tags)}")
    return "\n".join(lines)[:MAX_EVIDENCE_CHARS]


def _raw_evidence(result: NucleiResult) -> Optional[str]:
    """Return a bounded JSON snapshot of the raw match record."""

    import json

    try:
        payload = json.dumps(result.raw, default=str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return None
    return payload[:MAX_EVIDENCE_JSON_CHARS] or None


def build_finding(result: NucleiResult, target: str) -> Optional[Dict[str, Any]]:
    """Convert one Nuclei match into a normalised finding dict."""

    if not result.template_id:
        return None

    title = result.template_name or result.template_id
    key = _stable_key(result, target)

    references: List[Dict[str, Any]] = []
    for url in result.references:
        references.append(
            {
                "source": "Nuclei template",
                "url": url,
                "reference_id": None,
                "description": None,
            }
        )
    for cve in result.cves:
        references.append(
            {
                "source": "NVD",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "reference_id": cve,
                "description": "National Vulnerability Database entry",
            }
        )

    affected_service = result.template_name or result.template_id

    return {
        "key": key,
        "title": title[:500],
        "description": result.description,
        "severity": result.severity,
        "cvss_score": result.cvss_score,
        "cve_id": result.cves[0] if result.cves else None,
        "cwe_id": result.cwes[0] if result.cwes else None,
        "affected_asset": result.host or target,
        "affected_service": affected_service,
        "port": result.port,
        "protocol": result.protocol,
        "url": result.matched_at,
        "parameter": result.matcher_name,
        "detection_source": "nuclei",
        "scanner_finding_id": key,
        "evidence": _evidence_text(result),
        "raw_evidence": _raw_evidence(result),
        "remediation": None,
        "verification_status": STATUS_UNVERIFIED,
        "references": references,
        "template_id": result.template_id,
        "template_name": result.template_name,
        "tags": list(result.tags),
    }


def build_findings(run: NucleiRun, target: str) -> List[Dict[str, Any]]:
    """Return all normalised findings for a parsed Nuclei run."""

    findings: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for result in run.results:
        finding = build_finding(result, target)
        if finding is None:
            continue
        key = finding["key"]
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
    return findings