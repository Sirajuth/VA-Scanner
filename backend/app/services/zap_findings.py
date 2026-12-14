"""Normalisation of ZAP alerts into the existing Finding schema.

Design rules (mirroring the Nmap / Nuclei normalisers):

* A ZAP alert is a *detection*, never automatically a confirmed vulnerability.
  Verification status stays ``unverified`` unless an operator confirms it.
* CWE / references are copied only when ZAP reported them. CVE / CVSS are NOT
  invented: ZAP alerts do not carry a CVE or CVSS score, so those fields stay
  empty rather than being fabricated.
* ZAP risks map 1:1 to VAP severities; ``informational`` maps to the VAP
  ``informational`` severity. No alert is escalated to ``critical`` because ZAP
  does not report that level.
* ZAP confidence is preserved (false positive / low / medium / high / confirmed).
* Findings are deduplicated by a stable key derived from the target host, plugin
  ID, endpoint, method and parameter, so repeated scans and retries collapse.
* Nuclei and ZAP detections of the same underlying issue keep distinct
  ``detection_source`` values, preserving scanner provenance.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.services.zap_parser import ZapAlert, ZapAlertRun

MAX_EVIDENCE_TEXT_CHARS = 8000
MAX_RAW_JSON_CHARS = 6000

STATUS_UNVERIFIED = "unverified"

# ZAP self-diagnostics: these alerts describe the ZAP installation itself (an
# outdated ZAP, a ZAP-side misconfiguration, ...), not a weakness of the scanned
# target. They must never be presented as target vulnerabilities.
SELF_WARNING_PLUGIN_IDS = frozenset(
    {
        "10116",  # ZAP is Out of Date
        "10115",  # Re-examine Directive
    }
)


def is_scanner_self_warning(alert: ZapAlert) -> bool:
    """Return True when a ZAP alert is about ZAP itself, not the target."""

    if alert.plugin_id in SELF_WARNING_PLUGIN_IDS:
        return True
    name = (alert.name or "").strip().lower()
    return name.startswith("zap is ") or name.startswith("zap: ")


def _stable_key(alert: ZapAlert, target_host: str) -> str:
    """Return a stable deduplication key for a ZAP alert."""

    endpoint = alert.url or target_host
    method = (alert.method or "").upper()
    param = alert.param or ""
    return f"zap:{alert.plugin_id}:{endpoint}:{method}:{param}".strip(":")


def _endpoint_port(alert: ZapAlert) -> Optional[int]:
    if not alert.url or "://" not in alert.url:
        return None
    try:
        return urlsplit(alert.url).port
    except (ValueError, TypeError):
        return None


def _endpoint_scheme(alert: ZapAlert) -> Optional[str]:
    if not alert.url or "://" not in alert.url:
        return None
    try:
        return (urlsplit(alert.url).scheme or "").strip().lower() or None
    except (ValueError, TypeError):
        return None


def _evidence_text(alert: ZapAlert, target: str) -> str:
    lines: List[str] = []
    if is_scanner_self_warning(alert):
        lines.append("Scanner self-diagnostic (about the ZAP installation, not the target)")
    lines.append(f"Plugin ID: {alert.plugin_id}")
    lines.append(f"Name: {alert.name}")
    lines.append(f"Risk: {alert.risk}")
    if alert.confidence:
        lines.append(f"Confidence: {alert.confidence}")
    if alert.url:
        lines.append(f"URL: {alert.url}")
    if alert.method:
        lines.append(f"Method: {alert.method}")
    if alert.param:
        lines.append(f"Parameter: {alert.param}")
    if alert.source_id:
        lines.append(f"Source: {alert.source_id}")
    if alert.cwe_id:
        lines.append(f"CWE: {alert.cwe_id}")
    if alert.wasc_id:
        lines.append(f"WASC: {alert.wasc_id}")
    if alert.attack:
        lines.append(f"Attack: {alert.attack}")
    if alert.evidence:
        lines.append(f"Evidence: {alert.evidence}")
    return "\n".join(lines)[:MAX_EVIDENCE_TEXT_CHARS]


def _raw_evidence(alert: ZapAlert) -> Optional[str]:
    import json

    try:
        payload = json.dumps(alert.raw, default=str)
    except (TypeError, ValueError):  # pragma: no cover - defensive
        return None
    return payload[:MAX_RAW_JSON_CHARS] or None


def _split_references(reference: Optional[str]) -> List[str]:
    """ZAP returns references as a newline-separated block of URLs / text."""

    if not reference:
        return []
    items: List[str] = []
    for token in reference.splitlines():
        token = token.strip()
        if token and token not in items:
            items.append(token)
    return items[:20]


def build_finding(alert: ZapAlert, target: str) -> Optional[Dict[str, Any]]:
    """Convert one ZAP alert into a normalised finding dict."""

    if not alert.plugin_id:
        return None

    key = _stable_key(alert, target)

    references: List[Dict[str, Any]] = []
    for ref in _split_references(alert.reference):
        references.append(
            {
                "source": "OWASP ZAP",
                "url": ref if ref.startswith("http") else None,
                "reference_id": None,
                "description": ref if not ref.startswith("http") else None,
            }
        )

    # The existing Finding model has no dedicated confidence or HTTP-method
    # columns, so both are preserved inside the structured evidence text (and
    # the raw alert snapshot) rather than being dropped.
    return {
        "key": key,
        "title": alert.name[:500],
        "description": alert.description,
        # ZAP risks: high / medium / low / informational. No critical invented.
        "severity": alert.risk,
        # Provenance: a ZAP self-diagnostic is kept (as evidence) but labelled
        # so the UI/report can exclude it from target vulnerabilities.
        "is_scanner_self_warning": is_scanner_self_warning(alert),
        # ZAP alerts do not carry CVE or CVSS values; leave them unset (no fabrication).
        "cvss_score": None,
        "cve_id": None,
        "cwe_id": (f"CWE-{alert.cwe_id}" if (alert.cwe_id and alert.cwe_id.isdigit()) else alert.cwe_id),
        "affected_asset": target,
        "affected_service": alert.name,
        "port": _endpoint_port(alert),
        "protocol": _endpoint_scheme(alert),
        "url": alert.url,
        "detection_source": "zap",
        "scanner_finding_id": key,
        "plugin_id": alert.plugin_id,
        "evidence": _evidence_text(alert, target),
        "raw_evidence": _raw_evidence(alert),
        "remediation": alert.solution,
        "references": references,
        "source_id": alert.source_id,
        "wasc_id": alert.wasc_id,
    }


def build_findings(run: ZapAlertRun, target: str) -> List[Dict[str, Any]]:
    """Return all normalised findings for a parsed ZAP alert run."""

    findings: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for alert in run.alerts:
        finding = build_finding(alert, target)
        if finding is None:
            continue
        key = finding["key"]
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
    return findings


def split_findings(findings: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Split normalised findings into ``(target_findings, self_warnings)``."""

    target: List[Dict[str, Any]] = []
    self_warnings: List[Dict[str, Any]] = []
    for finding in findings:
        (self_warnings if finding.get("is_scanner_self_warning") else target).append(finding)
    return target, self_warnings
