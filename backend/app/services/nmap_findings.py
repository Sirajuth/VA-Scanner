"""Normalisation of Nmap observations into security findings.

Design rule: an open port or a detected service is an *observation*, never a
vulnerability. Findings are only produced when an approved NSE script reports
security-relevant evidence. CVE/CWE identifiers, descriptions and severities are
never invented: they come either from the reviewed script metadata or from the
script's own structured output.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from app.services.nmap_parser import CVE_RE, CWE_RE, NmapHost, NmapRun, NmapScript
from app.services.nmap_profiles import APPROVED_NSE_SCRIPTS, VULN_CHECK_SCRIPTS

STATE_VULNERABLE = "vulnerable"
STATE_LIKELY = "likely"
STATE_NOT_VULNERABLE = "not_vulnerable"
STATE_UNKNOWN = "unknown"

# Scripts whose own output must flag an issue before a finding is produced.
SIGNATURE_PATTERNS: Dict[str, re.Pattern] = {
    "http-cookie-flags": re.compile(
        r"(cookie.*(not set|missing)|httponly is not set|secure flag is not set|warning)",
        re.IGNORECASE,
    ),
    "http-security-headers": re.compile(
        r"(is not set|is missing|missing header|not present)", re.IGNORECASE
    ),
    "smb2-security-mode": re.compile(
        r"(signing is not required|not required|disabled)", re.IGNORECASE
    ),
    "smb-security-mode": re.compile(
        r"(message signing enabled but not required|not required)", re.IGNORECASE
    ),
}

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
MAX_EVIDENCE_CHARS = 8000


def _flatten(value: Any) -> str:
    if isinstance(value, dict):
        return " ".join(_flatten(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return " ".join(_flatten(v) for v in value)
    return str(value)


def _script_text(script: NmapScript) -> str:
    return f"{script.output or ''} {_flatten(script.elements)}"


def classify_script_state(script: NmapScript) -> str:
    """Derive the vulnerability state reported by an NSE script.

    Order matters: "LIKELY VULNERABLE" contains the bare "VULNERABLE" substring,
    so the qualified states are matched first.
    """

    text = _script_text(script).upper()
    if "NOT VULNERABLE" in text:
        return STATE_NOT_VULNERABLE
    if "LIKELY VULNERABLE" in text or "PROBABLY VULNERABLE" in text:
        return STATE_LIKELY
    if "VULNERABLE" in text:
        return STATE_VULNERABLE
    return STATE_UNKNOWN


def extract_cves(script: NmapScript) -> List[str]:
    found: List[str] = []
    for match in CVE_RE.findall(_script_text(script)):
        upper = match.upper()
        if upper not in found:
            found.append(upper)
    return found


def extract_cwes(script: NmapScript) -> List[str]:
    found: List[str] = []
    for match in CWE_RE.findall(_script_text(script)):
        upper = match.upper()
        if upper not in found:
            found.append(upper)
    return found


def _evidence_text(
    host: NmapHost,
    script: NmapScript,
    service_name: Optional[str],
    cves: Optional[List[str]] = None,
) -> str:
    lines = [
        f"Target host: {host.address}",
        f"Host status: {host.status} ({host.status_reason or 'n/a'})",
    ]
    if host.hostnames:
        lines.append(f"Hostnames: {', '.join(host.hostnames)}")
    if script.port is not None:
        lines.append(f"Port: {script.port}/{script.protocol or 'tcp'}")
    if service_name:
        lines.append(f"Service: {service_name}")
    lines.append(f"NSE script: {script.script_id}")
    if cves:
        lines.append(f"Referenced CVEs (from script output): {', '.join(cves)}")
    lines.append("")
    lines.append("Raw NSE output:")
    lines.append((script.output or "(no textual output)")[:6000])
    return "\n".join(lines)[:MAX_EVIDENCE_CHARS]


def _is_security_finding(script: NmapScript, state: str) -> bool:
    """Decide whether a script result warrants a finding.

    ``vuln_check`` scripts must report vulnerable/likely to become a finding; a
    "NOT VULNERABLE" result never does. Non-vuln approved scripts only produce a
    finding when the script's own output matches its known issue signature.
    """

    if script.script_id in VULN_CHECK_SCRIPTS:
        return state in (STATE_VULNERABLE, STATE_LIKELY)
    pattern = SIGNATURE_PATTERNS.get(script.script_id)
    if pattern is None:
        return False
    return bool(pattern.search(_script_text(script)))


def _effective_severity(meta: Any, state: str) -> str:
    """Derive severity, degrading one level when evidence is only 'likely'."""

    severity = meta.severity or "informational"
    if severity not in SEVERITY_ORDER:
        return "informational"
    if state == STATE_LIKELY:
        index = SEVERITY_ORDER.index(severity)
        return SEVERITY_ORDER[max(0, index - 1)]
    return severity


def build_finding(script: NmapScript, host: NmapHost) -> Optional[Dict[str, Any]]:
    """Convert one evidence-backed NSE result into a normalised finding dict."""

    meta = APPROVED_NSE_SCRIPTS.get(script.script_id)
    if meta is None or not meta.title:
        return None

    state = classify_script_state(script)
    if not _is_security_finding(script, state):
        return None

    service_name: Optional[str] = None
    if script.port is not None:
        for port in host.ports:
            if port.port == script.port:
                service_name = (port.service.name if port.service else None) or None
                break

    cves = extract_cves(script) or list(meta.cves)
    cwes = extract_cwes(script)
    key = (
        f"nmap:{script.script_id}:{host.address}:"
        f"{script.port if script.port is not None else 'host'}/"
        f"{script.protocol or 'tcp'}"
    )

    references: List[Dict[str, Any]] = []
    for cve in cves:
        references.append(
            {
                "source": "NVD",
                "reference_id": cve,
                "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "description": "National Vulnerability Database entry",
            }
        )
    references.append(
        {
            "source": "Nmap NSE",
            "reference_id": script.script_id,
            "url": f"https://nmap.org/nsedoc/scripts/{script.script_id}.html",
            "description": meta.summary,
        }
    )

    return {
        "key": key,
        "title": f"Potential: {meta.title}" if state == STATE_LIKELY else meta.title,
        "description": meta.description or meta.summary,
        "severity": _effective_severity(meta, state),
        "cve_id": cves[0] if cves else None,
        "cwe_id": cwes[0] if cwes else None,
        "cvss_score": None,
        "affected_asset": host.address,
        "affected_service": service_name or script.script_id,
        "port": script.port,
        "protocol": script.protocol or "tcp",
        "detection_source": "nmap",
        "scanner_finding_id": key,
        "evidence": _evidence_text(host, script, service_name, cves),
        "remediation": meta.remediation,
        "verification_status": "unverified",
        "security_state": state,
        "references": references,
    }


def iter_host_scripts(host: NmapHost):
    """Yield every script attached to a host or one of its ports."""

    for script in host.scripts:
        yield script
    for port in host.ports:
        for script in port.scripts:
            yield script


def build_findings(run: NmapRun) -> List[Dict[str, Any]]:
    """Return all evidence-backed, de-duplicated findings for a parsed run."""

    findings: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for host in run.hosts:
        for script in iter_host_scripts(host):
            finding = build_finding(script, host)
            if finding is None:
                continue
            key = finding["key"]
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
    return findings


def is_security_relevant_script(script_id: str) -> bool:
    """Return True when a script belongs to the reviewed vuln-check category."""

    meta = APPROVED_NSE_SCRIPTS.get(script_id)
    return bool(meta and meta.category == "vuln_check")
