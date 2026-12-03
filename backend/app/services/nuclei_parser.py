"""Robust JSONL parser for Nuclei output.

Nuclei emits one JSON object per match when run with ``-jsonl``. This parser
processes the output line by line, tolerating malformed lines, truncated
output and missing optional fields. It never fabricates values: every field is
extracted only when present.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

MAX_JSON_LINE_CHARS = 256 * 1024
MAX_JSONL_LINES = 20000

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)


@dataclass
class NucleiResult:
    """A single parsed Nuclei match."""

    template_id: str
    template_name: Optional[str] = None
    author: Optional[str] = None
    severity: str = "info"
    description: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    matched_at: Optional[str] = None
    host: Optional[str] = None
    ip: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    scheme: Optional[str] = None
    matcher_name: Optional[str] = None
    matcher_status: Optional[bool] = None
    extracted_results: List[str] = field(default_factory=list)
    request: Optional[str] = None
    response: Optional[str] = None
    timestamp: Optional[str] = None
    cves: List[str] = field(default_factory=list)
    cwes: List[str] = field(default_factory=list)
    cvss_score: Optional[float] = None
    references: List[str] = field(default_factory=list)
    classification: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NucleiRun:
    """The parsed result of a Nuclei execution."""

    results: List[NucleiResult] = field(default_factory=list)
    total_lines: int = 0
    parsed_lines: int = 0
    malformed_lines: int = 0
    truncated: bool = False
    parse_errors: List[str] = field(default_factory=list)


def _first_str(value: Any) -> Optional[str]:
    """Return the first non-empty string from a scalar or list value."""

    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return None


def _as_list(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value.strip()] if value.strip() else []
    if isinstance(value, list):
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]
    return []


def _extract_port(matched_at: Optional[str], host: Optional[str]) -> Optional[int]:
    candidate = matched_at or host or ""
    if "://" not in candidate:
        return None
    try:
        parsed = urlsplit(candidate)
        return parsed.port
    except (ValueError, TypeError):
        return None


def _extract_scheme(matched_at: Optional[str]) -> Optional[str]:
    if not matched_at or "://" not in matched_at:
        return None
    try:
        return (urlsplit(matched_at).scheme or "").strip().lower() or None
    except (ValueError, TypeError):
        return None


def _normalise_severity(value: Any) -> str:
    sev = str(value or "").strip().lower()
    aliases = {"informational": "info", "unknown": "info", "": "info"}
    sev = aliases.get(sev, sev)
    if sev not in {"critical", "high", "medium", "low", "info"}:
        return "info"
    return sev


def _parse_classification(info: Dict[str, Any]) -> Dict[str, Any]:
    classification = info.get("classification") or {}
    if not isinstance(classification, dict):
        return {}
    return classification


def _extract_cves(obj: Dict[str, Any], info: Dict[str, Any], classification: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    haystacks = [
        _first_str(classification.get("cve-id")),
        _first_str(info.get("cve-id")),
        _first_str(obj.get("cve-id")),
        json.dumps(obj, default=str),
    ]
    for haystack in haystacks:
        if not haystack:
            continue
        for match in _CVE_RE.findall(haystack):
            upper = match.upper()
            if upper not in found:
                found.append(upper)
    return found


def _extract_cwes(classification: Dict[str, Any], info: Dict[str, Any]) -> List[str]:
    found: List[str] = []
    haystacks = [
        _first_str(classification.get("cwe-id")),
        _first_str(info.get("cwe-id")),
    ]
    for haystack in haystacks:
        if not haystack:
            continue
        for match in _CWE_RE.findall(haystack):
            upper = match.upper()
            if upper not in found:
                found.append(upper)
    return found


def _extract_cvss(classification: Dict[str, Any], info: Dict[str, Any]) -> Optional[float]:
    for source in (classification, info):
        raw = source.get("cvss-score")
        if raw is None:
            continue
        try:
            score = float(raw)
        except (TypeError, ValueError):
            continue
        if 0.0 <= score <= 10.0:
            return round(score, 1)
    return None


def _parse_line(line: str) -> Optional[NucleiResult]:
    """Parse a single JSONL line into a NucleiResult (or None)."""

    stripped = line.strip()
    if not stripped:
        return None
    if len(stripped) > MAX_JSON_LINE_CHARS:
        stripped = stripped[:MAX_JSON_LINE_CHARS]
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    template_id = _first_str(obj.get("template-id")) or _first_str(obj.get("templateID"))
    if not template_id:
        # A record without a template ID cannot be attributed to anything.
        return None

    info = obj.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    classification = _parse_classification(info)

    matched_at = _first_str(obj.get("matched-at")) or _first_str(obj.get("matched-at-host"))
    host = _first_str(obj.get("host"))
    ip = _first_str(obj.get("ip"))

    matcher_status: Optional[bool] = None
    raw_status = obj.get("matcher-status")
    if isinstance(raw_status, bool):
        matcher_status = raw_status

    cvss = _extract_cvss(classification, info)

    return NucleiResult(
        template_id=template_id,
        template_name=_first_str(info.get("name")),
        author=_first_str(info.get("author")),
        severity=_normalise_severity(info.get("severity")),
        description=_first_str(info.get("description")),
        tags=[tag.strip().lower() for tag in _as_list(info.get("tags"))],
        matched_at=matched_at,
        host=host,
        ip=ip,
        port=_extract_port(matched_at, host),
        protocol=_first_str(obj.get("protocol")) or _first_str(obj.get("type")),
        scheme=_extract_scheme(matched_at),
        matcher_name=_first_str(obj.get("matcher-name")),
        matcher_status=matcher_status,
        extracted_results=_as_list(obj.get("extracted-results")) or _as_list(obj.get("extracted")),
        request=_first_str(obj.get("request")),
        response=_first_str(obj.get("response")),
        timestamp=_first_str(obj.get("timestamp")),
        cves=_extract_cves(obj, info, classification),
        cwes=_extract_cwes(classification, info),
        cvss_score=cvss,
        references=_as_list(info.get("reference")),
        classification=classification,
        raw=obj,
    )


def parse_nuclei_jsonl(raw: str | bytes) -> NucleiRun:
    """Parse Nuclei JSONL output line by line, tolerating malformed records."""

    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw or ""

    run = NucleiRun()
    if not text.strip():
        return run

    lines = text.splitlines()
    run.total_lines = len(lines)
    if len(lines) > MAX_JSONL_LINES:
        lines = lines[:MAX_JSONL_LINES]
        run.truncated = True

    for index, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if len(stripped) > MAX_JSON_LINE_CHARS:
            run.malformed_lines += 1
            run.parse_errors.append(
                f"Line {index}: exceeds {MAX_JSON_LINE_CHARS} chars, skipped"
            )
            continue
        try:
            parsed = _parse_line(line)
        except Exception as exc:  # pragma: no cover - defensive
            run.malformed_lines += 1
            if len(run.parse_errors) < 20:
                run.parse_errors.append(f"Line {index}: parse error: {exc}")
            continue
        if parsed is None:
            # Distinguish a malformed-JSON line from an intentionally skipped one.
            try:
                json.loads(stripped)
            except json.JSONDecodeError:
                run.malformed_lines += 1
                if len(run.parse_errors) < 20:
                    run.parse_errors.append(f"Line {index}: malformed JSON")
            continue
        run.results.append(parsed)
        run.parsed_lines += 1

    if run.truncated:
        run.parse_errors.append(
            f"Output truncated at {MAX_JSONL_LINES} lines; remaining records ignored"
    )
    return run