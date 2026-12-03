"""Robust parser for OWASP ZAP alert JSON.

ZAP's ``core/view/alerts`` returns a list of alert objects. This parser
tolerates missing optional fields, malformed records and oversized evidence,
and never fabricates CWE / CVE / CVSS values that ZAP did not report.

Each parsed alert keeps its ZAP plugin ID as scanner-specific provenance.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

MAX_EVIDENCE_CHARS = 4000
MAX_ATTACK_CHARS = 2000
MAX_DESCRIPTION_CHARS = 8000
MAX_SOLUTION_CHARS = 8000
MAX_URL_CHARS = 2048
MAX_ALERTS = 5000
MAX_ALERT_JSON_CHARS = 1_000_000


@dataclass
class ZapAlert:
    """A single parsed ZAP alert instance."""

    plugin_id: str
    name: str
    risk: str
    confidence: str
    url: Optional[str] = None
    method: Optional[str] = None
    param: Optional[str] = None
    attack: Optional[str] = None
    evidence: Optional[str] = None
    description: Optional[str] = None
    solution: Optional[str] = None
    reference: Optional[str] = None
    cwe_id: Optional[str] = None
    wasc_id: Optional[str] = None
    source_id: Optional[str] = None
    message_id: Optional[str] = None
    alert_ref: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ZapAlertRun:
    """The parsed result of a ZAP alert retrieval."""

    alerts: List[ZapAlert] = field(default_factory=list)
    total_records: int = 0
    parsed_alerts: int = 0
    malformed_records: int = 0
    truncated: bool = False
    parse_errors: List[str] = field(default_factory=list)


_VALID_RISKS = {"high", "medium", "low", "informational", "info"}
# ZAP numeric risk codes (risk field): 0=Informational 1=Low 2=Medium 3=High
_RISK_CODES = {"0": "informational", "1": "low", "2": "medium", "3": "high"}
_VALID_CONFIDENCE = {"false positive", "low", "medium", "high", "confirmed"}


def _first_str(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value.strip() or None
    return None


def _normalise_risk(value: Any) -> str:
    """Map a ZAP risk string to a canonical lowercase risk."""

    # Numeric risk code (ZAP core alerts API uses integers 0-3).
    if isinstance(value, int):
        return _RISK_CODES.get(str(value), "informational")
    risk = str(value or "").strip().lower()
    if risk.isdigit():
        return _RISK_CODES.get(risk, "informational")
    # ZAP riskdesc looks like "High (Error)" -> take the leading token.
    risk = risk.split("(", 1)[0].strip()
    if risk in _VALID_RISKS:
        return risk
    if risk in {"info", "informational", ""}:
        return "informational"
    return "informational"


def _normalise_confidence(value: Any) -> str:
    conf = str(value or "").strip().lower()
    if conf in _VALID_CONFIDENCE:
        return conf
    return ""


def _clean(value: Any, limit: int) -> Optional[str]:
    text = _first_str(value)
    if text is None:
        return None
    return text[:limit]


def _parse_alert(obj: Dict[str, Any]) -> Optional[ZapAlert]:
    """Parse one ZAP alert object, or return None if it lacks a plugin ID."""

    # ZAP uses camelCase in its JSON (pluginId) but older/other surfaces use
    # lowercase (pluginid); accept both.
    plugin_id = _first_str(obj.get("pluginId")) or _first_str(obj.get("pluginid"))
    if not plugin_id:
        # An alert without a plugin ID cannot be attributed to anything.
        return None

    name = (
        _clean(obj.get("alert"), 500)
        or _clean(obj.get("name"), 500)
        or f"ZAP alert {plugin_id}"
    )

    return ZapAlert(
        plugin_id=plugin_id,
        name=name,
        risk=_normalise_risk(
            # ZAP core/view/alerts uses "risk" (a string like "Medium");
            # riskdesc/riskString appear in other report formats.
            obj.get("risk") or obj.get("riskdesc") or obj.get("riskString")
        ),
        confidence=_normalise_confidence(obj.get("confidence")),
        # ZAP returns the affected URL under 'url' (some proxies use 'uri').
        url=_clean(obj.get("url"), MAX_URL_CHARS) or _clean(obj.get("uri"), MAX_URL_CHARS),
        method=_clean(obj.get("method"), 16),
        param=_clean(obj.get("param"), 512),
        attack=_clean(obj.get("attack"), MAX_ATTACK_CHARS),
        evidence=_clean(obj.get("evidence"), MAX_EVIDENCE_CHARS),
        description=(
            _clean(obj.get("description"), MAX_DESCRIPTION_CHARS)
            or _clean(obj.get("desc"), MAX_DESCRIPTION_CHARS)
        ),
        solution=_clean(obj.get("solution"), MAX_SOLUTION_CHARS),
        reference=_clean(obj.get("reference"), 8000),
        cwe_id=_clean(obj.get("cweid"), 32),
        wasc_id=_clean(obj.get("wascid"), 32),
        source_id=_clean(obj.get("sourceid"), 64),
        message_id=(
            _clean(obj.get("messageId"), 64) or _clean(obj.get("messageid"), 64)
        ),
        alert_ref=_clean(obj.get("alertRef"), 64),
        raw=obj,
    )


def parse_zap_alerts(raw: str | bytes) -> ZapAlertRun:
    """Parse ZAP alert JSON (either a bare list or an object with an 'alerts' key)."""

    if isinstance(raw, bytes):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = raw or ""

    run = ZapAlertRun()
    if not text.strip():
        return run

    try:
        payload = json.loads(text)
    except (ValueError, TypeError) as exc:
        run.parse_errors.append(f"Alert JSON is not valid JSON: {exc}")
        run.malformed_records += 1
        return run

    if isinstance(payload, dict):
        records = payload.get("alerts")
    elif isinstance(payload, list):
        records = payload
    else:
        run.parse_errors.append("Alert JSON root must be an object or a list")
        run.malformed_records += 1
        return run

    if not isinstance(records, list):
        run.parse_errors.append("'alerts' field is not a list")
        run.malformed_records += 1
        return run

    run.total_records = len(records)
    truncated = False
    if len(records) > MAX_ALERTS:
        records = records[:MAX_ALERTS]
        truncated = True

    for index, record in enumerate(records, start=1):
        try:
            encoded = json.dumps(record)
        except (TypeError, ValueError):
            encoded = ""
        if len(encoded) > MAX_ALERT_JSON_CHARS:
            run.malformed_records += 1
            if len(run.parse_errors) < 20:
                run.parse_errors.append(
                    f"Record {index}: exceeds {MAX_ALERT_JSON_CHARS} chars, skipped"
                )
            continue
        if not isinstance(record, dict):
            run.malformed_records += 1
            if len(run.parse_errors) < 20:
                run.parse_errors.append(f"Record {index}: not a JSON object")
            continue
        try:
            alert = _parse_alert(record)
        except Exception as exc:  # pragma: no cover - defensive
            run.malformed_records += 1
            if len(run.parse_errors) < 20:
                run.parse_errors.append(f"Record {index}: parse error: {exc}")
            continue
        if alert is None:
            run.malformed_records += 1
            continue
        run.alerts.append(alert)
        run.parsed_alerts += 1

    if truncated:
        run.truncated = True
        run.parse_errors.append(
            f"Alert list truncated at {MAX_ALERTS} records; remaining alerts ignored"
        )
    return run