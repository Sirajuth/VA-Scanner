"""ZAP scan-mode accuracy, crawl evidence and self-warning classification."""

from __future__ import annotations

import json

from app.services.zap_findings import build_findings, is_scanner_self_warning, split_findings
from app.services.zap_parser import parse_zap_alerts
from app.services.zap_profiles import (
    SCAN_MODE_ACTIVE,
    SCAN_MODE_PASSIVE,
    describe_scan_mode,
    normalize_zap_config,
)


def _alert(**overrides):
    base = {
        "pluginid": "10038",
        "alert": "Web Browser XSS Protection Not Enabled",
        "risk": "Medium",
        "confidence": "Medium",
        "url": "http://localhost:8080/",
        "method": "GET",
    }
    base.update(overrides)
    return base


# --- scan-mode labels ------------------------------------------------------


def test_passive_mode_description_does_not_claim_attacks():
    text = describe_scan_mode(SCAN_MODE_PASSIVE, False).lower()
    assert "passive" in text
    assert "no attack" in text or "no attack payloads" in text


def test_active_mode_requires_both_mode_and_flag():
    # scan_mode says active but the flag is off -> normalisation would have
    # forced passive, and the description must not claim an attack.
    assert "no attack" in describe_scan_mode(SCAN_MODE_ACTIVE, False).lower()
    assert "attack payloads" in describe_scan_mode(SCAN_MODE_ACTIVE, True).lower()


def test_standard_profile_is_passive_by_default():
    normalized, errors, _ = normalize_zap_config("standard", {})
    assert errors == []
    assert normalized["scan_mode"] == "passive"
    assert normalized["enable_active_scan"] is False


# --- self-warning classification ------------------------------------------


def test_zap_out_of_date_is_a_scanner_self_warning():
    run = parse_zap_alerts(
        json.dumps(
            {
                "alerts": [
                    _alert(
                        pluginid="10116",
                        alert="ZAP is Out of Date",
                        risk="High",
                        url="http://localhost:8080/robots.txt",
                    )
                ]
            }
        )
    )
    finding = build_findings(run, "http://localhost:8080")[0]
    assert finding["is_scanner_self_warning"] is True
    assert is_scanner_self_warning(run.alerts[0]) is True
    target, warnings = split_findings([finding])
    assert target == []
    assert len(warnings) == 1


def test_real_target_alert_is_not_a_self_warning():
    run = parse_zap_alerts(json.dumps({"alerts": [_alert()]}))
    finding = build_findings(run, "http://localhost:8080")[0]
    assert finding["is_scanner_self_warning"] is False
    target, warnings = split_findings([finding])
    assert len(target) == 1 and warnings == []


def test_self_warning_evidence_is_labelled():
    run = parse_zap_alerts(
        json.dumps({"alerts": [_alert(pluginid="10116", alert="ZAP is Out of Date")]})
    )
    finding = build_findings(run, "http://localhost:8080")[0]
    assert "not the target" in finding["evidence"]
