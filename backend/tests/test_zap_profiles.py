"""Unit tests for ZAP scan-profile normalisation and safety policy."""

import pytest

from app.config import settings
from app.services.zap_profiles import (
    BLOCKED_ACTIVE_SCANNER_IDS,
    PROFILE_DEFAULTS,
    SCAN_PROFILES,
    blocked_active_scanner_ids,
    normalize_zap_config,
    validate_active_scan_authorization,
)


def test_all_profiles_present():
    assert set(SCAN_PROFILES) == {"quick", "standard", "comprehensive", "custom"}


def test_quick_profile_disallows_active():
    normalized, errors, _warnings = normalize_zap_config(
        "quick", {"scan_mode": "active", "enable_active_scan": True}
    )
    assert normalized["enable_active_scan"] is False
    assert normalized["scan_mode"] == "passive"
    assert any("does not permit active scanning" in e for e in errors)


def test_active_requires_explicit_enable_flag():
    # scan_mode=active but enable_active_scan missing/false -> falls back to passive
    normalized, _errors, warnings = normalize_zap_config(
        "standard", {"scan_mode": "active"}
    )
    assert normalized["scan_mode"] == "passive"
    assert normalized["enable_active_scan"] is False
    assert any("passively only" in w for w in warnings)


def test_active_enabled_for_standard_profile():
    normalized, errors, _warnings = normalize_zap_config(
        "standard", {"scan_mode": "active", "enable_active_scan": True}
    )
    assert not errors
    assert normalized["scan_mode"] == "active"
    assert normalized["enable_active_scan"] is True


def test_invalid_profile_rejected():
    _normalized, errors, _warnings = normalize_zap_config("nonsense", {})
    assert any("profile must be one of" in e for e in errors)


def test_command_injection_keys_warned():
    _normalized, _errors, warnings = normalize_zap_config(
        "custom", {"args": "--evil", "command": "rm -rf /"}
    )
    assert any("args" in w for w in warnings)
    assert any("command" in w for w in warnings)


def test_timeout_clamped_to_profile_bounds():
    normalized, _errors, _warnings = normalize_zap_config(
        "quick", {"timeout_seconds": 999999}
    )
    assert normalized["timeout_seconds"] <= SCAN_PROFILES["quick"]["max_timeout_seconds"]


def test_max_urls_and_depth_clamped():
    normalized, _errors, _warnings = normalize_zap_config(
        "custom",
        {
            "max_urls": 10_000_000,
            "max_depth": 10_000,
            "request_rate": 10_000,
        },
    )
    assert normalized["max_urls"] <= settings.ZAP_MAX_URLS
    assert normalized["max_depth"] <= settings.ZAP_MAX_DEPTH
    assert normalized["request_rate"] <= settings.ZAP_MAX_REQUEST_RATE


def test_non_integer_rejected():
    _normalized, errors, _warnings = normalize_zap_config("custom", {"max_urls": "many"})
    assert any("must be an integer" in e for e in errors)


def test_unpermitted_override_ignored_with_warning():
    # quick profile does not allow enable_ajax_spider
    normalized, _errors, warnings = normalize_zap_config(
        "quick", {"enable_ajax_spider": True}
    )
    assert normalized["enable_ajax_spider"] is False
    assert any("not permitted for the quick profile" in w for w in warnings)


def test_blocked_scanner_ids_nonempty_and_unique():
    blocked = blocked_active_scanner_ids()
    assert len(blocked) == len(set(blocked))
    assert len(blocked) > 0


def test_active_authorization_gate():
    ok, errors = validate_active_scan_authorization(
        authorization_acknowledged=False, enable_active_scan=True
    )
    assert not ok
    assert any("ACTIVE scan" in e for e in errors)

    ok, errors = validate_active_scan_authorization(
        authorization_acknowledged=True, enable_active_scan=True
    )
    assert ok and not errors

    # Passive scan needs no active authorization.
    ok, errors = validate_active_scan_authorization(
        authorization_acknowledged=False, enable_active_scan=False
    )
    assert ok and not errors


def test_defaults_present_for_every_profile():
    for name in SCAN_PROFILES:
        assert name in PROFILE_DEFAULTS
        defaults = PROFILE_DEFAULTS[name]
        assert defaults["scan_mode"] == "passive"
        # Active is never on by default (safe defaults).
        assert defaults["enable_active_scan"] is False