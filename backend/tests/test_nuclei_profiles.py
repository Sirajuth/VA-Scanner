"""Tests for Nuclei profile normalisation and argument construction."""

from app.config import settings
from app.services.nuclei_profiles import (
    BLOCKED_TEMPLATE_TAGS,
    build_nuclei_argv,
    normalize_nuclei_config,
    validate_template_id,
    validate_template_tag,
)


def test_quick_profile_defaults():
    normalized, errors, _ = normalize_nuclei_config("quick", None)
    assert not errors
    assert normalized["profile"] == "quick"
    assert "critical" in normalized["severities"]
    assert 1 <= normalized["rate_limit"] <= settings.NUCLEI_MAX_RATE_LIMIT


def test_standard_profile_includes_misconfig_tags():
    normalized, errors, _ = normalize_nuclei_config("standard", None)
    assert not errors
    assert "misconfig" in normalized["template_tags"]
    assert "exposure" in normalized["template_tags"]


def test_unknown_profile_rejected():
    normalized, errors, _ = normalize_nuclei_config("bogus", None)
    assert errors


def test_blocked_tag_hard_rejected_even_mixed():
    normalized, errors, warnings = normalize_nuclei_config(
        "custom", {"template_tags": ["cve", "dos", "bruteforce"]}
    )
    # The whole request is rejected; blocked tags are never silently dropped.
    assert errors
    assert any("safety policy" in e for e in errors)


def test_blocked_tag_rejected():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"template_tags": ["dos"]}
    )
    assert any("safety policy" in e for e in errors)
    assert any("safety policy" in e for e in errors)


def test_invalid_severity_rejected():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"severities": ["bogus"]}
    )
    assert any("Invalid severity" in e for e in errors)


def test_severity_alias_normalised():
    normalized, errors, _ = normalize_nuclei_config(
        "custom", {"severities": ["informational", "HIGH"]}
    )
    assert not errors
    assert "info" in normalized["severities"]
    assert "high" in normalized["severities"]


def test_path_traversal_template_id_rejected():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"template_ids": ["../etc/passwd"]}
    )
    assert any("path separators" in e for e in errors)


def test_option_injection_template_id_rejected():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"template_ids": ["-t", "--evil"]}
    )
    assert any("option injection" in e for e in errors)


def test_raw_args_never_accepted():
    normalized, errors, warnings = normalize_nuclei_config(
        "custom", {"args": ["-oN;/tmp/x"]}
    )
    assert not errors  # tolerated, but ignored with a warning
    assert "args" not in normalized
    assert any("args" in w for w in warnings)


def test_rate_limit_clamped():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"rate_limit": 999999}
    )
    assert any("rate_limit" in e for e in errors)


def test_concurrency_clamped():
    _normalized, errors, _ = normalize_nuclei_config(
        "custom", {"concurrency": 999999}
    )
    assert any("concurrency" in e for e in errors)


def test_build_argv_has_end_of_options_guard():
    normalized, errors, _ = normalize_nuclei_config("quick", None)
    assert not errors
    argv, _ = build_nuclei_argv(normalized, "example.com", "/tmp/o.jsonl")
    assert argv[0] == settings.NUCLEI_BINARY
    assert "-jsonl" in argv
    assert "-o" in argv
    # Blocked tags always excluded as defence in depth.
    assert "dos" in argv[argv.index("-etags") + 1]
    assert "-disable-update-check" in argv
    # No shell metacharacters anywhere.
    assert all(";" not in arg and "|" not in arg and "&" not in arg for arg in argv)


def test_template_id_validation():
    ok, _ = validate_template_id("cve-2021-44228")
    assert ok
    ok, _ = validate_template_id("../etc/passwd")
    assert not ok
    ok, _ = validate_template_id("-t")
    assert not ok


def test_template_tag_validation():
    ok, _ = validate_template_tag("cve")
    assert ok
    ok, _ = validate_template_tag("-evil")
    assert not ok


def test_blocked_tags_nonempty():
    assert "dos" in BLOCKED_TEMPLATE_TAGS
    assert "bruteforce" in BLOCKED_TEMPLATE_TAGS