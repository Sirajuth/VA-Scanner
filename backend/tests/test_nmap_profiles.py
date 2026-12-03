"""Tests for Nmap profiles, the NSE allowlist and argument construction."""

import pytest

from app.services.nmap_profiles import (
    APPROVED_NSE_SCRIPTS,
    NSE_PROFILES,
    VULN_CHECK_SCRIPTS,
    build_nmap_argv,
    normalize_scan_config,
    validate_port_list,
)

TARGET = "127.0.0.1"
XML_PATH = "/tmp/va-test/nmap.xml"


def _argv(profile: str, config: dict, *, privileged: bool = False):
    normalized, errors, warnings = normalize_scan_config(profile, config)
    assert not errors, errors
    argv, arg_warnings = build_nmap_argv(
        normalized, TARGET, XML_PATH, privileged=privileged
    )
    return normalized, argv, warnings + arg_warnings


def test_quick_profile_argv_is_safe_and_limited():
    normalized, argv, _ = _argv("quick", {})
    assert normalized["profile"] == "quick"
    assert argv[0] == "nmap"
    assert "-sT" in argv
    assert argv[argv.index("--top-ports") + 1] == "100"
    assert "-sV" in argv
    assert "-O" not in argv
    assert argv[argv.index("-oX") + 1] == XML_PATH
    assert argv[-2] == "--"
    assert argv[-1] == TARGET


def test_full_profile_argv_covers_all_ports_and_os_detection():
    _normalized, argv, _ = _argv("full", {}, privileged=True)
    assert "-p-" in argv
    assert "-sV" in argv
    assert argv[argv.index("--version-intensity") + 1] == "7"
    assert "-O" in argv
    assert "--script" in argv


def test_full_profile_skips_os_detection_when_unprivileged():
    _normalized, argv, warnings = _argv("full", {}, privileged=False)
    assert "-O" not in argv
    assert any("OS detection" in warning for warning in warnings)


def test_custom_profile_options_are_honoured():
    normalized, argv, _ = _argv(
        "custom",
        {
            "ports": "custom",
            "port_list": "22,80,443,8000-8010",
            "service_detection": True,
            "version_intensity": 4,
            "os_detection": False,
            "timing": 2,
            "nse_profile": "safe",
            "nse_scripts": ["ssl-heartbleed"],
            "timeout_seconds": 120,
            "max_retries": 1,
            "dns_resolution": False,
            "host_discovery": True,
        },
        privileged=True,
    )
    assert normalized["timeout_seconds"] == 120
    assert argv[argv.index("-p") + 1] == "22,80,443,8000-8010"
    assert "-T2" in argv
    assert "-n" in argv
    assert "-Pn" not in argv
    assert argv[argv.index("--max-retries") + 1] == "1"
    scripts = argv[argv.index("--script") + 1].split(",")
    assert "ssl-heartbleed" in scripts
    assert "http-title" in scripts  # from the safe NSE profile


@pytest.mark.parametrize(
    "profile,config",
    [
        ("impossible", {}),
        ("quick", {"timing": 5}),
        ("custom", {"timing": 5}),
        ("custom", {"timing": 1}),
        ("custom", {"ports": "custom", "port_list": ""}),
        ("custom", {"ports": "custom", "port_list": "80; rm -rf /"}),
        ("custom", {"ports": "custom", "port_list": "0-10"}),
        ("custom", {"ports": "custom", "port_list": "70000"}),
        ("custom", {"nse_scripts": ["unapproved"]}),
        ("custom", {"nse_scripts": ["../../etc/passwd"]}),
        ("custom", {"nse_scripts": ["--script=evil"]}),
        ("custom", {"nse_profile": "vuln"}),
        ("custom", {"timeout_seconds": 5}),
        ("custom", {"timeout_seconds": 999999}),
        ("custom", {"scan_type": "ack"}),
        ("custom", {"max_retries": 99}),
    ],
)
def test_invalid_configurations_are_rejected(profile: str, config: dict) -> None:
    _normalized, errors, _warnings = normalize_scan_config(profile, config)
    assert errors


def test_quick_profile_ignores_unrelated_options_with_a_warning() -> None:
    normalized, errors, warnings = normalize_scan_config(
        "quick", {"os_detection": True, "ports": "all"}
    )
    assert not errors
    assert normalized["os_detection"] is False
    assert normalized["ports"] == "top100"
    assert len(warnings) >= 2


def test_custom_args_string_is_never_accepted() -> None:
    normalized, errors, warnings = normalize_scan_config(
        "custom", {"args": ["-oN", "/tmp/x", "-sS"]}
    )
    assert not errors
    assert "args" not in normalized
    assert any("args" in warning for warning in warnings)
    argv, _ = build_nmap_argv(normalized, TARGET, XML_PATH, privileged=True)
    assert "-oN" not in argv
    assert "/tmp/x" not in argv


def test_nse_profiles_only_reference_approved_scripts() -> None:
    for name, profile in NSE_PROFILES.items():
        assert profile["scripts"], name
        for script in profile["scripts"]:
            assert script in APPROVED_NSE_SCRIPTS, (name, script)


def test_vuln_checks_are_a_small_reviewed_subset() -> None:
    assert 0 < len(VULN_CHECK_SCRIPTS) <= 12
    for script in VULN_CHECK_SCRIPTS:
        assert APPROVED_NSE_SCRIPTS[script].category == "vuln_check"
        assert APPROVED_NSE_SCRIPTS[script].cves


def test_port_list_validation() -> None:
    assert validate_port_list("22,80,443")[1] is None
    assert validate_port_list("1000-1010")[1] is None
    assert validate_port_list("1000-900")[1] is not None
    assert validate_port_list("22, eighty")[1] is not None
    assert validate_port_list("1-65535")[1] is None
    assert validate_port_list("1-65535,1-65535")[1] is not None
