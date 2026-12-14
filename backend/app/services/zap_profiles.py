"""ZAP scan profiles, safety policy and configuration normalisation.

Mirrors ``nuclei_profiles`` / ``nmap_profiles``: a small set of reviewed scan
profiles, a server-side safety policy for active scanning, strict normalisation
of user-supplied configuration, and deterministic (bounded) derived settings.

No value from the frontend ever reaches the ZAP API unvalidated, and raw ZAP
API component/action names are never accepted from user input.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from app.config import settings

PROFILE_QUICK = "quick"
PROFILE_STANDARD = "standard"
PROFILE_COMPREHENSIVE = "comprehensive"
PROFILE_CUSTOM = "custom"

SCAN_MODE_PASSIVE = "passive"
SCAN_MODE_ACTIVE = "active"

# Plain-language meaning of each scan mode, used by the API/UI so the mode a
# user sees always matches what ZAP actually does:
#   * passive: spider/AJAX crawl + passive analysis. Requests are sent to the
#     target (the crawl), but no attack payloads are injected.
#   * active:  the crawl plus ZAP's active (attack) scanner, which sends attack
#     payloads to every discovered endpoint.
SCAN_MODE_DESCRIPTIONS: Dict[str, str] = {
    SCAN_MODE_PASSIVE: (
        "Passive: crawls the target (spider/AJAX spider) and inspects the "
        "responses it receives. No attack payloads are sent."
    ),
    SCAN_MODE_ACTIVE: (
        "Active: crawls the target, then sends controlled attack payloads to "
        "discovered endpoints using the conservative active-scan policy."
    ),
}

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "label": "Quick",
        "description": (
            "Fast initial web assessment: standard spider with conservative crawl "
            "limits and passive analysis only. No active (attack) scanning."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": min(
            settings.ZAP_QUICK_MAX_TIMEOUT_SECONDS,
            settings.ZAP_EXECUTION_TIMEOUT_SECONDS,
        ),
        "default_scan_mode": SCAN_MODE_PASSIVE,
        "allows_active": False,
        "allowed_overrides": (
            "timeout_seconds",
            "max_crawl_duration_seconds",
            "max_urls",
            "max_depth",
        ),
    },
    PROFILE_STANDARD: {
        "label": "Standard",
        "description": (
            "General web assessment: broader spider and passive analysis with an "
            "optional, explicitly authorized controlled active scan."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": min(
            settings.ZAP_MAX_TIMEOUT_SECONDS,
            settings.ZAP_EXECUTION_TIMEOUT_SECONDS,
        ),
        "default_scan_mode": SCAN_MODE_PASSIVE,
        "allows_active": True,
        "allowed_overrides": (
            "timeout_seconds",
            "scan_mode",
            "enable_spider",
            "max_crawl_duration_seconds",
            "max_urls",
            "max_depth",
            "max_active_scan_duration_seconds",
            "request_rate",
        ),
    },
    PROFILE_COMPREHENSIVE: {
        "label": "Comprehensive",
        "description": (
            "Broad authorized assessment: extended crawling, optional AJAX Spider "
            "and a controlled active scan after explicit authorization."
        ),
        "min_timeout_seconds": 120,
        "max_timeout_seconds": min(
            settings.ZAP_MAX_TIMEOUT_SECONDS,
            settings.ZAP_EXECUTION_TIMEOUT_SECONDS,
        ),
        "default_scan_mode": SCAN_MODE_PASSIVE,
        "allows_active": True,
        "allowed_overrides": (
            "timeout_seconds",
            "scan_mode",
            "enable_spider",
            "enable_ajax_spider",
            "max_crawl_duration_seconds",
            "max_urls",
            "max_depth",
            "max_active_scan_duration_seconds",
            "max_ajax_duration_seconds",
            "request_rate",
        ),
    },
    PROFILE_CUSTOM: {
        "label": "Custom",
        "description": (
            "Explicitly choose scan mode, spider, AJAX Spider, active scanning and "
            "all resource limits. Every value is validated server-side; raw ZAP API "
            "calls and command-line arguments are never accepted."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": min(
            settings.ZAP_MAX_TIMEOUT_SECONDS,
            settings.ZAP_EXECUTION_TIMEOUT_SECONDS,
        ),
        "default_scan_mode": SCAN_MODE_PASSIVE,
        "allows_active": True,
        "allowed_overrides": (
            "timeout_seconds",
            "scan_mode",
            "enable_spider",
            "enable_ajax_spider",
            "enable_active_scan",
            "max_crawl_duration_seconds",
            "max_urls",
            "max_depth",
            "max_active_scan_duration_seconds",
            "max_ajax_duration_seconds",
            "request_rate",
        ),
    },
}


# ---------------------------------------------------------------------------
# Active-scan safety policy
# ---------------------------------------------------------------------------

ACTIVE_POLICY = "Passive-Conservative"

# ZAP active-scan rule IDs excluded from the default conservative policy.
# These rules can cause denial of service, exhaust resources, modify/delete
# data, brute-force authentication or otherwise disrupt the target. Severity
# alone never determines safety: a low-severity rule can still be destructive.
BLOCKED_ACTIVE_SCANNER_IDS: Tuple[str, ...] = (
    "6",      # SQL Injection - generic (can be disruptive) -> kept out of default
    "40018",  # SQL Injection
    "40019",  # SQL Injection (Blind / boolean)
    "40020",  # SQL Injection (Blind / timing)
    "40026",  # Cross Site Scripting (Persistent) -Prime- (state-changing writes)
    "40028",  # LDAP Injection (can enumerate directory)
    "40029",  # XPATH Injection
    "40038",  # Application Error Disclosure via forced errors
    "40039",  # Session fixation via state changes
    "40042",  # External redirect (may need careful scope)
    "10098",  # Cross-Domain Misconfiguration (noisy)
    "20015",  # HTTP Parameter Pollution
    "30001",  # Debug Script (runs payload code)
    "50000",  # Custom payload token fuzzer
    "100022", # Server Side Include
    "40003",  # Session ID in URL rewrite (stateful)
    "40027",  # Remote OS Command Injection ( destructive )
    "40034",  # .htaccess rewrite (file writes)
    "40100",  # Bypass of 40x/50x (auth attempts)
    "40101",  # Session-Id strength via many requests
    "90023",  # Insecure HTTP Method (DELETE/PUT can mutate state)
)

DEFAULT_REQUEST_RATE = 0  # 0 -> use ZAP default pacing

PROFILE_DEFAULTS: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "scan_mode": SCAN_MODE_PASSIVE,
        "enable_spider": True,
        "enable_ajax_spider": False,
        "enable_active_scan": False,
        "max_crawl_duration_seconds": 120,
        "max_urls": 100,
        "max_depth": 5,
        "max_active_scan_duration_seconds": 0,
        "max_ajax_duration_seconds": 0,
        "request_rate": DEFAULT_REQUEST_RATE,
        "timeout_seconds": min(
            settings.ZAP_DEFAULT_TIMEOUT_SECONDS,
            settings.ZAP_QUICK_MAX_TIMEOUT_SECONDS,
            settings.ZAP_EXECUTION_TIMEOUT_SECONDS,
        ),
    },
    PROFILE_STANDARD: {
        "scan_mode": SCAN_MODE_PASSIVE,
        "enable_spider": True,
        "enable_ajax_spider": False,
        "enable_active_scan": False,
        "max_crawl_duration_seconds": settings.ZAP_MAX_CRAWL_DURATION_SECONDS,
        "max_urls": settings.ZAP_MAX_URLS,
        "max_depth": settings.ZAP_MAX_DEPTH,
        "max_active_scan_duration_seconds": settings.ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS,
        "max_ajax_duration_seconds": settings.ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS,
        "request_rate": DEFAULT_REQUEST_RATE,
        "timeout_seconds": min(settings.ZAP_DEFAULT_TIMEOUT_SECONDS, settings.ZAP_EXECUTION_TIMEOUT_SECONDS),
    },
    PROFILE_COMPREHENSIVE: {
        "scan_mode": SCAN_MODE_PASSIVE,
        "enable_spider": True,
        "enable_ajax_spider": False,  # explicit opt-in
        "enable_active_scan": False,  # explicit opt-in
        "max_crawl_duration_seconds": settings.ZAP_MAX_CRAWL_DURATION_SECONDS,
        "max_urls": settings.ZAP_MAX_URLS,
        "max_depth": settings.ZAP_MAX_DEPTH,
        "max_active_scan_duration_seconds": settings.ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS,
        "max_ajax_duration_seconds": settings.ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS,
        "request_rate": DEFAULT_REQUEST_RATE,
        "timeout_seconds": min(settings.ZAP_MAX_TIMEOUT_SECONDS, settings.ZAP_EXECUTION_TIMEOUT_SECONDS),
    },
    PROFILE_CUSTOM: {
        "scan_mode": SCAN_MODE_PASSIVE,
        "enable_spider": True,
        "enable_ajax_spider": False,
        "enable_active_scan": False,
        "max_crawl_duration_seconds": settings.ZAP_MAX_CRAWL_DURATION_SECONDS,
        "max_urls": settings.ZAP_MAX_URLS,
        "max_depth": settings.ZAP_MAX_DEPTH,
        "max_active_scan_duration_seconds": settings.ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS,
        "max_ajax_duration_seconds": settings.ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS,
        "request_rate": DEFAULT_REQUEST_RATE,
        "timeout_seconds": min(settings.ZAP_DEFAULT_TIMEOUT_SECONDS, settings.ZAP_EXECUTION_TIMEOUT_SECONDS),
    },
}


def blocked_active_scanner_ids() -> Tuple[str, ...]:
    return BLOCKED_ACTIVE_SCANNER_IDS


def describe_scan_mode(scan_mode: str, enable_active_scan: bool) -> str:
    """Return the effective, plain-language mode for a normalised config.

    A config is only ever ACTIVE when both the mode and the explicit flag agree
    (``normalize_zap_config`` guarantees this), so the label can never claim
    active scanning that will not happen -- or hide one that will.
    """

    effective = SCAN_MODE_ACTIVE if (scan_mode == SCAN_MODE_ACTIVE and enable_active_scan) else SCAN_MODE_PASSIVE
    return SCAN_MODE_DESCRIPTIONS[effective]


def _as_bool(value: Any, name: str, errors: List[str], default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    errors.append(f"'{name}' must be a boolean")
    return default


def _as_int(
    value: Any,
    name: str,
    errors: List[str],
    default: int,
    minimum: int,
    maximum: int,
) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        errors.append(f"'{name}' must be an integer")
        return default
    if value < minimum or value > maximum:
        errors.append(f"'{name}' must be between {minimum} and {maximum}")
        return default
    return value


def normalize_zap_config(
    profile: str,
    raw: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Validate and normalise a ZAP scan configuration.

    Returns ``(normalized, errors, warnings)``. The caller must refuse to
    execute when ``errors`` is non-empty.
    """

    errors: List[str] = []
    warnings: List[str] = []

    profile_key = str(profile or PROFILE_QUICK).strip().lower()
    if profile_key not in SCAN_PROFILES:
        return (
            dict(PROFILE_DEFAULTS[PROFILE_QUICK]),
            ["profile must be one of: " + ", ".join(SCAN_PROFILES)],
            warnings,
        )

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return dict(PROFILE_DEFAULTS[PROFILE_QUICK]), ["config must be a JSON object"], warnings
    # Reject obvious command/API-injection attempts up front.
    for forbidden_key in ("args", "argv", "command", "shell", "cmd", "zap_api", "component", "action"):
        if forbidden_key in raw:
            warnings.append(
                f"Option '{forbidden_key}' is not permitted and was ignored. "
                "Raw ZAP API calls are never accepted."
            )

    normalized: Dict[str, Any] = {**PROFILE_DEFAULTS[profile_key]}
    normalized["profile"] = profile_key

    allowed = set(SCAN_PROFILES[profile_key]["allowed_overrides"])
    for key in raw:
        if key not in allowed:
            warnings.append(
                f"Option '{key}' is not permitted for the {profile_key} profile and was ignored."
            )

    def permitted(key: str) -> bool:
        return key in allowed

    # --- scan mode / active scanning -------------------------------------
    requested_mode = str(raw.get("scan_mode") or normalized["scan_mode"]).strip().lower()
    if requested_mode not in (SCAN_MODE_PASSIVE, SCAN_MODE_ACTIVE):
        errors.append("scan_mode must be 'passive' or 'active'")
        requested_mode = normalized["scan_mode"]
    normalized["scan_mode"] = requested_mode

    enable_active = _as_bool(
        raw.get("enable_active_scan"), "enable_active_scan", errors,
        bool(normalized["enable_active_scan"]),
    )
    if "enable_active_scan" in raw and permitted("enable_active_scan"):
        normalized["enable_active_scan"] = enable_active

    # Active scanning is opt-in twice: an 'active' scan mode AND an explicit
    # enable_active_scan flag, and only for profiles that allow it.
    profile_allows_active = bool(SCAN_PROFILES[profile_key]["allows_active"])
    active_requested = (requested_mode == SCAN_MODE_ACTIVE) or bool(normalized["enable_active_scan"])
    if active_requested:
        if not profile_allows_active:
            errors.append(
                f"The {profile_key} profile does not permit active scanning. "
                "Choose a Standard, Comprehensive or Custom profile."
            )
            normalized["enable_active_scan"] = False
            normalized["scan_mode"] = SCAN_MODE_PASSIVE
        elif not enable_active:
            warnings.append(
                "Active scan mode requested but enable_active_scan is false; "
                "the scan will run passively only."
            )
            normalized["scan_mode"] = SCAN_MODE_PASSIVE
        else:
            normalized["enable_active_scan"] = True
            normalized["scan_mode"] = SCAN_MODE_ACTIVE

    # --- booleans ---------------------------------------------------------
    if "enable_spider" in raw and permitted("enable_spider"):
        normalized["enable_spider"] = _as_bool(
            raw.get("enable_spider"), "enable_spider", errors, bool(normalized["enable_spider"])
        )
    if "enable_ajax_spider" in raw and permitted("enable_ajax_spider"):
        normalized["enable_ajax_spider"] = _as_bool(
            raw.get("enable_ajax_spider"), "enable_ajax_spider", errors, bool(normalized["enable_ajax_spider"])
        )

    # --- bounded integers -------------------------------------------------
    if "timeout_seconds" in raw and permitted("timeout_seconds"):
        profile_info = SCAN_PROFILES[profile_key]
        normalized["timeout_seconds"] = _as_int(
            raw.get("timeout_seconds"),
            "timeout_seconds",
            errors,
            int(normalized["timeout_seconds"]),
            int(profile_info["min_timeout_seconds"]),
            min(
                min(int(profile_info["max_timeout_seconds"]), int(settings.ZAP_EXECUTION_TIMEOUT_SECONDS)),
                int(settings.ZAP_EXECUTION_TIMEOUT_SECONDS),
            ),
        )
    if "max_crawl_duration_seconds" in raw and permitted("max_crawl_duration_seconds"):
        normalized["max_crawl_duration_seconds"] = _as_int(
            raw.get("max_crawl_duration_seconds"),
            "max_crawl_duration_seconds",
            errors,
            int(normalized["max_crawl_duration_seconds"]),
            10,
            int(settings.ZAP_MAX_CRAWL_DURATION_SECONDS),
        )
    if "max_urls" in raw and permitted("max_urls"):
        normalized["max_urls"] = _as_int(
            raw.get("max_urls"), "max_urls", errors,
            int(normalized["max_urls"]), 1, int(settings.ZAP_MAX_URLS),
        )
    if "max_depth" in raw and permitted("max_depth"):
        normalized["max_depth"] = _as_int(
            raw.get("max_depth"), "max_depth", errors,
            int(normalized["max_depth"]), 1, int(settings.ZAP_MAX_DEPTH),
        )
    if "max_active_scan_duration_seconds" in raw and permitted("max_active_scan_duration_seconds"):
        normalized["max_active_scan_duration_seconds"] = _as_int(
            raw.get("max_active_scan_duration_seconds"),
            "max_active_scan_duration_seconds",
            errors,
            int(normalized["max_active_scan_duration_seconds"]),
            0,
            int(settings.ZAP_MAX_ACTIVE_SCAN_DURATION_SECONDS),
        )
    if "max_ajax_duration_seconds" in raw and permitted("max_ajax_duration_seconds"):
        normalized["max_ajax_duration_seconds"] = _as_int(
            raw.get("max_ajax_duration_seconds"),
            "max_ajax_duration_seconds",
            errors,
            int(normalized["max_ajax_duration_seconds"]),
            0,
            int(settings.ZAP_MAX_AJAX_CRAWL_DURATION_SECONDS),
        )
    if "request_rate" in raw and permitted("request_rate"):
        normalized["request_rate"] = _as_int(
            raw.get("request_rate"), "request_rate", errors,
            int(normalized["request_rate"]), 0, int(settings.ZAP_MAX_REQUEST_RATE),
        )

    # A quick profile can never enable active scanning even if a stale flag arrives.
    if not profile_allows_active:
        normalized["enable_active_scan"] = False

    # Consistency: AJAX Spider without a spider makes little sense but is allowed
    # (AJAX spider performs its own crawl). No error, only recorded.
    return normalized, errors, warnings


def validate_active_scan_authorization(
    *,
    authorization_acknowledged: bool,
    enable_active_scan: bool,
) -> Tuple[bool, List[str]]:
    """Enforce the mandatory active-scan authorization gate."""

    errors: List[str] = []
    if enable_active_scan and not authorization_acknowledged:
        errors.append(
            "Explicit authorization acknowledgement is required before an ACTIVE "
            "scan. Active scanning performs controlled attacks against the target."
        )
    return (not errors), errors
