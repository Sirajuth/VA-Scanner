"""Nuclei scan profiles, template safety policy and argument construction.

Mirrors the Phase 4 ``nmap_profiles`` design: a small set of reviewed scan
profiles, a server-side template safety policy, strict normalisation of
user-supplied configuration and deterministic argument-list construction.

Nothing here ever builds a shell string. Every value that reaches the Nuclei
binary is either a literal defined in this module, an integer clamped to a
bounded range, or a template ID / tag validated against a strict allow-list.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings

PROFILE_QUICK = "quick"
PROFILE_STANDARD = "standard"
PROFILE_COMPREHENSIVE = "comprehensive"
PROFILE_CUSTOM = "custom"

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "label": "Quick",
        "description": (
            "Fast initial assessment: safe HTTP templates, technology and exposure "
            "detection, conservative rate limits and a short timeout."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": settings.NUCLEI_QUICK_MAX_TIMEOUT_SECONDS,
        "allowed_overrides": (
            "timeout_seconds",
            "severities",
            "rate_limit",
            "concurrency",
            "template_ids",
        ),
    },
    PROFILE_STANDARD: {
        "label": "Standard",
        "description": (
            "General assessment: safe HTTP checks, misconfiguration and exposure "
            "checks, selected CVE templates and technology detection."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": settings.NUCLEI_MAX_TIMEOUT_SECONDS,
        "allowed_overrides": (
            "timeout_seconds",
            "severities",
            "rate_limit",
            "concurrency",
            "template_ids",
            "excluded_template_ids",
            "retries",
        ),
    },
    PROFILE_COMPREHENSIVE: {
        "label": "Comprehensive",
        "description": (
            "Broader authorized assessment: expanded safe template selection and "
            "additional CVE checks with higher but still bounded resource limits."
        ),
        "min_timeout_seconds": 120,
        "max_timeout_seconds": settings.NUCLEI_MAX_TIMEOUT_SECONDS,
        "allowed_overrides": (
            "timeout_seconds",
            "severities",
            "rate_limit",
            "concurrency",
            "template_ids",
            "excluded_template_ids",
            "retries",
            "template_tags",
        ),
    },
    PROFILE_CUSTOM: {
        "label": "Custom",
        "description": (
            "Explicitly select severities, tags, template IDs, exclusions, rate "
            "limit, concurrency, timeout and retries. All values are validated "
            "server-side; raw command-line arguments are never accepted."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": settings.NUCLEI_MAX_TIMEOUT_SECONDS,
        "allowed_overrides": (
            "timeout_seconds",
            "severities",
            "template_tags",
            "template_ids",
            "excluded_template_ids",
            "rate_limit",
            "concurrency",
            "retries",
        ),
    },
}

VALID_SEVERITIES: Tuple[str, ...] = ("critical", "high", "medium", "low", "info")
# Aliases accepted from Nuclei output that normalise to a canonical severity.
_SEVERITY_ALIASES = {
    "informational": "info",
    "unknown": "info",
    "": "info",
}

# ---------------------------------------------------------------------------
# Template safety policy
# ---------------------------------------------------------------------------

# Tags that are excluded from every default profile. These correspond to
# intrusive, brute-force, denial-of-service, credential-guessing or otherwise
# service-disrupting template behaviour. Severity alone never determines
# safety: an informational template can still be destructive.
BLOCKED_TEMPLATE_TAGS: Tuple[str, ...] = (
    "dos",
    "fuzz",
    "fuzzing",
    "bruteforce",
    "brute-force",
    "credential-stuffing",
    "password",
    "default-login",
    "intrusive",
    "destructive",
    "exploit",
    "stack-trace",
    "token-spray",
    "api-spray",
    "dns-spray",
)

SCRIPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{0,127}$")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{0,63}$")


def is_blocked_tag(tag: str) -> bool:
    """Return True when a template tag is excluded by the safety policy."""

    return tag.strip().lower() in BLOCKED_TEMPLATE_TAGS


def blocked_tags() -> Tuple[str, ...]:
    """Expose the blocked tag list (surfaced by the API for transparency)."""

    return BLOCKED_TEMPLATE_TAGS


def validate_template_id(template_id: str) -> Tuple[bool, str]:
    """Validate a single template ID against path-traversal / injection rules."""

    if not template_id:
        return False, "Template ID must not be blank"
    if "/" in template_id or "\\" in template_id:
        return False, "Template ID must not contain path separators"
    if ".." in template_id:
        return False, "Template ID must not contain '..'"
    if template_id.startswith("-"):
        return False, "Template ID must not start with '-' (option injection)"
    if any(ch.isspace() for ch in template_id):
        return False, "Template ID must not contain whitespace"
    if not SCRIPT_NAME_RE.match(template_id):
        return False, f"Invalid template ID '{template_id}'"
    return True, ""


def validate_template_tag(tag: str) -> Tuple[bool, str]:
    """Validate a template tag (used for severity/tag filtering)."""

    if not tag:
        return False, "Template tag must not be blank"
    if tag.startswith("-"):
        return False, "Template tag must not start with '-'"
    if any(ch.isspace() for ch in tag):
        return False, "Template tag must not contain whitespace"
    if not TAG_RE.match(tag):
        return False, f"Invalid template tag '{tag}'"
    return True, ""


def template_dir_is_configured() -> bool:
    """Return True when the configured template directory exists."""

    return Path(settings.NUCLEI_TEMPLATE_DIR).is_dir()


def count_installed_templates() -> int:
    """Count ``*.yaml`` templates under the configured template directory."""

    root = Path(settings.NUCLEI_TEMPLATE_DIR)
    if not root.is_dir():
        return 0
    try:
        return sum(1 for _ in root.rglob("*.yaml"))
    except OSError:  # pragma: no cover - unreadable inventory
        return 0


def template_exists(template_id: str) -> Optional[bool]:
    """Best-effort check whether a template ID exists on disk.

    Returns ``None`` when the inventory is unavailable (no directory), so the
    caller can skip rather than hard-fail.
    """

    root = Path(settings.NUCLEI_TEMPLATE_DIR)
    if not root.is_dir():
        return None
    return template_id in {p.stem for p in root.rglob("*.yaml")}


PROFILE_DEFAULTS: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "severities": ["medium", "high", "critical"],
        "template_tags": [],
        "template_ids": [],
        "excluded_template_ids": [],
        "rate_limit": settings.NUCLEI_DEFAULT_RATE_LIMIT,
        "concurrency": settings.NUCLEI_DEFAULT_CONCURRENCY,
        # Job wall-clock budget. Quick keeps the FULL template set (no coverage
        # is sacrificed); the budget reflects how long a complete run can
        # legitimately take so it is not killed mid-scan.
        "timeout_seconds": min(
            settings.NUCLEI_DEFAULT_TIMEOUT_SECONDS,
            settings.NUCLEI_QUICK_MAX_TIMEOUT_SECONDS,
        ),
        "request_timeout_seconds": settings.NUCLEI_PER_REQUEST_TIMEOUT_SECONDS,
        "retries": 1,
    },
    PROFILE_STANDARD: {
        "severities": ["low", "medium", "high", "critical"],
        "template_tags": ["cve", "misconfig", "exposure", "tech"],
        "template_ids": [],
        "excluded_template_ids": [],
        "rate_limit": settings.NUCLEI_DEFAULT_RATE_LIMIT,
        "concurrency": settings.NUCLEI_DEFAULT_CONCURRENCY,
        "timeout_seconds": settings.NUCLEI_DEFAULT_TIMEOUT_SECONDS,
        "request_timeout_seconds": settings.NUCLEI_PER_REQUEST_TIMEOUT_SECONDS,
        "retries": 1,
    },
    PROFILE_COMPREHENSIVE: {
        "severities": ["info", "low", "medium", "high", "critical"],
        "template_tags": ["cve", "misconfig", "exposure", "tech", "config"],
        "template_ids": [],
        "excluded_template_ids": [],
        "rate_limit": min(150, settings.NUCLEI_MAX_RATE_LIMIT),
        "concurrency": min(10, settings.NUCLEI_MAX_CONCURRENCY),
        "timeout_seconds": settings.NUCLEI_DEFAULT_TIMEOUT_SECONDS,
        "request_timeout_seconds": settings.NUCLEI_PER_REQUEST_TIMEOUT_SECONDS,
        "retries": 2,
    },
    PROFILE_CUSTOM: {
        "severities": ["medium", "high", "critical"],
        "template_tags": [],
        "template_ids": [],
        "excluded_template_ids": [],
        "rate_limit": settings.NUCLEI_DEFAULT_RATE_LIMIT,
        "concurrency": settings.NUCLEI_DEFAULT_CONCURRENCY,
        "timeout_seconds": settings.NUCLEI_DEFAULT_TIMEOUT_SECONDS,
        "request_timeout_seconds": settings.NUCLEI_PER_REQUEST_TIMEOUT_SECONDS,
        "retries": 1,
    },

}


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


def _normalise_severity_list(raw: Any, errors: List[str]) -> List[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
        errors.append("severities must be a list of severity names")
        return []
    cleaned: List[str] = []
    for item in raw:
        sev = item.strip().lower()
        sev = _SEVERITY_ALIASES.get(sev, sev)
        if sev not in VALID_SEVERITIES:
            errors.append(f"Invalid severity '{item}'")
            continue
        if sev not in cleaned:
            cleaned.append(sev)
    return cleaned


def normalize_nuclei_config(
    profile: str,
    raw: Optional[Dict[str, Any]],
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Validate and normalise a Nuclei scan configuration.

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
    # Reject obvious command-injection attempts up front.
    for forbidden_key in ("args", "argv", "command", "shell", "cmd", "templates"):
        if forbidden_key in raw:
            warnings.append(
                f"Option '{forbidden_key}' is not permitted and was ignored. "
                "Raw command-line arguments are never accepted."
            )

    normalized: Dict[str, Any] = {
        **PROFILE_DEFAULTS[profile_key],
        "template_ids": [],
        "excluded_template_ids": [],
    }
    normalized["profile"] = profile_key

    allowed = set(SCAN_PROFILES[profile_key]["allowed_overrides"])
    for key in raw:
        if key not in allowed:
            defaults = PROFILE_DEFAULTS[profile_key]
            if key in defaults:
                # The value IS applied -- it comes from the profile default.
                warnings.append(
                    f"Option '{key}' cannot be overridden for the {profile_key} "
                    f"profile; the profile default ({defaults[key]!r}) was used."
                )
            else:
                warnings.append(
                    f"Option '{key}' is not recognised for the {profile_key} "
                    "profile and was ignored."
                )

    def permitted(key: str) -> bool:
        return key in allowed

    # --- severities -------------------------------------------------------
    if "severities" in raw and permitted("severities"):
        cleaned = _normalise_severity_list(raw.get("severities"), errors)
        if cleaned:
            normalized["severities"] = cleaned

    # --- template tags ----------------------------------------------------
    if "template_tags" in raw and permitted("template_tags"):
        tags_raw = raw.get("template_tags") or []
        if isinstance(tags_raw, str):
            tags_raw = [tags_raw]
        if not isinstance(tags_raw, list) or any(
            not isinstance(item, str) for item in tags_raw
        ):
            errors.append("template_tags must be a list of tag names")
        else:
            cleaned_tags: List[str] = []
            for tag in tags_raw:
                tag = tag.strip().lower()
                ok, message = validate_template_tag(tag)
                if not ok:
                    errors.append(message)
                    continue
                if is_blocked_tag(tag):
                    errors.append(
                        f"Template tag '{tag}' is excluded by the template safety "
                        "policy"
                    )
                    continue
                if tag not in cleaned_tags:
                    cleaned_tags.append(tag)
            normalized["template_tags"] = cleaned_tags

    # --- template IDs -----------------------------------------------------
    if "template_ids" in raw and permitted("template_ids"):
        ids_raw = raw.get("template_ids") or []
        if isinstance(ids_raw, str):
            ids_raw = [ids_raw]
        if not isinstance(ids_raw, list) or any(
            not isinstance(item, str) for item in ids_raw
        ):
            errors.append("template_ids must be a list of template IDs")
        elif len(ids_raw) > settings.NUCLEI_MAX_TEMPLATE_IDS:
            errors.append(
                f"template_ids may contain at most {settings.NUCLEI_MAX_TEMPLATE_IDS} entries"
            )
        else:
            cleaned_ids: List[str] = []
            for template_id in ids_raw:
                template_id = template_id.strip()
                ok, message = validate_template_id(template_id)
                if not ok:
                    errors.append(message)
                    continue
                if template_id not in cleaned_ids:
                    cleaned_ids.append(template_id)
            normalized["template_ids"] = cleaned_ids

    # --- excluded template IDs -------------------------------------------
    if "excluded_template_ids" in raw and permitted("excluded_template_ids"):
        excl_raw = raw.get("excluded_template_ids") or []
        if isinstance(excl_raw, str):
            excl_raw = [excl_raw]
        if not isinstance(excl_raw, list) or any(
            not isinstance(item, str) for item in excl_raw
        ):
            errors.append("excluded_template_ids must be a list of template IDs")
        elif len(excl_raw) > settings.NUCLEI_MAX_TEMPLATE_IDS:
            errors.append(
                f"excluded_template_ids may contain at most "
                f"{settings.NUCLEI_MAX_TEMPLATE_IDS} entries"
            )
        else:
            cleaned_excl: List[str] = []
            for template_id in excl_raw:
                template_id = template_id.strip()
                ok, message = validate_template_id(template_id)
                if not ok:
                    errors.append(message)
                    continue
                if template_id not in cleaned_excl:
                    cleaned_excl.append(template_id)
            normalized["excluded_template_ids"] = cleaned_excl

    # --- bounded integers -------------------------------------------------
    if "rate_limit" in raw and permitted("rate_limit"):
        normalized["rate_limit"] = _as_int(
            raw.get("rate_limit"),
            "rate_limit",
            errors,
            int(normalized["rate_limit"]),
            1,
            int(settings.NUCLEI_MAX_RATE_LIMIT),
        )
    if "concurrency" in raw and permitted("concurrency"):
        normalized["concurrency"] = _as_int(
            raw.get("concurrency"),
            "concurrency",
            errors,
            int(normalized["concurrency"]),
            1,
            int(settings.NUCLEI_MAX_CONCURRENCY),
        )
    if "retries" in raw and permitted("retries"):
        normalized["retries"] = _as_int(
            raw.get("retries"),
            "retries",
            errors,
            int(normalized["retries"]),
            0,
            int(settings.NUCLEI_MAX_RETRIES),
        )
    if "timeout_seconds" in raw and permitted("timeout_seconds"):
        profile_info = SCAN_PROFILES[profile_key]
        normalized["timeout_seconds"] = _as_int(
            raw.get("timeout_seconds"),
            "timeout_seconds",
            errors,
            int(normalized["timeout_seconds"]),
            int(profile_info["min_timeout_seconds"]),
            int(profile_info["max_timeout_seconds"]),
        )

    return normalized, errors, warnings


def build_nuclei_argv(
    normalized: Dict[str, Any],
    target: str,
    output_path: str,
) -> Tuple[List[str], List[str]]:
    """Build a safe Nuclei argument list from a normalised configuration.

    The returned argv never contains a shell metacharacter-bearing value and is
    always executed with ``shell=False``. Every argument is either a literal
    defined here or a value validated by :func:`normalize_nuclei_config`.
    """

    warnings: List[str] = []
    argv: List[str] = [
        settings.NUCLEI_BINARY,
        "-u",
        target,
        "-jsonl",
        "-o",
        output_path,
        "-silent",
        "-no-color",
        # Nuclei does NOT search a default directory inside the worker image, so
        # the configured template directory must always be passed explicitly.
        # Without this Nuclei exits with "no templates provided for scan".
        "-t",
        settings.NUCLEI_TEMPLATE_DIR,
    ]

    # Output to both stdout (JSONL) and the file so partial output survives.
    severities = normalized.get("severities") or []
    if severities:
        argv.extend(["-severity", ",".join(severities)])

    template_ids = normalized.get("template_ids") or []
    if template_ids:
        # One ``-t`` per ID avoids any comma/whitespace ambiguity.
        for template_id in template_ids:
            argv.extend(["-t", template_id])

    template_tags = normalized.get("template_tags") or []
    if template_tags and not template_ids:
        argv.extend(["-tags", ",".join(template_tags)])

    excluded = normalized.get("excluded_template_ids") or []
    if excluded:
        # ``-etags`` takes TAGS, never template IDs: passing IDs there silently
        # excluded nothing because a template ID is not a tag. The Nuclei option
        # that drops templates by ID is ``-eid`` / ``-exclude-id`` (verified
        # against Nuclei v3.11.1 ``nuclei -h``). ``-et`` / ``-exclude-templates``
        # is path-based, so it must not be used with bare IDs.
        for template_id in excluded:
            argv.extend(["-eid", template_id])

    # Always exclude blocked tags as a defence-in-depth measure, regardless of
    # the requested profile, so an operator cannot accidentally enable them.
    # Kept on its own flag so user template-ID exclusions and the blocked-tag
    # policy never overwrite each other (Nuclei keeps only the last occurrence
    # of a repeated flag).
    argv.extend(["-etags", ",".join(BLOCKED_TEMPLATE_TAGS)])

    argv.extend(["-rate-limit", str(int(normalized.get("rate_limit", 100)))])
    argv.extend(["-c", str(int(normalized.get("concurrency", 5)))])
    retries = int(normalized.get("retries", 1))
    if retries > 0:
        argv.extend(["-retries", str(retries)])
    # ``-timeout`` is Nuclei's PER-REQUEST timeout (how long ONE HTTP request
    # may take). It is deliberately NOT the job wall-clock budget, which is
    # enforced separately by the worker. Conflating the two caused healthy,
    # progressing scans to be killed at the job budget.
    argv.extend(
        [
            "-timeout",
            str(int(normalized.get("request_timeout_seconds", settings.NUCLEI_PER_REQUEST_TIMEOUT_SECONDS))),
        ]
    )
    # No interactive prompts, no update during a scan.
    argv.extend(["-no-interactsh", "-duc", "-disable-update-check"])
    return argv, warnings
