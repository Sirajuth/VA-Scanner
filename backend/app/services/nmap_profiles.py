"""Nmap scan profiles, approved NSE scripts and safe argument construction.

This module is the single source of truth for:

* the three supported scan profiles (``quick``, ``full``, ``custom``),
* the NSE allowlist and the predefined safe NSE profiles,
* server-side validation/normalisation of user supplied scan configuration,
* conversion of a validated configuration into an argument list.

Nothing in here builds a shell string. Every value that reaches the Nmap binary
is either a literal defined in this module, an integer, a value validated against
a strict pattern, or a script name that exists in ``APPROVED_NSE_SCRIPTS``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.config import settings

# ---------------------------------------------------------------------------
# Scan profiles
# ---------------------------------------------------------------------------

PROFILE_QUICK = "quick"
PROFILE_FULL = "full"
PROFILE_CUSTOM = "custom"

SCAN_PROFILES: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "label": "Quick Scan",
        "description": (
            "Fast reconnaissance: TCP connect port discovery on the most common "
            "ports, light service/version detection and XML output."
        ),
        "min_timeout_seconds": 30,
        "max_timeout_seconds": 900,
        "allowed_overrides": ("timeout_seconds", "nse_profile"),
    },
    PROFILE_FULL: {
        "label": "Full Scan",
        "description": (
            "Comprehensive assessment: full TCP port range, full service/version "
            "detection, OS detection where permitted and an approved NSE profile."
        ),
        "min_timeout_seconds": 60,
        "max_timeout_seconds": 3600,
        "allowed_overrides": (
            "timeout_seconds",
            "nse_profile",
            "nse_scripts",
            "os_detection",
            "max_retries",
        ),
    },
    PROFILE_CUSTOM: {
        "label": "Custom Scan",
        "description": (
            "Structured customisation of ports, detection options, timing, NSE "
            "profile and timeout. Raw command strings are never accepted."
        ),
        "min_timeout_seconds": 30,
        "max_timeout_seconds": 3600,
        "allowed_overrides": (
            "ports",
            "port_list",
            "service_detection",
            "version_intensity",
            "os_detection",
            "timing",
            "scan_type",
            "nse_profile",
            "nse_scripts",
            "timeout_seconds",
            "max_retries",
            "dns_resolution",
            "host_discovery",
        ),
    },
}

DEFAULT_CONFIG: Dict[str, Any] = {
    "ports": "top100",
    "port_list": None,
    "service_detection": True,
    "version_intensity": 5,
    "os_detection": False,
    "timing": 4,
    "scan_type": "connect",
    "nse_profile": None,
    "nse_scripts": [],
    "timeout_seconds": settings.NMAP_DEFAULT_TIMEOUT_SECONDS,
    "max_retries": 2,
    "dns_resolution": True,
    "host_discovery": False,
}

PORT_PRESETS = ("top100", "top1000", "all", "custom")

TIMING_MIN, TIMING_MAX = 2, 4
MAX_PORT_LIST_ENTRIES = 2048
MAX_EXTRA_SCRIPTS = 20


# ---------------------------------------------------------------------------
# NSE allowlist
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NseScript:
    """An explicitly reviewed NSE script that the platform may execute."""

    script_id: str
    summary: str
    category: str  # discovery | safe | vuln_check
    title: Optional[str] = None
    severity: Optional[str] = None
    description: Optional[str] = None
    remediation: Optional[str] = None
    cves: Tuple[str, ...] = ()


APPROVED_NSE_SCRIPTS: Dict[str, NseScript] = {
    # --- discovery / information gathering -------------------------------
    "banner": NseScript("banner", "Reads service banners.", "discovery"),
    "dns-nsid": NseScript("dns-nsid", "Retrieves DNS NSID information.", "discovery"),
    "nbstat": NseScript("nbstat", "Retrieves NetBIOS name information.", "discovery"),
    "smb-os-discovery": NseScript(
        "smb-os-discovery", "Discovers OS, computer name and domain over SMB.", "discovery"
    ),
    "http-title": NseScript(
        "http-title", "Shows the title of the default page of a web server.", "discovery"
    ),
    "http-server-header": NseScript(
        "http-server-header", "Shows the Server header of an HTTP response.", "discovery"
    ),
    "http-generator": NseScript(
        "http-generator", "Shows the generator meta tag of a web page.", "discovery"
    ),
    "http-favicon": NseScript(
        "http-favicon", "Identifies applications by their favicon.", "discovery"
    ),
    "http-robots.txt": NseScript(
        "http-robots.txt", "Retrieves robots.txt entries.", "discovery"
    ),
    "ssh-hostkey": NseScript("ssh-hostkey", "Shows SSH host keys.", "discovery"),
    "ssl-cert": NseScript(
        "ssl-cert", "Retrieves and summarises the TLS certificate.", "discovery"
    ),
    "rpcinfo": NseScript(
        "rpcinfo", "Lists RPC services registered with portmapper.", "discovery"
    ),
    # --- safe configuration checks ---------------------------------------
    "http-headers": NseScript("http-headers", "Shows HTTP response headers.", "safe"),
    "http-methods": NseScript(
        "http-methods", "Enumerates supported HTTP methods (OPTIONS).", "safe",
        title="HTTP methods enumerated", severity="informational",
    ),
    "http-cookie-flags": NseScript(
        "http-cookie-flags", "Checks cookie flags (Secure/HttpOnly).", "safe",
        title="Insecure cookie flags", severity="low",
        description="One or more cookies were set without the Secure and/or HttpOnly flags.",
        remediation="Set the Secure and HttpOnly flags on session cookies.",
    ),
    "http-security-headers": NseScript(
        "http-security-headers", "Checks for common HTTP security headers.", "safe",
        title="Missing HTTP security headers", severity="low",
        description="The web server does not return one or more recommended HTTP security headers.",
        remediation="Add HSTS, CSP, X-Content-Type-Options and related security headers.",
    ),
    "smb-security-mode": NseScript(
        "smb-security-mode", "Shows SMB signing and authentication settings.", "safe",
    ),
    "smb2-security-mode": NseScript(
        "smb2-security-mode", "Shows SMB2 signing requirements.", "safe",
        title="SMB2 signing not required", severity="low",
        description="The SMB2 service does not require message signing.",
        remediation="Require SMB signing on the server and clients.",
    ),
    "ssl-enum-ciphers": NseScript(
        "ssl-enum-ciphers", "Enumerates supported TLS cipher suites.", "safe",
    ),
    "ssl-dh-params": NseScript(
        "ssl-dh-params", "Checks Diffie-Hellman parameters.", "safe",
        title="Weak or non-standard Diffie-Hellman parameters", severity="medium",
        description="The TLS service negotiated weak or non-standard Diffie-Hellman parameters.",
        remediation="Use 2048-bit or larger DH parameters from a trusted group.",
    ),
    "ssl-known-key": NseScript(
        "ssl-known-key", "Checks for known compromised TLS keys.", "safe",
        title="Known TLS private key", severity="high",
        description="The TLS certificate uses a private key known to be compromised.",
        remediation="Replace the affected certificate and private key immediately.",
    ),
    "ssh-auth-methods": NseScript(
        "ssh-auth-methods", "Lists supported SSH authentication methods.", "safe",
    ),
    "ssh2-enum-algos": NseScript(
        "ssh2-enum-algos", "Enumerates SSH2 algorithms.", "safe",
    ),
    # --- reviewed vulnerability checks (non-exploiting) -------------------
    "ssl-heartbleed": NseScript(
        "ssl-heartbleed", "Checks for the OpenSSL Heartbleed vulnerability.", "vuln_check",
        title="OpenSSL Heartbleed (CVE-2014-0160)",
        severity="high",
        description=(
            "The TLS service appears vulnerable to CVE-2014-0160 (Heartbleed), which "
            "allows leaking of process memory including private keys."
        ),
        remediation="Upgrade OpenSSL to a fixed release and replace certificates and keys.",
        cves=("CVE-2014-0160",),
    ),
    "ssl-poodle": NseScript(
        "ssl-poodle", "Checks for the POODLE TLS padding oracle (CVE-2014-3566).", "vuln_check",
        title="SSL POODLE (CVE-2014-3566)",
        severity="medium",
        description=(
            "The TLS service supports SSLv3 and appears vulnerable to the POODLE "
            "padding oracle attack."
        ),
        remediation="Disable SSLv3 on the service.",
        cves=("CVE-2014-3566",),
    ),
    "ssl-ccs-injection": NseScript(
        "ssl-ccs-injection", "Checks for the OpenSSL CCS injection issue (CVE-2014-0224).", "vuln_check",
        title="OpenSSL CCS injection (CVE-2014-0224)",
        severity="high",
        description=(
            "The TLS service appears vulnerable to CVE-2014-0224, allowing a "
            "man-in-the-middle to downgrade and decrypt traffic."
        ),
        remediation="Upgrade OpenSSL to a fixed release.",
        cves=("CVE-2014-0224",),
    ),
    "http-shellshock": NseScript(
        "http-shellshock", "Checks for the Shellshock CGI vulnerability (CVE-2014-6271).", "vuln_check",
        title="Shellshock (CVE-2014-6271)",
        severity="critical",
        description=(
            "A CGI script on the web server appears vulnerable to the Bash "
            "Shellshock environment variable injection issue."
        ),
        remediation="Patch Bash and remove unnecessary CGI scripts.",
        cves=("CVE-2014-6271",),
    ),
    "smb-vuln-ms17-010": NseScript(
        "smb-vuln-ms17-010", "Checks for MS17-010 (EternalBlue) exposure.", "vuln_check",
        title="SMBv1 MS17-010 (CVE-2017-0143)",
        severity="critical",
        description=(
            "The SMB service appears vulnerable to MS17-010, which allows remote code "
            "execution (EternalBlue)."
        ),
        remediation="Apply Microsoft security bulletin MS17-010 and disable SMBv1.",
        cves=("CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145"),
    ),
    "smb-vuln-ms08-067": NseScript(
        "smb-vuln-ms08-067", "Checks for MS08-067 exposure.", "vuln_check",
        title="SMB MS08-067 (CVE-2008-4250)",
        severity="critical",
        description=(
            "The SMB service appears vulnerable to MS08-067, which allows remote code "
            "execution."
        ),
        remediation="Apply Microsoft security bulletin MS08-067.",
        cves=("CVE-2008-4250",),
    ),
    "smb-vuln-ms10-054": NseScript(
        "smb-vuln-ms10-054", "Checks for MS10-054 SMB pool corruption exposure.", "vuln_check",
        title="SMB MS10-054 (CVE-2010-2550)",
        severity="high",
        description="The SMB service appears vulnerable to MS10-054.",
        remediation="Apply Microsoft security bulletin MS10-054.",
        cves=("CVE-2010-2550",),
    ),
    "smb-vuln-ms10-061": NseScript(
        "smb-vuln-ms10-061", "Checks for MS10-061 print spooler exposure.", "vuln_check",
        title="SMB print spooler MS10-061 (CVE-2010-2729)",
        severity="high",
        description="The SMB print spooler appears vulnerable to MS10-061.",
        remediation="Apply Microsoft security bulletin MS10-061.",
        cves=("CVE-2010-2729",),
    ),
    "smb-vuln-cve2009-3103": NseScript(
        "smb-vuln-cve2009-3103", "Checks for CVE-2009-3103 SMB exposure.", "vuln_check",
        title="SMB CVE-2009-3103",
        severity="high",
        description="The SMB service appears vulnerable to CVE-2009-3103.",
        remediation="Apply the vendor patch for CVE-2009-3103.",
        cves=("CVE-2009-3103",),
    ),
}


NSE_PROFILES: Dict[str, Dict[str, Any]] = {
    "discovery": {
        "label": "Discovery",
        "description": "Non-intrusive host and service metadata collection.",
        "scripts": [
            "banner",
            "dns-nsid",
            "nbstat",
            "smb-os-discovery",
            "http-title",
            "http-server-header",
            "http-generator",
            "http-favicon",
            "http-robots.txt",
            "ssh-hostkey",
            "ssl-cert",
        ],
    },
    "safe": {
        "label": "Safe",
        "description": (
            "Discovery plus read-only configuration checks (headers, cookies, SMB "
            "signing, TLS cipher and DH parameter enumeration)."
        ),
        "scripts": [
            "banner",
            "smb-os-discovery",
            "http-title",
            "http-server-header",
            "http-headers",
            "http-methods",
            "http-cookie-flags",
            "http-security-headers",
            "smb-security-mode",
            "smb2-security-mode",
            "ssl-cert",
            "ssl-enum-ciphers",
            "ssl-dh-params",
            "ssl-known-key",
            "ssh-hostkey",
            "ssh-auth-methods",
        ],
    },
    "service_detection": {
        "label": "Service Detection",
        "description": "Banner and service metadata collection to complement -sV.",
        "scripts": [
            "banner",
            "http-headers",
            "http-title",
            "http-server-header",
            "ssl-cert",
            "ssh-hostkey",
            "smb-os-discovery",
            "dns-nsid",
            "rpcinfo",
        ],
    },
    "vuln_checks": {
        "label": "Vulnerability Checks (reviewed only)",
        "description": (
            "A small, explicitly reviewed set of non-exploiting NSE vulnerability "
            "checks. The full Nmap 'vuln' category is never executed."
        ),
        "scripts": [
            "ssl-heartbleed",
            "ssl-poodle",
            "ssl-ccs-injection",
            "http-shellshock",
            "smb-vuln-ms17-010",
            "smb-vuln-ms08-067",
            "smb-vuln-ms10-054",
            "smb-vuln-ms10-061",
            "smb-vuln-cve2009-3103",
        ],
    },
}

VULN_CHECK_SCRIPTS = frozenset(
    name for name, meta in APPROVED_NSE_SCRIPTS.items() if meta.category == "vuln_check"
)

_SCRIPT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_PORT_ENTRY_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?$")


@lru_cache(maxsize=1)
def installed_nse_scripts() -> frozenset[str]:
    """Return the NSE script inventory of the execution environment."""

    candidates = [
        settings.NMAP_SCRIPT_DIR,
        "/usr/share/nmap/scripts",
        "/usr/local/share/nmap/scripts",
    ]
    names: set[str] = set()
    for candidate in candidates:
        path = Path(candidate)
        if not path.is_dir():
            continue
        try:
            names.update(p.stem for p in path.glob("*.nse"))
        except OSError:  # pragma: no cover - unreadable inventory
            continue
    return frozenset(names)


def clear_nse_inventory_cache() -> None:
    """Clear the cached NSE inventory (used by tests and health checks)."""

    installed_nse_scripts.cache_clear()




# ---------------------------------------------------------------------------
# Configuration validation / normalisation
# ---------------------------------------------------------------------------

PROFILE_DEFAULTS: Dict[str, Dict[str, Any]] = {
    PROFILE_QUICK: {
        "ports": "top100",
        "port_list": None,
        "service_detection": True,
        "version_intensity": 2,
        "os_detection": False,
        "timing": 4,
        "scan_type": "connect",
        "nse_profile": None,
        "nse_scripts": [],
        "timeout_seconds": 300,
        "max_retries": 2,
        "dns_resolution": True,
        "host_discovery": False,
    },
    PROFILE_FULL: {
        "ports": "all",
        "port_list": None,
        "service_detection": True,
        "version_intensity": 7,
        "os_detection": settings.NMAP_ALLOW_OS_DETECTION,
        "timing": 3,
        "scan_type": "connect",
        "nse_profile": "service_detection",
        "nse_scripts": [],
        "timeout_seconds": 1800,
        "max_retries": 3,
        "dns_resolution": True,
        "host_discovery": False,
    },
    PROFILE_CUSTOM: dict(DEFAULT_CONFIG),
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


def validate_port_list(port_list: Any) -> Tuple[Optional[str], Optional[str]]:
    """Validate a custom port specification such as ``22,80,443,1000-1010``."""

    if not isinstance(port_list, str) or not port_list.strip():
        return None, "port_list must be a non-empty string"
    if len(port_list) > 1024:
        return None, "port_list is too long"
    if any(ch.isspace() for ch in port_list):
        return None, "port_list must not contain whitespace"

    entries = port_list.split(",")
    if len(entries) > MAX_PORT_LIST_ENTRIES:
        return None, f"port_list may contain at most {MAX_PORT_LIST_ENTRIES} entries"

    total = 0
    normalized: List[str] = []
    for entry in entries:
        if not _PORT_ENTRY_RE.match(entry):
            return None, f"invalid port entry '{entry}'"
        if "-" in entry:
            start_text, end_text = entry.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start < 1 or end > 65535 or start > end:
                return None, f"invalid port range '{entry}'"
            total += end - start + 1
        else:
            port = int(entry)
            if port < 1 or port > 65535:
                return None, f"invalid port '{entry}'"
            total += 1
        normalized.append(entry)
    if total > 65535:
        return None, "port_list selects too many ports"
    return ",".join(normalized), None


def script_availability(script_id: str) -> Optional[bool]:
    """Return True/False when the inventory is known, otherwise None."""

    inventory = installed_nse_scripts()
    if not inventory:
        return None
    return script_id in inventory


def resolve_nse_scripts(
    nse_profile: Optional[str], extra_scripts: List[str]
) -> Tuple[List[str], List[str]]:
    """Return (ordered unique approved script list, availability warnings).

    Profile scripts are added first, then extra scripts. Unavailable scripts are
    kept so the operator sees the warning, but never removed silently.
    """

    ordered: List[str] = []
    warnings: List[str] = []
    if nse_profile:
        profile = NSE_PROFILES.get(nse_profile)
        if not profile:
            raise ValueError(f"Unknown NSE profile '{nse_profile}'")
        for script in profile["scripts"]:
            if script not in ordered:
                ordered.append(script)
    for script in extra_scripts:
        if script not in APPROVED_NSE_SCRIPTS:
            raise ValueError(f"NSE script '{script}' is not in the approved allowlist")
        if script not in ordered:
            ordered.append(script)

    for script in ordered:
        if script_availability(script) is False:
            warnings.append(
                f"NSE script '{script}' is approved but not installed in the scanner "
                "image; it will be skipped."
            )
    return ordered, warnings


def normalize_scan_config(
    profile: Optional[str], raw: Optional[Dict[str, Any]]
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Validate and normalise user-supplied scan configuration.

    Returns ``(normalized, errors, warnings)``. The caller must refuse to execute
    Nmap when ``errors`` is non-empty.
    """

    errors: List[str] = []
    warnings: List[str] = []

    profile_key = str(profile or PROFILE_QUICK).strip().lower()
    if profile_key not in SCAN_PROFILES:
        return (
            dict(DEFAULT_CONFIG),
            ["profile must be one of: " + ", ".join(SCAN_PROFILES)],
            warnings,
        )

    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        return dict(DEFAULT_CONFIG), ["config must be a JSON object"], warnings
    if any(not isinstance(key, str) for key in raw):
        return dict(DEFAULT_CONFIG), ["config keys must be strings"], warnings

    normalized: Dict[str, Any] = {**PROFILE_DEFAULTS[profile_key], "nse_scripts": []}
    normalized["profile"] = profile_key

    allowed = set(SCAN_PROFILES[profile_key]["allowed_overrides"])
    for key in raw:
        if key not in allowed:
            warnings.append(
                f"Option '{key}' is not permitted for the {profile_key} profile and "
                "was ignored."
            )

    def permitted(key: str) -> bool:
        return key in allowed

    if "ports" in raw and permitted("ports"):
        ports = str(raw.get("ports") or "").strip().lower()
        if ports not in PORT_PRESETS:
            errors.append("ports must be one of: " + ", ".join(PORT_PRESETS))
        else:
            normalized["ports"] = ports

    if "port_list" in raw and permitted("port_list"):
        port_list, error = validate_port_list(raw.get("port_list"))
        if error:
            errors.append(error)
        else:
            normalized["port_list"] = port_list

    if normalized["ports"] == "custom" and not normalized.get("port_list"):
        errors.append("port_list is required when ports='custom'")

    if "service_detection" in raw and permitted("service_detection"):
        normalized["service_detection"] = _as_bool(
            raw.get("service_detection"), "service_detection", errors,
            normalized["service_detection"],
        )
    if "version_intensity" in raw and permitted("version_intensity"):
        normalized["version_intensity"] = _as_int(
            raw.get("version_intensity"), "version_intensity", errors,
            normalized["version_intensity"], 0,
            int(settings.NMAP_MAX_VERSION_INTENSITY),
        )
    if "os_detection" in raw and permitted("os_detection"):
        normalized["os_detection"] = _as_bool(
            raw.get("os_detection"), "os_detection", errors,
            normalized["os_detection"],
        )
    if normalized["os_detection"] and not settings.NMAP_ALLOW_OS_DETECTION:
        errors.append("OS detection is disabled on this deployment")

    if "timing" in raw:
        requested_timing = _as_int(
            raw.get("timing"), "timing", errors, normalized["timing"],
            TIMING_MIN, TIMING_MAX,
        )
        if permitted("timing"):
            normalized["timing"] = requested_timing
    if "scan_type" in raw and permitted("scan_type"):
        scan_type = str(raw.get("scan_type") or "").strip().lower()
        if scan_type not in {"connect", "syn"}:
            errors.append("scan_type must be 'connect' or 'syn'")
        else:
            normalized["scan_type"] = scan_type
    if normalized["scan_type"] == "syn" and not settings.NMAP_ALLOW_SYN_SCAN:
        errors.append("SYN scanning is disabled on this deployment")
    if profile_key == PROFILE_QUICK:
        normalized["scan_type"] = "connect"

    if "nse_profile" in raw and permitted("nse_profile"):
        nse_profile = raw.get("nse_profile")
        if nse_profile is None or nse_profile == "":
            normalized["nse_profile"] = None
        elif (
            not isinstance(nse_profile, str)
            or nse_profile.strip().lower() not in NSE_PROFILES
        ):
            errors.append("nse_profile must be one of: " + ", ".join(NSE_PROFILES))
        else:
            normalized["nse_profile"] = nse_profile.strip().lower()

    if "nse_scripts" in raw and permitted("nse_scripts"):
        extra = raw.get("nse_scripts")
        if extra is None:
            extra = []
        if not isinstance(extra, list) or any(
            not isinstance(item, str) for item in extra
        ):
            errors.append("nse_scripts must be a list of script names")
        elif len(extra) > MAX_EXTRA_SCRIPTS:
            errors.append(
                f"nse_scripts may contain at most {MAX_EXTRA_SCRIPTS} entries"
            )
        else:
            cleaned: List[str] = []
            for script in extra:
                name = script.strip()
                if not _SCRIPT_NAME_RE.match(name):
                    errors.append(f"invalid NSE script name '{script}'")
                    continue
                if name not in APPROVED_NSE_SCRIPTS:
                    errors.append(f"NSE script '{name}' is not in the approved allowlist")
                    continue
                if name not in cleaned:
                    cleaned.append(name)
            normalized["nse_scripts"] = cleaned

    if "timeout_seconds" in raw and permitted("timeout_seconds"):
        profile_info = SCAN_PROFILES[profile_key]
        minimum = int(profile_info["min_timeout_seconds"])
        maximum = min(
            int(profile_info["max_timeout_seconds"]),
            int(settings.NMAP_MAX_TIMEOUT_SECONDS),
        )
        normalized["timeout_seconds"] = _as_int(
            raw.get("timeout_seconds"), "timeout_seconds", errors,
            int(normalized["timeout_seconds"]), minimum, maximum,
        )
    if "max_retries" in raw and permitted("max_retries"):
        normalized["max_retries"] = _as_int(
            raw.get("max_retries"), "max_retries", errors,
            normalized["max_retries"], 1, 3,
        )
    if "dns_resolution" in raw and permitted("dns_resolution"):
        normalized["dns_resolution"] = _as_bool(
            raw.get("dns_resolution"), "dns_resolution", errors,
            normalized["dns_resolution"],
        )
    if "host_discovery" in raw and permitted("host_discovery"):
        normalized["host_discovery"] = _as_bool(
            raw.get("host_discovery"), "host_discovery", errors,
            normalized["host_discovery"],
        )

    scripts, script_warnings = resolve_nse_scripts(
        normalized.get("nse_profile"), list(normalized.get("nse_scripts") or [])
    )
    normalized["nse_scripts"] = scripts
    warnings.extend(script_warnings)
    return normalized, errors, warnings



# ---------------------------------------------------------------------------
# Argument construction
# ---------------------------------------------------------------------------


def is_privileged() -> bool:
    """Return True when raw-socket privileges are available to the worker."""

    try:
        import os

        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX platform
        return False


def port_arguments(config: Dict[str, Any]) -> List[str]:
    """Translate the validated port configuration into Nmap arguments."""

    ports = config.get("ports", "top100")
    if ports == "all":
        return ["-p-"]
    if ports == "custom":
        return ["-p", str(config.get("port_list"))]
    if ports == "top1000":
        return ["--top-ports", "1000"]
    return ["--top-ports", "100"]


def build_nmap_argv(
    config: Dict[str, Any],
    target: str,
    xml_path: str,
    *,
    privileged: Optional[bool] = None,
) -> Tuple[List[str], List[str]]:
    """Build a safe Nmap argument list from a normalised configuration.

    The returned argv never contains a shell metacharacter-bearing value and is
    always executed with ``shell=False``.
    """

    if privileged is None:
        privileged = is_privileged()

    warnings: List[str] = []
    timeout = int(config.get("timeout_seconds", settings.NMAP_DEFAULT_TIMEOUT_SECONDS))
    argv: List[str] = [settings.NMAP_BINARY]

    # Scan technique: connect scan works unprivileged; SYN needs raw sockets.
    if config.get("scan_type") == "syn" and privileged:
        argv.append("-sS")
    else:
        argv.append("-sT")
        if config.get("scan_type") == "syn":
            warnings.append(
                "SYN scan requested but the scanner worker is not privileged; "
                "falling back to a TCP connect scan."
            )

    # Host discovery / DNS behaviour.
    if not config.get("host_discovery", False):
        argv.append("-Pn")
    if not config.get("dns_resolution", True):
        argv.append("-n")

    argv.append(f"-T{int(config.get('timing', 4))}")
    argv.extend(port_arguments(config))

    if config.get("service_detection"):
        argv.append("-sV")
        intensity = int(config.get("version_intensity", 5))
        argv.extend(["--version-intensity", str(intensity)])

    if config.get("os_detection"):
        if privileged and settings.NMAP_ALLOW_OS_DETECTION:
            argv.extend(["-O", "--osscan-limit", "--max-os-tries", "2"])
        else:
            warnings.append(
                "OS detection requested but unavailable (worker not privileged); "
                "the scan continues without -O."
            )

    scripts = list(config.get("nse_scripts") or [])
    if scripts:
        # Only allowlisted script names reach this point (validated above).
        argv.extend(["--script", ",".join(scripts)])
        script_timeout = max(30, min(180, timeout // 4))
        argv.extend(["--script-timeout", f"{script_timeout}s"])

    argv.extend(["--max-retries", str(int(config.get("max_retries", 2)))])
    argv.extend(["--host-timeout", f"{max(timeout - 15, 20)}s"])
    argv.extend(["-oX", xml_path])
    # Explicit end-of-options marker: a validated target can never be read as a flag.
    argv.append("--")
    argv.append(target)
    return argv, warnings

