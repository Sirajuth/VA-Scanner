"""Scanner adapter interfaces and implementations.

Phase 2 provided safe adapter contracts. Phase 4 makes the Nmap adapter a fully
operational scanner: profiles, NSE allowlist, argument-list construction, health
checks and XML result normalisation. Execution itself happens in the Celery
worker via the shared process executor.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from app.config import settings
from app.services.nmap_findings import build_findings
from app.services.nmap_parser import parse_nmap_xml
from app.services.nmap_profiles import (
    build_nmap_argv,
    installed_nse_scripts,
    is_privileged,
    normalize_scan_config,
)
from app.services.nuclei_profiles import build_nuclei_argv, normalize_nuclei_config


@dataclass
class AdapterHealth:
    ok: bool
    message: str
    version: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanCommand:
    argv: list[str]
    timeout_seconds: int
    output_file: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    config: dict[str, Any] = field(default_factory=dict)


class ScannerAdapter(Protocol):
    scanner_type: str

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, str]: ...
    def health_check(self) -> AdapterHealth: ...
    def build_command(self, target: str, config: dict[str, Any]) -> ScanCommand: ...
    def parse_output(self, raw_output: str | bytes, context: dict[str, Any]) -> list[dict[str, Any]]: ...


INTERNAL_CONFIG_KEYS = {
    "xml_output_path",
    "jsonl_output_path",
    "profile",
    "_job_id",
}
_VERSION_RE = re.compile(r"Nmap version ([0-9][\w.\-]*)")
_NUCLEI_VERSION_RE = re.compile(r"[Nn]uclei [Ee]ngine [Vv]ersion:\s*[vV]?([0-9][\w.\-]*)")


def _count_nuclei_templates() -> int:
    """Count ``*.yaml`` templates under the configured Nuclei template dir."""

    root = Path(settings.NUCLEI_TEMPLATE_DIR)
    if not root.is_dir():
        return 0
    try:
        return sum(1 for _ in root.rglob("*.yaml"))
    except OSError:  # pragma: no cover - unreadable inventory
        return 0


class NmapAdapter:
    """Nmap adapter: validates configuration and builds safe argument lists."""

    scanner_type = "nmap"

    def _public_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in config.items()
            if key not in INTERNAL_CONFIG_KEYS and not key.startswith("_")
        }

    def normalize_config(self, config: dict[str, Any]) -> tuple[dict[str, Any], list[str], list[str]]:
        """Return (normalized, errors, warnings) for a raw Nmap configuration."""

        profile = str(config.get("profile") or "quick")
        return normalize_scan_config(profile, self._public_config(config))

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, str]:
        _normalized, errors, _warnings = self.normalize_config(config)
        if errors:
            return False, "; ".join(errors)
        return True, ""

    def health_check(self) -> AdapterHealth:
        binary = settings.NMAP_BINARY
        path = shutil.which(binary)
        if not path:
            return AdapterHealth(
                ok=False,
                message=f"nmap binary '{binary}' was not found in PATH",
                details={"binary": binary, "path": None},
            )

        version: str | None = None
        try:
            proc = subprocess.run(
                [path, "--version"],
                capture_output=True,
                timeout=20,
                shell=False,
                check=False,
            )
            first_line = (proc.stdout or b"").decode("utf-8", errors="replace")
            match = _VERSION_RE.search(first_line)
            version = match.group(1) if match else None
        except (OSError, subprocess.SubprocessError) as exc:
            return AdapterHealth(
                ok=False,
                message=f"nmap version check failed: {exc}",
                details={"binary": binary, "path": path},
            )

        inventory = installed_nse_scripts()
        return AdapterHealth(
            ok=True,
            message="nmap available",
            version=version,
            details={
                "binary": binary,
                "path": path,
                "nse_script_dir": settings.NMAP_SCRIPT_DIR,
                "nse_script_count": len(inventory),
                "privileged": is_privileged(),
                "os_detection_enabled": bool(settings.NMAP_ALLOW_OS_DETECTION),
            },
        )

    def build_command(self, target: str, config: dict[str, Any]) -> ScanCommand:
        xml_path = str(config.get("xml_output_path") or "")
        if not xml_path:
            raise ValueError("xml_output_path is required to build an Nmap command")

        normalized, errors, warnings = self.normalize_config(config)
        if errors:
            raise ValueError("; ".join(errors))

        argv, arg_warnings = build_nmap_argv(normalized, target, xml_path)
        return ScanCommand(
            argv=argv,
            timeout_seconds=int(normalized["timeout_seconds"]),
            output_file=xml_path,
            warnings=list(warnings) + list(arg_warnings),
            config=normalized,
        )

    def parse_output(
        self, raw_output: str | bytes, context: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Parse Nmap XML into normalised, evidence-backed findings."""

        run = parse_nmap_xml(raw_output)
        return build_findings(run)


class NucleiAdapter:
    """Nuclei adapter: validates configuration and builds safe argument lists.

    Follows the same contract as :class:`NmapAdapter`: no shell strings, every
    argument is a literal or a server-side validated value, and health checks
    report the binary + template inventory available in the worker image.
    """

    scanner_type = "nuclei"

    def _public_config(self, config: dict[str, Any]) -> dict[str, Any]:
        return {
            key: value
            for key, value in config.items()
            if key not in INTERNAL_CONFIG_KEYS and not key.startswith("_")
        }

    def normalize_config(
        self, config: dict[str, Any]
    ) -> tuple[dict[str, Any], list[str], list[str]]:
        profile = str(config.get("profile") or "quick")
        return normalize_nuclei_config(profile, self._public_config(config))

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, str]:
        _normalized, errors, _warnings = self.normalize_config(config)
        if errors:
            return False, "; ".join(errors)
        return True, ""

    def health_check(self) -> AdapterHealth:
        binary = settings.NUCLEI_BINARY
        path = shutil.which(binary)
        if not path:
            return AdapterHealth(
                ok=False,
                message=f"nuclei binary '{binary}' was not found in PATH",
                details={"binary": binary, "path": None},
            )

        version: str | None = None
        try:
            proc = subprocess.run(
                [path, "--version"],
                capture_output=True,
                timeout=20,
                shell=False,
                check=False,
            )
            output = (
                (proc.stdout or b"").decode("utf-8", errors="replace")
                + "\n"
                + (proc.stderr or b"").decode("utf-8", errors="replace")
            )
            match = _NUCLEI_VERSION_RE.search(output)
            version = match.group(1) if match else None
        except (OSError, subprocess.SubprocessError) as exc:
            return AdapterHealth(
                ok=False,
                message=f"nuclei version check failed: {exc}",
                details={"binary": binary, "path": path},
            )

        template_dir = settings.NUCLEI_TEMPLATE_DIR
        template_count = _count_nuclei_templates()
        return AdapterHealth(
            ok=True,
            message="nuclei available",
            version=version,
            details={
                "binary": binary,
                "path": path,
                "template_dir": template_dir,
                "template_dir_available": os.path.isdir(template_dir),
                "template_count": template_count,
                "pinned_version": settings.NUCLEI_PINNED_VERSION,
            },
        )

    def build_command(self, target: str, config: dict[str, Any]) -> ScanCommand:
        jsonl_path = str(config.get("jsonl_output_path") or "")
        if not jsonl_path:
            raise ValueError("jsonl_output_path is required to build a Nuclei command")

        normalized, errors, warnings = self.normalize_config(config)
        if errors:
            raise ValueError("; ".join(errors))

        argv, arg_warnings = build_nuclei_argv(normalized, target, jsonl_path)
        return ScanCommand(
            argv=argv,
            timeout_seconds=int(normalized["timeout_seconds"]),
            output_file=jsonl_path,
            warnings=list(warnings) + list(arg_warnings),
            config=normalized,
        )

    def parse_output(
        self, raw_output: str | bytes, context: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Parse Nuclei JSONL into normalised, evidence-backed findings."""

        run = parse_nuclei_jsonl(raw_output)
        return build_findings(run, context.get("target") or "")


class ZapAdapter:
    scanner_type = "zap"

    def validate_config(self, config: dict[str, Any]) -> tuple[bool, str]:
        api_url = config.get("api_url")
        if api_url is not None and not isinstance(api_url, str):
            return False, "ZAP api_url must be a string"
        return True, ""

    def health_check(self) -> AdapterHealth:
        # Real health check requires configured ZAP API endpoint; report unknown-safe status.
        return AdapterHealth(ok=False, message="ZAP API health check not configured", details={"configured": False})

    def build_command(self, target: str, config: dict[str, Any]) -> ScanCommand:
        # ZAP is API-driven; workers should use API client rather than shell command.
        # Keep a placeholder for baseline-mode execution where zap-cli may be installed.
        argv = ["zap-baseline.py", "-t", target, "-J", "-"]
        return ScanCommand(argv=argv, timeout_seconds=int(config.get("timeout_seconds", 3600)))

    def parse_output(self, raw_output: str | bytes, context: dict[str, Any]) -> list[dict[str, Any]]:
        text = raw_output.decode("utf-8", errors="replace") if isinstance(raw_output, bytes) else raw_output
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            return []
        alerts = []
        for site in obj.get("site", []) if isinstance(obj, dict) else []:
            for alert in site.get("alerts", []) or []:
                risk = str(alert.get("riskdesc", "")).split(" ", 1)[0].lower()
                sev = {"high": "high", "medium": "medium", "low": "low", "informational": "informational"}.get(risk, "informational")
                alerts.append({
                    "title": alert.get("name") or "ZAP alert",
                    "description": alert.get("desc"),
                    "severity": sev,
                    "affected_asset": context.get("target"),
                    "url": (alert.get("instances") or [{}])[0].get("uri"),
                    "detection_source": "zap",
                    "evidence": (alert.get("instances") or [{}])[0].get("evidence"),
                    "remediation": alert.get("solution"),
                    "cwe_id": f"CWE-{alert['cweid']}" if alert.get("cweid") else None,
                })
        return alerts


ADAPTERS: dict[str, ScannerAdapter] = {
    "nmap": NmapAdapter(),
    "nuclei": NucleiAdapter(),
    "zap": ZapAdapter(),
}


def get_adapter(scanner_type: str) -> ScannerAdapter | None:
    return ADAPTERS.get(scanner_type.lower())
