"""Minimal, dependency-free client for the OWASP ZAP JSON API.

The Celery worker drives a dedicated ZAP daemon over its internal Docker
network. This client is intentionally tiny and uses only the standard library
so that the worker (and the test-suite) never needs ZAP binaries installed.

Security notes:
* The API key is sent only to the configured internal ZAP endpoint; it is never
  logged and never returned in any finding or API response.
* Every call uses a bounded timeout and only the endpoints required for a scan.
* No arbitrary component/action names are accepted from user input: callers use
  the explicit helper methods defined here.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.config import settings


class ZapError(RuntimeError):
    """Raised when ZAP returns an error or an unexpected response."""


class ZapUnavailable(ZapError):
    """Raised when ZAP cannot be reached at all."""


@dataclass
class ZapResponse:
    ok: bool
    data: Dict[str, Any]
    status_code: int
    error: Optional[str] = None


class ZapClient:
    """Talk to a running ZAP daemon over its JSON API."""

    def __init__(
        self,
        api_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_seconds: int = 30,
    ) -> None:
        self.api_url = (api_url or settings.ZAP_API_URL).rstrip("/")
        self.api_key = api_key if api_key is not None else settings.ZAP_API_KEY
        self.timeout_seconds = int(timeout_seconds)

    # ------------------------------------------------------------------
    # Low level request
    # ------------------------------------------------------------------

    def _request(
        self,
        component: str,
        view_or_action: str,
        name: str,
        params: Optional[Dict[str, Any]] = None,
        method: str = "GET",
    ) -> ZapResponse:
        query: Dict[str, Any] = dict(params or {})
        query["apikey"] = self.api_key
        # ZAP's JSON API path format is: /JSON/<component>/<view|action>/<name>/
        url = (
            f"{self.api_url}/JSON/{component}/{view_or_action}/{name}/"
            f"?{urlencode(query)}"
        )
        req = Request(url, method=method)
        import urllib.error

        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:  # noqa: S310 - internal service
                body = resp.read().decode("utf-8", errors="replace")
                status = resp.status
        except urllib.error.HTTPError as exc:
            # ZAP signals component/action errors via HTTP 4xx/5xx while still
            # returning a JSON body (e.g. {"code":"missing_parameter"}). Read
            # that body so callers can distinguish "bad endpoint" from
            # "endpoint present, invalid argument".
            try:
                body = exc.read().decode("utf-8", errors="replace")
            except Exception:  # pragma: no cover - defensive
                body = ""
            status = exc.code
            data = _safe_json(body)
            return ZapResponse(
                ok=False,
                data=data if isinstance(data, dict) else {},
                status_code=status,
                error=data.get("message") if isinstance(data, dict) else None,
            )
        except Exception as exc:  # network/timeout/unreachable
            return ZapResponse(ok=False, data={}, status_code=0, error=str(exc))

        data = _safe_json(body)
        # ZAP signals errors both via HTTP status and via a JSON "code" field.
        ok = status == 200 and isinstance(data, dict) and "Error" not in data
        error = None
        if not ok:
            error = data.get("message") if isinstance(data, dict) else None
            if not error and status != 200:
                error = f"ZAP returned HTTP {status}"
        return ZapResponse(ok=ok, data=data if isinstance(data, dict) else {}, status_code=status, error=error)

    def _call(self, component: str, name: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        resp = self._request(component, "action", name, params)
        if not resp.ok:
            raise ZapError(resp.error or f"ZAP action {component}.{name} failed")
        return resp.data

    def _view(self, component: str, name: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        resp = self._request(component, "view", name, params)
        if not resp.ok:
            raise ZapError(resp.error or f"ZAP view {component}.{name} failed")
        return resp.data

    # ------------------------------------------------------------------
    # Health / version / capabilities
    # ------------------------------------------------------------------

    def get_version(self) -> Optional[str]:
        try:
            data = self._view("core", "version")
        except ZapError:
            return None
        return data.get("version")

    def ping(self) -> bool:
        """Return True when ZAP is reachable and accepting API calls."""

        try:
            return self._view("core", "version") is not None
        except ZapError:
            return False

    def wait_ready(self, timeout_seconds: int = 120, poll_seconds: int = 5) -> bool:
        """Poll ZAP until it answers version, or time out."""

        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if self.ping():
                return True
            time.sleep(poll_seconds)
        return False

    def capabilities(self) -> Dict[str, Any]:
        """Report which optional ZAP components are available at runtime."""

        caps: Dict[str, Any] = {
            "version": self.get_version(),
            "ajax_spider": False,
            "openapi": False,
        }
        try:
            self._view("ajaxSpider", "status")
            caps["ajax_spider"] = True
        except ZapError:
            caps["ajax_spider"] = False
        # OpenAPI has no parameterless view; calling importUrl with no url
        # returns code "missing_parameter" if the add-on is loaded (vs
        # "bad_view" if absent). Detect via the error code, not the status.
        resp = self._request("openapi", "action", "importUrl")
        caps["openapi"] = _error_code(resp) in {"missing_parameter", "illegal_parameter"}
        return caps

    # ------------------------------------------------------------------
    # Session isolation
    # ------------------------------------------------------------------

    def new_session(self) -> None:
        """Start a fresh session so no cookies/context leak between jobs."""

        self._call("core", "newSession")

    # ------------------------------------------------------------------
    # Access control / scope
    # ------------------------------------------------------------------

    def set_default_session_auth_check(self) -> None:
        """Best-effort hardening of access-control checks (non-fatal)."""

        try:
            self._call("accessControl", "setOptionAllowIcontrolMessages", {"boolean": "false"})
        except ZapError:
            pass

    # ------------------------------------------------------------------
    # Spider
    # ------------------------------------------------------------------

    def spider_scan(self, target: str, max_children: int, recurse: bool = True) -> int:
        data = self._call(
            "spider",
            "scan",
            {
                "url": target,
                "maxChildren": str(max_children),
                "recurse": "true" if recurse else "false",
            },
        )
        return int(data.get("scan") or 0)

    def spider_status(self, scan_id: int) -> int:
        try:
            data = self._view("spider", "status", {"scanId": str(scan_id)})
        except ZapError:
            return 100
        try:
            return int(str(data.get("status", "0")).rstrip("%"))
        except (TypeError, ValueError):
            return 100

    def spider_results(self, scan_id: int) -> List[str]:
        try:
            data = self._view("spider", "results", {"scanId": str(scan_id)})
        except ZapError:
            return []
        results = data.get("results")
        if isinstance(results, list):
            return [str(u) for u in results]
        if isinstance(results, str):
            return [results]
        return []

    def spider_stop(self, scan_id: int) -> None:
        try:
            self._call("spider", "stop", {"scanId": str(scan_id)})
        except ZapError:
            pass

    # ------------------------------------------------------------------
    # AJAX Spider
    # ------------------------------------------------------------------

    def ajax_spider_scan(self, target: str) -> None:
        self._call("ajaxSpider", "scan", {"url": target})

    def ajax_spider_status(self) -> str:
        try:
            data = self._view("ajaxSpider", "status")
        except ZapError:
            return "stopped"
        return str(data.get("status", "stopped"))

    def ajax_spider_stop(self) -> None:
        try:
            self._call("ajaxSpider", "stop")
        except ZapError:
            pass

    def ajax_spider_set_max_duration(self, minutes: int) -> None:
        try:
            self._call("ajaxSpider", "setOptionMaxDuration", {"value": str(minutes)})
        except ZapError:
            pass

    # ------------------------------------------------------------------
    # OpenAPI
    # ------------------------------------------------------------------

    def openapi_import_url(self, url: str, target: str) -> bool:
        try:
            self._call("openapi", "importUrl", {"url": url, "hostOverride": target})
            return True
        except ZapError:
            return False

    def openapi_import_file(self, file_path: str, target: str) -> bool:
        try:
            self._call("openapi", "importFile", {"file": file_path, "hostOverride": target})
            return True
        except ZapError:
            return False

    # ------------------------------------------------------------------
    # Passive scan
    # ------------------------------------------------------------------

    def pscan_records_to_scan(self) -> int:
        try:
            data = self._view("pscan", "recordsToScan")
        except ZapError:
            return 0
        try:
            return int(data.get("recordsToScan") or 0)
        except (TypeError, ValueError):
            return 0

    def enable_all_passive_scanners(self) -> None:
        try:
            self._call("pscan", "enableAllScanners")
        except ZapError:
            pass

    def set_passive_scanner_enabled(self, scanner_id: str, enabled: bool) -> None:
        try:
            self._call(
                "pscan",
                "setScannerEnabled",
                {"id": scanner_id, "enabled": "true" if enabled else "false"},
            )
        except ZapError:
            pass

    # ------------------------------------------------------------------
    # Active scan
    # ------------------------------------------------------------------

    def ascan_scan(self, target: str) -> int:
        data = self._call("ascan", "scan", {"url": target, "recurse": "true"})
        return int(data.get("scan") or 0)

    def ascan_status(self, scan_id: int) -> int:
        try:
            data = self._view("ascan", "status", {"scanId": str(scan_id)})
        except ZapError:
            return 100
        try:
            return int(str(data.get("status", "0")).rstrip("%"))
        except (TypeError, ValueError):
            return 100

    def ascan_stop(self, scan_id: int) -> None:
        try:
            self._call("ascan", "stop", {"scanId": str(scan_id)})
        except ZapError:
            pass

    def list_active_scanner_ids(self) -> Dict[str, List[Dict[str, str]]]:
        """Return active scanners grouped by policy (id, name, enabled)."""

        try:
            data = self._view("ascan", "scanners")
        except ZapError:
            return {}
        scanners = data.get("scanners")
        grouped: Dict[str, List[Dict[str, str]]] = {}
        if isinstance(scanners, list):
            for scanner in scanners:
                if not isinstance(scanner, dict):
                    continue
                policy = str(scanner.get("policy", "Default Policy"))
                grouped.setdefault(policy, []).append(
                    {
                        "id": str(scanner.get("id", "")),
                        "name": str(scanner.get("name", "")),
                        "enabled": str(scanner.get("enabled", "")),
                    }
                )
        return grouped

    def enable_scanners(self, ids: List[str]) -> None:
        if ids:
            self._call("ascan", "enableScanners", {"ids": ",".join(ids)})

    def disable_scanners(self, ids: List[str]) -> None:
        if ids:
            self._call("ascan", "disableScanners", {"ids": ",".join(ids)})

    def disable_all_active_scanners(self) -> None:
        self._call("ascan", "disableAllScanners")

    def set_active_scan_delay(self, delay_ms: int) -> None:
        self._call("ascan", "setOptionDelayInMs", {"value": str(int(delay_ms))})

    def set_default_policy(self, policy: str) -> None:
        self._call("ascan", "setOptionDefaultPolicy", {"value": policy})

    def enable_policy(self, policy: str) -> None:
        self._call("ascan", "setEnabledPolicies", {"value": policy})

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------

    def alerts(
        self,
        base_url: Optional[str] = None,
        start: int = 0,
        count: int = 5000,
    ) -> List[Dict[str, Any]]:
        params: Dict[str, Any] = {"start": str(start), "count": str(count)}
        if base_url:
            params["baseurl"] = base_url
        try:
            data = self._view("core", "alerts", params)
        except ZapError:
            return []
        alerts = data.get("alerts")
        if isinstance(alerts, list):
            return [a for a in alerts if isinstance(a, dict)]
        return []

    def number_of_alerts(self, base_url: Optional[str] = None) -> int:
        params: Dict[str, Any] = {}
        if base_url:
            params["baseurl"] = base_url
        try:
            data = self._view("core", "numberOfAlerts", params)
        except ZapError:
            return 0
        try:
            return int(data.get("numberOfAlerts") or 0)
        except (TypeError, ValueError):
            return 0


def _safe_json(body: str) -> Any:
    import json

    try:
        return json.loads(body)
    except (ValueError, TypeError):
        return {"message": body[:500]}


def _error_code(resp: "ZapResponse") -> Optional[str]:
    """Return the ZAP JSON error ``code`` for a (typically 400) response."""

    data = resp.data
    if isinstance(data, dict):
        code = data.get("code")
        if isinstance(code, str):
            return code
    return None


def get_client(api_url: Optional[str] = None, api_key: Optional[str] = None) -> ZapClient:
    """Return a client bound to the configured (or supplied) ZAP endpoint."""

    return ZapClient(api_url=api_url, api_key=api_key)