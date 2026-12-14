"""Unit tests for the ZAP JSON API client against a fake local ZAP server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from app.services.zap_client import ZapClient, ZapError


class _FakeZap(BaseHTTPRequestHandler):
    """A minimal stand-in for the ZAP JSON API used by the client tests."""

    seen_keys: list = []

    def log_message(self, *args):  # silence
        return

    def do_GET(self):  # noqa: N802
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        _FakeZap.seen_keys.append(params.get("apikey", [None])[0])
        path = parsed.path.rstrip("/")
        body = {}
        if path == "/JSON/core/view/version":
            body = {"version": "2.14.0"}
        elif path == "/JSON/ajaxSpider/view/status":
            body = {"status": "stopped"}
        elif path == "/JSON/openapi/view/optionFileFormat":
            body = {"FileFormat": "OpenAPI"}
        elif path == "/JSON/pscan/view/recordsToScan":
            body = {"recordsToScan": "0"}
        elif path == "/JSON/spider/view/status":
            body = {"status": "100"}
        elif path == "/JSON/spider/view/results":
            body = {"results": ["http://t/1", "http://t/2"]}
        elif path == "/JSON/ajaxSpider/view/results":
            body = {
                "results": [
                    {
                        "requestHeader": "GET http://t/a HTTP/1.1\r\nhost: t\r\n",
                        "responseBody": "<html>secret body</html>",
                    },
                    {
                        "requestHeader": "POST http://t/b?x=1 HTTP/1.1\r\nhost: t\r\n",
                        "responseBody": "",
                    },
                    # duplicate URL and an entry without a usable request line
                    {
                        "requestHeader": "GET http://t/a HTTP/1.1\r\n",
                        "responseBody": "",
                    },
                    {"note": "no request header"},
                ]
            }
        elif path == "/JSON/core/view/alerts":
            body = {"alerts": [{"pluginid": "10038", "alert": "Header", "riskdesc": "Low"}]}
        elif path.startswith("/JSON/bad/view/fail"):
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b'{"Error":"boom"}')
            return
        elif path.startswith("/JSON/plain/view/raw"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"not json")
            return
        else:
            body = {"Ok": True}
        payload = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def fake_zap():
    server = HTTPServer(("127.0.0.1", 0), _FakeZap)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    _FakeZap.seen_keys = []
    url = f"http://127.0.0.1:{server.server_address[1]}"
    yield url
    server.shutdown()
    server.server_close()


def test_version_returns_value(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    assert client.get_version() == "2.14.0"


def test_api_key_sent_on_every_request(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="secret-key")
    client.get_version()
    client.pscan_records_to_scan()
    assert _FakeZap.seen_keys
    assert all(k == "secret-key" for k in _FakeZap.seen_keys)


def test_ping_true_when_reachable(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    assert client.ping() is True


def test_ping_false_when_unreachable():
    client = ZapClient(api_url="http://127.0.0.1:1", api_key="k", timeout_seconds=1)
    assert client.ping() is False


def test_unreachable_version_is_none():
    client = ZapClient(api_url="http://127.0.0.1:1", api_key="k", timeout_seconds=1)
    assert client.get_version() is None


def test_spider_results_parsed(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    assert client.spider_results(1) == ["http://t/1", "http://t/2"]


def test_ajax_spider_results_extracts_urls_not_objects(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    # ZAP returns message objects; only the URLs must be kept (deduplicated).
    assert client.ajax_spider_results() == ["http://t/a", "http://t/b?x=1"]


def test_spider_status_parsed(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    assert client.spider_status(1) == 100


def test_alerts_parsed(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    alerts = client.alerts(base_url="http://t")
    assert alerts and alerts[0]["pluginid"] == "10038"


def test_error_response_raises(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    with pytest.raises(ZapError):
        client._view("bad", "fail")


def test_non_json_response_wrapped_as_message(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    # Non-JSON is tolerated (wrapped), not a hard error, so a view still works.
    data = client._view("plain", "raw")
    assert "message" in data


def test_capabilities_reports_components(fake_zap):
    client = ZapClient(api_url=fake_zap, api_key="k")
    caps = client.capabilities()
    assert caps["version"] == "2.14.0"
    # ajaxSpider/status and openapi/... exist in the fake via the catch-all Ok.
    assert "ajax_spider" in caps
    assert "openapi" in caps


def test_default_client_uses_configured_settings(monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "ZAP_API_URL", "http://cfg:9999")
    monkeypatch.setattr(settings, "ZAP_API_KEY", "cfg-key")
    client = ZapClient()
    assert client.api_url == "http://cfg:9999"
    assert client.api_key == "cfg-key"


def test_spider_status_api_failure_is_not_completion(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: (_ for _ in ()).throw(ZapError("offline")))
    with pytest.raises(ZapError):
        client.spider_status(1)


def test_spider_status_malformed_is_not_completion(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: {"status": "unknown"})
    with pytest.raises(ZapError):
        client.spider_status(1)


def test_active_status_out_of_range_is_rejected(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: {"status": "101"})
    with pytest.raises(ZapError):
        client.ascan_status(1)


def test_ajax_unknown_status_is_rejected(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: {"status": "mystery"})
    with pytest.raises(ZapError):
        client.ajax_spider_status()


def test_passive_queue_api_failure_is_not_zero(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: (_ for _ in ()).throw(ZapError("offline")))
    with pytest.raises(ZapError):
        client.pscan_records_to_scan()


def test_passive_queue_malformed_is_rejected(monkeypatch):
    client = ZapClient(api_url="http://unused", api_key="k")
    monkeypatch.setattr(client, "_view", lambda *a, **k: {"recordsToScan": "many"})
    with pytest.raises(ZapError):
        client.pscan_records_to_scan()
