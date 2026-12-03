"""SSRF tests for the OpenAPI document URL validator.

The OpenAPI document URL is fetched server-side by ZAP, so it is a classic
SSRF vector. These tests assert that internal infrastructure, cloud metadata,
loopback services and internal Docker service names are rejected.
"""

from app.services.zap_url_scope import validate_openapi_document_url


def _blocked(url: str) -> bool:
    return not validate_openapi_document_url(url).ok


def _allowed(url: str) -> bool:
    return validate_openapi_document_url(url).ok


def test_rejects_non_http_schemes():
    assert _blocked("file:///etc/passwd")
    assert _blocked("gopher://127.0.0.1:6379/_INFO")
    assert _blocked("ftp://example.com/doc.json")


def test_rejects_cloud_metadata():
    assert _blocked("http://169.254.169.254/latest/meta-data/")
    assert _blocked("http://[::ffff:169.254.169.254]/latest/meta-data/")
    assert _blocked("http://metadata.google.internal/computeMetadata/v1/")


def test_rejects_loopback_addresses():
    assert _blocked("http://127.0.0.1:5432/")
    assert _blocked("http://127.0.0.1:6379/")


def test_rejects_local_hostnames():
    assert _blocked("http://localhost:6379/")
    assert _blocked("http://localhost.localdomain/")
    assert _blocked("http://host.docker.internal/")


def test_rejects_internal_docker_service_names():
    # These resolve (inside the deployment network) to private addresses.
    assert _blocked("http://postgres:5432/")
    assert _blocked("http://redis:6379/")
    assert _blocked("http://zap:8080/")


def test_rejects_internal_service_domain_suffixes():
    assert _blocked("http://api.svc.cluster.local/openapi.json")
    assert _blocked("http://service.internal/openapi.json")


def test_unresolvable_host_fails_closed():
    # A hostname that cannot be resolved to a public address is rejected.
    assert _blocked("http://nonexistent-host-xyz.invalid/openapi.json")