"""API surface tests: access rules, error format, docs gating. The scan itself is replaced with a stub."""
import pytest
from fastapi.testclient import TestClient

from app import api
from app.main import app

client = TestClient(app)
PUBLIC = {"cf-connecting-ip": "203.0.113.9"}
REPORT = {"domain": "example.org", "registered_domain": "example.org", "scanned_at": "2026-01-01T00:00:00+00:00",
          "duration_ms": 1, "cached": False, "summary": {"overall": "good", "counts": {}, "needs_attention": 0},
          "checks": [], "links": {"domain_health": "x", "help": "y"}, "tool_version": "1.0.0"}


@pytest.fixture(autouse=True)
def stub_scan(monkeypatch):
    async def fake(host, fresh=False):
        return {**REPORT, "domain": host}
    monkeypatch.setattr(api, "run_scan", fake)


def test_healthz_and_request_id():
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    assert r.headers["x-request-id"].startswith("req_")


def test_public_scan_with_turnstile_off(settings):
    settings(turnstile_secret_key="")
    r = client.post("/api/v1/scans", json={"domain": "example.org"}, headers=PUBLIC)
    assert r.status_code == 200 and r.json()["domain"] == "example.org"


def test_public_scan_needs_turnstile_token(settings):
    settings(turnstile_secret_key="secret")
    r = client.post("/api/v1/scans", json={"domain": "example.org"}, headers=PUBLIC)
    assert r.status_code == 403
    assert r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["request_id"] and body["title"] == "Verification failed"


def test_public_rate_limit(settings):
    settings(turnstile_secret_key="", rate_limit_per_hour=2)
    codes = [client.post("/api/v1/scans", json={"domain": "example.org"}, headers=PUBLIC).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_private_network_needs_token_in_production(settings):
    settings(env="production", api_tokens=("tok123",))
    assert client.post("/api/v1/scans", json={"domain": "example.org"}).status_code == 401
    r = client.post("/api/v1/scans", json={"domain": "example.org"}, headers={"Authorization": "Bearer tok123"})
    assert r.status_code == 200
    assert client.post("/api/v1/scans", json={"domain": "example.org"},
                       headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_bad_domain_is_problem_400():
    r = client.post("/api/v1/scans", json={"domain": "10.0.0.1"})
    assert r.status_code == 400 and "IP address" in r.json()["detail"]


def test_docs_hidden_from_public_visitors():
    assert client.get("/api/openapi.json", headers=PUBLIC).status_code == 404
    assert client.get("/api/docs", headers=PUBLIC).status_code == 404


def test_docs_available_on_private_network():
    spec = client.get("/api/openapi.json").json()
    assert spec["openapi"].startswith("3.2")
    assert "/api/v1/scans" in spec["paths"]
    assert "swagger-ui" in client.get("/api/docs").text


def test_checks_catalog_and_config():
    ids = [c["id"] for c in client.get("/api/v1/checks").json()]
    assert "ssl" in ids and "domain_renewal" in ids
    assert "turnstile_site_key" in client.get("/api/v1/config").json()


def test_security_headers_on_page():
    r = client.get("/")
    assert r.status_code == 200
    assert "frame-ancestors" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"
