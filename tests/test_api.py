import pytest

from api.app import create_app


@pytest.fixture
def client():
    return create_app(limit=3, window=60).test_client()


def test_health(client):
    assert client.get("/api/health").get_json() == {"status": "ok"}


def test_check_returns_verdict_and_flags(client):
    r = client.post("/api/check", json={"url": "http://paypal-login-verify-account.xyz/secure"})
    body = r.get_json()
    assert r.status_code == 200
    assert body["verdict"] == "phishing"
    assert body["flags"]


@pytest.mark.parametrize("payload", [None, {}, {"link": "x"}, {"url": ""}, {"url": "ftp://a.com"}, {"url": 42}])
def test_bad_requests_get_400(client, payload):
    r = client.post("/api/check", json=payload) if payload is not None else \
        client.post("/api/check", data="not json", content_type="text/plain")
    assert r.status_code == 400
    assert "error" in r.get_json()


def test_large_body_is_rejected(client):
    r = client.post("/api/check", json={"url": "https://a.com/" + "x" * 20000})
    assert r.status_code == 413


def test_rate_limit(client):
    for _ in range(3):
        assert client.post("/api/check", json={"url": "https://example.com"}).status_code == 200
    r = client.post("/api/check", json={"url": "https://example.com"})
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0


def test_security_headers(client):
    h = client.get("/api/health").headers
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in h["Content-Security-Policy"]


def test_cors_only_for_allowed_origins(client):
    ok = client.get("/api/health", headers={"Origin": "https://naname3108.github.io"})
    bad = client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert ok.headers.get("Access-Control-Allow-Origin") == "https://naname3108.github.io"
    assert "Access-Control-Allow-Origin" not in bad.headers


def test_get_on_check_is_not_allowed(client):
    assert client.get("/api/check").status_code == 405
