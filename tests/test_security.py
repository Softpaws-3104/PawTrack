"""Security tests for PawTrack Host, Origin, and CORS validation."""

from fastapi.testclient import TestClient

from backend.api.server import app


client = TestClient(app, base_url="http://127.0.0.1:8765")


def test_valid_localhost_request():
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_invalid_host_is_rejected():
    response = client.get(
        "/api/v1/health",
        headers={"Host": "example.com"},
    )

    assert response.status_code == 400
    assert response.json()["detail"] == "Invalid Host header."


def test_approved_dashboard_origin():
    response = client.get(
        "/api/v1/health",
        headers={"Origin": "http://localhost:5173"},
    )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "http://localhost:5173"
    )


def test_unauthorized_origin_is_rejected():
    response = client.get(
        "/api/v1/health",
        headers={"Origin": "https://example.com"},
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Origin not allowed."


def test_request_without_origin_is_allowed():
    response = client.get("/api/v1/health")

    assert response.status_code == 200


def test_approved_cors_preflight():
    response = client.options(
        "/api/v1/browser/events",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )

    assert response.status_code == 200
    assert (
        response.headers["access-control-allow-origin"]
        == "http://localhost:5173"
    )
    assert "POST" in response.headers["access-control-allow-methods"]


def test_unauthorized_cors_preflight_is_rejected():
    response = client.options(
        "/api/v1/browser/events",
        headers={
            "Origin": "https://example.com",
            "Access-Control-Request-Method": "POST",
        },
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Origin not allowed."


def test_non_ascii_bearer_token_returns_401(monkeypatch):
    monkeypatch.setenv("PAWTRACK_API_TOKEN", "expected-token")

    response = client.post(
        "/api/v1/events",
        headers=[
            (b"authorization", b"Bearer \xc3\xa9"),
        ],
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid API token."
