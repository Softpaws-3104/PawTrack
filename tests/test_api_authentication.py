"""Integration tests for PawTrack database-backed API authentication."""

import pytest
import sqlite3

from backend.api import security
from fastapi.testclient import TestClient

from backend.api.server import app
from backend.database import connection as database
from backend.services import credential_store as store


client = TestClient(
    app,
    base_url="http://127.0.0.1:8765",
)


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    """Use an isolated database for API authentication tests."""

    database_path = tmp_path / "pawtrack_api_auth_test.db"

    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        database_path,
    )

    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    database.initialize_database()

    return database_path


def assert_isolated(temporary_database, tmp_path):
    """Ensure API tests cannot access the real PawTrack database."""

    assert database.DATABASE_PATH.is_relative_to(tmp_path)
    assert database.DATABASE_PATH == temporary_database


def authorization_headers(token):
    """Build bearer authentication headers."""

    return {
        "Authorization": f"Bearer {token}",
    }

def test_desktop_credential_can_access_events(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "API Test Desktop",
        "desktop",
    )

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 200
    assert response.json()["status"] == "not_implemented"


def test_extension_credential_can_access_browser_events(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "API Test Extension",
        "extension",
    )

    response = client.post(
        "/api/v1/browser/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 200
    assert response.json()["status"] == "not_implemented"


def test_admin_credential_cannot_access_desktop_events(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "API Test Admin",
        "admin",
    )

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 403
    assert response.json()["detail"] == "Insufficient credential scope."

def test_missing_token_returns_401(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    response = client.post("/api/v1/events")

    assert response.status_code == 401
    assert response.json()["detail"] == "Authentication required."


def test_malformed_token_returns_401(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers("invalid-token"),
    )

    assert response.status_code == 401


def test_revoked_credential_returns_401(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "Revoked API Test",
        "desktop",
    )

    store.revoke_credential(credential["credential_id"])

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 401


def test_expired_credential_returns_401(
    temporary_database,
    tmp_path,
):
    from datetime import datetime, timedelta, timezone

    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "Expired API Test",
        "desktop",
    )

    expired_at = (
        datetime.now(timezone.utc) - timedelta(days=1)
    ).isoformat(timespec="seconds").replace("+00:00", "Z")

    with database.database_transaction() as connection:
        connection.execute(
            """
            UPDATE credentials
            SET expires_at = ?
            WHERE credential_id = ?
            """,
            (expired_at, credential["credential_id"]),
        )

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 401


def test_successful_authentication_updates_last_used_at(
    temporary_database,
    tmp_path,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "Last Used API Test",
        "desktop",
    )

    with database.database_transaction() as connection:
        before = connection.execute(
            """
            SELECT last_used_at
            FROM credentials
            WHERE credential_id = ?
            """,
            (credential["credential_id"],),
        ).fetchone()

    assert before["last_used_at"] is None

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 200

    with database.database_transaction() as connection:
        after = connection.execute(
            """
            SELECT last_used_at
            FROM credentials
            WHERE credential_id = ?
            """,
            (credential["credential_id"],),
        ).fetchone()

    assert after["last_used_at"] is not None

@pytest.mark.parametrize(
    ("client_type", "endpoint", "method", "expected_status"),
    [
        ("desktop", "/api/v1/events", "post", 200),
        ("desktop", "/api/v1/tracking/pause", "post", 200),
        ("desktop", "/api/v1/tracking/resume", "post", 200),
        ("extension", "/api/v1/browser/events", "post", 200),
        ("admin", "/api/v1/settings", "get", 200),
        ("desktop", "/api/v1/browser/events", "post", 403),
        ("extension", "/api/v1/events", "post", 403),
        ("admin", "/api/v1/events", "post", 403),
        ("admin", "/api/v1/tracking/pause", "post", 403),
        ("desktop", "/api/v1/settings", "get", 403),
    ],
)
def test_endpoint_scope_permissions(
    temporary_database,
    tmp_path,
    client_type,
    endpoint,
    method,
    expected_status,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        f"Permission Test {client_type}",
        client_type,
    )

    response = getattr(client, method)(
        endpoint,
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == expected_status
def test_database_failure_returns_503(
    temporary_database,
    tmp_path,
    monkeypatch,
):
    assert_isolated(temporary_database, tmp_path)

    credential = store.create_credential(
        "Database Failure Test",
        "desktop",
    )

    def unavailable_database():
        raise sqlite3.OperationalError("Database unavailable")

    monkeypatch.setattr(
        security,
        "get_connection",
        unavailable_database,
    )

    response = client.post(
        "/api/v1/events",
        headers=authorization_headers(credential["token"]),
    )

    assert response.status_code == 503
    assert (
        response.json()["detail"]
        == "Authentication service unavailable."
    )
