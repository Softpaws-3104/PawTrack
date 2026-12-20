"""Security tests for PawTrack's shared credential store."""

import hashlib
import json

import pytest

from backend.core.credentials import hash_secret, parse_token
from backend.database import connection as database
from backend.services import credential_store as store


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    """Use an isolated database for each credential-store test."""

    database_path = tmp_path / "pawtrack_credentials_test.db"

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)

    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    database.initialize_database()
    return database_path


def assert_isolated(temporary_database, tmp_path):
    """Ensure this test cannot access the real PawTrack database."""

    assert database.DATABASE_PATH.is_relative_to(tmp_path)
    assert database.DATABASE_PATH == temporary_database


def test_create_stores_only_token_hash(temporary_database, tmp_path):
    assert_isolated(temporary_database, tmp_path)

    result = store.create_credential("Test Desktop", "desktop")
    credential_id, secret = parse_token(result["token"])

    with database.database_transaction() as connection:
        row = connection.execute(
            "SELECT * FROM credentials WHERE credential_id = ?",
            (credential_id,),
        ).fetchone()

    assert row is not None
    assert row["token_hash"] == hash_secret(secret)
    assert row["token_hash"] != secret
    assert result["token"].startswith("paw1_")


def test_database_file_does_not_contain_raw_token_or_secret(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    result = store.create_credential("File Scan Desktop", "desktop")
    _, secret = parse_token(result["token"])

    database_bytes = temporary_database.read_bytes()

    assert result["token"].encode("utf-8") not in database_bytes
    assert secret.encode("utf-8") not in database_bytes


def test_list_never_returns_hashes_or_secrets(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    created = store.create_credential("List Test", "desktop")
    listed = store.list_credentials()

    assert len(listed) == 1
    assert listed[0]["credential_id"] == created["credential_id"]
    assert "token_hash" not in listed[0]
    assert "token" not in listed[0]
    assert "secret" not in listed[0]


def test_revoke_credential_succeeds(temporary_database, tmp_path):
    assert_isolated(temporary_database, tmp_path)

    created = store.create_credential("Revoke Test", "desktop")

    assert store.revoke_credential(created["credential_id"]) is True

    metadata = store.get_credential(created["credential_id"])
    assert metadata["revoked_at"] is not None


def test_revoke_credential_is_idempotent(temporary_database, tmp_path):
    assert_isolated(temporary_database, tmp_path)

    created = store.create_credential("Idempotent Test", "desktop")
    credential_id = created["credential_id"]

    assert store.revoke_credential(credential_id) is True
    assert store.revoke_credential(credential_id) is False


def test_unknown_credential_returns_not_found(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    with pytest.raises(store.CredentialNotFoundError):
        store.get_credential("a" * 32)

    with pytest.raises(store.CredentialNotFoundError):
        store.revoke_credential("a" * 32)


def test_invalid_id_is_rejected_before_database_access(
    temporary_database, tmp_path, monkeypatch
):
    assert_isolated(temporary_database, tmp_path)

    def database_access_must_not_happen():
        raise AssertionError("Database must not be accessed.")

    monkeypatch.setattr(store, "get_connection", database_access_must_not_happen)

    with pytest.raises(store.CredentialValidationError):
        store.get_credential("invalid-id")

    with pytest.raises(store.CredentialValidationError):
        store.revoke_credential("../invalid")


def test_second_active_admin_is_blocked(temporary_database, tmp_path):
    assert_isolated(temporary_database, tmp_path)

    store.create_credential("Primary Admin", "admin")

    with pytest.raises(store.CredentialConflictError):
        store.create_credential("Second Admin", "admin")


def test_additional_admin_requires_explicit_permission(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    first = store.create_credential("Primary Admin", "admin")
    second = store.create_credential(
        "Secondary Admin",
        "admin",
        allow_additional_admin=True,
    )

    assert first["credential_id"] != second["credential_id"]

    admins = [
        item for item in store.list_credentials()
        if item["client_type"] == "admin"
    ]
    assert len(admins) == 2


def test_last_active_admin_revocation_is_blocked(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    admin = store.create_credential("Only Admin", "admin")

    with pytest.raises(store.LastAdminProtectionError):
        store.revoke_credential(admin["credential_id"])

    assert store.get_credential(admin["credential_id"])["revoked_at"] is None


def test_last_admin_can_be_revoked_with_explicit_override(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    admin = store.create_credential("Only Admin", "admin")

    assert store.revoke_credential(
        admin["credential_id"],
        allow_last_admin=True,
    ) is True


@pytest.mark.parametrize("days", [0, -1, 366, True, "30"])
def test_invalid_expiration_is_rejected(
    temporary_database, tmp_path, days
):
    assert_isolated(temporary_database, tmp_path)

    with pytest.raises(store.CredentialValidationError):
        store.create_credential(
            "Invalid Expiration",
            "desktop",
            expires_in_days=days,
        )


def test_admin_gets_default_90_day_expiration(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    admin = store.create_credential("Default Expiry Admin", "admin")

    assert admin["expires_at"] is not None
    assert admin["expires_at"] > admin["created_at"]


def test_expiration_of_365_days_is_accepted(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    created = store.create_credential(
        "Maximum Expiry",
        "desktop",
        expires_in_days=365,
    )

    assert created["expires_at"] is not None


def test_database_permissions_remain_restricted(
    temporary_database, tmp_path
):
    import stat

    assert_isolated(temporary_database, tmp_path)

    store.create_credential("Permission Test", "desktop")

    assert stat.S_IMODE(temporary_database.stat().st_mode) == 0o600
