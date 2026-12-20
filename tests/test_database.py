"""Automated tests for the PawTrack SQLite database."""

import sqlite3

import pytest

from backend.database import connection as database


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    """Use an isolated temporary database for each test."""

    database_path = tmp_path / "pawtrack_test.db"

    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        database_path,
    )

    return database_path


def insert_credential(connection, credential_id="test-001",
                       token_hash="hash-001"):
    """Insert a valid test credential."""

    connection.execute(
        """
        INSERT INTO credentials (
            credential_id,
            name,
            client_type,
            token_hash,
            scopes,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            credential_id,
            "Test Desktop",
            "desktop",
            token_hash,
            '["desktop:events:write"]',
            "2026-12-20T00:00:00Z",
        ),
    )


def test_database_initialization_creates_tables(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

        assert "credentials" in tables
        assert "schema_version" in tables


def test_database_schema_version_is_one(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        assert version == 1


def test_reinitialization_preserves_existing_data(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        insert_credential(connection)

    database.initialize_database()

    with database.database_transaction() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM credentials"
        ).fetchone()[0]

        assert count == 1


def test_invalid_client_type_is_rejected(temporary_database):
    database.initialize_database()

    with pytest.raises(sqlite3.IntegrityError):
        with database.database_transaction() as connection:
            connection.execute(
                """
                INSERT INTO credentials (
                    credential_id, name, client_type,
                    token_hash, scopes, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "test-invalid",
                    "Invalid Client",
                    "invalid",
                    "hash-invalid",
                    '["desktop:events:write"]',
                    "2026-12-20T00:00:00Z",
                ),
            )


def test_invalid_json_scope_is_rejected(temporary_database):
    database.initialize_database()

    with pytest.raises(sqlite3.IntegrityError):
        with database.database_transaction() as connection:
            connection.execute(
                """
                INSERT INTO credentials (
                    credential_id, name, client_type,
                    token_hash, scopes, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "test-json",
                    "Invalid JSON",
                    "desktop",
                    "hash-json",
                    "not-json",
                    "2026-12-20T00:00:00Z",
                ),
            )


def test_duplicate_token_hash_is_rejected(temporary_database):
    database.initialize_database()

    with pytest.raises(sqlite3.IntegrityError):
        with database.database_transaction() as connection:
            insert_credential(connection, "test-001", "same-hash")
            insert_credential(connection, "test-002", "same-hash")


def test_failed_transaction_rolls_back(temporary_database):
    database.initialize_database()

    with pytest.raises(RuntimeError):
        with database.database_transaction() as connection:
            insert_credential(connection)
            raise RuntimeError("Simulated transaction failure")

    with database.database_transaction() as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM credentials"
        ).fetchone()[0]

        assert count == 0


def test_incomplete_database_is_detected(temporary_database):
    with database.database_transaction() as connection:
        connection.execute(
            """
            CREATE TABLE schema_version (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """
        )

    with pytest.raises(
        RuntimeError,
        match="Incomplete database initialization detected",
    ):
        database.initialize_database()

def test_database_integrity(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        assert result == "ok"
