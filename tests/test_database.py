"""Automated tests for the PawTrack SQLite database."""

import os
import sqlite3
import stat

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

    # Safety guard: tests must never use the real database.
    assert database.DATABASE_PATH.is_relative_to(tmp_path)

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

def test_database_schema_version_is_three(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        assert version == 3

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
def create_v1_database(database_path):
    """Create a realistic schema v1 database for migration tests."""

    with sqlite3.connect(database_path) as connection:
        connection.executescript(
            """
            CREATE TABLE credentials (
                credential_id TEXT PRIMARY KEY,
                name TEXT NOT NULL CHECK (length(trim(name)) > 0),
                client_type TEXT NOT NULL
                    CHECK (client_type IN ('desktop', 'extension')),
                token_hash TEXT NOT NULL UNIQUE,
                scopes TEXT NOT NULL
                    CHECK (
                        json_valid(scopes)
                        AND json_type(scopes) = 'array'
                    ),
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT
            );

            CREATE INDEX idx_credentials_active_client
            ON credentials (client_type)
            WHERE revoked_at IS NULL;

            CREATE TABLE schema_version (
                version INTEGER PRIMARY KEY CHECK (version > 0),
                applied_at TEXT NOT NULL
            );

            INSERT INTO schema_version (version, applied_at)
            VALUES (1, '2026-12-20T00:00:00Z');
            """
        )

        insert_credential(connection)

def create_v2_database(database_path):
    """Create a realistic schema v2 database for migration tests."""

    create_v1_database(database_path)

    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "ALTER TABLE credentials ADD COLUMN expires_at TEXT"
        )

        connection.execute(
            """
            UPDATE credentials
            SET
                name = 'Preserved Desktop',
                last_used_at = '2026-12-19T10:00:00Z',
                revoked_at = '2026-12-19T11:00:00Z',
                expires_at = '2027-12-20T00:00:00Z'
            WHERE credential_id = 'test-001'
            """
        )

        connection.execute(
            """
            INSERT INTO schema_version (version, applied_at)
            VALUES (2, '2026-12-20T01:00:00Z')
            """
        )



def test_v2_database_migrates_to_v3_and_preserves_data(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "v2_migration.db"

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)
    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    create_v2_database(database_path)
    database.initialize_database()

    with database.database_transaction() as connection:
        credential = connection.execute(
            "SELECT * FROM credentials WHERE credential_id = ?",
            ("test-001",),
        ).fetchone()

        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        assert credential["name"] == "Preserved Desktop"
        assert credential["client_type"] == "desktop"
        assert credential["token_hash"] == "hash-001"
        assert credential["scopes"] == '["desktop:events:write"]'
        assert credential["last_used_at"] == "2026-12-19T10:00:00Z"
        assert credential["revoked_at"] == "2026-12-19T11:00:00Z"
        assert credential["expires_at"] == "2027-12-20T00:00:00Z"
        assert version == 3


def test_admin_client_type_is_accepted(temporary_database):
    database.initialize_database()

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
                "test-admin",
                "PawTrack Admin",
                "admin",
                "admin-hash",
                '["credentials:manage"]',
                "2026-12-20T00:00:00Z",
            ),
        )

        credential = connection.execute(
            "SELECT client_type FROM credentials WHERE credential_id = ?",
            ("test-admin",),
        ).fetchone()

        assert credential["client_type"] == "admin"

def test_fresh_database_has_nullable_expires_at(temporary_database):
    database.initialize_database()

    with database.database_transaction() as connection:
        columns = {
            row["name"]: row
            for row in connection.execute(
                "PRAGMA table_info(credentials)"
            )
        }

        assert "expires_at" in columns
        assert columns["expires_at"]["notnull"] == 0


def test_v1_database_migrates_to_v3_and_preserves_data(
    temporary_database,
):
    create_v1_database(temporary_database)

    database.initialize_database()

    with database.database_transaction() as connection:
        credential = connection.execute(
            """
            SELECT credential_id, name, client_type,
                   token_hash, scopes, created_at, expires_at
            FROM credentials
            WHERE credential_id = ?
            """,
            ("test-001",),
        ).fetchone()

        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        assert credential["credential_id"] == "test-001"
        assert credential["name"] == "Test Desktop"
        assert credential["client_type"] == "desktop"
        assert credential["token_hash"] == "hash-001"
        assert credential["scopes"] == '["desktop:events:write"]'
        assert credential["created_at"] == "2026-12-20T00:00:00Z"
        assert credential["expires_at"] is None
        assert version == 3


def test_v2_migration_is_idempotent(temporary_database):
    create_v1_database(temporary_database)

    database.initialize_database()
    database.initialize_database()

    with database.database_transaction() as connection:
        version_count = connection.execute(
            "SELECT COUNT(*) FROM schema_version"
        ).fetchone()[0]

        credential_count = connection.execute(
            "SELECT COUNT(*) FROM credentials"
        ).fetchone()[0]

        assert version_count == 3
        assert credential_count == 1


def test_fresh_database_has_restricted_permissions(temporary_database):
    database.initialize_database()

    assert stat.S_IMODE(temporary_database.stat().st_mode) == 0o600


def test_reinitialization_restores_database_permissions(temporary_database):
    database.initialize_database()

    temporary_database.chmod(0o644)

    database.initialize_database()

    assert stat.S_IMODE(temporary_database.stat().st_mode) == 0o600


def test_existing_database_directory_has_restricted_permissions(
    tmp_path,
    monkeypatch,
):
    database_directory = tmp_path / "data"
    database_directory.mkdir(mode=0o755)

    database_directory.chmod(0o755)

    database_path = database_directory / "pawtrack_test.db"

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)

    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    database.initialize_database()

    assert stat.S_IMODE(database_directory.stat().st_mode) == 0o700


def test_migration_helper_does_nothing_for_v3_database(
    temporary_database,
):
    database.initialize_database()

    with database.database_transaction() as connection:
        database._migrate_v1_to_v2(connection)

        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        assert version == 3


def test_failed_migration_rolls_back_duplicate_column(
    temporary_database,
):
    create_v1_database(temporary_database)

    # Simulate an inconsistent v1 database where the column
    # already exists but the recorded schema version is still 1.
    with sqlite3.connect(temporary_database) as connection:
        connection.execute(
            "ALTER TABLE credentials ADD COLUMN expires_at TEXT"
        )

    with pytest.raises(
        sqlite3.OperationalError,
        match="duplicate column name",
    ):
        database.initialize_database()

    with sqlite3.connect(temporary_database) as connection:
        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        credential_count = connection.execute(
            "SELECT COUNT(*) FROM credentials"
        ).fetchone()[0]

        assert version == 1
        assert credential_count == 1


def test_v2_migration_failure_rolls_back(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "failed_v2_migration.db"

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)
    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    create_v2_database(database_path)

    # Simulate migration failure using an existing replacement table.
    with sqlite3.connect(database_path) as connection:
        connection.execute(
            "CREATE TABLE credentials_v3 (test_column TEXT)"
        )

    with pytest.raises(sqlite3.OperationalError):
        database.initialize_database()

    with sqlite3.connect(database_path) as connection:
        version = connection.execute(
            "SELECT MAX(version) FROM schema_version"
        ).fetchone()[0]

        credential = connection.execute(
            """
            SELECT name, expires_at
            FROM credentials
            WHERE credential_id = ?
            """,
            ("test-001",),
        ).fetchone()

        assert version == 2
        assert credential[0] == "Preserved Desktop"
        assert credential[1] == "2027-12-20T00:00:00Z"

@pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW"),
    reason="O_NOFOLLOW is not available on this platform",
)
def test_database_path_rejects_symlink(tmp_path, monkeypatch):
    target_path = tmp_path / "target.db"
    target_path.touch()

    database_path = tmp_path / "pawtrack_test.db"
    database_path.symlink_to(target_path)

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)

    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    with pytest.raises(OSError):
        database.get_connection()



def get_schema_snapshot(database_path):
    """Capture table columns and indexes for every application table."""

    snapshot = {}

    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row

        tables = [
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' "
                "ORDER BY name"
            )
        ]

        for table in tables:
            columns = connection.execute(
                f'PRAGMA table_info("{table}")'
            ).fetchall()

            indexes = connection.execute(
                f'PRAGMA index_list("{table}")'
            ).fetchall()

            snapshot[table] = {
                "columns": [
                    (
                        row["name"],
                        row["type"],
                        row["notnull"],
                        row["dflt_value"],
                        row["pk"],
                    )
                    for row in columns
                ],
                "indexes": sorted(
                    (
                        row["name"],
                        row["unique"],
                        row["origin"],
                        row["partial"],
                    )
                    for row in indexes
                ),
            }

    return snapshot


def test_fresh_and_migrated_v2_schemas_are_equivalent(
    tmp_path,
    monkeypatch,
):
    fresh_path = tmp_path / "fresh.db"
    migrated_path = tmp_path / "migrated.db"

    # Safety checks: both databases must be inside this test's temp folder.
    assert fresh_path.is_relative_to(tmp_path)
    assert migrated_path.is_relative_to(tmp_path)

    # Create a fresh v2 database.
    monkeypatch.setattr(database, "DATABASE_PATH", fresh_path)
    database.initialize_database()

    # Create and migrate a v1 database.
    monkeypatch.setattr(database, "DATABASE_PATH", migrated_path)
    create_v1_database(migrated_path)
    database.initialize_database()

    fresh_schema = get_schema_snapshot(fresh_path)
    migrated_schema = get_schema_snapshot(migrated_path)

    assert fresh_schema == migrated_schema
