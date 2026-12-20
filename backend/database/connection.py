
"""SQLite connection and initialization manager for PawTrack."""

import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path

from backend.config.settings import settings


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = Path(__file__).with_name("schema.sql")

DATABASE_PATH = (
    settings.database_path
    if settings.database_path.is_absolute()
    else PROJECT_ROOT / settings.database_path
)

CURRENT_SCHEMA_VERSION = 3


def _secure_database_path() -> None:
    """Create the database path with restrictive permissions."""

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    if os.name == "posix":
        DATABASE_PATH.parent.chmod(0o700)

    if os.name == "posix" and not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("Secure database access requires O_NOFOLLOW.")

    flags = os.O_CREAT | os.O_RDWR

    if os.name == "posix":
        flags |= os.O_NOFOLLOW

    file_descriptor = os.open(DATABASE_PATH, flags, 0o600)

    try:
        if hasattr(os, "fchmod"):
            os.fchmod(file_descriptor, 0o600)
    finally:
        os.close(file_descriptor)


def get_connection() -> sqlite3.Connection:
    """Create a configured SQLite connection."""

    _secure_database_path()

    connection = sqlite3.connect(
        DATABASE_PATH,
        timeout=5.0,
    )

    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")

    return connection


@contextmanager
def database_transaction():
    """Provide a connection with automatic transaction handling."""

    with closing(get_connection()) as connection:
        with connection:
            yield connection


def _get_tables(connection: sqlite3.Connection) -> set[str]:
    """Return application table names."""

    return {
        row["name"]
        for row in connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        )
    }


def _get_schema_version(connection: sqlite3.Connection) -> int:
    """Return the latest schema version."""

    version_row = connection.execute(
        "SELECT MAX(version) AS version FROM schema_version"
    ).fetchone()

    version = version_row["version"]

    if version is None:
        raise RuntimeError(
            "Incomplete database initialization detected."
        )

    return version


def _execute_schema(
    connection: sqlite3.Connection,
    schema_sql: str,
) -> None:
    """Execute schema statements without executescript's implicit commit."""

    statement_buffer = ""

    for line in schema_sql.splitlines():
        statement_buffer += line + "\n"

        if sqlite3.complete_statement(statement_buffer):
            statement = statement_buffer.strip()

            if statement:
                connection.execute(statement)

            statement_buffer = ""

    if statement_buffer.strip():
        raise RuntimeError("Incomplete SQL statement in database schema.")


def _migrate_v1_to_v2(connection: sqlite3.Connection) -> None:
    """Safely migrate schema v1 to v2."""

    try:
        connection.execute("BEGIN IMMEDIATE")
        version = _get_schema_version(connection)

        # Another process may have completed this migration already.
        if version >= 2:
            if version > CURRENT_SCHEMA_VERSION:
                raise RuntimeError(
                    "Database schema is newer than this application."
                )
            connection.rollback()
            return

        if version != 1:
            raise RuntimeError(
                "Database migration is required before initialization."
            )

        connection.execute(
            "ALTER TABLE credentials ADD COLUMN expires_at TEXT"
        )

        connection.execute(
            """
            INSERT INTO schema_version (version, applied_at)
            VALUES (
                2,
                strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            )
            """
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

def _migrate_v2_to_v3(connection: sqlite3.Connection) -> None:
    """Safely migrate schema v2 to v3, preserving credential data."""

    foreign_keys_enabled = connection.execute(
        "PRAGMA foreign_keys"
    ).fetchone()[0]

    if foreign_keys_enabled:
        connection.execute("PRAGMA foreign_keys = OFF")

    try:
        connection.execute("BEGIN IMMEDIATE")
        version = _get_schema_version(connection)

        if version == 3:
            connection.rollback()
            return

        if version > CURRENT_SCHEMA_VERSION:
            raise RuntimeError(
                "Database schema is newer than this application."
            )

        if version != 2:
            raise RuntimeError(
                "Database migration is required before initialization."
            )

        connection.execute(
            """
            CREATE TABLE credentials_v3 (
                credential_id TEXT PRIMARY KEY,
                name TEXT NOT NULL
                    CHECK (length(trim(name)) > 0),
                client_type TEXT NOT NULL
                    CHECK (
                        client_type IN (
                            'desktop',
                            'extension',
                            'admin'
                        )
                    ),
                token_hash TEXT NOT NULL UNIQUE,
                scopes TEXT NOT NULL
                    CHECK (
                        json_valid(scopes)
                        AND json_type(scopes) = 'array'
                    ),
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                revoked_at TEXT,
                expires_at TEXT
            )
            """
        )

        connection.execute(
            """
            INSERT INTO credentials_v3 (
                credential_id,
                name,
                client_type,
                token_hash,
                scopes,
                created_at,
                last_used_at,
                revoked_at,
                expires_at
            )
            SELECT
                credential_id,
                name,
                client_type,
                token_hash,
                scopes,
                created_at,
                last_used_at,
                revoked_at,
                expires_at
            FROM credentials
            """
        )

        connection.execute("DROP TABLE credentials")

        connection.execute(
            "ALTER TABLE credentials_v3 RENAME TO credentials"
        )

        connection.execute(
            """
            CREATE INDEX idx_credentials_active_client
            ON credentials (client_type)
            WHERE revoked_at IS NULL
            """
        )

        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        if violations:
            raise RuntimeError(
                f"Foreign-key violations detected: {violations}"
            )

        connection.execute(
            """
            INSERT INTO schema_version (version, applied_at)
            VALUES (
                3,
                strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
            )
            """
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        if foreign_keys_enabled:
            connection.execute("PRAGMA foreign_keys = ON")

def initialize_database() -> None:
    """Initialize a new database or safely migrate an existing database."""

    try:
        with closing(get_connection()) as connection:
            connection.execute("PRAGMA journal_mode = DELETE")

            tables = _get_tables(connection)

            if "schema_version" not in tables:
                if tables:
                    raise RuntimeError(
                        "Existing database tables found without schema "
                        "version. Manual inspection is required."
                    )

                schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

                try:
                    connection.execute("BEGIN IMMEDIATE")

                    tables = _get_tables(connection)

                    if "schema_version" in tables:
                        version = _get_schema_version(connection)

                        if version == CURRENT_SCHEMA_VERSION:
                            connection.rollback()
                            return

                        raise RuntimeError(
                            "Database initialization changed concurrently. "
                            "Manual inspection is required."
                        )

                    if tables:
                        raise RuntimeError(
                            "Existing database tables found without schema "
                            "version. Manual inspection is required."
                        )

                    _execute_schema(connection, schema_sql)

                    connection.execute(
                        """
                        INSERT INTO schema_version (version, applied_at)
                        VALUES (
                            ?,
                            strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                        )
                        """,
                        (CURRENT_SCHEMA_VERSION,),
                    )

                    connection.commit()

                except Exception:
                    connection.rollback()
                    raise

            else:
                version = _get_schema_version(connection)

                if version > CURRENT_SCHEMA_VERSION:
                    raise RuntimeError(
                        "Database schema is newer than this application."
                    )

                while version < CURRENT_SCHEMA_VERSION:
                    if version == 1:
                        _migrate_v1_to_v2(connection)
                    elif version == 2:
                        _migrate_v2_to_v3(connection)
                    else:
                        raise RuntimeError(
                            "Database migration is required before "
                            "initialization."
                        )

                    version = _get_schema_version(connection)

    finally:
        if os.name == "posix":
            try:
                file_descriptor = os.open(
                    DATABASE_PATH,
                    os.O_RDONLY | os.O_NOFOLLOW,
                )
            except FileNotFoundError:
                pass
            except OSError:
                pass
            else:
                try:
                    os.fchmod(file_descriptor, 0o600)
                finally:
                    os.close(file_descriptor)
