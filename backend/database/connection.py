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

CURRENT_SCHEMA_VERSION = 2


def _secure_database_path() -> None:
    """Create the database path with restrictive permissions."""

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    # Restrict existing directories on POSIX systems.
    if os.name == "posix":
        DATABASE_PATH.parent.chmod(0o700)

    # Refuse insecure symlink handling on POSIX systems.
    if os.name == "posix" and not hasattr(os, "O_NOFOLLOW"):
        raise RuntimeError("Secure database access requires O_NOFOLLOW.")

    flags = os.O_CREAT | os.O_RDWR

    if os.name == "posix":
        flags |= os.O_NOFOLLOW

    file_descriptor = os.open(
        DATABASE_PATH,
        flags,
        0o600,
    )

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

        version_row = connection.execute(
            "SELECT MAX(version) AS version FROM schema_version"
        ).fetchone()

        version = version_row["version"]

        if version is None:
            raise RuntimeError(
                "Incomplete database initialization detected."
            )

        if version == CURRENT_SCHEMA_VERSION:
            connection.rollback()
            return

        if version > CURRENT_SCHEMA_VERSION:
            raise RuntimeError(
                "Database schema is newer than this application."
            )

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

                    # Another process may have initialized the database
                    # while this process was waiting for the write lock.
                    tables = _get_tables(connection)

                    if "schema_version" in tables:
                        version_row = connection.execute(
                            "SELECT MAX(version) AS version "
                            "FROM schema_version"
                        ).fetchone()

                        version = version_row["version"]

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
                version_row = connection.execute(
                    "SELECT MAX(version) AS version FROM schema_version"
                ).fetchone()

                version = version_row["version"]

                if version is None:
                    raise RuntimeError(
                        "Incomplete database initialization detected."
                    )

                if version > CURRENT_SCHEMA_VERSION:
                    raise RuntimeError(
                        "Database schema is newer than this application."
                    )

                if version == CURRENT_SCHEMA_VERSION:
                    return

                if version == 1:
                    _migrate_v1_to_v2(connection)

                else:
                    raise RuntimeError(
                        "Database migration is required before initialization."
                    )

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
                # Do not mask an earlier initialization or migration error.
                pass
            else:
                try:
                    os.fchmod(file_descriptor, 0o600)
                finally:
                    os.close(file_descriptor)
