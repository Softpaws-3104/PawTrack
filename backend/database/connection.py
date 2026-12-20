
"""SQLite connection and initialization manager for PawTrack."""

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

CURRENT_SCHEMA_VERSION = 1


def get_connection() -> sqlite3.Connection:
    """Create a configured SQLite connection."""

    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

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


def initialize_database() -> None:
    """Initialize the database without overwriting existing records."""

    with closing(get_connection()) as connection:
        connection.execute("PRAGMA journal_mode = DELETE")

        tables = {
            row["name"]
            for row in connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }

        if "schema_version" in tables:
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

            raise RuntimeError(
                "Database migration is required before initialization."
            )

        if tables:
            raise RuntimeError(
                "Existing database tables found without schema version. "
                "Manual inspection is required."
            )

        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

        try:
            connection.executescript(
                "BEGIN IMMEDIATE;\n" + schema_sql
            )

            connection.execute(
                """
                INSERT INTO schema_version (version, applied_at)
                VALUES (?, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                """,
                (CURRENT_SCHEMA_VERSION,),
            )

            connection.commit()

        except Exception:
            connection.rollback()
            raise

    if DATABASE_PATH.exists():
        DATABASE_PATH.chmod(0o600)
