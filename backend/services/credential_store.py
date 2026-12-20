"""Shared secure credential storage service for PawTrack."""

import json
import re
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone

from backend.core.credentials import (
    build_token,
    generate_credential_id,
    generate_secret,
    hash_secret,
)
from backend.database.connection import get_connection


MAX_CREDENTIAL_LIFETIME_DAYS = 365
DEFAULT_ADMIN_EXPIRY_DAYS = 90

CREDENTIAL_ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")

CLIENT_SCOPES = {
    "desktop": (
        "desktop:events:write",
        "tracking:control",
    ),
    "extension": (
        "browser:events:write",
    ),
    "admin": (
        "credentials:manage",
        "settings:read",
    ),
}


class CredentialStoreError(Exception):
    """Base exception for credential-store operations."""


class CredentialValidationError(CredentialStoreError):
    """Raised when credential input is invalid."""


class CredentialNotFoundError(CredentialStoreError):
    """Raised when a credential does not exist."""


class CredentialConflictError(CredentialStoreError):
    """Raised when a credential operation conflicts with policy."""


class LastAdminProtectionError(CredentialConflictError):
    """Raised when revocation would remove the last active admin."""


@contextmanager
def _write_transaction():
    """Open an immediate transaction using the hardened DB connection."""

    with closing(get_connection()) as connection:
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise


def _utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""

    return datetime.now(timezone.utc)


def _format_timestamp(value: datetime) -> str:
    """Format timestamps consistently for SQLite storage."""

    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _validate_credential_id(credential_id: str) -> None:
    """Validate an ID before any database access."""

    if (
        not isinstance(credential_id, str)
        or not CREDENTIAL_ID_PATTERN.fullmatch(credential_id)
    ):
        raise CredentialValidationError("Invalid credential ID.")


def _validate_name(name: str) -> str:
    """Validate and normalize a credential name."""

    if not isinstance(name, str):
        raise CredentialValidationError("Credential name must be text.")

    normalized = name.strip()

    if not normalized or len(normalized) > 120:
        raise CredentialValidationError(
            "Credential name must contain 1 to 120 characters."
        )

    return normalized


def _validate_expiration(expires_in_days: int | None) -> int | None:
    """Validate an optional credential lifetime."""

    if expires_in_days is None:
        return None

    if (
        isinstance(expires_in_days, bool)
        or not isinstance(expires_in_days, int)
        or not 1 <= expires_in_days <= MAX_CREDENTIAL_LIFETIME_DAYS
    ):
        raise CredentialValidationError(
            "Expiration must be between 1 and "
            f"{MAX_CREDENTIAL_LIFETIME_DAYS} days."
        )

    return expires_in_days


def _active_admin_count(connection: sqlite3.Connection, now: str) -> int:
    """Count non-revoked admin credentials that have not expired."""

    row = connection.execute(
        """
        SELECT COUNT(*) AS total
        FROM credentials
        WHERE client_type = 'admin'
          AND revoked_at IS NULL
          AND (expires_at IS NULL OR expires_at > ?)
        """,
        (now,),
    ).fetchone()

    return row["total"]


def _metadata(row: sqlite3.Row) -> dict:
    """Return credential metadata without the stored token hash."""

    return {
        "credential_id": row["credential_id"],
        "name": row["name"],
        "client_type": row["client_type"],
        "scopes": json.loads(row["scopes"]),
        "created_at": row["created_at"],
        "last_used_at": row["last_used_at"],
        "revoked_at": row["revoked_at"],
        "expires_at": row["expires_at"],
    }


def create_credential(
    name: str,
    client_type: str,
    expires_in_days: int | None = None,
    allow_additional_admin: bool = False,
) -> dict:
    """
    Create a credential and return its token exactly once.

    Scopes are assigned by this service and cannot be supplied by callers.
    """

    normalized_name = _validate_name(name)

    if (
        not isinstance(client_type, str)
        or client_type not in CLIENT_SCOPES
    ):
        raise CredentialValidationError("Unsupported credential type.")


    if not isinstance(allow_additional_admin, bool):
        raise CredentialValidationError("Invalid admin creation option.")

    if client_type == "admin":
        if expires_in_days is None:
            expires_in_days = DEFAULT_ADMIN_EXPIRY_DAYS

    expires_in_days = _validate_expiration(expires_in_days)

    now = _utc_now()
    created_at = _format_timestamp(now)

    expires_at = (
        _format_timestamp(now + timedelta(days=expires_in_days))
        if expires_in_days is not None
        else None
    )

    credential_id = generate_credential_id()
    secret = generate_secret()
    token = build_token(credential_id, secret)
    token_hash = hash_secret(secret)
    scopes = CLIENT_SCOPES[client_type]

    with _write_transaction() as connection:
        if client_type == "admin" and not allow_additional_admin:
            if _active_admin_count(connection, created_at) > 0:
                raise CredentialConflictError(
                    "An active admin credential already exists."
                )

        connection.execute(
            """
            INSERT INTO credentials (
                credential_id,
                name,
                client_type,
                token_hash,
                scopes,
                created_at,
                expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                credential_id,
                normalized_name,
                client_type,
                token_hash,
                json.dumps(scopes),
                created_at,
                expires_at,
            ),
        )

    return {
        "credential_id": credential_id,
        "name": normalized_name,
        "client_type": client_type,
        "scopes": list(scopes),
        "created_at": created_at,
        "expires_at": expires_at,
        "token": token,
    }


def list_credentials(active_only: bool = False) -> list[dict]:
    """List credential metadata without token hashes or secrets."""

    if not isinstance(active_only, bool):
        raise CredentialValidationError("Invalid list filter.")

    now = _format_timestamp(_utc_now())

    with closing(get_connection()) as connection:
        if active_only:
            rows = connection.execute(
                """
                SELECT credential_id, name, client_type, scopes,
                       created_at, last_used_at, revoked_at, expires_at
                FROM credentials
                WHERE revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > ?)
                ORDER BY created_at DESC
                """,
                (now,),
            ).fetchall()
        else:
            rows = connection.execute(
                """
                SELECT credential_id, name, client_type, scopes,
                       created_at, last_used_at, revoked_at, expires_at
                FROM credentials
                ORDER BY created_at DESC
                """
            ).fetchall()

    return [_metadata(row) for row in rows]


def get_credential(credential_id: str) -> dict:
    """Retrieve one credential's metadata without its token hash."""

    _validate_credential_id(credential_id)

    with closing(get_connection()) as connection:
        row = connection.execute(
            """
            SELECT credential_id, name, client_type, scopes,
                   created_at, last_used_at, revoked_at, expires_at
            FROM credentials
            WHERE credential_id = ?
            """,
            (credential_id,),
        ).fetchone()

    if row is None:
        raise CredentialNotFoundError("Credential not found.")

    return _metadata(row)


def revoke_credential(
    credential_id: str,
    allow_last_admin: bool = False,
) -> bool:
    """
    Revoke a credential.

    Returns True when newly revoked and False when already revoked.
    """

    _validate_credential_id(credential_id)

    if not isinstance(allow_last_admin, bool):
        raise CredentialValidationError("Invalid admin revocation option.")

    now = _format_timestamp(_utc_now())

    with _write_transaction() as connection:
        row = connection.execute(
            """
            SELECT client_type, revoked_at, expires_at
            FROM credentials
            WHERE credential_id = ?
            """,
            (credential_id,),
        ).fetchone()

        if row is None:
            raise CredentialNotFoundError("Credential not found.")

        if row["revoked_at"] is not None:
            return False

        is_active_admin = (
            row["client_type"] == "admin"
            and (
                row["expires_at"] is None
                or row["expires_at"] > now
            )
        )

        if is_active_admin and not allow_last_admin:
            if _active_admin_count(connection, now) <= 1:
                raise LastAdminProtectionError(
                    "Cannot revoke the last active admin credential."
                )

        connection.execute(
            """
            UPDATE credentials
            SET revoked_at = ?
            WHERE credential_id = ?
              AND revoked_at IS NULL
            """,
            (now, credential_id),
        )

    return True
