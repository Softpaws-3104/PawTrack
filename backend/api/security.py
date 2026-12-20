
"""PawTrack API authentication and scope authorization."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, Security, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)

from backend.core.credentials import parse_token, verify_token
from backend.database.connection import get_connection


bearer_scheme = HTTPBearer(auto_error=False)

LAST_USED_UPDATE_INTERVAL = timedelta(minutes=5)


def _unauthorized(
    detail: str = "Invalid API credential.",
) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _update_last_used(credential_id: str) -> None:
    """Best-effort activity update, throttled to once every five minutes."""

    now = datetime.now(timezone.utc)
    timestamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    cutoff = (
        now - LAST_USED_UPDATE_INTERVAL
    ).isoformat(timespec="seconds").replace("+00:00", "Z")

    try:
        with closing(get_connection()) as connection:
            with connection:
                connection.execute(
                    """
                    UPDATE credentials
                    SET last_used_at = ?
                    WHERE credential_id = ?
                      AND (
                          last_used_at IS NULL
                          OR last_used_at <= ?
                      )
                    """,
                    (timestamp, credential_id, cutoff),
                )
    except (sqlite3.Error, OSError, RuntimeError):
        # Activity metadata must never invalidate successful authentication.
        return


def require_scope(required_scope: str):
    """Create an API dependency requiring a specific credential scope."""

    async def verify_api_credential(
        credentials: HTTPAuthorizationCredentials | None = Security(
            bearer_scheme
        ),
    ) -> None:

        if credentials is None:
            raise _unauthorized("Authentication required.")

        token = credentials.credentials

        try:
            credential_id, _ = parse_token(token)
        except (ValueError, TypeError):
            raise _unauthorized() from None

        try:
            with closing(get_connection()) as connection:
                record = connection.execute(
                    """
                    SELECT credential_id,
                           token_hash,
                           scopes,
                           revoked_at,
                           expires_at
                    FROM credentials
                    WHERE credential_id = ?
                    """,
                    (credential_id,),
                ).fetchone()

        except (sqlite3.Error, OSError, RuntimeError):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service unavailable.",
            ) from None


        if not verify_token(token, record, None):
            raise _unauthorized()

        try:
            scopes = json.loads(record["scopes"])
        except (ValueError, TypeError, KeyError, IndexError):
            raise _unauthorized() from None

        if (
            not isinstance(scopes, list)
            or not all(isinstance(scope, str) for scope in scopes)
        ):
            raise _unauthorized()

        if required_scope not in scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient credential scope.",
            )

        _update_last_used(credential_id)

    return verify_api_credential
