"""PawTrack API authentication and scope authorization."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

from fastapi import HTTPException, Security, status
from fastapi.security import (
    HTTPAuthorizationCredentials,
    HTTPBearer,
)

from backend.core.credentials import parse_token, verify_token
from backend.database.connection import get_connection


bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(
    detail: str = "Invalid API credential.",
) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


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
                connection.execute("BEGIN IMMEDIATE")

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

                if not verify_token(token, record, None):
                    raise _unauthorized()

                try:
                    scopes = json.loads(record["scopes"])
                except (json.JSONDecodeError, TypeError):
                    raise _unauthorized(
                        "Invalid credential permissions."
                    ) from None

                if required_scope not in scopes:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Insufficient credential scope.",
                    )

                last_used_at = (
                    datetime.now(timezone.utc)
                    .isoformat(timespec="seconds")
                    .replace("+00:00", "Z")
                )

                connection.execute(
                    """
                    UPDATE credentials
                    SET last_used_at = ?
                    WHERE credential_id = ?
                    """,
                    (last_used_at, credential_id),
                )

                connection.commit()

        except (sqlite3.Error, OSError, RuntimeError):
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication service unavailable.",
            ) from None

    return verify_api_credential
