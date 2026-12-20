"""Secure credential generation and verification for PawTrack."""

import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets

from datetime import datetime, timezone

TOKEN_VERSION = "paw1"
CREDENTIAL_ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
SECRET_PATTERN = re.compile(r"[A-Za-z0-9_-]{43}\Z")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}\Z")


def _decode_secret(secret: str) -> bytes:
    """Validate and decode a canonical 256-bit secret."""

    if not isinstance(secret, str):
        raise ValueError("Invalid credential secret.")

    if not SECRET_PATTERN.fullmatch(secret):
        raise ValueError("Invalid credential secret.")

    try:
        decoded = base64.b64decode(
            secret + "=",
            altchars=b"-_",
            validate=True,
        )
    except (binascii.Error, ValueError):
        raise ValueError("Invalid credential secret.") from None

    if len(decoded) != 32:
        raise ValueError("Invalid credential secret.")

    canonical = (
        base64.urlsafe_b64encode(decoded)
        .rstrip(b"=")
        .decode("ascii")
    )

    if canonical != secret:
        raise ValueError("Non-canonical credential secret.")

    return decoded


def generate_credential_id() -> str:
    """Generate a 128-bit credential ID as 32 hexadecimal characters."""
    return secrets.token_hex(16)


def generate_secret() -> str:
    """Generate a 256-bit secret as unpadded URL-safe Base64."""

    random_bytes = secrets.token_bytes(32)

    return (
        base64.urlsafe_b64encode(random_bytes)
        .rstrip(b"=")
        .decode("ascii")
    )


def build_token(credential_id: str, secret: str) -> str:
    """Construct a validated versioned PawTrack credential token."""

    if not isinstance(credential_id, str):
        raise ValueError("Invalid credential ID.")

    if not CREDENTIAL_ID_PATTERN.fullmatch(credential_id):
        raise ValueError("Invalid credential ID.")

    _decode_secret(secret)

    return f"{TOKEN_VERSION}_{credential_id}_{secret}"


def parse_token(token: str) -> tuple[str, str]:
    """Validate and parse a versioned PawTrack credential token."""

    if not isinstance(token, str):
        raise ValueError("Invalid credential token.")

    parts = token.split("_", 2)

    if len(parts) != 3:
        raise ValueError("Invalid credential token.")

    version, credential_id, secret = parts

    if version != TOKEN_VERSION:
        raise ValueError("Unsupported credential version.")

    if not CREDENTIAL_ID_PATTERN.fullmatch(credential_id):
        raise ValueError("Invalid credential ID.")

    _decode_secret(secret)

    return credential_id, secret


def hash_secret(secret: str) -> str:
    """Calculate the SHA-256 hash of decoded secret bytes."""

    decoded_secret = _decode_secret(secret)

    return hashlib.sha256(decoded_secret).hexdigest()

def verify_token(
    token,
    credential_record,
    requested_scope: str | None = None,
) -> bool:
    """Verify credential authenticity and optionally its permissions."""

    try:
        credential_id, secret = parse_token(token)

        if credential_record is None:
            return False

        stored_id = credential_record["credential_id"]
        stored_hash = credential_record["token_hash"]
        revoked_at = credential_record["revoked_at"]
        expires_at = credential_record["expires_at"]
        stored_scopes = credential_record["scopes"]

        if stored_id != credential_id:
            return False

        if revoked_at is not None:
            return False

        if expires_at is not None:
            if not isinstance(expires_at, str):
                return False

            expiry_text = (
                expires_at[:-1] + "+00:00"
                if expires_at.endswith("Z")
                else expires_at
            )

            expiry = datetime.fromisoformat(expiry_text)

            if expiry.tzinfo is None or expiry.utcoffset() is None:
                return False

            if datetime.now(timezone.utc) >= expiry.astimezone(timezone.utc):
                return False

        if not isinstance(stored_hash, str):
            return False

        if not HASH_PATTERN.fullmatch(stored_hash):
            return False

        if isinstance(stored_scopes, str):
            scopes = json.loads(stored_scopes)
        else:
            scopes = stored_scopes

        if not isinstance(scopes, list):
            return False

        if not all(isinstance(scope, str) for scope in scopes):
            return False

        calculated_hash = hash_secret(secret)

        if not hmac.compare_digest(calculated_hash, stored_hash):
            return False

        if requested_scope is None:
            return True

        if not isinstance(requested_scope, str) or not requested_scope:
            return False

        return requested_scope in scopes

    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        json.JSONDecodeError,
        OverflowError,
    ):
        return False
