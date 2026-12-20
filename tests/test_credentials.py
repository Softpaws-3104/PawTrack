"""Automated tests for PawTrack credential security."""

import hashlib
import json
import base64
import re

import pytest

from backend.core import credentials
from datetime import datetime, timedelta, timezone

def test_credentials_module_imports():
    assert callable(credentials.generate_credential_id)
    assert callable(credentials.generate_secret)
    assert callable(credentials.build_token)
    assert callable(credentials.parse_token)
    assert callable(credentials.hash_secret)
    assert callable(credentials.verify_token)


def test_credential_id_length():
    credential_id = credentials.generate_credential_id()
    assert len(credential_id) == 32


def test_credential_id_hex_format():
    credential_id = credentials.generate_credential_id()
    assert re.fullmatch(r"[0-9a-f]{32}", credential_id)


def test_credential_ids_are_unique():
    identifiers = {
        credentials.generate_credential_id()
        for _ in range(1000)
    }
    assert len(identifiers) == 1000


def test_secret_length():
    secret = credentials.generate_secret()
    assert len(secret) == 43


def test_secret_url_safe_base64_format():
    secret = credentials.generate_secret()
    assert re.fullmatch(r"[A-Za-z0-9_-]{43}", secret)


def test_secret_decodes_to_32_bytes():
    secret = credentials.generate_secret()
    decoded = base64.urlsafe_b64decode(secret + "=")
    assert len(decoded) == 32


def test_secrets_are_unique():
    generated_secrets = {
        credentials.generate_secret()
        for _ in range(1000)
    }
    assert len(generated_secrets) == 1000


def test_parse_rejects_wrong_credential_id_length():
    token = f"paw1_{'0' * 31}_{'A' * 43}"

    with pytest.raises(ValueError):
        credentials.parse_token(token)


def test_parse_rejects_wrong_secret_length():
    token = f"paw1_{'0' * 32}_{'A' * 42}"

    with pytest.raises(ValueError):
        credentials.parse_token(token)


def test_parse_rejects_base64_padding():
    token = f"paw1_{'0' * 32}_{'A' * 42}="

    with pytest.raises(ValueError):
        credentials.parse_token(token)


def test_parse_rejects_noncanonical_final_base64_character():
    # A is canonical for an all-zero 32-byte secret.
    # B changes unused padding bits and must be rejected.
    token = f"paw1_{'0' * 32}_{'A' * 42}B"

    with pytest.raises(ValueError):
        credentials.parse_token(token)


def test_parse_rejects_unsupported_version():
    token = f"paw2_{'0' * 32}_{'A' * 43}"

    with pytest.raises(ValueError):
        credentials.parse_token(token)


def test_parse_build_roundtrip():
    credential_id = "0" * 32
    secret = "A" * 43

    token = credentials.build_token(credential_id, secret)

    assert credentials.parse_token(token) == (
        credential_id,
        secret,
    )
def make_test_credential(credential_id, secret):
    """Create a fake credential record for verification tests."""

    decoded_secret = base64.urlsafe_b64decode(secret + "=")

    return {
        "credential_id": credential_id,
        "token_hash": hashlib.sha256(decoded_secret).hexdigest(),
        "scopes": json.dumps(["desktop:events:write"]),
        "revoked_at": None,
        "expires_at": None
    }


def test_hash_secret_matches_sha256():
    secret = "A" * 43
    decoded_secret = base64.urlsafe_b64decode(secret + "=")

    expected_hash = hashlib.sha256(decoded_secret).hexdigest()

    assert credentials.hash_secret(secret) == expected_hash


def test_hash_secret_returns_hexadecimal_digest():
    secret = credentials.generate_secret()

    result = credentials.hash_secret(secret)

    assert re.fullmatch(r"[0-9a-f]{64}", result)


def test_hash_secret_rejects_invalid_secret():
    with pytest.raises(ValueError):
        credentials.hash_secret("invalid-secret")


def test_verify_token_accepts_valid_credential():
    credential_id = "0" * 32
    secret = credentials.generate_secret()

    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    assert credentials.verify_token(
        token,
        record,
        "desktop:events:write",
    ) is True


def test_verify_token_rejects_wrong_secret():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    wrong_secret = credentials.generate_secret()

    token = credentials.build_token(credential_id, wrong_secret)
    record = make_test_credential(credential_id, secret)

    assert credentials.verify_token(
        token,
        record,
        "desktop:events:write",
    ) is False


def test_verify_token_rejects_revoked_credential():
    credential_id = "0" * 32
    secret = credentials.generate_secret()

    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)
    record["revoked_at"] = "2026-12-20T00:00:00Z"

    assert credentials.verify_token(
        token,
        record,
        "desktop:events:write",
    ) is False


def test_verify_token_rejects_wrong_scope():
    credential_id = "0" * 32
    secret = credentials.generate_secret()

    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    assert credentials.verify_token(
        token,
        record,
        "browser:events:write",
    ) is False


def test_verify_token_rejects_wrong_credential_id():
    credential_id = "0" * 32
    secret = credentials.generate_secret()

    token = credentials.build_token(credential_id, secret)
    record = make_test_credential("1" * 32, secret)

    assert credentials.verify_token(
        token,
        record,
        "desktop:events:write",
    ) is False


def test_verify_token_rejects_malformed_token():
    record = {
        "credential_id": "0" * 32,
        "token_hash": "0" * 64,
        "scopes": '["desktop:events:write"]',
        "revoked_at": None,
    }

    assert credentials.verify_token(
        "invalid-token",
        record,
        "desktop:events:write",
    ) is False
def test_verify_token_accepts_future_expiration():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    record["expires_at"] = (
        datetime.now(timezone.utc) + timedelta(days=1)
    ).isoformat()

    assert credentials.verify_token(
        token, record, "desktop:events:write"
    ) is True


def test_verify_token_rejects_expired_credential():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    record["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(days=1)
    ).isoformat()

    assert credentials.verify_token(
        token, record, "desktop:events:write"
    ) is False


def test_verify_token_rejects_malformed_expiration():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    record["expires_at"] = "not-a-valid-timestamp"

    assert credentials.verify_token(
        token, record, "desktop:events:write"
    ) is False


def test_verify_token_rejects_timezone_naive_expiration():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    record["expires_at"] = "2099-01-01T00:00:00"

    assert credentials.verify_token(
        token, record, "desktop:events:write"
    ) is False


def test_verify_token_accepts_valid_credential_without_scope_check():
    credential_id = "0" * 32
    secret = credentials.generate_secret()
    token = credentials.build_token(credential_id, secret)
    record = make_test_credential(credential_id, secret)

    assert credentials.verify_token(
        token,
        record,
        None,
    ) is True
