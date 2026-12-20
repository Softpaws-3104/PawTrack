
"""Security and behaviour tests for PawTrack credential CLI."""

import stat

import pytest

from backend.cli import credentials as cli
from backend.database import connection as database


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    """Use an isolated database for every CLI test."""

    database_path = tmp_path / "pawtrack_cli_test.db"

    monkeypatch.setattr(database, "DATABASE_PATH", database_path)

    assert database.DATABASE_PATH.is_relative_to(tmp_path)

    database.initialize_database()
    return database_path


def assert_isolated(temporary_database, tmp_path):
    assert database.DATABASE_PATH.is_relative_to(tmp_path)
    assert database.DATABASE_PATH == temporary_database


def test_create_desktop_outputs_only_token(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    exit_code = cli.main([
        "create-desktop",
        "--name",
        "CLI Desktop Test",
    ])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out.startswith("paw1_")
    assert captured.err == ""
    assert len(captured.out.strip()) > 40
    assert "\n" not in captured.out.strip()


def test_create_admin_outputs_only_token(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    exit_code = cli.main([
        "create-admin",
        "--name",
        "CLI Admin Test",
    ])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out.startswith("paw1_")
    assert captured.err == ""


def test_second_admin_is_blocked(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    first_exit = cli.main([
        "create-admin",
        "--name",
        "Primary Admin",
    ])

    assert first_exit == 0
    capsys.readouterr()

    second_exit = cli.main([
        "create-admin",
        "--name",
        "Secondary Admin",
    ])

    captured = capsys.readouterr()

    assert second_exit == 1
    assert captured.out == ""
    assert captured.err.startswith("Error:")


def test_list_json_does_not_expose_token_hash(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    cli.main([
        "create-desktop",
        "--name",
        "List Security Test",
    ])
    capsys.readouterr()

    exit_code = cli.main(["list", "--json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "List Security Test" in captured.out
    assert "token_hash" not in captured.out
    assert "paw1_" not in captured.out
    assert captured.err == ""


def test_revoke_requires_confirmation(
    temporary_database, tmp_path, monkeypatch, capsys
):
    assert_isolated(temporary_database, tmp_path)

    cli.main([
        "create-desktop",
        "--name",
        "Revocation Test",
    ])
    capsys.readouterr()

    from backend.services import credential_store as store

    record = store.list_credentials()[0]
    credential_id = record["credential_id"]

    monkeypatch.setattr(
        cli,
        "_confirm_revocation",
        lambda credential_id, assume_yes: False,
    )

    exit_code = cli.main(["revoke", credential_id])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert store.get_credential(credential_id)["revoked_at"] is None


def test_non_interactive_revoke_refuses_without_yes(
    temporary_database, tmp_path, monkeypatch, capsys
):
    assert_isolated(temporary_database, tmp_path)

    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)

    result = cli._confirm_revocation("a" * 32, False)
    captured = capsys.readouterr()

    assert result is False
    assert "without --yes" in captured.err


def test_revoke_with_yes_succeeds(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    cli.main([
        "create-desktop",
        "--name",
        "Revoke With Yes Test",
    ])
    capsys.readouterr()

    from backend.services import credential_store as store

    credential_id = store.list_credentials()[0]["credential_id"]

    exit_code = cli.main([
        "revoke",
        credential_id,
        "--yes",
    ])

    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out == ""
    assert "Credential revoked." in captured.err
    assert store.get_credential(credential_id)["revoked_at"] is not None


def test_invalid_credential_id_returns_error(
    temporary_database, tmp_path, capsys
):
    assert_isolated(temporary_database, tmp_path)

    exit_code = cli.main([
        "get",
        "../invalid",
    ])

    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert captured.err.startswith("Error:")


def test_database_permissions_remain_restricted(
    temporary_database, tmp_path
):
    assert_isolated(temporary_database, tmp_path)

    cli.main([
        "create-desktop",
        "--name",
        "Permission Test",
    ])

    assert stat.S_IMODE(temporary_database.stat().st_mode) == 0o600
