
"""Command-line interface for PawTrack credential management."""

import argparse
import json
import sys

from backend.services import credential_store as store


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="pawtrack-credentials",
        description="Manage PawTrack local credentials.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    create_desktop = subparsers.add_parser(
        "create-desktop",
        help="Create a desktop credential.",
    )
    create_desktop.add_argument("--name", required=True)
    create_desktop.add_argument("--expires-in-days", type=int)

    create_extension = subparsers.add_parser(
        "create-extension",
        help="Create a browser extension credential.",
    )
    create_extension.add_argument("--name", required=True)
    create_extension.add_argument("--expires-in-days", type=int)

    create_admin = subparsers.add_parser(
        "create-admin",
        help="Create an administrator credential.",
    )
    create_admin.add_argument("--name", required=True)
    create_admin.add_argument("--expires-in-days", type=int)
    create_admin.add_argument("--allow-additional", action="store_true")

    list_parser = subparsers.add_parser(
        "list",
        help="List credential metadata.",
    )
    list_parser.add_argument("--active-only", action="store_true")
    list_parser.add_argument("--json", action="store_true")

    get_parser = subparsers.add_parser(
        "get",
        help="Show one credential's metadata.",
    )
    get_parser.add_argument("credential_id")
    get_parser.add_argument("--json", action="store_true")

    revoke_parser = subparsers.add_parser(
        "revoke",
        help="Revoke a credential.",
    )
    revoke_parser.add_argument("credential_id")
    revoke_parser.add_argument("--yes", action="store_true")
    revoke_parser.add_argument(
        "--allow-last-admin",
        action="store_true",
    )

    return parser


def _write_json(value):
    print(
        json.dumps(value, indent=2, sort_keys=True),
        file=sys.stdout,
    )


def _write_error(message):
    print(f"Error: {message}", file=sys.stderr)



def _confirm_revocation(credential_id, assume_yes):
    if assume_yes:
        return True

    if not sys.stdin.isatty():
        _write_error(
            "Refusing non-interactive revocation without --yes."
        )
        return False

    try:
        answer = input(
            f"Revoke credential {credential_id}? "
            "Type 'yes' to confirm: "
        )
    except EOFError:
        _write_error("Confirmation input unavailable. Revocation refused.")
        return False

    return answer.strip().lower() == "yes"


def main(argv=None):
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "create-desktop":
            result = store.create_credential(
                name=args.name,
                client_type="desktop",
                expires_in_days=args.expires_in_days,
            )
            print(result["token"])
            return 0

        if args.command == "create-extension":
            result = store.create_credential(
                name=args.name,
                client_type="extension",
                expires_in_days=args.expires_in_days,
            )
            print(result["token"])
            return 0

        if args.command == "create-admin":
            result = store.create_credential(
                name=args.name,
                client_type="admin",
                expires_in_days=args.expires_in_days,
                allow_additional_admin=args.allow_additional,
            )
            print(result["token"])
            return 0

        if args.command == "list":
            records = store.list_credentials(
                active_only=args.active_only
            )

            if args.json:
                _write_json(records)
            else:
                if not records:
                    print("No credentials found.")
                for record in records:
                    print(
                        f'{record["credential_id"]} | '
                        f'{record["name"]} | '
                        f'{record["client_type"]} | '
                        f'{record["created_at"]} | '
                        f'{record["expires_at"] or "Never"} | '
                        f'{record["revoked_at"] or "Active"}'
                    )
            return 0

        if args.command == "get":
            record = store.get_credential(args.credential_id)

            if args.json:
                _write_json(record)
            else:
                for key, value in record.items():
                    print(f"{key}: {value}")
            return 0

        if args.command == "revoke":
            if not _confirm_revocation(args.credential_id, args.yes):
                return 1

            revoked = store.revoke_credential(
                args.credential_id,
                allow_last_admin=args.allow_last_admin,
            )

            if revoked:
                print("Credential revoked.", file=sys.stderr)
            else:
                print(
                    "Credential was already revoked.",
                    file=sys.stderr,
                )
            return 0

    except store.CredentialStoreError as exc:
        _write_error(str(exc))
        return 1

    except (OSError, RuntimeError) as exc:
        _write_error(str(exc))
        return 1

    return 1
