"""Create a platform administrator (operators only; there is deliberately no API for this).

Usage (from backend/, with the virtualenv):
    .venv/Scripts/python -m app.cli.create_platform_admin
        --email ops@example.com --first-name Ada --last-name Ops

* Creates a DISABLED Keycloak account with no credentials (the Phase 3 invitation enables it).
* Inserts the platform_admins row with the schema OWNER role (the API's runtime role cannot).
* R6: refuses an e-mail that already has a Keycloak account - platform administrators must use a
  separate, dedicated account, never an employee's.
* Writes a platform-level audit event. Never prints secrets.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import uuid

from sqlalchemy import URL, pool, text
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import MigrationSettings, Settings
from app.core.http import build_keycloak_http_client
from app.keycloak.admin import KeycloakAdmin, KeycloakAdminClient, KeycloakConflict, KeycloakError
from app.services.context import best_effort

EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class CliError(Exception):
    pass


async def create_platform_admin(
    *, email: str, first_name: str, last_name: str, owner_url: URL, keycloak: KeycloakAdmin
) -> uuid.UUID:
    email = email.strip().lower()
    if not EMAIL.fullmatch(email) or len(email) > 254:
        raise CliError("That does not look like a valid e-mail address.")
    if not first_name.strip() or not last_name.strip():
        raise CliError("First and last name are required.")

    try:
        user_id = await keycloak.create_user(
            email=email, first_name=first_name.strip(), last_name=last_name.strip()
        )
    except KeycloakConflict:
        raise CliError(
            "A Keycloak account with this e-mail already exists. Platform administrators need a separate, "
            "dedicated account (never an employee's)."
        ) from None
    except KeycloakError as exc:
        raise CliError(f"Keycloak is not available: {exc}") from None

    engine = create_async_engine(owner_url, poolclass=pool.NullPool)
    try:
        async with engine.begin() as conn:  # one transaction: row and audit event together
            admin_id = (
                await conn.execute(
                    text("INSERT INTO accesshub.platform_admins (keycloak_user_id) VALUES (:k) RETURNING id"),
                    {"k": user_id},
                )
            ).scalar_one()
            await conn.execute(
                text(
                    "INSERT INTO accesshub.audit_events (company_id, actor_type, action, target_type,"
                    " target_id,"
                    " outcome, request_id, details) VALUES (NULL, 'system', 'platform_admin.created',"
                    " 'platform_admin', :id, 'success', gen_random_uuid(), CAST(:details AS jsonb))"
                ),
                {"id": admin_id, "details": json.dumps({"email": email, "via": "cli"})},
            )
    except BaseException:
        await best_effort(
            "delete Keycloak account of failed platform admin", lambda: keycloak.delete_user(user_id)
        )
        raise
    finally:
        await engine.dispose()
    return admin_id


async def _main(args: argparse.Namespace) -> int:
    settings, migration = Settings(), MigrationSettings()
    async with build_keycloak_http_client(settings) as http:
        keycloak = KeycloakAdminClient(
            http, realm=settings.keycloak_realm, client_id=settings.keycloak_client_id,
            client_secret=settings.keycloak_client_secret,
        )  # fmt: skip
        try:
            admin_id = await create_platform_admin(
                email=args.email, first_name=args.first_name, last_name=args.last_name,
                owner_url=migration.database_url(), keycloak=keycloak,
            )  # fmt: skip
        except CliError as exc:
            print(f"REFUSED: {exc}")
            return 1
    print(f"Created platform administrator {admin_id}.")
    print("Its Keycloak account stays disabled until the Phase 3 passkey invitation is sent.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create an AccessHub platform administrator.")
    parser.add_argument("--email", required=True)
    parser.add_argument("--first-name", required=True)
    parser.add_argument("--last-name", required=True)
    args = parser.parse_args(argv)
    if sys.platform == "win32":  # psycopg's async mode needs the Selector event loop on Windows
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    return asyncio.run(_main(args))


if __name__ == "__main__":
    sys.exit(main())
