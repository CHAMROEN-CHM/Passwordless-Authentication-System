"""In-memory stand-in for the Keycloak admin client that RECORDS every call (for API tests).

Lets tests prove which identities the API touched, and simulate outages or e-mail conflicts.
The real client is tested against the live Keycloak in test_keycloak_admin_client.py.

Faithful where races matter (ADR-0014): like the real client, `update_user_names` and `set_user_enabled` READ
the user's representation and WRITE IT BACK whole, and a test can pause either between the read and the write
(`pauses`), so a stale write-back (finding R-M1) is reproducible. Sessions are modelled per user (R-M2).
"""

from __future__ import annotations

import copy
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from app.keycloak.admin import (
    HR_APP_CLIENT_ID,
    HR_APP_CLIENT_MISMATCH,
    HR_APP_NOT_CONFIGURED,
    HR_APP_ROLE_NOT_FOUND,
    PASSKEY_CREDENTIAL_TYPE,
    HrAppSetupError,
    KeycloakConflict,
    KeycloakError,
    KeycloakNotFound,
    KeycloakUnavailable,
    KeycloakUser,
    Passkey,
    PasskeyInventory,
)

# Phase 5: the demo applications' clients as the fake knows them (internal id -> client name). Both have a
# role called `user` - exactly why AccessHub checks the client's NAME (decision D5).
FAKE_HR_APP_CLIENT = uuid.UUID("00000000-0000-4000-8000-00000000a001")
FAKE_FINANCE_APP_CLIENT = uuid.UUID("00000000-0000-4000-8000-00000000f001")


class RecordingKeycloakAdmin:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.users: dict[uuid.UUID, dict[str, Any]] = {}
        self.organizations: dict[uuid.UUID, str] = {}
        self.taken_emails: set[str] = set()
        self.fail_on: set[str] = set()  # operation names that raise KeycloakUnavailable
        self.fail_once: set[str] = set()  # ... only on their next call (e.g. to let compensation succeed)
        self.setup_emails: list[dict[str, Any]] = []  # passkey set-up e-mails Keycloak would send
        # operation name -> coroutine function awaited after that operation READ the user (before writing)
        self.pauses: dict[str, Callable[[], Awaitable[None]]] = {}
        # Phase 5 - HR application access. Not configured by default (like the permanent realm, D4); a test
        # opts in with `hr_app_client_uuid = FAKE_HR_APP_CLIENT` (or a wrong id, to test the D5 checks).
        self.clients: dict[uuid.UUID, str] = {
            FAKE_HR_APP_CLIENT: HR_APP_CLIENT_ID,
            FAKE_FINANCE_APP_CLIENT: "finance-app",
        }
        self.hr_app_client_uuid: uuid.UUID | None = None
        # user -> the clients whose role `user` she holds
        self.client_role_mappings: dict[uuid.UUID, set[uuid.UUID]] = {}

    def _record(self, operation: str, *args: Any) -> None:
        self.calls.append((operation, args))
        if operation in self.fail_once:
            self.fail_once.discard(operation)
            raise KeycloakUnavailable(f"simulated outage during {operation}")
        if operation in self.fail_on:
            raise KeycloakUnavailable(f"simulated outage during {operation}")

    async def _checkpoint(self, operation: str) -> None:
        pause = self.pauses.get(operation)
        if pause is not None:
            await pause()

    # The fields a user representation PUT writes back (credentials, sessions, membership are not part of it).
    REPRESENTATION = ("email", "enabled", "emailVerified", "requiredActions", "firstName", "lastName")

    async def _read_modify_write(self, operation: str, user_id: uuid.UUID, changes: dict[str, Any]) -> None:
        """GET the representation, (maybe pause), PUT it back whole with `changes` - like the real client."""
        if user_id not in self.users:  # unknown ids are only recorded (as before)
            await self._checkpoint(operation)
            return
        snapshot = {k: copy.deepcopy(v) for k, v in self.users[user_id].items() if k in self.REPRESENTATION}
        await self._checkpoint(operation)
        if user_id in self.users:
            self.users[user_id].update({**snapshot, **changes})

    def add_session(self, user_id: uuid.UUID, session_id: str | None = None) -> str:
        """Give a known user an SSO session (as a sign-in on some device would); returns its id."""
        session_id = session_id or uuid.uuid4().hex
        self._user(user_id)["sessions"].append(session_id)
        return session_id

    def touched_ids(self) -> set[uuid.UUID]:
        return {a for _, args in self.calls for a in args if isinstance(a, uuid.UUID)}

    def operations(self) -> list[str]:
        return [name for name, _ in self.calls]

    async def create_organization(self, *, name: str, alias: str) -> uuid.UUID:
        self._record("create_organization", alias)
        if alias in self.organizations.values():
            raise KeycloakConflict("alias taken")
        org_id = uuid.uuid4()
        self.organizations[org_id] = alias
        return org_id

    async def delete_organization(self, org_id: uuid.UUID) -> None:
        self._record("delete_organization", org_id)
        self.organizations.pop(org_id, None)

    async def create_user(self, *, email: str, first_name: str, last_name: str) -> uuid.UUID:
        self._record("create_user", email)
        if email in self.taken_emails:
            raise KeycloakConflict("email taken")
        user_id = uuid.uuid4()
        self.taken_emails.add(email)
        self.users[user_id] = self._new_user(email)
        return user_id

    @staticmethod
    def _new_user(email: str) -> dict[str, Any]:
        return {
            "email": email,
            "enabled": False,
            "emailVerified": False,
            "requiredActions": [],
            # Each entry: a credential TYPE ("webauthn-passwordless", "password"), or a passkey as
            # {"id": ..., "label": ...} (type webauthn-passwordless) when a test needs its id.
            "credentials": [],
            "organization": None,
            "sessions": [],  # Keycloak user-session ids (R-M2)
        }

    def add_existing_user(self, user_id: uuid.UUID, email: str, organization: uuid.UUID | None) -> None:
        """Make the fake know a user that already exists in Keycloak (e.g. a seeded employee)."""
        self.users[user_id] = {**self._new_user(email), "organization": organization}
        self.taken_emails.add(email)

    async def add_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> None:
        self._record("add_organization_member", org_id, user_id)
        if user_id in self.users:
            self.users[user_id]["organization"] = org_id

    async def update_user_names(self, user_id: uuid.UUID, *, first_name: str, last_name: str) -> None:
        self._record("update_user_names", user_id)
        await self._read_modify_write("update_user_names", user_id, {"firstName": first_name, "lastName": last_name})

    async def set_user_enabled(self, user_id: uuid.UUID, enabled: bool) -> None:
        self._record("set_user_enabled", user_id, enabled)
        # like Keycloak (a known user's state changes; unknown ids just record)
        await self._read_modify_write("set_user_enabled", user_id, {"enabled": enabled})

    async def logout_user(self, user_id: uuid.UUID) -> None:
        self._record("logout_user", user_id)
        if user_id in self.users:  # ends EVERY session of the user
            self.users[user_id]["sessions"].clear()

    async def list_user_sessions(self, user_id: uuid.UUID) -> list[str]:
        self._record("list_user_sessions", user_id)
        return list(self._user(user_id)["sessions"])

    async def delete_session(self, session_id: str) -> None:
        self._record("delete_session", session_id)
        for user in self.users.values():
            if session_id in user["sessions"]:
                user["sessions"].remove(session_id)
                return
        raise KeycloakNotFound(f"session {session_id}")  # like Keycloak: 404 for an unknown session

    async def delete_user(self, user_id: uuid.UUID) -> None:
        self._record("delete_user", user_id)
        removed = self.users.pop(user_id, None)
        if removed is not None:  # like Keycloak: a deleted user's e-mail can be used again
            self.taken_emails.discard(removed["email"])

    # ------------------------------------------------------------------ passkey set-up hand-over

    def _user(self, user_id: uuid.UUID) -> dict[str, Any]:
        if user_id not in self.users:
            raise KeycloakNotFound(f"user {user_id}")
        return self.users[user_id]

    async def get_user(self, user_id: uuid.UUID) -> KeycloakUser:
        self._record("get_user", user_id)
        user = self._user(user_id)
        await self._checkpoint("get_user")
        return KeycloakUser(
            id=user_id,
            email=user["email"],
            enabled=user["enabled"],
            email_verified=user["emailVerified"],
            required_actions=tuple(user["requiredActions"]),
        )

    async def is_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        self._record("is_organization_member", org_id, user_id)
        return user_id in self.users and self.users[user_id]["organization"] == org_id

    @staticmethod
    def _type_of(entry: str | dict[str, Any]) -> str:
        return entry if isinstance(entry, str) else PASSKEY_CREDENTIAL_TYPE

    async def credential_types(self, user_id: uuid.UUID) -> list[str]:
        self._record("credential_types", user_id)
        return [self._type_of(entry) for entry in self._user(user_id)["credentials"]]

    async def passkey_inventory(self, user_id: uuid.UUID) -> PasskeyInventory:
        self._record("passkey_inventory", user_id)
        passkeys, others = [], []
        for index, entry in enumerate(self._user(user_id)["credentials"]):
            if self._type_of(entry) != PASSKEY_CREDENTIAL_TYPE:
                others.append(entry)
            elif isinstance(entry, dict):
                passkeys.append(Passkey(id=entry["id"], label=entry.get("label"), created_at=None))
            else:
                passkeys.append(Passkey(id=f"fake-passkey-{index}", label=None, created_at=None))
        return PasskeyInventory(passkeys=tuple(passkeys), other_credential_types=tuple(others))

    async def delete_credential(self, user_id: uuid.UUID, credential_id: str) -> None:
        self._record("delete_credential", user_id, credential_id)
        credentials = self._user(user_id)["credentials"]
        for index, entry in enumerate(credentials):
            entry_id = entry["id"] if isinstance(entry, dict) else f"fake-passkey-{index}"
            if entry_id == credential_id:
                del credentials[index]
                return
        raise KeycloakNotFound(f"credential {credential_id}")  # like Keycloak: 404 for an id this user lacks

    async def set_user_state(
        self, user_id: uuid.UUID, *, enabled: bool, email_verified: bool, required_actions: tuple[str, ...]
    ) -> None:
        self._record("set_user_state", user_id, enabled, email_verified, tuple(required_actions))
        user = self._user(user_id)
        user.update(enabled=enabled, emailVerified=email_verified, requiredActions=list(required_actions))

    async def send_passkey_setup_email(
        self, user_id: uuid.UUID, *, client_id: str, redirect_uri: str, lifespan_seconds: int
    ) -> None:
        self._record("send_passkey_setup_email", user_id)
        user = self._user(user_id)
        if not user["enabled"]:  # verified on Keycloak 26.8.1: refused (400) for a disabled user
            raise KeycloakError("unexpected status 400")  # what the real client raises
        self.setup_emails.append(
            {
                "user_id": user_id,
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "lifespan": lifespan_seconds,
            }
        )

    # ------------------------------------------------------------------ HR application access (Phase 5)
    # Same contract as the real client: client and role are fixed (`hr-app` / `user`), the configured id must
    # name the client called `hr-app`, and a grant that lands in another client is undone (and her sessions
    # end) before the error is raised.

    @property
    def hr_app_configured(self) -> bool:
        return self.hr_app_client_uuid is not None

    def _hr_app_client(self, user_id: uuid.UUID) -> uuid.UUID:
        """The configured id, after the check the real client makes on every call (reading her mappings): a
        role she holds in a client NAMED `hr-app` under another id proves the configured id is wrong."""
        if self.hr_app_client_uuid is None:
            raise HrAppSetupError(HR_APP_NOT_CONFIGURED, "not configured")
        client = self.hr_app_client_uuid
        if any(c != client and self.clients[c] == HR_APP_CLIENT_ID for c in self._mapped(user_id)):
            raise HrAppSetupError(HR_APP_CLIENT_MISMATCH, "the HR client's id is not the configured one")
        return client

    def _mapped(self, user_id: uuid.UUID) -> set[uuid.UUID]:
        return self.client_role_mappings.setdefault(user_id, set())

    def _check_name(self, client: uuid.UUID) -> None:
        if self.clients[client] != HR_APP_CLIENT_ID:
            raise HrAppSetupError(HR_APP_CLIENT_MISMATCH, "configured id belongs to another client")

    def has_client_role(self, user_id: uuid.UUID, client_name: str) -> bool:
        """Test helper: does the user hold `<client_name>:user`?"""
        return any(self.clients[c] == client_name for c in self.client_role_mappings.get(user_id, ()))

    async def add_hr_app_role(self, user_id: uuid.UUID) -> bool:
        self._record("add_hr_app_role", user_id)
        client, mapped = self._hr_app_client(user_id), self._mapped(user_id)
        if client in mapped:
            self._check_name(client)  # she holds a role there: its name is visible BEFORE the change
            return False
        if client not in self.clients:  # the real client's "available roles" call answers 404
            raise HrAppSetupError(HR_APP_ROLE_NOT_FOUND, "unknown client")
        mapped.add(client)
        try:
            self._check_name(client)  # ... otherwise right after the grant
        except HrAppSetupError:
            mapped.discard(client)  # undone at once, and her sessions end
            if user_id in self.users:
                self.users[user_id]["sessions"].clear()
            raise
        return True

    async def remove_hr_app_role(self, user_id: uuid.UUID) -> bool:
        self._record("remove_hr_app_role", user_id)
        client, mapped = self._hr_app_client(user_id), self._mapped(user_id)
        if client not in mapped:
            return False
        self._check_name(client)  # never remove a role from a client that is not `hr-app`
        mapped.discard(client)
        return True

    async def has_hr_app_role(self, user_id: uuid.UUID) -> bool:
        self._record("has_hr_app_role", user_id)
        client, mapped = self._hr_app_client(user_id), self._mapped(user_id)
        if client in mapped:
            self._check_name(client)
            return True
        return False
