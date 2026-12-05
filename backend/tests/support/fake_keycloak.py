"""In-memory stand-in for the Keycloak admin client that RECORDS every call (for API tests).

Lets tests prove which identities the API touched, and simulate outages or e-mail conflicts.
The real client is tested against the live Keycloak in test_keycloak_admin_client.py.
"""

from __future__ import annotations

import uuid
from typing import Any

from app.keycloak.admin import (
    PASSKEY_CREDENTIAL_TYPE,
    KeycloakConflict,
    KeycloakError,
    KeycloakNotFound,
    KeycloakUnavailable,
    KeycloakUser,
    Passkey,
    PasskeyInventory,
)


class RecordingKeycloakAdmin:
    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.users: dict[uuid.UUID, dict[str, Any]] = {}
        self.organizations: dict[uuid.UUID, str] = {}
        self.taken_emails: set[str] = set()
        self.fail_on: set[str] = set()  # operation names that raise KeycloakUnavailable
        self.fail_once: set[str] = set()  # ... only on their next call (e.g. to let compensation succeed)
        self.setup_emails: list[dict[str, Any]] = []  # passkey set-up e-mails Keycloak would send

    def _record(self, operation: str, *args: Any) -> None:
        self.calls.append((operation, args))
        if operation in self.fail_once:
            self.fail_once.discard(operation)
            raise KeycloakUnavailable(f"simulated outage during {operation}")
        if operation in self.fail_on:
            raise KeycloakUnavailable(f"simulated outage during {operation}")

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

    async def set_user_enabled(self, user_id: uuid.UUID, enabled: bool) -> None:
        self._record("set_user_enabled", user_id, enabled)
        if user_id in self.users:  # like Keycloak (a known user's state changes; unknown ids just record)
            self.users[user_id]["enabled"] = enabled

    async def logout_user(self, user_id: uuid.UUID) -> None:
        self._record("logout_user", user_id)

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
