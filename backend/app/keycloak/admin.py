"""The API's least-privilege client for Keycloak's Admin REST API (docs/phase-2-design.md, section 6).

Rules:
* Authenticates as the `accesshub-backend` service account (client credentials). Its token is kept
  in memory only, refreshed shortly before expiry, one refresh at a time, never logged.
* Users are created DISABLED with NO credentials: nobody can sign in before the Phase 3 passkey flow.
* A 409 (e.g. e-mail already used) is an error - an existing account is NEVER adopted.
* Retries only when the request certainly did not run (connection failed, 401 before processing),
  or when repeating is harmless (GET/PUT/DELETE). A POST that timed out is not repeated.
* Callers must only pass Keycloak ids that come from tenant-scoped database rows.
* Passkey set-up (step 3.3): the ONLY required action this client ever requests is
  `webauthn-register-passwordless` - it is a constant, not a parameter, so no caller can ask for a
  password action. The set-up e-mail is never retried after a timeout (it may already have been sent).
* Activation (step 3.5) only READS credentials (`passkey_inventory`): ids, labels, dates - never keys.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlparse

import httpx
from pydantic import SecretStr

logger = logging.getLogger(__name__)


class KeycloakError(Exception):
    """Keycloak refused or failed the request."""


class KeycloakUnavailable(KeycloakError):
    """Network problem, timeout or 5xx: the identity provider could not be reached reliably."""


class KeycloakConflict(KeycloakError):
    """409: the object already exists (for users: the e-mail is taken)."""


class KeycloakNotFound(KeycloakError):
    """404."""


# Keycloak's own passkey registration (verified on 26.8.1: enabled, uses the passwordless WebAuthn policy
# with user verification and discoverable credentials REQUIRED).
PASSKEY_SETUP_ACTION = "webauthn-register-passwordless"
PASSKEY_CREDENTIAL_TYPE = "webauthn-passwordless"


@dataclass(frozen=True)
class KeycloakUser:
    """Only the fields AccessHub needs to verify an identity before changing it."""

    id: uuid.UUID
    email: str | None
    enabled: bool
    email_verified: bool
    required_actions: tuple[str, ...]


@dataclass(frozen=True)
class Passkey:
    """PUBLIC metadata of one passkey. Never key material: Keycloak keeps the public key, the private key
    never leaves the person's device, and AccessHub keeps only this identifier and label."""

    id: str  # Keycloak's credential id (a public identifier, 1-255 characters)
    label: str | None
    created_at: datetime | None


@dataclass(frozen=True)
class PasskeyInventory:
    """ONE Keycloak answer about a user's credentials: their passkeys, and the TYPES of anything else
    (e.g. "password"), so "has a passkey" and "has nothing else" are judged from the same data."""

    passkeys: tuple[Passkey, ...]
    other_credential_types: tuple[str, ...]


class KeycloakAdmin(Protocol):
    async def create_organization(self, *, name: str, alias: str) -> uuid.UUID: ...
    async def delete_organization(self, org_id: uuid.UUID) -> None: ...
    async def create_user(self, *, email: str, first_name: str, last_name: str) -> uuid.UUID: ...
    async def add_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> None: ...
    async def update_user_names(self, user_id: uuid.UUID, *, first_name: str, last_name: str) -> None: ...
    async def set_user_enabled(self, user_id: uuid.UUID, enabled: bool) -> None: ...
    async def logout_user(self, user_id: uuid.UUID) -> None: ...
    async def delete_user(self, user_id: uuid.UUID) -> None: ...
    async def get_user(self, user_id: uuid.UUID) -> KeycloakUser: ...
    async def is_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> bool: ...
    async def credential_types(self, user_id: uuid.UUID) -> list[str]: ...
    async def passkey_inventory(self, user_id: uuid.UUID) -> PasskeyInventory: ...
    async def delete_credential(self, user_id: uuid.UUID, credential_id: str) -> None: ...
    async def set_user_state(
        self, user_id: uuid.UUID, *, enabled: bool, email_verified: bool, required_actions: tuple[str, ...]
    ) -> None: ...
    async def send_passkey_setup_email(
        self, user_id: uuid.UUID, *, client_id: str, redirect_uri: str, lifespan_seconds: int
    ) -> None: ...


class KeycloakAdminClient:
    def __init__(
        self,
        http: httpx.AsyncClient,
        *,
        realm: str,
        client_id: str,
        client_secret: SecretStr,
        clock: Any = time.monotonic,
    ) -> None:
        self._http = http
        self._realm = realm
        self._client_id = client_id
        self._client_secret = client_secret
        self._clock = clock
        self._token: str | None = None
        self._token_expires_at = 0.0
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ service-account token

    async def _access_token(self, *, refresh: bool = False) -> str:
        if not refresh and self._token_is_fresh():
            return self._token  # type: ignore[return-value]
        async with self._lock:  # one refresh at a time
            if not refresh and self._token_is_fresh():
                return self._token  # type: ignore[return-value]
            try:
                response = await self._http.post(
                    f"/realms/{self._realm}/protocol/openid-connect/token",
                    data={"grant_type": "client_credentials"},
                    auth=(self._client_id, self._client_secret.get_secret_value()),
                )
            except httpx.HTTPError as exc:
                raise KeycloakUnavailable(f"service-account login failed ({type(exc).__name__})") from None
            if response.status_code != 200:
                raise KeycloakUnavailable(f"service-account login answered {response.status_code}")
            body = response.json()
            self._token = body["access_token"]
            self._token_expires_at = self._clock() + float(body.get("expires_in", 60))
            return self._token

    def _token_is_fresh(self) -> bool:
        return self._token is not None and self._clock() < self._token_expires_at - 30

    # ------------------------------------------------------------------ request handling

    async def _call(
        self,
        method: str,
        path: str,
        *,
        json: Any = None,
        params: dict[str, Any] | None = None,
        repeatable: bool | None = None,
    ) -> httpx.Response:
        # `repeatable=False` marks a PUT/DELETE whose repetition is NOT harmless (e.g. it sends e-mail).
        idempotent = method in {"GET", "PUT", "DELETE"} if repeatable is None else repeatable
        url = f"/admin/realms/{self._realm}{path}"
        refresh = False
        for attempt in (1, 2):
            token = await self._access_token(refresh=refresh)
            try:
                response = await self._http.request(
                    method, url, json=json, params=params, headers={"Authorization": f"Bearer {token}"}
                )
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if attempt == 1:  # nothing reached Keycloak: safe to try once more
                    continue
                raise KeycloakUnavailable(f"{method} {path}: cannot connect") from None
            except httpx.TimeoutException:
                if attempt == 1 and idempotent:
                    continue
                raise KeycloakUnavailable(f"{method} {path}: timed out") from None  # POST may have run
            except httpx.HTTPError as exc:
                raise KeycloakUnavailable(f"{method} {path}: {type(exc).__name__}") from None

            if response.status_code == 401 and attempt == 1:  # rejected before processing
                refresh = True
                continue
            break

        logger.info("Keycloak admin %s %s -> %s", method, path, response.status_code)
        if response.is_success:
            return response
        if response.status_code == 404:
            raise KeycloakNotFound(f"{method} {path}: not found")
        if response.status_code == 409:
            raise KeycloakConflict(f"{method} {path}: conflict")
        if response.status_code >= 500:
            raise KeycloakUnavailable(f"{method} {path}: server error {response.status_code}")
        raise KeycloakError(f"{method} {path}: unexpected status {response.status_code}")  # e.g. 403

    def _created_id(self, response: httpx.Response, collection: str) -> uuid.UUID:
        """Read the new object's id from the Location header - and check it is where we expect."""
        path = urlparse(response.headers.get("Location", "")).path
        prefix = f"/admin/realms/{self._realm}/{collection}/"
        if not path.startswith(prefix):
            raise KeycloakError(f"unexpected Location for new {collection}")
        raw = path.removeprefix(prefix)
        try:
            created = uuid.UUID(raw)
        except ValueError:
            raise KeycloakError(f"unexpected id for new {collection}") from None
        if str(created) != raw:
            raise KeycloakError(f"unexpected id for new {collection}")
        return created

    # ------------------------------------------------------------------ operations

    async def create_organization(self, *, name: str, alias: str) -> uuid.UUID:
        response = await self._call(
            "POST", "/organizations", json={"name": name, "alias": alias, "enabled": True}
        )
        return self._created_id(response, "organizations")

    async def delete_organization(self, org_id: uuid.UUID) -> None:
        await self._call("DELETE", f"/organizations/{org_id}")

    async def create_user(self, *, email: str, first_name: str, last_name: str) -> uuid.UUID:
        response = await self._call(
            "POST",
            "/users",
            json={
                "username": email,
                "email": email,
                "firstName": first_name,
                "lastName": last_name,
                "enabled": False,  # no sign-in possible until the Phase 3 invitation enables it
                "emailVerified": False,
                "requiredActions": [],
                "credentials": [],  # no password, ever
            },
        )
        return self._created_id(response, "users")

    async def add_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> None:
        await self._call("POST", f"/organizations/{org_id}/members", json=str(user_id))

    async def _update_user(self, user_id: uuid.UUID, changes: dict[str, Any]) -> None:
        current = (await self._call("GET", f"/users/{user_id}")).json()
        await self._call("PUT", f"/users/{user_id}", json={**current, **changes})

    async def update_user_names(self, user_id: uuid.UUID, *, first_name: str, last_name: str) -> None:
        await self._update_user(user_id, {"firstName": first_name, "lastName": last_name})

    async def set_user_enabled(self, user_id: uuid.UUID, enabled: bool) -> None:
        await self._update_user(user_id, {"enabled": enabled})

    async def logout_user(self, user_id: uuid.UUID) -> None:
        await self._call("POST", f"/users/{user_id}/logout")  # ends every SSO session

    async def delete_user(self, user_id: uuid.UUID) -> None:
        await self._call("DELETE", f"/users/{user_id}")

    # ------------------------------------------------------------------ passkey set-up hand-over (step 3.3)

    async def get_user(self, user_id: uuid.UUID) -> KeycloakUser:
        body = (await self._call("GET", f"/users/{user_id}")).json()
        if body.get("id") != str(user_id):  # never act on an answer about someone else
            raise KeycloakError("Keycloak answered with a different user")
        return KeycloakUser(
            id=user_id,
            email=body.get("email"),
            enabled=bool(body.get("enabled")),
            email_verified=bool(body.get("emailVerified")),
            required_actions=tuple(body.get("requiredActions") or ()),
        )

    async def is_organization_member(self, org_id: uuid.UUID, user_id: uuid.UUID) -> bool:
        try:
            await self._call("GET", f"/organizations/{org_id}/members/{user_id}")
        except KeycloakNotFound:
            return False
        return True

    async def credential_types(self, user_id: uuid.UUID) -> list[str]:
        """Types only (e.g. "webauthn-passwordless", "password"); nothing about the credentials themselves."""
        credentials = (await self._call("GET", f"/users/{user_id}/credentials")).json()
        return [str(c.get("type")) for c in credentials]

    async def passkey_inventory(self, user_id: uuid.UUID) -> PasskeyInventory:
        """Activation (step 3.5) asks Keycloak itself - the authority - instead of trusting the browser.
        Only ids, labels and dates are kept; `credentialData` (public key, counters) is never read."""
        credentials = (await self._call("GET", f"/users/{user_id}/credentials")).json()
        passkeys, others = [], []
        for credential in credentials:
            kind = str(credential.get("type"))
            if kind != PASSKEY_CREDENTIAL_TYPE:
                others.append(kind)
                continue
            credential_id = credential.get("id")
            if not isinstance(credential_id, str) or not 1 <= len(credential_id) <= 255:
                raise KeycloakError("Keycloak answered with an unusable credential id")
            label = credential.get("userLabel")
            created = credential.get("createdDate")
            passkeys.append(
                Passkey(
                    id=credential_id,
                    label=label if isinstance(label, str) and label else None,
                    created_at=datetime.fromtimestamp(created / 1000, tz=UTC)
                    if isinstance(created, int) and not isinstance(created, bool)
                    else None,
                )
            )
        return PasskeyInventory(passkeys=tuple(passkeys), other_credential_types=tuple(others))

    async def delete_credential(self, user_id: uuid.UUID, credential_id: str) -> None:
        """Step 3.7: removes ONE credential of THIS user (the path names both, so Keycloak can only ever
        delete a credential of `user_id`). The caller always takes `user_id` from AccessHub's tenant-scoped
        employee row."""
        if not 1 <= len(credential_id) <= 255 or "/" in credential_id or "?" in credential_id:
            raise KeycloakError("refusing an unusable credential id")
        await self._call("DELETE", f"/users/{user_id}/credentials/{credential_id}")

    async def set_user_state(
        self, user_id: uuid.UUID, *, enabled: bool, email_verified: bool, required_actions: tuple[str, ...]
    ) -> None:
        await self._update_user(
            user_id,
            {"enabled": enabled, "emailVerified": email_verified, "requiredActions": list(required_actions)},
        )

    async def send_passkey_setup_email(
        self, user_id: uuid.UUID, *, client_id: str, redirect_uri: str, lifespan_seconds: int
    ) -> None:
        """Keycloak e-mails the user a single-use link that runs passkey registration on Keycloak's pages.
        `lifespan` must be passed: the realm default for admin-generated links is 12 hours."""
        await self._call(
            "PUT",
            f"/users/{user_id}/execute-actions-email",
            json=[PASSKEY_SETUP_ACTION],
            params={"lifespan": lifespan_seconds, "client_id": client_id, "redirect_uri": redirect_uri},
            repeatable=False,  # a timed-out request may already have sent the e-mail
        )
