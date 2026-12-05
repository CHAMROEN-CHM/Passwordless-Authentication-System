"""Idempotent Keycloak configuration for AccessHub (ADR-0012, docs/phase-2-design.md section 6).

Usage (from the project root, with the backend virtualenv):
    backend/.venv/Scripts/python scripts/keycloak_setup.py            # PLAN: show changes, change nothing
    backend/.venv/Scripts/python scripts/keycloak_setup.py --apply    # make the changes, then re-verify

Exit codes: 0 = no drift (or applied and verified), 1 = drift found in plan mode, 2 = refused or error.

What it may change (and nothing else):
  * client "accesshub-backend": confidential, service-account-only settings
  * that client's service account: realm-management roles = exactly the ALLOWLIST below
  * client "accesshub-portal": public client, PKCE S256, exact redirect URI, audience mapper,
    "organization" as an OPTIONAL scope
  * the built-in "organization" scope mapper: JSON claim with organization ids
  * user profile: firstName / lastName / email editable by administrators only
  Passkey-only login (Phase 3.4, docs/phase-3-design.md section 5; applied to the development realm on
  2026-11-23 and managed by default since then - there is no opt-out on the command line):
  * the passwordless WebAuthn (passkey) policy of the realm
  * required actions: password, one-time-code, 2FA-key, recovery-code and delete-credential actions
    disabled; passkey registration enabled with "fresh login within 5 minutes"
  * the realm's default role loses "manage-account" (employees keep view-only "view-profile")
  * THIS realm's own "admin-cli" client loses the password grant (the master realm is never touched)
  * one new login flow "accesshub-passkey-browser" (cookie OR passkey; no password anywhere), bound as
    the realm's browser flow. The built-in "browser" flow is kept unchanged for rollback.

Demo application clients (Phase 4.1, docs/phase-4-plan.md sections 15-17) - ONLY with --demo-apps:
  * clients "hr-app" and "finance-app": confidential, Authorization Code + PKCE S256 only, exact redirect and
    post-logout URIs, back-channel logout (session required), the built-in "organization" scope as a DEFAULT
    scope and no optional scopes, a client role "user", an ownership marker attribute; no per-client
    login-flow override (it would re-open a password form), no client-level mappers, no admin URL, token
    exchange off - each of these is drift that plan mode reports and --apply reverses on the two OWNED clients
  * secrets from HR_APP_CLIENT_SECRET / FINANCE_APP_CLIENT_SECRET (plan mode works without them; --apply
    refuses a missing one or one shorter than 32 characters; a differing stored secret is never overwritten)
  * --remove-demo-apps deletes exactly those two clients, only while they carry the ownership marker, and only
    with --apply AND --confirm-removal
  Phase 4.1 approval covers TEMPORARY test realms only: applying (or removing) the demo clients is refused for
  any realm not named aht-realm-<12 hex>, before anything else is done. Without the two flags nothing about
  the demo clients is read or changed, so the default behaviour is exactly the earlier one.

It never creates, changes or deletes users, organizations, credentials, other clients, keys or other
login flows; it never deletes a role or a required action (it only unlinks or disables them); it only
works on realm "accesshub" on localhost; it refuses to overwrite a client secret that differs from .env,
an unexpected browser-flow binding, or a passkey flow that differs from the expected shape; it never
prints secrets.
"""

from __future__ import annotations

import argparse
import hmac
import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

ROOT = Path(__file__).resolve().parent.parent
REALM = "accesshub"
ALLOWED_HOSTS = frozenset({"localhost", "127.0.0.1"})

BACKEND_CLIENT = "accesshub-backend"
PORTAL_CLIENT = "accesshub-portal"
SERVICE_ACCOUNT_USERNAME = f"service-account-{BACKEND_CLIENT}"
REALM_MANAGEMENT = "realm-management"
# The ONLY realm-management roles the AccessHub API's service account may hold (design fact F4).
SERVICE_ACCOUNT_ROLE_ALLOWLIST = frozenset({"manage-users", "manage-organizations"})

API_AUDIENCE = "accesshub-api"
# The value .env.example uses for secrets that generate_dev_env.py must fill in.
ENV_PLACEHOLDER = "__GENERATE__"
PORTAL_ORIGIN = "http://localhost:5173"

BACKEND_SETTINGS: dict[str, Any] = {
    "name": "AccessHub API (service account)",
    "enabled": True,
    "protocol": "openid-connect",
    "publicClient": False,
    "bearerOnly": False,
    "serviceAccountsEnabled": True,
    "standardFlowEnabled": False,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "clientAuthenticatorType": "client-secret",
}
PORTAL_SETTINGS: dict[str, Any] = {
    "name": "AccessHub Portal",
    "enabled": True,
    "protocol": "openid-connect",
    "publicClient": True,
    "bearerOnly": False,
    "serviceAccountsEnabled": False,
    "standardFlowEnabled": True,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "consentRequired": False,
    "fullScopeAllowed": False,
    "redirectUris": [f"{PORTAL_ORIGIN}/auth/callback"],
    "webOrigins": [PORTAL_ORIGIN],
}
PORTAL_ATTRIBUTES = {
    "pkce.code.challenge.method": "S256",
    "post.logout.redirect.uris": f"{PORTAL_ORIGIN}/",
    "client.use.lightweight.access.token.enabled": "false",
    "oauth2.device.authorization.grant.enabled": "false",
}
AUDIENCE_MAPPER = {
    "name": "accesshub-api-audience",
    "protocol": "openid-connect",
    "protocolMapper": "oidc-audience-mapper",
    "config": {
        "included.custom.audience": API_AUDIENCE,
        "access.token.claim": "true",
        "id.token.claim": "false",
        "introspection.token.claim": "true",
    },
}
ORGANIZATION_MAPPER_CONFIG = {
    "multivalued": "true",
    "jsonType.label": "JSON",  # "String" would drop the ids (design fact F6)
    "addOrganizationId": "true",
    "access.token.claim": "true",
}
PROFILE_ATTRIBUTES = ("firstName", "lastName", "email")
PROFILE_PERMISSIONS = {"view": ["admin", "user"], "edit": ["admin"]}

# --------------------------------------------------------------------------- Phase 3.4: passkey only
# Passwordless WebAuthn policy (decision D6). User verification may be ANY method the device offers
# (fingerprint, face or device PIN) - "required" only means the device must check the person.
PASSKEY_POLICY: dict[str, Any] = {
    "webAuthnPolicyPasswordlessRpEntityName": "AccessHub",
    "webAuthnPolicyPasswordlessRpId": "localhost",  # development; production RP ID decided before go-live
    "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256", "RS256"],
    "webAuthnPolicyPasswordlessAttestationConveyancePreference": "none",
    "webAuthnPolicyPasswordlessAuthenticatorAttachment": "not specified",
    "webAuthnPolicyPasswordlessRequireResidentKey": "Yes",
    "webAuthnPolicyPasswordlessResidentKey": "required",
    "webAuthnPolicyPasswordlessUserVerificationRequirement": "required",
    "webAuthnPolicyPasswordlessCreateTimeout": 120,
    "webAuthnPolicyPasswordlessAvoidSameAuthenticatorRegister": True,
    "webAuthnPolicyPasswordlessAcceptableAaguids": [],
    "webAuthnPolicyPasswordlessExtraOrigins": [],
}
# Disabled (never deleted). The last two are already disabled and are only watched for drift.
DISABLED_REQUIRED_ACTIONS = (
    "UPDATE_PASSWORD",  # no way to create a password
    "CONFIGURE_TOTP",  # no one-time codes
    "delete_credential",  # kc_action=delete_credential would bypass AccessHub's last-passkey rule (K13)
    "webauthn-register",  # 2FA security keys: not used, would add a non-passkey credential
    "CONFIGURE_RECOVERY_AUTHN_CODES",  # recovery is the audited IT reset (D9)
    "UPDATE_EMAIL",  # e-mail is immutable (D12)
    "delete_account",
)
PASSKEY_REGISTRATION_ACTION = "webauthn-register-passwordless"
PASSKEY_REGISTRATION_CONFIG = {"max_auth_age": "300"}  # adding a passkey needs a login < 5 min old (K7, D8)
ACCOUNT_ROLES_REMOVED_FROM_DEFAULT = frozenset({"manage-account"})
REALM_ADMIN_CLI = "admin-cli"
BUILTIN_BROWSER_FLOW = "browser"
PASSKEY_FLOW = "accesshub-passkey-browser"
PASSKEY_SUBFLOW = "accesshub-passkey-browser-passkey"
COOKIE = "auth-cookie"
PASSKEY_AUTHENTICATOR = "webauthn-authenticator-passwordless"
# (level, provider id - or the sub-flow's alias, requirement), in order.
PASSKEY_FLOW_SHAPE = [
    (0, COOKIE, "ALTERNATIVE"),
    (0, PASSKEY_SUBFLOW, "ALTERNATIVE"),
    (1, PASSKEY_AUTHENTICATOR, "REQUIRED"),
]

# ---------------------------------------------------------------------- Phase 4.1: demo application clients
# Every value below was approved (docs/phase-4-plan.md sections 15-20): ports from docs/architecture.md, paths
# Q1-Q3, the back-channel host Q4 (the apps run on the host, Keycloak in Docker), names Q5 and Q10.
ORGANIZATION_SCOPE = "organization"
APP_HOST = "localhost"
APP_CALLBACK_PATH = "/callback"  # Q1
APP_POST_LOGOUT_PATH = "/"  # Q2
APP_BACKCHANNEL_PATH = "/backchannel-logout"  # Q3
APP_BACKCHANNEL_HOST = "host.docker.internal"  # Q4
APP_ROLE = "user"  # P4-D2
APP_PORTS = frozenset({8001, 8002})
APP_CLIENT_IDS = frozenset({"hr-app", "finance-app"})
# Proves that a client is THIS feature's own: nothing without it is ever changed or removed (Q6).
OWNERSHIP_ATTRIBUTE = "accesshub.managed-by"
OWNERSHIP_VALUE = "keycloak_setup.py demo-apps"
# Phase 4.1 approval covers temporary test realms only (the name MasterAdmin creates and alone may delete).
DEMO_APPS_APPLY_REALMS = re.compile(r"^aht-realm-[0-9a-f]{12}$")
# Names a frontend build or the API's settings would pick up - never allowed for an app secret.
FORBIDDEN_SECRET_PREFIXES = ("PORTAL_", "VITE_", "ACCESSHUB_")
# Scopes no demo client may hold (offline tokens would outlive every logout).
FORBIDDEN_APP_SCOPES = frozenset({"offline_access"})
# generate_dev_env.py makes 43-character (256-bit) secrets; anything much shorter is refused on --apply.
MIN_APP_SECRET_LENGTH = 32


@dataclass(frozen=True)
class AppClient:
    client_id: str
    name: str
    port: int
    secret_env: str
    host: str = APP_HOST
    callback_path: str = APP_CALLBACK_PATH
    post_logout_path: str = APP_POST_LOGOUT_PATH
    backchannel_host: str = APP_BACKCHANNEL_HOST
    backchannel_path: str = APP_BACKCHANNEL_PATH

    @property
    def origin(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def redirect_uri(self) -> str:
        return f"{self.origin}{self.callback_path}"

    @property
    def post_logout_uri(self) -> str:
        return f"{self.origin}{self.post_logout_path}"

    @property
    def backchannel_url(self) -> str:
        return f"http://{self.backchannel_host}:{self.port}{self.backchannel_path}"


APP_CLIENTS = (
    AppClient("hr-app", "AccessHub demo: HR", 8001, "HR_APP_CLIENT_SECRET"),
    AppClient("finance-app", "AccessHub demo: Finance", 8002, "FINANCE_APP_CLIENT_SECRET"),
)
APP_SECRET_NAMES = frozenset(app.secret_env for app in APP_CLIENTS)
APP_SETTINGS: dict[str, Any] = {
    "enabled": True,
    "protocol": "openid-connect",
    "publicClient": False,
    "bearerOnly": False,
    "clientAuthenticatorType": "client-secret",  # Q7 (private_key_jwt later)
    "standardFlowEnabled": True,  # Authorization Code only
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,  # no password grant
    "serviceAccountsEnabled": False,
    "consentRequired": False,
    "frontchannelLogout": False,  # back-channel only (P4-D4)
    "fullScopeAllowed": False,  # no other client's roles in its tokens
    "webOrigins": [],  # server-side apps: no CORS to Keycloak
    # Review finding (4.1): a per-client flow override to Keycloak's built-in "browser" flow re-opens a
    # PASSWORD form for that client alone (measured). The demo clients always use the passkey-only flow.
    "authenticationFlowBindingOverrides": {},
}


class SetupRefused(Exception):
    """A safety rule stopped the script; nothing further was changed."""


@dataclass
class Plan:
    apply: bool
    changes: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # information only (never a secret)

    def change(self, description: str, action: Callable[[], Any]) -> None:
        self.changes.append(description)
        if self.apply:
            action()


class AdminApi:
    """Bootstrap-admin access to ONE realm's admin API (development only).

    `realm` exists so tests can point the same steps at a temporary realm; the command line always
    uses REALM ("accesshub")."""

    def __init__(self, base_url: str, username: str, password: str, realm: str = REALM) -> None:
        self._http = httpx.Client(base_url=base_url, timeout=10, follow_redirects=False, trust_env=False)
        self._username, self._password = username, password
        self._realm = realm
        self._token = self._login()

    @property
    def realm(self) -> str:
        """The one realm every call of this object is confined to (read-only)."""
        return self._realm

    def _login(self) -> str:
        response = self._http.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": self._username,
                "password": self._password,
            },
        )
        response.raise_for_status()
        return response.json()["access_token"]

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"/admin/realms/{self._realm}{path}"  # every call is confined to this one realm
        for attempt in (1, 2):
            response = self._http.request(
                method, url, headers={"Authorization": f"Bearer {self._token}"}, **kwargs
            )
            if response.status_code == 401 and attempt == 1:  # admin tokens are short-lived
                self._token = self._login()
                continue
            response.raise_for_status()
            return response.json() if response.content else None
        return None

    def get(self, path: str, **params: Any) -> Any:
        return self.request("GET", path, params=params or None)


def find_client(api: AdminApi, client_id: str) -> dict[str, Any] | None:
    matches = [c for c in api.get("/clients", clientId=client_id) if c["clientId"] == client_id]
    return matches[0] if matches else None


def _drift(current: dict[str, Any], desired: dict[str, Any]) -> list[str]:
    def norm(value: Any) -> Any:
        return sorted(value) if isinstance(value, list) else value

    return sorted(k for k, v in desired.items() if norm(current.get(k)) != norm(v))


def _without_secret(representation: dict[str, Any]) -> dict[str, Any]:
    # Keycloak keeps the stored secret when "secret" is absent from an update.
    return {k: v for k, v in representation.items() if k != "secret"}


# --------------------------------------------------------------------------- steps


def ensure_backend_client(api: AdminApi, plan: Plan, secret: str) -> str | None:
    client = find_client(api, BACKEND_CLIENT)
    if client is None:
        plan.change(
            f"create client {BACKEND_CLIENT} (confidential, service account only)",
            lambda: api.request(
                "POST", "/clients", json={"clientId": BACKEND_CLIENT, **BACKEND_SETTINGS, "secret": secret}
            ),
        )
        created = find_client(api, BACKEND_CLIENT) if plan.apply else None
        return created["id"] if created else None

    drift = _drift(client, BACKEND_SETTINGS)
    if drift:
        updated = _without_secret({**client, **BACKEND_SETTINGS})
        plan.change(
            f"update {BACKEND_CLIENT} settings: {', '.join(drift)}",
            lambda: api.request("PUT", f"/clients/{client['id']}", json=updated),
        )
    return client["id"]


def verify_backend_secret(api: AdminApi, client_uuid: str, secret: str) -> None:
    stored = api.get(f"/clients/{client_uuid}/client-secret")["value"]
    if not hmac.compare_digest(stored.encode(), secret.encode()):  # constant-time comparison
        raise SetupRefused(
            f"the secret of {BACKEND_CLIENT} in Keycloak differs from "
            "ACCESSHUB_KEYCLOAK_CLIENT_SECRET in .env. "
            "Refusing to overwrite a credential - decide which one is correct and fix it by hand."
        )


def ensure_service_account_roles(api: AdminApi, plan: Plan, client_uuid: str) -> None:
    # Only ever touch the dedicated AccessHub service account - never a human or another account.
    # Three independent checks (Keycloak 26.8 does not expose the client link on the user itself):
    #   1. the user is obtained through accesshub-backend's own service-account endpoint,
    #   2. its username is exactly service-account-accesshub-backend,
    #   3. it has no credentials at all (a person would have a password or passkey).
    account = api.get(f"/clients/{client_uuid}/service-account-user")
    credentials = api.get(f"/users/{account['id']}/credentials")
    if account.get("username") != SERVICE_ACCOUNT_USERNAME or credentials:
        raise SetupRefused(
            "the service-account user does not look like accesshub-backend's own account; not touching it"
        )

    management = find_client(api, REALM_MANAGEMENT)
    base = f"/users/{account['id']}/role-mappings/clients/{management['id']}"
    assigned = {role["name"]: role for role in api.get(base)}

    missing = sorted(SERVICE_ACCOUNT_ROLE_ALLOWLIST - assigned.keys())
    if missing:
        roles = [api.get(f"/clients/{management['id']}/roles/{name}") for name in missing]
        plan.change(
            f"grant service account: {', '.join(missing)}", lambda: api.request("POST", base, json=roles)
        )

    extra = sorted(assigned.keys() - SERVICE_ACCOUNT_ROLE_ALLOWLIST)
    if extra:
        # Removes the ASSIGNMENT from this one account. The roles themselves are never deleted.
        plan.change(
            f"remove unneeded role assignments from service account: {', '.join(extra)}",
            lambda: api.request("DELETE", base, json=[assigned[name] for name in extra]),
        )


def verify_service_account_effective_roles(api: AdminApi, client_uuid: str) -> None:
    account = api.get(f"/clients/{client_uuid}/service-account-user")
    management = find_client(api, REALM_MANAGEMENT)
    effective = {
        r["name"]
        for r in api.get(f"/users/{account['id']}/role-mappings/clients/{management['id']}/composite")
    }
    if effective != SERVICE_ACCOUNT_ROLE_ALLOWLIST:
        raise SetupRefused(
            f"service account effective admin roles are {sorted(effective)}, "
            f"expected {sorted(SERVICE_ACCOUNT_ROLE_ALLOWLIST)}"
            " (check realm roles / groups granting admin roles indirectly)"
        )


def ensure_portal_client(api: AdminApi, plan: Plan) -> str | None:
    client = find_client(api, PORTAL_CLIENT)
    if client is None:
        body = {"clientId": PORTAL_CLIENT, **PORTAL_SETTINGS, "attributes": PORTAL_ATTRIBUTES}
        plan.change(
            f"create client {PORTAL_CLIENT} (public, PKCE S256)",
            lambda: api.request("POST", "/clients", json=body),
        )
        created = find_client(api, PORTAL_CLIENT) if plan.apply else None
        return created["id"] if created else None

    drift = _drift(client, PORTAL_SETTINGS) + [
        f"attributes.{k}" for k in _drift(client.get("attributes", {}), PORTAL_ATTRIBUTES)
    ]
    if drift:
        updated = {
            **client,
            **PORTAL_SETTINGS,
            "attributes": {**client.get("attributes", {}), **PORTAL_ATTRIBUTES},
        }
        plan.change(
            f"update {PORTAL_CLIENT} settings: {', '.join(drift)}",
            lambda: api.request("PUT", f"/clients/{client['id']}", json=updated),
        )
    return client["id"]


def ensure_portal_audience_mapper(api: AdminApi, plan: Plan, portal_uuid: str) -> None:
    path = f"/clients/{portal_uuid}/protocol-mappers/models"
    current = next((m for m in api.get(path) if m["name"] == AUDIENCE_MAPPER["name"]), None)
    if current is None:
        plan.change(
            f"add audience mapper (aud={API_AUDIENCE}) to {PORTAL_CLIENT}",
            lambda: api.request("POST", path, json=AUDIENCE_MAPPER),
        )
    elif _drift(current.get("config", {}), AUDIENCE_MAPPER["config"]):
        updated = {**current, "config": {**current.get("config", {}), **AUDIENCE_MAPPER["config"]}}
        plan.change(
            f"fix audience mapper on {PORTAL_CLIENT}",
            lambda: api.request("PUT", f"{path}/{current['id']}", json=updated),
        )


def ensure_portal_organization_scope(
    api: AdminApi, plan: Plan, portal_uuid: str, scope: dict[str, Any]
) -> None:
    defaults = {s["name"] for s in api.get(f"/clients/{portal_uuid}/default-client-scopes")}
    optional = {s["name"] for s in api.get(f"/clients/{portal_uuid}/optional-client-scopes")}
    if "organization" in defaults:
        plan.change(
            f"make 'organization' an OPTIONAL scope of {PORTAL_CLIENT} (clients must request it)",
            lambda: (
                api.request("DELETE", f"/clients/{portal_uuid}/default-client-scopes/{scope['id']}"),
                api.request("PUT", f"/clients/{portal_uuid}/optional-client-scopes/{scope['id']}"),
            ),
        )
    elif "organization" not in optional:
        plan.change(
            f"add 'organization' as an optional scope of {PORTAL_CLIENT}",
            lambda: api.request("PUT", f"/clients/{portal_uuid}/optional-client-scopes/{scope['id']}"),
        )


def ensure_organization_mapper(api: AdminApi, plan: Plan, scope: dict[str, Any]) -> None:
    mapper = next(
        (
            m
            for m in scope.get("protocolMappers", [])
            if m["protocolMapper"] == "oidc-organization-membership-mapper"
        ),
        None,
    )
    if mapper is None:
        raise SetupRefused(
            "the built-in organization membership mapper is missing; realm is not in the expected state"
        )
    drift = _drift(mapper.get("config", {}), ORGANIZATION_MAPPER_CONFIG)
    if drift:
        updated = {**mapper, "config": {**mapper.get("config", {}), **ORGANIZATION_MAPPER_CONFIG}}
        plan.change(
            f"organization claim mapper: set {', '.join(drift)}",
            lambda: api.request(
                "PUT", f"/client-scopes/{scope['id']}/protocol-mappers/models/{mapper['id']}", json=updated
            ),
        )


def ensure_user_profile_permissions(api: AdminApi, plan: Plan) -> None:
    profile = api.get("/users/profile")
    changed = []
    for attribute in profile.get("attributes", []):
        if attribute.get("name") in PROFILE_ATTRIBUTES:
            current = {k: sorted(v) for k, v in (attribute.get("permissions") or {}).items()}
            if current != {k: sorted(v) for k, v in PROFILE_PERMISSIONS.items()}:
                attribute["permissions"] = PROFILE_PERMISSIONS
                changed.append(attribute["name"])
    if changed:
        plan.change(
            f"user profile: {', '.join(changed)} editable by administrators only",
            lambda: api.request("PUT", "/users/profile", json=profile),
        )


# --------------------------------------------------------------------------- Phase 3.4 steps


def ensure_passkey_policy(api: AdminApi, plan: Plan) -> None:
    drift = _drift(api.get(""), PASSKEY_POLICY)
    if drift:
        shown = ", ".join(
            f"{key.removeprefix('webAuthnPolicyPasswordless')}={PASSKEY_POLICY[key]}" for key in drift
        )
        # Always send the WHOLE policy (design fact K15): Keycloak 26.8.1 ignores these keys unless the RP
        # name is in the update, and then resets every key that is absent to its default.
        plan.change(f"passkey policy: set {shown}", lambda: api.request("PUT", "", json=dict(PASSKEY_POLICY)))


def ensure_required_actions(api: AdminApi, plan: Plan) -> None:
    actions = {a["alias"]: a for a in api.get("/authentication/required-actions")}
    for alias in DISABLED_REQUIRED_ACTIONS:
        action = actions.get(alias)
        if action is not None and (action["enabled"] or action["defaultAction"]):
            updated = {**action, "enabled": False, "defaultAction": False}
            plan.change(
                f"disable required action {alias}",
                lambda alias=alias, updated=updated: api.request(
                    "PUT", f"/authentication/required-actions/{alias}", json=updated
                ),
            )

    passkey = actions.get(PASSKEY_REGISTRATION_ACTION)
    if passkey is None:
        raise SetupRefused(f"required action {PASSKEY_REGISTRATION_ACTION} is not registered in this realm")
    if not passkey["enabled"] or passkey["defaultAction"]:
        updated = {**passkey, "enabled": True, "defaultAction": False}
        plan.change(
            f"enable required action {PASSKEY_REGISTRATION_ACTION} (not as a default action)",
            lambda: api.request(
                "PUT", f"/authentication/required-actions/{PASSKEY_REGISTRATION_ACTION}", json=updated
            ),
        )
    config = _required_action_config(api, PASSKEY_REGISTRATION_ACTION)
    if any(config.get(k) != v for k, v in PASSKEY_REGISTRATION_CONFIG.items()):
        plan.change(
            f"{PASSKEY_REGISTRATION_ACTION}: require a login less than 300 s old (max_auth_age=300)",
            lambda: _set_required_action_config(
                api, PASSKEY_REGISTRATION_ACTION, {**config, **PASSKEY_REGISTRATION_CONFIG}
            ),
        )


def _required_action_config(api: AdminApi, alias: str) -> dict[str, str]:
    action = next(a for a in api.get("/authentication/required-actions") if a["alias"] == alias)
    return dict(action.get("config") or {})


def _set_required_action_config(api: AdminApi, alias: str, config: dict[str, str]) -> None:
    action = next(a for a in api.get("/authentication/required-actions") if a["alias"] == alias)
    api.request("PUT", f"/authentication/required-actions/{alias}", json={**action, "config": config})


def ensure_default_role_without_manage_account(api: AdminApi, plan: Plan) -> None:
    """The realm's default role is how EVERY user gets account-console rights. Unlinking manage-account
    there (the role itself is kept) leaves employees with view-only access (view-profile)."""
    default_role = api.get("")["defaultRole"]
    account = find_client(api, "account")
    if account is None:
        raise SetupRefused("the realm has no 'account' client; not in the expected state")
    path = f"/roles-by-id/{default_role['id']}/composites"
    linked = [
        role
        for role in api.get(path)
        if role.get("clientRole") and role.get("containerId") == account["id"]
        and role["name"] in ACCOUNT_ROLES_REMOVED_FROM_DEFAULT
    ]  # fmt: skip
    if linked:
        names = ", ".join(sorted(r["name"] for r in linked))
        plan.change(
            f"remove {names} from {default_role['name']} (users keep view-profile; the role itself stays)",
            lambda: api.request("DELETE", path, json=linked),
        )


def ensure_realm_admin_cli_without_password_grant(api: AdminApi, plan: Plan) -> None:
    """THIS realm's own admin-cli (AdminApi is confined to the realm; the master realm is never touched)."""
    client = find_client(api, REALM_ADMIN_CLI)
    if client is not None and client.get("directAccessGrantsEnabled"):
        updated = {**client, "directAccessGrantsEnabled": False}
        plan.change(
            f"disable the password grant (direct access grants) on this realm's {REALM_ADMIN_CLI}",
            lambda: api.request("PUT", f"/clients/{client['id']}", json=updated),
        )


def _flow_shape(api: AdminApi, alias: str) -> list[tuple[int, str, str]]:
    return [
        (
            ex["level"],
            ex["displayName"] if ex.get("authenticationFlow") else ex.get("providerId"),
            ex["requirement"],
        )
        for ex in api.get(f"/authentication/flows/{alias}/executions")
    ]


def _create_passkey_flow(api: AdminApi) -> None:
    api.request(
        "POST",
        "/authentication/flows",
        json={
            "alias": PASSKEY_FLOW,
            "description": "AccessHub: existing session OR a passkey with user verification. No password.",
            "providerId": "basic-flow",
            "topLevel": True,
            "builtIn": False,
        },
    )
    api.request(
        "POST", f"/authentication/flows/{PASSKEY_FLOW}/executions/execution", json={"provider": COOKIE}
    )
    api.request(
        "POST",
        f"/authentication/flows/{PASSKEY_FLOW}/executions/flow",
        json={
            "alias": PASSKEY_SUBFLOW,
            "type": "basic-flow",
            "provider": "registration-page-form",  # ignored for a basic flow; the admin console sends it too
            "description": "A discoverable passkey (no username needed); the device must verify the person.",
        },
    )
    api.request(
        "POST",
        f"/authentication/flows/{PASSKEY_SUBFLOW}/executions/execution",
        json={"provider": PASSKEY_AUTHENTICATOR},
    )
    wanted = {name: requirement for _, name, requirement in PASSKEY_FLOW_SHAPE}
    for execution in api.get(f"/authentication/flows/{PASSKEY_FLOW}/executions"):
        name = (
            execution["displayName"] if execution.get("authenticationFlow") else execution.get("providerId")
        )
        if execution["requirement"] != wanted[name]:
            api.request(
                "PUT",
                f"/authentication/flows/{PASSKEY_FLOW}/executions",
                json={**execution, "requirement": wanted[name]},
            )


def ensure_passkey_browser_flow(api: AdminApi, plan: Plan) -> None:
    exists = any(flow["alias"] == PASSKEY_FLOW for flow in api.get("/authentication/flows"))
    if not exists:
        plan.change(
            f"create login flow {PASSKEY_FLOW}: cookie (alternative) OR "
            "[passkey with user verification (required)]",
            lambda: _create_passkey_flow(api),
        )
        return
    shape = _flow_shape(api, PASSKEY_FLOW)
    if shape != PASSKEY_FLOW_SHAPE:
        raise SetupRefused(
            f"login flow {PASSKEY_FLOW} exists but differs from the expected shape "
            f"{PASSKEY_FLOW_SHAPE}: {shape}. "
            "It may have been edited by hand - fix it or remove it (after re-binding 'browser') yourself."
        )


def ensure_browser_flow_binding(api: AdminApi, plan: Plan) -> None:
    bound = api.get("")["browserFlow"]
    if bound == PASSKEY_FLOW:
        return
    if bound != BUILTIN_BROWSER_FLOW:
        raise SetupRefused(
            f"the realm's browser flow is bound to {bound!r}, neither the built-in "
            f"{BUILTIN_BROWSER_FLOW!r} nor "
            f"{PASSKEY_FLOW!r}. Someone customised it - decide by hand what should happen."
        )
    plan.change(
        f"bind the realm's browser login to {PASSKEY_FLOW} "
        f"(was {bound!r}; the built-in flow is kept for rollback)",
        lambda: api.request("PUT", "", json={"browserFlow": PASSKEY_FLOW}),
    )


def run_passkey_only(api: AdminApi, plan: Plan) -> None:
    """Phase 3.4. The binding comes last, after the policy, actions and flow are in place."""
    ensure_passkey_policy(api, plan)
    ensure_required_actions(api, plan)
    ensure_default_role_without_manage_account(api, plan)
    ensure_realm_admin_cli_without_password_grant(api, plan)
    ensure_passkey_browser_flow(api, plan)
    ensure_browser_flow_binding(api, plan)


# ---------------------------------------------------------------------- Phase 4.1: demo application clients


def app_config_problems(app: AppClient) -> list[str]:
    """Static rules for one demo client's configuration (no Keycloak needed). Empty = valid."""
    problems = []
    if app.client_id not in APP_CLIENT_IDS:
        problems.append(f"{app.client_id}: not an approved client id")
    if app.host != APP_HOST or app.port not in APP_PORTS:
        problems.append(f"{app.client_id}: origin must be http://{APP_HOST} on an approved port")
    for label, path, expected in (
        ("callback", app.callback_path, APP_CALLBACK_PATH),
        ("post-logout", app.post_logout_path, APP_POST_LOGOUT_PATH),
        ("back-channel", app.backchannel_path, APP_BACKCHANNEL_PATH),
    ):
        if path != expected or any(c in path for c in "*+?#") or not path.startswith("/"):
            problems.append(f"{app.client_id}: {label} path must be exactly {expected!r}")
    if app.backchannel_host != APP_BACKCHANNEL_HOST:
        problems.append(f"{app.client_id}: back-channel host must be {APP_BACKCHANNEL_HOST}")
    for uri in (app.redirect_uri, app.post_logout_uri):
        parts = urlparse(uri)
        if (
            (parts.scheme, parts.hostname, parts.port) != ("http", app.host, app.port)
            or parts.query
            or parts.fragment
        ):
            problems.append(f"{app.client_id}: {uri!r} is not an exact URI of the app's own origin")
    if not re.fullmatch(r"[A-Z][A-Z0-9_]*_CLIENT_SECRET", app.secret_env) or app.secret_env.startswith(
        FORBIDDEN_SECRET_PREFIXES
    ):
        problems.append(f"{app.client_id}: secret variable {app.secret_env!r} has a forbidden name")
    return problems


def all_app_config_problems(apps: tuple[AppClient, ...] = APP_CLIENTS) -> list[str]:
    problems = [p for app in apps for p in app_config_problems(app)]
    for attribute in ("client_id", "port", "secret_env"):
        values = [getattr(app, attribute) for app in apps]
        if len(values) != len(set(values)):
            problems.append(f"two demo clients share the same {attribute}")
    return problems


def app_settings(app: AppClient) -> dict[str, Any]:
    return {**APP_SETTINGS, "name": app.name, "redirectUris": [app.redirect_uri]}


def app_attributes(app: AppClient) -> dict[str, str]:
    return {
        "pkce.code.challenge.method": "S256",
        "post.logout.redirect.uris": app.post_logout_uri,
        "backchannel.logout.url": app.backchannel_url,
        "backchannel.logout.session.required": "true",
        "backchannel.logout.revoke.offline.tokens": "false",
        "client.use.lightweight.access.token.enabled": "false",
        "oauth2.device.authorization.grant.enabled": "false",
        "oidc.ciba.grant.enabled": "false",
        "standard.token.exchange.enabled": "false",  # absent by default (measured); pinned off explicitly
        OWNERSHIP_ATTRIBUTE: OWNERSHIP_VALUE,
    }


def app_client_body(app: AppClient, secret: str) -> dict[str, Any]:
    """The representation sent ONCE, on create - the only time a secret ever leaves this script."""
    return {
        "clientId": app.client_id,
        **app_settings(app),
        "attributes": app_attributes(app),
        "secret": secret,
    }


def describe_app(app: AppClient) -> str:
    return (
        f"confidential, Authorization Code + PKCE S256 only, redirect {app.redirect_uri}, post-logout "
        f"{app.post_logout_uri}, back-channel {app.backchannel_url} (session required), default scope "
        f"'{ORGANIZATION_SCOPE}', no optional scopes, no web origins, client role '{APP_ROLE}', the realm's "
        "passkey-only login (no flow override), no client mappers, token exchange off"
    )


def assert_demo_apps_apply_allowed(api: AdminApi) -> None:
    if not DEMO_APPS_APPLY_REALMS.fullmatch(api.realm):
        raise SetupRefused(
            f"changing the demo application clients in realm {api.realm!r} is not approved: Phase 4.1 covers "
            "temporary test realms (aht-realm-<12 hex>) only. Plan mode is allowed."
        )


def _is_owned(client: dict[str, Any]) -> bool:
    return (client.get("attributes") or {}).get(OWNERSHIP_ATTRIBUTE) == OWNERSHIP_VALUE


def ensure_app_client(api: AdminApi, plan: Plan, app: AppClient, secret: str | None) -> str | None:
    client = find_client(api, app.client_id)
    if client is None:
        if plan.apply and not secret:
            raise SetupRefused(
                f"{app.secret_env} is missing; a confidential client is never created without it"
            )
        plan.change(
            f"create client {app.client_id} ({describe_app(app)})",
            lambda: api.request("POST", "/clients", json=app_client_body(app, secret or "")),
        )
        created = find_client(api, app.client_id) if plan.apply else None
        return created["id"] if created else None

    if not _is_owned(client):
        raise SetupRefused(
            f"a client {app.client_id!r} exists without this script's ownership marker - it is never "
            "adopted, changed or removed. Decide by hand what it is."
        )
    attributes = client.get("attributes") or {}
    drift = _drift(client, app_settings(app)) + [
        f"attributes.{k}" for k in _drift(attributes, app_attributes(app))
    ]
    if client.get("adminUrl"):  # Keycloak would send legacy admin callbacks there
        drift.append("adminUrl")
    if drift:
        updated = _without_secret(
            {**client, **app_settings(app), "attributes": {**attributes, **app_attributes(app)}}
        )
        # Keycloak removes an override only when its key is sent with an EMPTY value (an empty map: no-op).
        overrides = client.get("authenticationFlowBindingOverrides") or {}
        updated["authenticationFlowBindingOverrides"] = {key: "" for key in overrides}
        if client.get("adminUrl"):
            updated["adminUrl"] = ""
        plan.change(
            f"update {app.client_id} settings: {', '.join(drift)}",
            lambda: api.request("PUT", f"/clients/{client['id']}", json=updated),
        )
    return client["id"]


def verify_app_secret(
    api: AdminApi, plan: Plan, client_uuid: str | None, app: AppClient, secret: str | None
) -> None:
    if client_uuid is None:
        return  # not created yet (plan mode): nothing to compare
    if not secret:
        plan.notes.append(
            f"secret check skipped for {app.client_id}: {app.secret_env} is not set (apply will refuse)"
        )
        return
    stored = api.get(f"/clients/{client_uuid}/client-secret")["value"]
    if not hmac.compare_digest(stored.encode(), secret.encode()):  # constant-time comparison
        raise SetupRefused(
            f"the secret of {app.client_id} in Keycloak differs from {app.secret_env}. "
            "Refusing to overwrite a credential - it is never rotated automatically; decide by hand."
        )


def ensure_app_role(api: AdminApi, plan: Plan, client_uuid: str | None, app: AppClient) -> None:
    if client_uuid is None:
        plan.change(f"create client role {APP_ROLE!r} on {app.client_id}", lambda: None)
        return
    roles = {role["name"] for role in api.get(f"/clients/{client_uuid}/roles")}
    if APP_ROLE not in roles:
        plan.change(
            f"create client role {APP_ROLE!r} on {app.client_id}",
            lambda: api.request(
                "POST",
                f"/clients/{client_uuid}/roles",
                json={"name": APP_ROLE, "description": f"May use {app.name} (Phase 4: granted in Keycloak)"},
            ),
        )
    others = sorted(roles - {APP_ROLE})
    if others:
        plan.notes.append(f"{app.client_id} also has client roles {others} (left untouched)")


def ensure_app_scopes(
    api: AdminApi, plan: Plan, client_uuid: str | None, app: AppClient, scope: dict[str, Any]
) -> None:
    if client_uuid is None:
        plan.change(
            f"make '{ORGANIZATION_SCOPE}' a DEFAULT scope of {app.client_id}; remove every optional scope",
            lambda: None,
        )
        return
    base = f"/clients/{client_uuid}"
    defaults = {s["name"]: s for s in api.get(f"{base}/default-client-scopes")}
    optional = {s["name"]: s for s in api.get(f"{base}/optional-client-scopes")}
    # Optional links go FIRST: Keycloak 26.8.1 silently ignores adding a scope as DEFAULT while it is
    # still linked as OPTIONAL (measured in 4.1 - the other order left 'organization' in neither list).
    for name, item in sorted(optional.items()):
        plan.change(
            f"remove optional scope '{name}' from {app.client_id}",
            lambda item=item: api.request("DELETE", f"{base}/optional-client-scopes/{item['id']}"),
        )
    if ORGANIZATION_SCOPE not in defaults:
        plan.change(
            f"make '{ORGANIZATION_SCOPE}' a DEFAULT scope of {app.client_id}",
            lambda: api.request("PUT", f"{base}/default-client-scopes/{scope['id']}"),
        )
    for name in sorted(FORBIDDEN_APP_SCOPES & defaults.keys()):
        plan.change(
            f"remove default scope '{name}' from {app.client_id}",
            lambda item=defaults[name]: api.request("DELETE", f"{base}/default-client-scopes/{item['id']}"),
        )


def verify_app_client(api: AdminApi, client_uuid: str, app: AppClient) -> None:
    """Read back and check every rule (after an apply, and in plan mode on a configured realm)."""
    client = api.get(f"/clients/{client_uuid}")
    problems = _drift(client, app_settings(app)) + [
        f"attributes.{k}" for k in _drift(client.get("attributes") or {}, app_attributes(app))
    ]
    if client.get("redirectUris") != [app.redirect_uri]:
        problems.append("redirectUris")
    if APP_ROLE not in {role["name"] for role in api.get(f"/clients/{client_uuid}/roles")}:
        problems.append(f"role {APP_ROLE}")
    defaults = {s["name"] for s in api.get(f"/clients/{client_uuid}/default-client-scopes")}
    optional = {s["name"] for s in api.get(f"/clients/{client_uuid}/optional-client-scopes")}
    if ORGANIZATION_SCOPE not in defaults or optional or FORBIDDEN_APP_SCOPES & defaults:
        problems.append("client scopes")
    if client.get("authenticationFlowBindingOverrides"):
        problems.append("authentication flow override (the realm's passkey-only flow must apply)")
    if client.get("adminUrl"):
        problems.append("adminUrl")
    for mapper in api.get(f"/clients/{client_uuid}/protocol-mappers/models"):
        # The approved design has NO client-level mapper: every claim comes from the shared scopes. That
        # covers an accesshub-api audience as well as any injected claim.
        problems.append(f"client mapper {mapper.get('name')!r} ({mapper.get('protocolMapper')})")
    if problems:
        raise SetupRefused(
            f"{app.client_id} does not match the approved configuration: {', '.join(problems)}"
        )


def ensure_no_app_client_mappers(api: AdminApi, plan: Plan, client_uuid: str | None, app: AppClient) -> None:
    """Review finding (4.1): a client-level mapper (e.g. a hard-coded claim) was not noticed. The approved
    design has none, so on these OWNED clients any mapper is drift and is removed (plan mode shows it)."""
    if client_uuid is None:
        return
    for mapper in api.get(f"/clients/{client_uuid}/protocol-mappers/models"):
        plan.change(
            f"remove client mapper {mapper.get('name')!r} ({mapper.get('protocolMapper')}) "
            f"from {app.client_id}",
            lambda mapper=mapper: api.request(
                "DELETE", f"/clients/{client_uuid}/protocol-mappers/models/{mapper['id']}"
            ),
        )


def weak_app_secrets(app_secrets: Mapping[str, str | None]) -> list[str]:
    """Names (never values) of the variables whose secret is present but too short."""
    return [
        app.secret_env
        for app in APP_CLIENTS
        if app_secrets.get(app.client_id) and len(app_secrets[app.client_id] or "") < MIN_APP_SECRET_LENGTH
    ]


def run_app_clients(
    api: AdminApi, plan: Plan, app_secrets: Mapping[str, str | None], scope: dict[str, Any]
) -> None:
    if plan.apply and (weak := weak_app_secrets(app_secrets)):
        raise SetupRefused(f"{', '.join(weak)} shorter than {MIN_APP_SECRET_LENGTH} characters")
    for app in APP_CLIENTS:
        before = len(plan.changes)
        secret = app_secrets.get(app.client_id)
        uuid = ensure_app_client(api, plan, app, secret)
        verify_app_secret(api, plan, uuid, app, secret)
        ensure_app_role(api, plan, uuid, app)
        ensure_app_scopes(api, plan, uuid, app, scope)
        ensure_no_app_client_mappers(api, plan, uuid, app)
        if uuid is not None and len(plan.changes) == before:
            verify_app_client(api, uuid, app)


def remove_app_clients(api: AdminApi, plan: Plan) -> None:
    """Deletes EXACTLY the two demo clients, and only while they carry the ownership marker."""
    if plan.apply:
        assert_demo_apps_apply_allowed(api)
    for app in APP_CLIENTS:
        client = find_client(api, app.client_id)
        if client is None:
            plan.notes.append(f"{app.client_id}: not present, nothing to remove")
            continue
        if not _is_owned(client):
            raise SetupRefused(
                f"{app.client_id} has no ownership marker - it is never removed by this script"
            )

        def delete(uuid: str = client["id"], app: AppClient = app) -> None:
            current = api.get(f"/clients/{uuid}")  # re-read just before deleting
            if current.get("clientId") != app.client_id or not _is_owned(current):
                raise SetupRefused(f"{app.client_id} changed before removal; nothing deleted")
            api.request("DELETE", f"/clients/{uuid}")

        plan.change(f"delete client {app.client_id} (it carries the ownership marker)", delete)


def run(
    api: AdminApi,
    plan: Plan,
    secret: str,
    *,
    passkey_only: bool = True,
    app_secrets: Mapping[str, str | None] | None = None,
) -> None:
    """The whole desired configuration. `passkey_only=False` exists ONLY so tests can build a Phase 2
    control realm to compare against; the command line always uses the default. `app_secrets` (Phase 4.1)
    adds the two demo clients; None (the default) leaves them completely alone."""
    if app_secrets is not None and plan.apply:
        assert_demo_apps_apply_allowed(api)  # FIRST: nothing at all is changed in a realm not approved
    backend = ensure_backend_client(api, plan, secret)
    if backend is not None:
        verify_backend_secret(api, backend, secret)
        ensure_service_account_roles(api, plan, backend)

    scope = next((s for s in api.get("/client-scopes") if s["name"] == "organization"), None)
    if scope is None:
        raise SetupRefused("the realm has no 'organization' client scope (are Organizations enabled?)")
    ensure_organization_mapper(api, plan, scope)

    portal = ensure_portal_client(api, plan)
    if portal is not None:
        ensure_portal_audience_mapper(api, plan, portal)
        ensure_portal_organization_scope(api, plan, portal, scope)

    ensure_user_profile_permissions(api, plan)

    if passkey_only:
        run_passkey_only(api, plan)

    if app_secrets is not None:
        run_app_clients(api, plan, app_secrets, scope)

    if backend is not None and not plan.changes:
        verify_service_account_effective_roles(api, backend)


# --------------------------------------------------------------------------- entry point


def load_settings() -> dict[str, str]:
    """Values from .env, overridden by real environment variables."""
    values: dict[str, str] = {}
    env_file = ROOT / ".env"
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                name, _, value = line.partition("=")
                values[name.strip()] = value.strip()
    values.update(
        {
            k: v
            for k, v in os.environ.items()
            if k.startswith(("ACCESSHUB_", "KC_BOOTSTRAP_")) or k in APP_SECRET_NAMES
        }
    )
    return values


def _secret_value(raw: str | None) -> str | None:
    return raw if raw and raw != ENV_PLACEHOLDER else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Idempotent Keycloak setup for AccessHub (plan by default).")
    parser.add_argument("--apply", action="store_true", help="make the changes (default: only show them)")
    parser.add_argument(
        "--demo-apps",
        action="store_true",
        help="also manage the hr-app / finance-app demo clients (Phase 4.1)",
    )
    parser.add_argument(
        "--remove-demo-apps",
        action="store_true",
        help="remove exactly the two demo clients carrying the ownership marker (deleting needs --apply "
        "AND --confirm-removal)",
    )
    parser.add_argument(
        "--confirm-removal", action="store_true", help="explicit confirmation for --remove-demo-apps --apply"
    )
    args = parser.parse_args(argv)
    if args.demo_apps and args.remove_demo_apps:
        print("REFUSED: --demo-apps and --remove-demo-apps cannot be combined.")
        return 2
    if args.confirm_removal and not args.remove_demo_apps:
        print("REFUSED: --confirm-removal only belongs to --remove-demo-apps.")
        return 2
    if args.remove_demo_apps and args.apply and not args.confirm_removal:
        print(
            "REFUSED: deleting the demo clients needs --confirm-removal as well (run without --apply to see)."
        )
        return 2
    if (args.demo_apps or args.remove_demo_apps) and (problems := all_app_config_problems()):
        print("REFUSED: the demo client configuration breaks its own rules:", *problems, sep="\n  - ")
        return 2

    settings = load_settings()
    url = settings.get("ACCESSHUB_KEYCLOAK_PUBLIC_URL", "http://localhost:8080").rstrip("/")
    if urlparse(url).hostname not in ALLOWED_HOSTS:
        print(f"REFUSED: {url} is not a local Keycloak. This script only configures the development realm.")
        return 2
    if settings.get("ACCESSHUB_KEYCLOAK_REALM", REALM) != REALM:
        print(f"REFUSED: this script only manages realm {REALM!r}.")
        return 2
    secret = settings.get("ACCESSHUB_KEYCLOAK_CLIENT_SECRET", "")
    if not secret or secret == ENV_PLACEHOLDER:
        print(
            "REFUSED: ACCESSHUB_KEYCLOAK_CLIENT_SECRET is missing. "
            "Run: python scripts/generate_dev_env.py --add-missing"
        )
        return 2
    app_secrets: dict[str, str | None] | None = None
    if args.demo_apps:
        app_secrets = {app.client_id: _secret_value(settings.get(app.secret_env)) for app in APP_CLIENTS}
        missing = [app.secret_env for app in APP_CLIENTS if app_secrets[app.client_id] is None]
        if args.apply and (weak := weak_app_secrets(app_secrets)):
            print(
                f"REFUSED: {', '.join(weak)} shorter than {MIN_APP_SECRET_LENGTH} characters "
                "(values never shown)."
            )
            return 2
        if args.apply and missing:
            print(
                f"REFUSED: {', '.join(missing)} missing - the demo clients are never applied without their "
                "secrets (values are never shown)."
            )
            return 2

    try:
        api = AdminApi(url, settings["KC_BOOTSTRAP_ADMIN_USERNAME"], settings["KC_BOOTSTRAP_ADMIN_PASSWORD"])
        plan = Plan(apply=args.apply)
        if args.remove_demo_apps:
            remove_app_clients(api, plan)
        else:
            run(api, plan, secret, app_secrets=app_secrets)
        if args.apply:
            check = Plan(apply=False)  # verify: a second pass must find nothing left to do
            if args.remove_demo_apps:
                remove_app_clients(api, check)
            else:
                run(api, check, secret, app_secrets=app_secrets)
            if check.changes:
                print("ERROR: drift remains after apply:", *check.changes, sep="\n  - ")
                return 2
    except SetupRefused as exc:
        print(f"REFUSED: {exc}")
        return 2
    except httpx.HTTPStatusError as exc:  # never print bodies: client representations contain secrets
        print(
            f"ERROR: Keycloak answered {exc.response.status_code} "
            f"for {exc.request.method} {exc.request.url.path}"
        )
        return 2
    except (httpx.HTTPError, KeyError) as exc:
        print(f"ERROR: {type(exc).__name__}: cannot reach or log in to Keycloak")
        return 2

    mode = "Applied" if args.apply else "Planned"
    if plan.changes:
        print(f"{mode} {len(plan.changes)} change(s):", *plan.changes, sep="\n  - ")
    else:
        print("No changes: Keycloak already matches the desired configuration.")
    for note in plan.notes:
        print(f"Note: {note}")
    if args.apply:
        if args.remove_demo_apps:
            print("Verified: the demo clients are gone; nothing else was removed.")
        else:
            print(
                f"Verified: no drift; service account admin roles = {sorted(SERVICE_ACCOUNT_ROLE_ALLOWLIST)}"
            )
        return 0
    return 1 if plan.changes else 0


if __name__ == "__main__":
    sys.exit(main())
