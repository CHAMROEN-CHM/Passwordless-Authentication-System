"""Temporary Keycloak resources for tests - always cleaned up, even when tests fail or crash.

* Names: organizations `aht-<16 hex>`, users `aht-<16 hex>@test.accesshub.invalid` (".invalid" is a
  reserved top-level domain: these can never be real mailboxes).
* Every resource is registered the moment it is created and deleted in a `finally` block.
* sweep() runs at session start AND end and deletes leftovers from crashed runs - but ONLY names that
  match the exact patterns below. Nothing else in the realm can match them.
* Temporary REALMS (step 3.4): `aht-realm-<12 hex>`, created from the project's realm file. MasterAdmin
  refuses to delete any realm whose name does not match that pattern, so it can never delete
  "accesshub" or "master".
"""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import secrets
import sys
import uuid
from typing import Any

import httpx

from tests.conftest import PROJECT_ROOT

logger = logging.getLogger(__name__)

ORG_ALIAS = re.compile(r"^aht-[0-9a-f]{16}$")
USER_EMAIL = re.compile(r"^aht-[0-9a-f]{16}@test\.accesshub\.invalid$")
TEST_REALM = re.compile(r"^aht-realm-[0-9a-f]{12}$")
REALM_FILE = PROJECT_ROOT / "infra" / "keycloak" / "realm" / "accesshub-realm.json"
KEYCLOAK = "http://localhost:8080"


def new_name() -> str:
    return f"aht-{secrets.token_hex(8)}"


def email_for(name: str) -> str:
    return f"{name}@test.accesshub.invalid"


def setup_module() -> Any:
    """The setup script, loaded as a module (it lives outside the backend package)."""
    if "keycloak_setup" in sys.modules:
        return sys.modules["keycloak_setup"]
    spec = importlib.util.spec_from_file_location(
        "keycloak_setup", PROJECT_ROOT / "scripts" / "keycloak_setup.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def bootstrap_admin_api(realm: str = "accesshub") -> Any:
    """Test-only bootstrap-admin access, reusing the setup script's realm-confined client."""
    module = setup_module()
    settings = module.load_settings()
    return module.AdminApi(
        KEYCLOAK,
        settings["KC_BOOTSTRAP_ADMIN_USERNAME"],
        settings["KC_BOOTSTRAP_ADMIN_PASSWORD"],
        realm=realm,
    )


class MasterAdmin:
    """Test-only: create and delete TEMPORARY realms and read realm-level settings. Deleting refuses any
    name that is not `aht-realm-<12 hex>`."""

    def __init__(self) -> None:
        settings = setup_module().load_settings()
        self._credentials = (settings["KC_BOOTSTRAP_ADMIN_USERNAME"], settings["KC_BOOTSTRAP_ADMIN_PASSWORD"])
        self._http = httpx.Client(base_url=KEYCLOAK, timeout=30, follow_redirects=False, trust_env=False)
        self._token = self._login()

    def _login(self) -> str:
        username, password = self._credentials
        response = self._http.post(
            "/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": username,
                "password": password,
            },
        )
        response.raise_for_status()
        return response.json()["access_token"]

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        for attempt in (1, 2):
            response = self._http.request(
                method, f"/admin/realms{path}", headers={"Authorization": f"Bearer {self._token}"}, **kwargs
            )
            if response.status_code == 401 and attempt == 1:
                self._token = self._login()
                continue
            response.raise_for_status()
            return response
        raise AssertionError("unreachable")

    def realm_names(self) -> list[str]:
        return [r["realm"] for r in self.request("GET", "").json()]

    def create_test_realm(self) -> str:
        name = f"aht-realm-{secrets.token_hex(6)}"
        representation = json.loads(REALM_FILE.read_text(encoding="utf-8"))
        representation.update(realm=name, displayName="AccessHub (temporary test realm)")
        self.request("POST", "", json=representation)
        return name

    def delete_test_realm(self, name: str) -> None:
        if not TEST_REALM.fullmatch(name):  # never "accesshub", never "master"
            raise ValueError(f"refusing to delete realm {name!r}: not a temporary test realm")
        self.request("DELETE", f"/{name}")

    def sweep_test_realms(self) -> int:
        leftovers = [name for name in self.realm_names() if TEST_REALM.fullmatch(name)]
        for name in leftovers:
            self.delete_test_realm(name)
        return len(leftovers)


class KeycloakTestResources:
    def __init__(self, admin: Any) -> None:
        self.admin = admin
        self.users: list[uuid.UUID] = []
        self.organizations: list[uuid.UUID] = []

    def track_user(self, user_id: uuid.UUID) -> uuid.UUID:
        self.users.append(user_id)
        return user_id

    def track_organization(self, org_id: uuid.UUID) -> uuid.UUID:
        self.organizations.append(org_id)
        return org_id

    def cleanup(self) -> None:
        for path in [f"/users/{u}" for u in self.users] + [f"/organizations/{o}" for o in self.organizations]:
            try:
                self.admin.request("DELETE", path)
            except Exception as exc:  # noqa: BLE001 - already gone is fine; the sweeper is the backstop
                logger.info("cleanup of %s: %s", path, type(exc).__name__)


def sweep(admin: Any) -> int:
    removed = 0
    for user in admin.get("/users", search="aht-", max=500, briefRepresentation="true"):
        if USER_EMAIL.fullmatch(user.get("username", "")):
            admin.request("DELETE", f"/users/{user['id']}")
            removed += 1
    for org in admin.get("/organizations", search="aht-", max=500):
        if ORG_ALIAS.fullmatch(org.get("alias", "")):
            admin.request("DELETE", f"/organizations/{org['id']}")
            removed += 1
    return removed
