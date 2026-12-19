"""Phase 3.8a fixtures. Everything below exists for ONE test session and is removed afterwards, even on failure:

* the test database `accesshub_test` (never the development database) - recreated at session start;
* ONE temporary Keycloak realm `aht-realm-<12 hex>`, configured by the real setup script (passkey-only);
  MasterAdmin refuses to delete any other name, so `accesshub` and `master` cannot be touched;
* a test API process on 127.0.0.1:8011 pointed at both (D10), stopped at the end;
* a callback receiver on 127.0.0.1:5173 standing in for the portal (step 3.6);
* Mailpit only (its relay must be off); every address is `...@test.accesshub.invalid` and is cleaned up;
* Playwright's pinned headless Chromium (1.65.0 / build 1254).
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import secrets
import socket
import subprocess
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from playwright.sync_api import sync_playwright
from sqlalchemy import text

from tests.e2e.support import CALLBACK, CallbackReceiver, Persona
from tests.integration.test_keycloak_passkey_only import temporary_realm
from tests.support.database import TEST_DATABASE, prepare_test_database, sync_engine
from tests.support.keycloak_mail import setup_link
from tests.support.keycloak_resources import TEST_REALM, MasterAdmin
from tests.support.mailpit import Mailpit

API_HOST, API_PORT = "127.0.0.1", 8011
BACKEND_DIR = Path(__file__).resolve().parents[2]


def _port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


@pytest.fixture(scope="session")
def database() -> Iterator[SimpleNamespace]:
    db = prepare_test_database()  # drops and recreates accesshub_test after its own safety checks
    assert db.app_settings.db_name == TEST_DATABASE
    engine = sync_engine(db.superuser_url)
    yield SimpleNamespace(settings=db.app_settings, superuser=engine)
    engine.dispose()


@pytest.fixture(scope="session")
def mailpit() -> Iterator[Mailpit]:
    box = Mailpit()
    assert box.relay_enabled() is False, "Mailpit must only catch mail, never relay it"
    yield box
    box.cleanup()


@pytest.fixture(scope="session")
def realm() -> Iterator[SimpleNamespace]:
    master = MasterAdmin()
    master.sweep_test_realms()  # leftovers of a crashed earlier run
    try:
        with temporary_realm(master, passkey_only=True) as configured:  # deleted in its own finally
            assert TEST_REALM.fullmatch(configured.name)
            yield configured
    finally:
        master.sweep_test_realms()


@pytest.fixture(scope="session")
def callbacks() -> Iterator[CallbackReceiver]:
    if _port_in_use(5173):
        pytest.fail("127.0.0.1:5173 is in use (the portal dev server?): stop it while the E2E tests run")
    receiver = CallbackReceiver()
    yield receiver
    receiver.close()


@pytest.fixture(scope="session")
def api(database, realm, tmp_path_factory) -> Iterator[SimpleNamespace]:
    """The REAL API (uvicorn, real token validation against the temporary realm, real Keycloak admin client,
    real mailer to Mailpit) - configured through environment variables only, never command-line secrets."""
    with run_test_api(realm, tmp_path_factory.mktemp("api")) as running:
        yield running


@contextlib.contextmanager
def run_test_api(realm, log_dir: Path, extra_env: dict[str, str] | None = None) -> Iterator[SimpleNamespace]:
    """Starts the test API for `realm` and stops it afterwards. `extra_env` adds settings (Phase 5: the temporary
    realm's HR application client id); it can never change the database, the realm or the secret set below."""
    if _port_in_use(API_PORT):
        pytest.fail(f"{API_HOST}:{API_PORT} is already in use")
    log_path = log_dir / "api.log"
    env = {
        **os.environ,
        "ACCESSHUB_ENVIRONMENT": "test",
        "ACCESSHUB_DB_HOST": "127.0.0.1",
        "ACCESSHUB_DB_PORT": "5433",
        "ACCESSHUB_DB_NAME": TEST_DATABASE,  # never the development database
        "ACCESSHUB_KEYCLOAK_PUBLIC_URL": "http://localhost:8080",
        "ACCESSHUB_KEYCLOAK_INTERNAL_URL": "http://localhost:8080",
        "ACCESSHUB_KEYCLOAK_REALM": realm.name,  # never "accesshub"
        "ACCESSHUB_KEYCLOAK_CLIENT_SECRET": realm.secret,  # the temporary realm's own random secret
        "ACCESSHUB_SMTP_HOST": "127.0.0.1",  # Mailpit
        "ACCESSHUB_SMTP_PORT": "1025",
        "ACCESSHUB_PORTAL_URL": "http://localhost:5173",
    }
    for key, value in (extra_env or {}).items():
        assert key.startswith("ACCESSHUB_") and key not in env, f"{key} cannot be set through extra_env"
        env[key] = value
    command = [
        sys.executable, "-m", "uvicorn", "app.main:create_app", "--factory",
        "--host", API_HOST, "--port", str(API_PORT),
        "--loop", "asyncio:SelectorEventLoop",  # async psycopg needs the selector loop on Windows
        "--no-server-header", "--no-proxy-headers",
    ]  # fmt: skip
    log = log_path.open("wb")
    process = subprocess.Popen(command, cwd=BACKEND_DIR, env=env, stdout=log, stderr=subprocess.STDOUT)  # noqa: S603
    client = httpx.Client(base_url=f"http://{API_HOST}:{API_PORT}", timeout=20, trust_env=False)
    try:
        deadline = time.monotonic() + 45
        while True:
            if process.poll() is not None:
                pytest.fail(f"the test API exited early:\n{log_path.read_text(errors='replace')[-2000:]}")
            try:
                if client.get("/ready").status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                pytest.fail("the test API did not become ready within 45 s")
            time.sleep(0.5)
        yield SimpleNamespace(client=client, log_path=log_path)
    finally:
        client.close()
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
        log.close()


@pytest.fixture(scope="session")
def browser() -> Iterator[Any]:
    previous = asyncio.get_event_loop_policy()
    if (
        sys.platform == "win32"
    ):  # the suite selects the selector loop for psycopg; Playwright needs subprocesses
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    try:
        playwright = sync_playwright().start()
    finally:
        asyncio.set_event_loop_policy(previous)
    chromium = playwright.chromium.launch(headless=True)
    try:
        yield chromium
    finally:
        chromium.close()
        playwright.stop()


@pytest.fixture
def personas(browser, realm, callbacks) -> Iterator[Any]:
    """Each call: a new person with an isolated browser context and their own virtual authenticator."""
    created: list[Persona] = []

    def make(*, user_verified: bool = True, can_verify: bool = True) -> Persona:
        persona = Persona(browser, realm.name, callbacks, user_verified=user_verified, can_verify=can_verify)
        created.append(persona)
        return persona

    yield make
    for persona in created:
        persona.close()


# ------------------------------------------------------------------ companies and people


def _create_organization(realm, label: str) -> tuple[str, uuid.UUID]:
    alias = f"e2e-{label}-{secrets.token_hex(4)}"
    realm.api.request(
        "POST", "/organizations", json={"name": f"E2E {label}", "alias": alias, "enabled": True}
    )
    # Keycloak's "search" matches organization NAMES, not aliases: list them and match the alias exactly.
    (org,) = [o for o in realm.api.get("/organizations", max=1000) if o["alias"] == alias]
    return alias, uuid.UUID(org["id"])


def keycloak_person(realm, mailpit, org_id: uuid.UUID, label: str) -> SimpleNamespace:
    """A Keycloak account created by the test (like an existing, already-onboarded person)."""
    email = f"e2e-{label}-{secrets.token_hex(6)}@test.accesshub.invalid"
    mailpit.watch(email)
    realm.api.request(
        "POST",
        "/users",
        json={"username": email, "email": email, "firstName": "E2E", "lastName": label.title(),
              "enabled": True, "emailVerified": True},
    )  # fmt: skip
    (user,) = realm.api.get("/users", username=email, exact="true")
    realm.api.request("POST", f"/organizations/{org_id}/members", json=user["id"])
    return SimpleNamespace(email=email, keycloak_user_id=uuid.UUID(user["id"]))


def send_setup_email(realm, keycloak_user_id: uuid.UUID) -> None:
    realm.api.request(
        "PUT",
        f"/users/{keycloak_user_id}/execute-actions-email",
        params={"lifespan": 600, "client_id": "accesshub-portal", "redirect_uri": CALLBACK},
        json=["webauthn-register-passwordless"],
    )


@pytest.fixture(scope="session")
def acme(database, realm, mailpit, browser, callbacks, api) -> Iterator[SimpleNamespace]:
    """Company "Acme" with an HR manager who signs in with a REAL passkey (registered through Keycloak's own
    e-mailed set-up link). Everything else in the tests is done through the API, as HR would."""
    alias, org_id = _create_organization(realm, "acme")
    company_id = uuid.uuid4()
    hr = keycloak_person(realm, mailpit, org_id, "hr")
    hr_employee_id = uuid.uuid4()
    with database.superuser.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:id, 'E2E Acme', :s, :o)"
            ),
            {"id": company_id, "s": alias, "o": org_id},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
                " status) VALUES (:id, :c, :sub, :email, 'E2E', 'Hr', 'active')"
            ),
            {"id": hr_employee_id, "c": company_id, "sub": hr.keycloak_user_id, "email": hr.email},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'hr_manager', :sub)"
            ),
            {"c": company_id, "e": hr_employee_id, "sub": hr.keycloak_user_id},
        )
    send_setup_email(realm, hr.keycloak_user_id)
    hr_persona = Persona(browser, realm.name, callbacks)
    try:
        link = setup_link(mailpit.messages_to(hr.email)[0]["Text"])
        assert hr_persona.register_passkey(link) == "registered"
        assert hr_persona.sign_in() is not None
        yield SimpleNamespace(
            company_id=company_id, alias=alias, org_id=org_id, hr=hr_persona, hr_employee_id=hr_employee_id
        )
    finally:
        hr_persona.close()


@pytest.fixture(scope="session")
def beta(database) -> SimpleNamespace:
    """Another company (database only): its people must stay invisible to Acme."""
    company_id, employee_id = uuid.uuid4(), uuid.uuid4()
    with database.superuser.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:id, 'E2E Beta', :s, :o)"
            ),
            {"id": company_id, "s": f"e2e-beta-{secrets.token_hex(4)}", "o": uuid.uuid4()},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name)"
                " VALUES (:id, :c, :sub, :email, 'Beta', 'Person')"
            ),
            {"id": employee_id, "c": company_id, "sub": uuid.uuid4(),
             "email": f"beta-{secrets.token_hex(4)}@test.accesshub.invalid"},
        )  # fmt: skip
    return SimpleNamespace(company_id=company_id, employee_id=employee_id)
