"""Phase 3.8b fixtures: the REAL portal in a real browser, against a temporary Keycloak realm and the test API.

Reused from Phase 3.8a (tests/e2e/conftest.py), unchanged: the test database `accesshub_test` (never the development
database), Mailpit (relay off), ONE temporary realm `aht-realm-<12 hex>` configured by the real setup script, the test
API on 127.0.0.1:8011, Playwright's pinned Chromium. Everything is removed at the end, even on failure.

New here:
* `portal` - `vite build` of frontend/ in production mode, with PORTAL_* pointing at the temporary realm and the test
  API, written to a pytest temporary directory (frontend/dist is not touched), then served by `vite preview` on
  127.0.0.1:5173 with the portal's real security headers and CSP. The portal's code is not changed for the tests.
* `acme` - as in 3.8a, but HR's authorization code comes from HR's own browser request log (5173 is the portal now).
* `people` - fresh people with their own browser context and virtual authenticator, closed after each test.
* `wallet` - ONE employee onboarded through the portal; `employee_browser` copies its passkey into each test's fresh
  browser and back afterwards (so Keycloak always sees the authenticator's latest signature counter).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from tests.e2e import conftest as phase_3_8a
from tests.e2e.conftest import (
    BACKEND_DIR,
    _create_organization,
    _port_in_use,
    keycloak_person,
    send_setup_email,
)
from tests.e2e.support import KEYCLOAK, PORTAL, PORTAL_CLIENT
from tests.e2e_portal.journey import onboard_through_portal, wait_for_passkeys
from tests.e2e_portal.support import API, PortalPerson, RequestLog
from tests.support.keycloak_mail import setup_link

FRONTEND_DIR = BACKEND_DIR.parent / "frontend"
PORTAL_PORT = 5173

# Phase 3.8a's session fixtures, used exactly as they are (registered here by name).
database = phase_3_8a.database
mailpit = phase_3_8a.mailpit
realm = phase_3_8a.realm
api = phase_3_8a.api
browser = phase_3_8a.browser


@pytest.fixture(scope="session")
def portal(realm, api, tmp_path_factory) -> Iterator[SimpleNamespace]:
    if _port_in_use(PORTAL_PORT):
        pytest.fail("127.0.0.1:5173 is in use (a portal dev server, or the 3.8a suite?): stop it first")
    node = shutil.which("node")
    vite = FRONTEND_DIR / "node_modules" / "vite" / "bin" / "vite.js"
    if node is None or not vite.is_file():
        pytest.fail("node and frontend/node_modules (npm ci) are needed to build the portal")
    out_dir = tmp_path_factory.mktemp("portal") / "dist"
    # Only the portal's four PUBLIC settings; nothing of the API's environment goes near the bundle.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ACCESSHUB_", "PORTAL_"))}
    env |= {
        "PORTAL_API_URL": API,
        "PORTAL_KEYCLOAK_URL": KEYCLOAK,
        "PORTAL_KEYCLOAK_REALM": realm.name,
        "PORTAL_OIDC_CLIENT_ID": PORTAL_CLIENT,
    }
    build = subprocess.run(  # noqa: S603 - fixed arguments
        [node, str(vite), "build", "--outDir", str(out_dir), "--emptyOutDir", "--logLevel", "warn"],
        cwd=FRONTEND_DIR, env=env, capture_output=True, text=True, timeout=300,
    )  # fmt: skip
    if build.returncode != 0:
        pytest.fail(f"the portal build failed:\n{(build.stdout + build.stderr)[-2000:]}")
    log_path = out_dir.parent / "preview.log"
    log = log_path.open("wb")
    server = subprocess.Popen(  # noqa: S603 - fixed arguments
        [node, str(vite), "preview", "--outDir", str(out_dir)],
        cwd=FRONTEND_DIR, env=env, stdout=log, stderr=subprocess.STDOUT,
    )  # fmt: skip
    try:
        deadline = time.monotonic() + 30
        while True:
            if server.poll() is not None:
                pytest.fail(f"vite preview exited early:\n{log_path.read_text(errors='replace')[-2000:]}")
            try:
                page = httpx.get(f"http://127.0.0.1:{PORTAL_PORT}/", timeout=5, trust_env=False)
                if page.status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                pytest.fail("the portal did not start within 30 s")
            time.sleep(0.3)
        bundle = "".join(p.read_text(encoding="utf-8") for p in (out_dir / "assets").glob("*.js"))
        assert realm.name in bundle and API in bundle  # built for THIS realm and THIS API
        yield SimpleNamespace(url=PORTAL, headers=page.headers, html=page.text)
    finally:
        server.terminate()
        try:
            server.wait(timeout=15)
        except subprocess.TimeoutExpired:
            server.kill()
        log.close()


@pytest.fixture(scope="session")
def acme(database, realm, mailpit, browser, api, portal) -> Iterator[SimpleNamespace]:
    """Company "Acme" with an HR manager who signs in with a REAL passkey; HR acts through the API (the portal has
    no HR screens yet). As in 3.8a - only the way HR's code is collected differs (see RequestLog)."""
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
    hr_persona = PortalPerson(browser, realm.name, RequestLog())
    try:
        link = setup_link(mailpit.messages_to(hr.email)[0]["Text"])
        assert hr_persona.register_passkey(link) == "registered"
        assert hr_persona.sign_in() is not None
        yield SimpleNamespace(
            company_id=company_id, alias=alias, org_id=org_id, hr=hr_persona, hr_employee_id=hr_employee_id
        )
    finally:
        hr_persona.close()


@pytest.fixture
def people(browser, realm, portal) -> Iterator[Any]:
    """Each call: a new person with an isolated browser context and their own virtual authenticator."""
    created: list[PortalPerson] = []

    def make(*, user_verified: bool = True) -> PortalPerson:
        person = PortalPerson(browser, realm.name, RequestLog(), user_verified=user_verified)
        created.append(person)
        return person

    yield make
    for person in created:
        person.close()


@pytest.fixture(scope="session")
def wallet(api, acme, mailpit, database, browser, realm, portal) -> SimpleNamespace:
    """One employee, onboarded through the REAL portal once (invitation -> Continue -> passkey -> sign-in ->
    activation). `employee_browser` lends its passkey to a test."""
    person = PortalPerson(browser, realm.name, RequestLog())
    try:
        employee = onboard_through_portal(person, api, acme, mailpit, database, "wallet")
        (credential,) = person.credentials()
    finally:
        person.close()
    return SimpleNamespace(employee=employee, credential=credential)


@pytest.fixture
def employee_browser(wallet, people) -> Iterator[PortalPerson]:
    """A fresh browser holding a copy of the wallet employee's passkey (not signed in). Afterwards the passkey is
    copied back with its new signature counter, so the next test's authenticator is as up to date as Keycloak."""
    person = people()
    person.import_credential(wallet.credential)
    yield person
    (wallet.credential,) = person.credentials()


@pytest.fixture
def signed_in_employee(employee_browser, wallet) -> PortalPerson:
    """The wallet employee, signed in through the portal's start page: the account page shows their /me data (the
    loading view has the same heading, so wait for the data itself)."""
    employee_browser.open("/")
    employee_browser.sign_in_with_portal_button("Sign in with your passkey")
    employee_browser.expect_heading("Your account")
    employee_browser.page.get_by_text(wallet.employee.email, exact=True).wait_for()
    wait_for_passkeys(employee_browser)  # step 3.7: the passkeys card's own call is done too
    return employee_browser
