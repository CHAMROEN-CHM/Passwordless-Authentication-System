"""Phase 5 fixtures: Alice's whole journey - the admin console, onboarding, HR access through SSO, and revocation.

Reused unchanged: the test database `accesshub_test` (never the development database), Mailpit (relay off), the pinned
browser (tests/e2e/conftest.py), the portal's production build on 127.0.0.1:5173 and the per-test people
(tests/e2e_portal/conftest.py). Own here, because Phase 5 needs more:

* `realm` - ONE temporary realm `aht-realm-<12 hex>`, configured by the real setup script (passkey-only) WITH the two
  demo clients `hr-app` and `finance-app` (random secrets generated here, never printed). The permanent realms
  `accesshub` and `master` are fingerprinted before and after the session and must be identical.
* `api` - the test API on 127.0.0.1:8011 exactly as in 3.8a, plus ACCESSHUB_HR_APP_CLIENT_UUID = this realm's `hr-app`
  client id (decision D5: the id comes from configuration; the service account cannot look clients up).
* `apps` - the real HR and Finance demo applications on 127.0.0.1:8001 / 8002, signing in against this realm.
* `company` - "E2E Acme" with a company administrator who has a real (virtual) passkey and uses the portal's console.

Run it as its own session, with ports 5173, 8001, 8002 and 8011 free:
    .venv/Scripts/python -m pytest -m portal_e2e tests/e2e_phase5
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from types import SimpleNamespace

import pytest
from pydantic import SecretStr
from sqlalchemy import text

from demo_apps.finance.main import create_app as create_finance_app
from demo_apps.hr.main import create_app as create_hr_app
from demo_apps.oidc.config import FinanceSettings, HrSettings
from tests.e2e import conftest as phase_3_8a
from tests.e2e.conftest import _create_organization, keycloak_person, run_test_api, send_setup_email
from tests.e2e.test_demo_apps_live import AppServer, RedactedSecrets, _port_free
from tests.e2e_portal import conftest as phase_3_8b
from tests.e2e_portal.support import PortalPerson, RequestLog
from tests.integration.test_keycloak_passkey_only import full_fingerprint, ks, temporary_realm
from tests.support.keycloak_mail import setup_link
from tests.support.keycloak_resources import KEYCLOAK, TEST_REALM, MasterAdmin, bootstrap_admin_api

DEMO_CLIENTS = ("hr-app", "finance-app")

# Earlier phases' fixtures, used exactly as they are (registered here by name; `portal` and `people` resolve `realm`
# and `api` to the Phase 5 versions below).
database = phase_3_8a.database
mailpit = phase_3_8a.mailpit
browser = phase_3_8a.browser
portal = phase_3_8b.portal
people = phase_3_8b.people


@pytest.fixture(scope="session")
def realm() -> Iterator[SimpleNamespace]:
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    before = (full_fingerprint(dev), full_fingerprint(master_realm))
    master = MasterAdmin()
    master.sweep_test_realms()  # leftovers of a crashed earlier run (only `aht-realm-<12 hex>` names)
    try:
        with temporary_realm(master, passkey_only=True) as configured:  # deleted in its own finally
            assert TEST_REALM.fullmatch(configured.name)
            app_secrets = RedactedSecrets(
                {client_id: secrets.token_urlsafe(32) for client_id in DEMO_CLIENTS}
            )
            ks.run(
                configured.api,
                ks.Plan(apply=True),
                configured.secret,
                passkey_only=True,
                app_secrets=app_secrets,
            )
            clients = {
                client_id: uuid.UUID(ks.find_client(configured.api, client_id)["id"])
                for client_id in DEMO_CLIENTS
            }
            yield SimpleNamespace(
                name=configured.name,
                api=configured.api,
                secret=configured.secret,
                app_secrets=app_secrets,
                clients=clients,
            )
    finally:
        master.sweep_test_realms()
    assert (full_fingerprint(dev), full_fingerprint(master_realm)) == before, "a permanent realm was changed!"


@pytest.fixture(scope="session")
def api(database, realm, tmp_path_factory) -> Iterator[SimpleNamespace]:
    hr_app = {"ACCESSHUB_HR_APP_CLIENT_UUID": str(realm.clients["hr-app"])}  # an id, not a secret
    with run_test_api(realm, tmp_path_factory.mktemp("api"), hr_app) as running:
        yield running


@pytest.fixture(scope="session")
def apps(realm) -> Iterator[SimpleNamespace]:
    busy = [port for port in (8001, 8002) if not _port_free(port)]
    if busy:
        pytest.fail(f"127.0.0.1 ports {busy} are in use - the HR and Finance applications need them free")
    issuer = f"{KEYCLOAK}/realms/{realm.name}"
    servers: list[AppServer] = []
    try:
        for cls, factory, port, client_id in ((HrSettings, create_hr_app, 8001, "hr-app"),
                                              (FinanceSettings, create_finance_app, 8002, "finance-app")):  # fmt: skip
            settings = cls(_env_file=None, environment="development", issuer=issuer,  # type: ignore[call-arg]
                           client_secret=SecretStr(realm.app_secrets[client_id]))  # fmt: skip
            servers.append(AppServer(factory(settings), port))
        yield SimpleNamespace(hr=servers[0], finance=servers[1])
    finally:
        for server in servers:
            server.stop()


@pytest.fixture(scope="session")
def company(database, realm, mailpit, browser, api, portal) -> Iterator[SimpleNamespace]:
    """Company "E2E Acme" and its company administrator (an active employee with `company_admin`), whose passkey is
    registered through Keycloak's own e-mailed set-up link. Everything the administrator does later happens in the
    portal's admin console."""
    alias, org_id = _create_organization(realm, "acme5")
    company_id, admin_employee_id = uuid.uuid4(), uuid.uuid4()
    admin = keycloak_person(realm, mailpit, org_id, "admin")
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
                " status, activated_at) VALUES (:id, :c, :sub, :email, 'Dana', 'Admin', 'active', now())"
            ),
            {"id": admin_employee_id, "c": company_id, "sub": admin.keycloak_user_id, "email": admin.email},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :sub)"
            ),
            {"c": company_id, "e": admin_employee_id, "sub": admin.keycloak_user_id},
        )
    send_setup_email(realm, admin.keycloak_user_id)
    person = PortalPerson(browser, realm.name, RequestLog())
    try:
        assert (
            person.register_passkey(setup_link(mailpit.messages_to(admin.email)[0]["Text"])) == "registered"
        )
        yield SimpleNamespace(
            company_id=company_id,
            alias=alias,
            org_id=org_id,
            admin=person,
            admin_employee_id=admin_employee_id,
        )
    finally:
        person.close()
