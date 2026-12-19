"""Phases 4.2-4.4 against a REAL Keycloak, with REAL passkeys, through the REAL HR and Finance applications.

STATUS: written overnight on 2026-12-06 without Docker; first run the same morning against Keycloak 26.8.1. That run
found one real defect (with `Referrer-Policy: no-referrer` Chromium sent `Origin: null`, so the sign-out's CSRF check
refused the real button - fixed, see demo_apps/oidc/pages.py); since then 5 of 5 pass. The same behaviour is also
covered against an in-process fake Keycloak by tests/unit/test_demo_apps_*.py. Run it - with the Docker stack up,
ports 8001, 8002 and 5173 free - as its own session:
.venv/Scripts/python -m pytest -m e2e tests/e2e/test_demo_apps_live.py

Everything happens in a TEMPORARY realm of this module's own (created and configured by the real setup script with
the demo clients, deleted afterwards even on failure; the development and master realms are fingerprinted before
and after and must be identical). The client secrets are generated here and never printed. The two applications are
started in this process with uvicorn on 127.0.0.1:8001 / 8002 - exactly the redirect, post-logout and back-channel
addresses the setup script registers (the back-channel arrives as `host.docker.internal`, which the apps accept).

L1 passkey sign-in through HR; only an opaque, HttpOnly session id reaches the browser
L2 SSO: Finance signs in silently from the same Keycloak session (P4-D1, `scope=openid` only)
L3 sign-out of HR ends the Keycloak session SERVER-SIDE (decision E6: measures Keycloak's refresh-token logout),
   Finance is told by back-channel logout, and the next sign-in asks for the passkey again
L4 a person without the HR role gets "No access" from HR (silently signed in to Keycloak, still refused)
L5 the session id is replaced at sign-in (fixation defence, with the real redirect chain)
L6 a back-channel logout from Keycloak's admin "sign out" reaches both applications
"""

from __future__ import annotations

import secrets
import socket
import threading
import time
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
import uvicorn
from pydantic import SecretStr

from demo_apps.finance.main import create_app as create_finance_app
from demo_apps.hr.main import create_app as create_hr_app
from demo_apps.oidc.config import FinanceSettings, HrSettings
from tests.e2e.conftest import _create_organization, keycloak_person, send_setup_email
from tests.e2e.support import Persona
from tests.integration.test_keycloak_passkey_only import full_fingerprint, ks, temporary_realm
from tests.support.keycloak_mail import setup_link
from tests.support.keycloak_resources import KEYCLOAK, MasterAdmin, bootstrap_admin_api

pytestmark = pytest.mark.e2e

HR, FINANCE = "http://localhost:8001", "http://localhost:8002"


class RedactedSecrets(dict):
    """The generated client secrets; always prints as <redacted> (assertion messages show reprs)."""

    def __repr__(self) -> str:
        return "<redacted>"


class AppServer:
    """One demo application served by uvicorn in a background thread, on 127.0.0.1 only."""

    def __init__(self, app: Any, port: int) -> None:
        self.app = app
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", access_log=False)
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        assert self.server.started, f"the demo application on port {port} did not start"

    @property
    def rp(self) -> Any:
        return self.app.state.rp

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=15)


def _port_free(port: int) -> bool:
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


@pytest.fixture(scope="module")
def live(browser, mailpit, callbacks) -> Iterator[SimpleNamespace]:
    busy = [port for port in (8001, 8002) if not _port_free(port)]
    if busy:
        pytest.fail(f"127.0.0.1 ports {busy} are in use - the live demo-app tests need them free")
    dev, master_realm = bootstrap_admin_api(), bootstrap_admin_api(realm="master")
    before = (full_fingerprint(dev), full_fingerprint(master_realm))
    people: list[Persona] = []
    servers: list[AppServer] = []
    with temporary_realm(MasterAdmin(), passkey_only=True) as target:
        api = target.api
        app_secrets = RedactedSecrets({client_id: secrets.token_urlsafe(32) for client_id in ("hr-app", "finance-app")})
        ks.run(api, ks.Plan(apply=True), target.secret, app_secrets=app_secrets)
        clients = {client_id: ks.find_client(api, client_id)["id"] for client_id in app_secrets}
        realm_ns = SimpleNamespace(api=api, name=target.name)
        alias, org_id = _create_organization(realm_ns, "live")
        users = {}
        # A: both application roles. F: Finance only (refused by HR).
        for label, role_clients in (("A", ("hr-app", "finance-app")), ("F", ("finance-app",))):
            person = keycloak_person(realm_ns, mailpit, org_id, f"live-{label.lower()}")
            send_setup_email(realm_ns, person.keycloak_user_id)
            persona = Persona(browser, target.name, callbacks)
            people.append(persona)
            assert persona.register_passkey(setup_link(mailpit.messages_to(person.email)[0]["Text"])) == "registered"
            for client_id in role_clients:
                role = api.get(f"/clients/{clients[client_id]}/roles/user")
                api.request("POST", f"/users/{person.keycloak_user_id}/role-mappings/clients/{clients[client_id]}",
                            json=[role])  # fmt: skip
            users[label] = SimpleNamespace(id=str(person.keycloak_user_id), persona=persona)
        issuer = f"{KEYCLOAK}/realms/{target.name}"
        try:
            for cls, factory, port, client_id in ((HrSettings, create_hr_app, 8001, "hr-app"),
                                                  (FinanceSettings, create_finance_app, 8002, "finance-app")):  # fmt: skip
                settings = cls(_env_file=None, environment="development", issuer=issuer,  # type: ignore[call-arg]
                               client_secret=SecretStr(app_secrets[client_id]))  # fmt: skip
                servers.append(AppServer(factory(settings), port))
            yield SimpleNamespace(name=target.name, api=api, alias=alias, users=users, hr=servers[0],
                                  finance=servers[1])  # fmt: skip
        finally:
            for server in servers:
                server.stop()
            for persona in people:
                persona.close()
    assert (full_fingerprint(dev), full_fingerprint(master_realm)) == before, "a real realm was changed!"


def fresh_start(live: SimpleNamespace, label: str) -> Persona:
    """No Keycloak session and no application cookie for this person."""
    user = live.users[label]
    live.api.request("POST", f"/users/{user.id}/logout")
    user.persona.context.clear_cookies()
    user.persona.page.goto("about:blank")
    return user.persona


def open_app(person: Persona, base_url: str, path: str = "/") -> SimpleNamespace:
    """Opens `path` of an application, answering Keycloak's passkey page if it appears; returns where it ended."""
    person.page.goto(f"{base_url}{path}")
    prompted, deadline = False, time.monotonic() + 30
    while time.monotonic() < deadline:
        url = person.page.url
        if url.startswith(base_url) and not url.startswith((f"{base_url}/login", f"{base_url}/callback")):
            break
        try:
            button = person.page.locator("#authenticateWebAuthnButton")
            on_passkey_page = url.startswith(KEYCLOAK) and button.count() > 0
        except Exception:  # noqa: BLE001 - the page is navigating; look again
            on_passkey_page = False
        if on_passkey_page and not prompted:
            prompted = True
            button.click(timeout=15_000)
        person.page.wait_for_timeout(200)
    return SimpleNamespace(prompted=prompted, url=person.page.url, text=person.body_text())


def app_cookie(person: Persona, name: str) -> dict[str, Any] | None:
    return next((c for c in person.context.cookies() if c["name"] == name), None)


def signed_in_session(server: AppServer, cookie: dict[str, Any] | None) -> Any:
    lookup = server.rp.store.lookup(cookie["value"] if cookie else None)
    return lookup.session.signed_in if lookup.session is not None else None


def where_it_ended(person: Persona, server: AppServer) -> str:
    """A failure message without secrets: the page's host and path (no query) and the app's last audit events
    (audit values are restricted to safe characters by design)."""
    parts = urlsplit(person.page.url)
    events = [(e.action, e.outcome, dict(e.details)) for e in list(server.rp.audit.recent)[-4:]]
    return f"ended at {parts.scheme}://{parts.netloc}{parts.path}; last audit events: {events}"


def wait_until(condition: Any, timeout: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if condition():
            return True
        time.sleep(0.2)
    return condition()


def test_l1_l5_passkey_sign_in_through_hr_with_an_opaque_rotated_session_id(live) -> None:
    person = fresh_start(live, "A")
    login = person.page.goto(f"{HR}/login")
    assert login is not None
    pre_login = app_cookie(person, "hr_session")
    assert pre_login is not None  # set by /login before the redirect to Keycloak
    hr = open_app(person, HR, "/employees")
    assert hr.prompted is True and hr.url == f"{HR}/employees"
    assert live.alias in hr.text and "Employee directory" in hr.text
    cookie = app_cookie(person, "hr_session")
    assert cookie is not None and cookie["httpOnly"] is True and cookie["sameSite"] == "Lax"
    assert cookie["value"] != pre_login["value"]  # L5: a NEW id at sign-in
    assert live.hr.rp.store.lookup(pre_login["value"]).session is None  # the pre-login id is dead
    assert cookie["value"].count(".") == 0 and len(cookie["value"]) < 64  # opaque, not a JWT
    session = signed_in_session(live.hr, cookie)
    for secret in (session.id_token, session.access_token, session.refresh_token):
        assert secret not in hr.text and all(secret not in c["value"] for c in person.context.cookies())
    for storage in ("localStorage", "sessionStorage"):
        assert person.page.evaluate(f"() => window.{storage}.length") == 0


def test_l2_finance_signs_in_silently_from_the_same_keycloak_session(live) -> None:
    person = fresh_start(live, "A")
    assert open_app(person, HR, "/employees").prompted is True
    finance = open_app(person, FINANCE, "/invoices")
    assert finance.prompted is False and finance.url == f"{FINANCE}/invoices"  # SSO: no second ceremony
    hr_session = signed_in_session(live.hr, app_cookie(person, "hr_session"))
    finance_session = signed_in_session(live.finance, app_cookie(person, "finance_session"))
    assert hr_session.session_id == finance_session.session_id  # one Keycloak session, two applications
    assert hr_session.subject == finance_session.subject == live.users["A"].id


def test_l3_sign_out_ends_the_keycloak_session_and_finance_and_the_next_sign_in_needs_the_passkey(live) -> None:
    person = fresh_start(live, "A")
    open_app(person, HR, "/employees")
    open_app(person, FINANCE, "/invoices")
    sid = signed_in_session(live.hr, app_cookie(person, "hr_session")).session_id
    assert live.finance.rp.store.sessions_of(sid) == 1

    person.page.goto(f"{HR}/")
    person.page.locator("form[action='/logout'] button").click()
    # E6 MEASURED HERE: the server-side logout succeeded, so no Keycloak confirmation page was needed.
    landed = wait_until(lambda: person.page.url.startswith(f"{HR}/signed-out"))
    assert landed and person.page.url == f"{HR}/signed-out", where_it_ended(person, live.hr)
    (signed_out,) = [e for e in live.hr.rp.audit.recent if (e.action, e.outcome) == ("sign_out", "succeeded")]
    assert signed_out.get("keycloak_answer") == "status_204"  # MEASURED: Keycloak's refresh-token logout -> 204
    assert live.api.get(f"/users/{live.users['A'].id}/sessions") == []  # the Keycloak session is gone
    assert wait_until(lambda: live.finance.rp.store.sessions_of(sid) == 0)  # back-channel reached Finance
    assert live.hr.rp.store.sessions_of(sid) == 0

    again = open_app(person, FINANCE, "/invoices")
    assert again.prompted is True  # not silent: a passkey is needed again (T61 / R-M3 closed for the apps)


def test_l4_a_person_without_the_hr_role_is_refused_by_hr(live) -> None:
    person = fresh_start(live, "F")
    finance = open_app(person, FINANCE, "/invoices")
    assert finance.url == f"{FINANCE}/invoices"
    person.page.goto(f"{HR}/employees")
    assert wait_until(lambda: "No access" in person.body_text())
    assert app_cookie(person, "hr_session") is None or signed_in_session(
        live.hr, app_cookie(person, "hr_session")
    ) is None  # no signed-in HR session was created


def test_l6_an_admin_sign_out_in_keycloak_reaches_both_applications(live) -> None:
    person = fresh_start(live, "A")
    open_app(person, HR, "/employees")
    open_app(person, FINANCE, "/invoices")
    sid = signed_in_session(live.hr, app_cookie(person, "hr_session")).session_id
    live.api.request("POST", f"/users/{live.users['A'].id}/logout")  # what an IT admin's "sign out" does
    assert wait_until(lambda: live.hr.rp.store.sessions_of(sid) == 0 and live.finance.rp.store.sessions_of(sid) == 0)
    person.page.goto(f"{HR}/employees")
    assert wait_until(lambda: person.page.url.startswith(KEYCLOAK))  # sent to sign in again
