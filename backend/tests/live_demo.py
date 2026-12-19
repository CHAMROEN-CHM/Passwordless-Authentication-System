"""Live passkey demo: a REAL browser (Chrome + Windows Hello) against an ISOLATED, throw-away environment.

    cd backend
    .venv/Scripts/python -m tests.live_demo               start the demo; Ctrl+C stops it and removes everything
    .venv/Scripts/python -m tests.live_demo --self-test   start, check every part automatically, then remove it all
    .venv/Scripts/python -m tests.live_demo --cleanup     only after a crash or a closed window: remove leftovers

    .venv/Scripts/python -m tests.live_demo --phase5               Phase 5: admin console + HR access (Dana and Alice)
    .venv/Scripts/python -m tests.live_demo --phase5 --self-test   the same, with the whole journey checked automatically
    .venv/Scripts/python -m tests.live_demo --phase6               Phase 6: temporary roles with approval (Dana and Alice)
    .venv/Scripts/python -m tests.live_demo --phase6 --self-test   the same, with the whole journey checked automatically
    .venv/Scripts/python -m tests.live_demo --phase7               Phase 7: specific temporary permissions (Dana, Alice)
    .venv/Scripts/python -m tests.live_demo --phase7 --self-test   the same, with the whole journey checked automatically

What it creates - with the project's guarded TEST helpers, never the real environment - and removes again:
* the disposable database `accesshub_test`, recreated by prepare_test_database(), which refuses any other name.
  It stays afterwards (as after every test run); the development database `accesshub` is never opened.
* ONE temporary Keycloak realm `aht-realm-<12 hex>`, shown as "AccessHub (live demo)": a copy of the project's realm
  file, configured by scripts/keycloak_setup.py (passkey-only). MasterAdmin refuses to delete any realm without that
  prefix, so `accesshub` and `master` cannot be deleted. While the realm exists, Keycloak itself keeps a management
  client "<realm>-realm" in `master`; deleting the realm removes it (checked at the end).
* the API (the CURRENT backend code) on 127.0.0.1:8011, pointed at that realm and database through environment
  variables of that process only. The temporary realm's service-account secret exists only in memory.
* the portal (Vite dev server) on 127.0.0.1:5173, pointed at that realm and API - again only through its own
  environment variables. The normal configuration (`npm run dev`, .env, the realm file) is not changed.
* "Demo Company" with an HR manager who works automatically in a hidden browser with a VIRTUAL passkey (HR is not
  part of the show). HR creates employee Bob Demo and sends him the invitation. All mail goes to the local Mailpit,
  whose relay must be off, and the API refuses a non-local mail server outside production.

Bob's passkey is NOT created here: the person giving the demo registers it in Chrome with Windows Hello.

With --phase5 (Phase 5: the admin console and HR application access), instead of the automated HR manager and Bob:
* the temporary realm also gets the demo clients `hr-app` and `finance-app` (random secrets, in memory only), and the
  API is told that realm's `hr-app` client id (ACCESSHUB_HR_APP_CLIENT_UUID, decision D5);
* the real HR and Finance demo applications run in this process on 127.0.0.1:8001 / 8002;
* "Demo Company" gets a company administrator, Dana Admin. Keycloak e-mails her passkey set-up link to Mailpit (valid
  30 minutes); the person giving the demo registers Dana's passkey with Windows Hello, signs in to the admin console,
  adds Alice, invites her, and plays Alice in a second browser window. --self-test plays both parts automatically in a
  hidden browser with virtual passkeys (the same steps as tests/e2e_phase5).

With --phase6 (Phase 6: temporary roles with approval, ADR-0009): the same environment as --phase5 - the HR application
runs too, because a temporary role must NOT open it. Dana adds and invites Alice; Alice asks for "HR manager, 15
minutes" with a reason; Dana approves in the console (a sign-in older than 5 minutes is asked to confirm with the
passkey first); Alice uses the role in the console; Dana sees in "Privileged activity" what Alice did and viewed with it,
and ends it early. --self-test plays both parts in a hidden browser with virtual passkeys (the steps of tests/e2e_phase6).

With --phase7 (Phase 7: fine-grained temporary permissions, ADR-0017): the --phase5 environment, except the database: the
demo gets its OWN database `accesshub_demo_<12 hex>` (tests/support/demo_database.py), created and migrated for this run
and dropped again when it stops (`accesshub_test` is not used). Dana adds and invites Alice; Alice asks for two specific
permissions - add employees and send invitations - and the portal and the server add the one companion they need (view
employee records); Dana approves the whole set, after a fresh passkey check if her sign-in is over 5 minutes old; Alice
adds Erin and sends her invitation with exactly those permissions, and nothing else is offered; Dana sees each action
with its permission and ends the grant early. --self-test plays it in a hidden browser with virtual passkeys and also
proves what the portal never offers: the backend's refusals (HTTP 403, recorded, nothing changed), a grant ending by the
DATABASE clock, and the audit trail (the steps of tests/e2e_phase7).
Nothing secret is printed. This file is not a test: pytest only collects test_*.py files.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
import warnings
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

# A library notice printed while the test helpers load (pytest hides it): kept off the demo screen. The imports
# below must therefore come after this line.
# ruff: noqa: E402
warnings.filterwarnings("ignore", message="Using `httpx` with `starlette.testclient` is deprecated")

import httpx
from pydantic import SecretStr
from sqlalchemy import text

from demo_apps.finance.main import create_app as create_finance_app
from demo_apps.hr.main import create_app as create_hr_app
from demo_apps.oidc.config import FinanceSettings, HrSettings
from tests.e2e.conftest import keycloak_person, send_setup_email
from tests.e2e.support import CALLBACK, KEYCLOAK, PORTAL, PORTAL_CLIENT
from tests.e2e.test_demo_apps_live import AppServer, RedactedSecrets
from tests.e2e_phase5 import journey as phase5
from tests.e2e_phase6 import journey as phase6
from tests.e2e_phase6.test_bob_temporary_access import answer_step_up_once, events, one
from tests.e2e_phase7 import journey as phase7
from tests.e2e_phase7.test_alice_fine_grained_access import done_by, employees_named, requests_of, tag
from tests.e2e_portal.journey import accept_invitation, register_from_setup_mail, sign_in_from_start_page
from tests.e2e_portal.support import UI_TIMEOUT_MS, PortalPerson, RequestLog, assert_clean_browser, wait_for
from tests.integration.test_keycloak_passkey_only import ks, temporary_realm
from tests.support.database import TEST_DATABASE, prepare_test_database, sync_engine
from tests.support.demo_database import (
    DEMO_DATABASE,
    create_demo_database,
    demo_database_exists,
    drop_demo_database,
    head_revision,
    new_demo_database_name,
)
from tests.support.keycloak_mail import setup_link
from tests.support.keycloak_resources import TEST_REALM, MasterAdmin
from tests.support.mailpit import Mailpit

BACKEND_DIR = Path(__file__).resolve().parents[1]
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"
API_HOST, API_PORT = "127.0.0.1", 8011
API = f"http://{API_HOST}:{API_PORT}"  # what the portal calls (as in the portal browser tests)
PORTAL_PORT = 5173
MAILPIT_UI = "http://localhost:8025"
DISPLAY_NAME = "AccessHub (live demo)"
BOB = {
    "email": "bob.demo@demo.accesshub.invalid",
    "first_name": "Bob",
    "last_name": "Demo",
    "job_title": "Accountant",
}
# Phase 5 (--phase5): the company administrator the presenter plays, and the employee they add in the console.
ADMIN = {"email": "dana.admin@demo.accesshub.invalid", "first_name": "Dana", "last_name": "Admin"}
ALICE = {
    "email": "alice.demo@demo.accesshub.invalid",
    "first_name": "Alice",
    "last_name": "Demo",
    "job_title": "HR assistant",
}
# Phase 6 (--phase6): whom Alice adds with her temporary HR manager role, and whom she can no longer add once it ended.
ERIN = {
    "email": "erin.demo@demo.accesshub.invalid",
    "first_name": "Erin",
    "last_name": "Demo",
    "job_title": "Payroll clerk",
}
FINN_EMAIL = "finn.demo@demo.accesshub.invalid"
PHASE6_REASON = "Live demo: payroll corrections, ticket DEMO-6"
# Phase 7 (--phase7): what Alice ticks, what she receives (the server adds the companion), for how long, and why.
PHASE7_ASKED = ["employee:create", "employee:invite"]
PHASE7_GRANTED = ["employee:create", "employee:invite", "employee:read"]  # as stored: complete and sorted
PHASE7_MINUTES = 15
PHASE7_REASON = (
    "Temporary access needed to onboard Erin while the HR manager is unavailable. Ticket: DEMO-001."
)
ADMIN_LINK_SECONDS = 30 * 60  # Dana's Keycloak set-up link: time to start the demo before using it
HR_APP, FINANCE_APP = phase5.HR, phase5.FINANCE  # http://localhost:8001 and :8002
APP_PORTS = (8001, 8002)
DEMO_CLIENTS = ("hr-app", "finance-app")
STATE_DIR = Path(tempfile.gettempdir()) / "accesshub-live-demo"  # PIDs, realm name, logs - never a secret
STATE_FILE = STATE_DIR / "state.json"
INVITE_LINK = re.compile(r"(?P<base>https?://\S+?/invite)(?P<rest>[?#]\S*)")
STEPS = (
    "database",
    "realm",
    "api",
    "portal",
    "apps",
    "hr",
)  # "apps": --phase5 / --phase6 only; "hr": the company's people


class DemoError(RuntimeError):
    """A problem the person running the demo can understand; the message never contains a secret."""


def say(message: str = "") -> None:
    print(message, flush=True)


def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        return probe.connect_ex(("127.0.0.1", port)) == 0


def windows_hello_available() -> bool | None:
    """Windows' own answer to "can a passkey be created and checked with Windows Hello here?" - the same question
    Chrome asks (isUserVerifyingPlatformAuthenticatorAvailable). None: could not be asked."""
    if sys.platform != "win32":
        return None
    try:
        import ctypes

        available = ctypes.c_int(0)
        webauthn = ctypes.WinDLL("webauthn.dll")
        if webauthn.WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable(ctypes.byref(available)) != 0:
            return None
        return bool(available.value)
    except (OSError, AttributeError):
        return None


# ------------------------------------------------------------------ state (for --cleanup after a crash)


def save_state(state: dict[str, Any]) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(state, indent=1), encoding="utf-8")


def command_line(pid: int) -> str:
    """The command line of a running process ("" if it is gone) - to stop only OUR processes after a crash."""
    if sys.platform == "win32":
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').CommandLine"],
            capture_output=True, text=True, timeout=30,
        )  # fmt: skip
        return result.stdout.strip()
    try:
        return Path(f"/proc/{int(pid)}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
    except OSError:
        return ""


# ------------------------------------------------------------------ child processes


def start_process(command: list[str], cwd: Path, env: dict[str, str], log_path: Path) -> SimpleNamespace:
    log = log_path.open("wb")
    # Their own process group: Ctrl+C reaches only this launcher, which then stops them in order.
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
    process = subprocess.Popen(  # noqa: S603 - fixed arguments, no shell
        command, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        creationflags=flags, start_new_session=sys.platform != "win32",
    )  # fmt: skip
    return SimpleNamespace(process=process, log=log, log_path=log_path)


def stop_process(child: SimpleNamespace) -> None:
    if child.process.poll() is None:
        if sys.platform == "win32":  # the whole tree (Vite may start helpers)
            subprocess.run(
                ["taskkill", "/PID", str(child.process.pid), "/T", "/F"], capture_output=True, timeout=30
            )
        else:
            child.process.terminate()
        try:
            child.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            child.process.kill()
    child.log.close()


def wait_until(check: Callable[[], bool], seconds: float, what: str, child: SimpleNamespace) -> None:
    deadline = time.monotonic() + seconds
    while True:
        if child.process.poll() is not None:
            raise DemoError(f"{what} stopped while starting - its log: {child.log_path}")
        try:
            if check():
                return
        except httpx.HTTPError:
            pass
        if time.monotonic() > deadline:
            raise DemoError(f"{what} did not start within {seconds:.0f} s - its log: {child.log_path}")
        time.sleep(0.5)


def isolated_environment(extra: dict[str, str]) -> dict[str, str]:
    """This machine's environment WITHOUT any AccessHub/portal setting, plus the demo's own values."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ACCESSHUB_", "PORTAL_"))}
    env.update(extra)
    return env


def api_environment(
    realm: SimpleNamespace, hr_app_client: uuid.UUID | None = None, database: str = TEST_DATABASE
) -> dict[str, str]:
    # The API reads its remaining settings (database password and so on) from .env itself; these win over .env.
    # Phase 5: the temporary realm's `hr-app` client id (an id, not a secret); without it HR access answers 409.
    # Phase 7: `database` is the demo's own accesshub_demo_<12 hex>; Phase 5 and 6 keep accesshub_test.
    hr_app = {} if hr_app_client is None else {"ACCESSHUB_HR_APP_CLIENT_UUID": str(hr_app_client)}
    return isolated_environment(
        hr_app
        | {
            "ACCESSHUB_ENVIRONMENT": "development",  # not production: mail must go to a local server (Mailpit)
            "ACCESSHUB_DB_HOST": "127.0.0.1",
            "ACCESSHUB_DB_PORT": "5433",
            "ACCESSHUB_DB_NAME": database,  # never the development database
            "ACCESSHUB_KEYCLOAK_PUBLIC_URL": KEYCLOAK,
            "ACCESSHUB_KEYCLOAK_INTERNAL_URL": KEYCLOAK,
            "ACCESSHUB_KEYCLOAK_REALM": realm.name,  # never "accesshub"
            "ACCESSHUB_KEYCLOAK_CLIENT_SECRET": realm.secret,  # the temporary realm's own random secret
            "ACCESSHUB_SMTP_HOST": "127.0.0.1",  # Mailpit
            "ACCESSHUB_SMTP_PORT": "1025",
            "ACCESSHUB_PORTAL_URL": PORTAL,
        }
    )


def portal_environment(realm: SimpleNamespace) -> dict[str, str]:
    return isolated_environment(
        {
            "PORTAL_API_URL": API,
            "PORTAL_KEYCLOAK_URL": KEYCLOAK,
            "PORTAL_KEYCLOAK_REALM": realm.name,
            "PORTAL_OIDC_CLIENT_ID": PORTAL_CLIENT,
        }
    )


def start_playwright() -> Any:
    from playwright.sync_api import sync_playwright

    # tests/conftest.py selects the selector loop (for psycopg), but Playwright needs subprocesses:
    # switched only while it starts, as in tests/e2e/conftest.py.
    previous = asyncio.get_event_loop_policy()
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())
    try:
        return sync_playwright().start()
    finally:
        asyncio.set_event_loop_policy(previous)


# ------------------------------------------------------------------ the demo


def preflight(http: httpx.Client, *, phase5_mode: bool = False) -> tuple[str, Path]:
    problems: list[str] = []
    if STATE_FILE.exists():
        problems.append(
            "an earlier demo was not cleaned up: run  .venv/Scripts/python -m tests.live_demo --cleanup"
        )
    if port_in_use(PORTAL_PORT):
        problems.append("port 5173 is in use: stop the portal dev server first (Ctrl+C in its terminal)")
    if port_in_use(API_PORT):
        problems.append("port 8011 is in use (a test run?): wait for it to finish")
    for port in APP_PORTS if phase5_mode else ():
        if port_in_use(port):
            problems.append(
                f"port {port} is in use: the HR and Finance demo applications need 8001 and 8002 free"
            )
    node = shutil.which("node")
    vite = FRONTEND_DIR / "node_modules" / "vite" / "bin" / "vite.js"
    if node is None or not vite.is_file():
        problems.append("node and frontend/node_modules are needed (cd frontend && npm ci)")
    try:
        if http.get(f"{KEYCLOAK}/realms/master/.well-known/openid-configuration").status_code != 200:
            problems.append("Keycloak does not answer on http://localhost:8080 (is Docker running?)")
    except httpx.HTTPError:
        problems.append("Keycloak does not answer on http://localhost:8080 (is Docker running?)")
    box = Mailpit()
    try:
        if box.relay_enabled():
            problems.append("Mailpit's relay is ON: it could send mail out; the demo needs it off")
    except httpx.HTTPError:
        problems.append("Mailpit does not answer on http://localhost:8025 (is Docker running?)")
    finally:
        box.cleanup()  # nothing is watched: this only closes its connection
    if problems:
        raise DemoError("cannot start:\n  - " + "\n  - ".join(problems))
    return node or "", vite


def maybe_fail(args: argparse.Namespace, step: str) -> None:
    if args.simulate_failure_after == step:
        raise DemoError(f"simulated failure after step '{step}' (testing the clean-up)")


def safely(what: str, action: Callable[..., Any], *arguments: Any) -> Callable[[], None]:
    """A clean-up step that reports a failure (its type only) and never stops the following steps."""

    def run() -> None:
        try:
            action(*arguments)
        except Exception as error:  # noqa: BLE001 - clean-up must go on
            say(f"  ! could not {what} ({type(error).__name__})")

    return run


def set_up(args: argparse.Namespace, stack: contextlib.ExitStack, state: dict[str, Any], http: httpx.Client,
           node: str, vite: Path, master: MasterAdmin) -> SimpleNamespace:  # fmt: skip
    total = 6 if args.phase5 else 5
    old = Mailpit()  # (cleanup() also closes its client: a separate one)
    for address in demo_addresses(args):
        old.watch(address)
    old.cleanup()  # old demo messages to the demo's own addresses only - nobody else's mail
    mail = Mailpit()
    for address in demo_addresses(args):
        mail.watch(address)
    stack.callback(safely("delete the demo e-mails", mail.cleanup))

    if args.phase7:  # the demo's OWN database: created now, dropped when the stack closes
        name = new_demo_database_name()
        state["database"] = name
        # Recorded before it exists: --cleanup finds it even after a crash during the next line.
        save_state(state)
        say(f"1/{total}  Creating the demo's own database {name} and migrating it ...")
        # Refuses anything but accesshub_demo_<12 hex> on the local Docker port. The drop is registered as soon as
        # the database exists - and only then.
        database = create_demo_database(
            name,
            created=lambda: stack.callback(
                safely(f"drop the demo database {name}", drop_demo_database, name)
            ),
        )
        if database.app_settings.db_name != name or not DEMO_DATABASE.fullmatch(name):
            raise DemoError("the database helper did not target the demo database - stopping")
    else:
        say(f"1/{total}  Recreating the disposable test database accesshub_test ...")
        database = prepare_test_database()  # refuses anything but accesshub_test on the local Docker port
        if database.app_settings.db_name != TEST_DATABASE:
            raise DemoError("the database helper did not target accesshub_test - stopping")
    engine = sync_engine(database.superuser_url)
    stack.callback(engine.dispose)
    if args.phase7:
        with engine.connect() as conn:
            revision = conn.execute(text("SELECT version_num FROM accesshub.alembic_version")).scalar_one()
        if revision != head_revision():
            raise DemoError(f"the demo database is at {revision}, not the latest migration - stopping")
        say(f"      migrated to {revision}")
    maybe_fail(args, "database")

    say(f"2/{total}  Creating the temporary Keycloak realm ...")
    # Deleted again (guarded: aht-realm-<12 hex> only) when the stack closes - on Ctrl+C, on any failure.
    realm = stack.enter_context(temporary_realm(master, passkey_only=True))
    if not TEST_REALM.fullmatch(realm.name):
        raise DemoError("unexpected realm name - stopping")
    state["realm"] = realm.name
    save_state(state)
    master.request("PUT", f"/{realm.name}", json={"displayName": DISPLAY_NAME})  # this aht-realm only
    hr_app_client, app_secrets = None, None
    if args.phase5:  # the two demo clients, in THIS temporary realm only (the setup script refuses any other)
        app_secrets = RedactedSecrets({client_id: secrets.token_urlsafe(32) for client_id in DEMO_CLIENTS})
        ks.run(realm.api, ks.Plan(apply=True), realm.secret, passkey_only=True, app_secrets=app_secrets)
        hr_app_client = uuid.UUID(ks.find_client(realm.api, "hr-app")["id"])
    maybe_fail(args, "realm")

    say(f"3/{total}  Starting the demo API on {API} ...")
    api = start_process(
        [sys.executable, "-m", "uvicorn", "app.main:create_app", "--factory", "--host", API_HOST,
         "--port", str(API_PORT), "--loop", "asyncio:SelectorEventLoop", "--no-server-header", "--no-proxy-headers"],
        BACKEND_DIR, api_environment(realm, hr_app_client, database.app_settings.db_name), STATE_DIR / "api.log",
    )  # fmt: skip
    stack.callback(safely("stop the demo API", stop_process, api))
    state["api_pid"] = api.process.pid
    save_state(state)
    wait_until(lambda: http.get(f"{API}/ready").status_code == 200, 60, "the demo API", api)
    maybe_fail(args, "api")

    say(f"4/{total}  Starting the portal on {PORTAL} ...")
    portal = start_process(
        [node, str(vite)], FRONTEND_DIR, portal_environment(realm), STATE_DIR / "portal.log"
    )
    stack.callback(safely("stop the demo portal", stop_process, portal))
    state["portal_pid"] = portal.process.pid
    save_state(state)
    # 127.0.0.1 is answered with the redirect to localhost (frontend/canonical-address.ts): that is "up".
    wait_until(
        lambda: http.get(f"http://127.0.0.1:{PORTAL_PORT}/").headers.get("location") == f"{PORTAL}/",
        90, "the demo portal", portal,
    )  # fmt: skip
    maybe_fail(args, "portal")

    apps: list[AppServer] = []
    if args.phase5:
        say(f"5/{total}  Starting the HR application on {HR_APP} and Finance on {FINANCE_APP} ...")
        issuer = f"{KEYCLOAK}/realms/{realm.name}"
        for cls, factory, port, client_id in ((HrSettings, create_hr_app, 8001, "hr-app"),
                                              (FinanceSettings, create_finance_app, 8002, "finance-app")):  # fmt: skip
            settings = cls(_env_file=None, environment="development", issuer=issuer,  # type: ignore[call-arg]
                           client_secret=SecretStr(app_secrets[client_id]))  # fmt: skip
            server = AppServer(
                factory(settings), port
            )  # in this process: stopped with it, even after a crash
            stack.callback(safely(f"stop the {client_id} application", server.stop))
            apps.append(server)
        maybe_fail(args, "apps")
        say(
            f"6/{total}  Demo Company: company administrator Dana Admin; Keycloak e-mails her passkey set-up link ..."
        )
        create_company_admin(realm, engine, mail, state)
    else:
        say(
            f"5/{total}  Demo Company: the automated HR manager creates Bob Demo and sends his invitation ..."
        )
        with contextlib.ExitStack() as hr_stack:  # the hidden browser is closed as soon as HR is done
            invite_bob(hr_stack, realm, engine, mail, state)
    maybe_fail(args, "hr")
    # engine/database/app_role: the Phase 7 self-test checks the demo database through them (superuser, read checks
    # and the one test-side grant of step "a grant that runs out").
    return SimpleNamespace(realm=realm, api=api, portal=portal, mail=mail, apps=apps, engine=engine,
                           database=database.app_settings.db_name, app_role=database.app_settings.db_app_user)  # fmt: skip


def demo_addresses(args: argparse.Namespace) -> list[str]:
    """The demo's own fixed addresses: only their messages are ever deleted from Mailpit."""
    if args.phase6 or args.phase7:
        return [ADMIN["email"], ALICE["email"], ERIN["email"], FINN_EMAIL]
    return [ADMIN["email"], ALICE["email"]] if args.phase5 else [BOB["email"]]


def create_company_admin(realm: SimpleNamespace, engine: Any, mail: Mailpit, state: dict[str, Any]) -> None:
    """Phase 5: "Demo Company" and its company administrator Dana Admin (an active employee with `company_admin`).
    Her passkey is NOT created here: Keycloak e-mails her set-up link to Mailpit for the person giving the demo."""
    alias = f"demo-company-{secrets.token_hex(4)}"
    realm.api.request(
        "POST", "/organizations", json={"name": "Demo Company", "alias": alias, "enabled": True}
    )
    (organization,) = [o for o in realm.api.get("/organizations", max=1000) if o["alias"] == alias]
    org_id = uuid.UUID(organization["id"])
    realm.api.request(
        "POST",
        "/users",
        json={"username": ADMIN["email"], "email": ADMIN["email"], "firstName": ADMIN["first_name"],
              "lastName": ADMIN["last_name"], "enabled": True, "emailVerified": True},
    )  # fmt: skip
    (user,) = realm.api.get("/users", username=ADMIN["email"], exact="true")
    admin_sub = uuid.UUID(user["id"])
    realm.api.request("POST", f"/organizations/{org_id}/members", json=user["id"])
    company_id, admin_employee_id = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:  # the same rows as the Phase 5 browser test's company (tests/e2e_phase5)
        conn.execute(
            text(
                "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:id, 'Demo Company', :s, :o)"
            ),
            {"id": company_id, "s": alias, "o": org_id},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
                " job_title, status, activated_at)"
                " VALUES (:id, :c, :sub, :email, :first, :last, 'Company administrator', 'active', now())"
            ),
            {"id": admin_employee_id, "c": company_id, "sub": admin_sub, "email": ADMIN["email"],
             "first": ADMIN["first_name"], "last": ADMIN["last_name"]},
        )  # fmt: skip
        conn.execute(
            text(
                "INSERT INTO accesshub.employee_roles (company_id, employee_id, role, granted_by_sub)"
                " VALUES (:c, :e, 'company_admin', :sub)"
            ),
            {"c": company_id, "e": admin_employee_id, "sub": admin_sub},
        )
    realm.api.request(
        "PUT",
        f"/users/{admin_sub}/execute-actions-email",
        params={"lifespan": ADMIN_LINK_SECONDS, "client_id": PORTAL_CLIENT, "redirect_uri": CALLBACK},
        json=["webauthn-register-passwordless"],
    )
    if len(mail.messages_to(ADMIN["email"], expected=1, wait_seconds=20)) != 1:
        raise DemoError("Keycloak's passkey set-up e-mail for Dana did not arrive in Mailpit")


def invite_bob(hr_stack: contextlib.ExitStack, realm: SimpleNamespace, engine: Any, mail: Mailpit,
               state: dict[str, Any]) -> None:  # fmt: skip
    alias = f"demo-company-{secrets.token_hex(4)}"
    realm.api.request(
        "POST", "/organizations", json={"name": "Demo Company", "alias": alias, "enabled": True}
    )
    (organization,) = [o for o in realm.api.get("/organizations", max=1000) if o["alias"] == alias]
    org_id = uuid.UUID(organization["id"])

    hr_mail = Mailpit()  # HR's own mail is deleted as soon as HR is set up: the inbox shows only Bob's
    hr_stack.callback(safely("delete HR's e-mails", hr_mail.cleanup))
    hr = keycloak_person(realm, hr_mail, org_id, "hr")
    state["mail"] = sorted({BOB["email"], hr.email})
    save_state(state)
    company_id, hr_employee_id = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:  # the same rows as the browser tests' "acme" company
        conn.execute(
            text(
                "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:id, 'Demo Company', :s, :o)"
            ),
            {"id": company_id, "s": alias, "o": org_id},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name,"
                " status) VALUES (:id, :c, :sub, :email, 'Demo', 'HR manager', 'active')"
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

    playwright = start_playwright()
    hr_stack.callback(safely("stop the hidden browser", playwright.stop))
    browser = playwright.chromium.launch(headless=True)
    hr_stack.callback(safely("close the hidden browser", browser.close))
    person = PortalPerson(browser, realm.name, RequestLog())  # a VIRTUAL passkey - for HR only
    hr_stack.callback(safely("close HR's browser window", person.close))
    link = setup_link(hr_mail.messages_to(hr.email, wait_seconds=20)[0]["Text"])
    if person.register_passkey(link) != "registered":
        raise DemoError("the automated HR manager could not register its passkey")
    tokens = person.sign_in()
    if tokens is None:
        raise DemoError("the automated HR manager could not sign in")
    headers = {"Authorization": f"Bearer {tokens.access_token}"}  # never printed

    with httpx.Client(base_url=API, timeout=30, trust_env=False) as api:
        created = api.post("/api/v1/employees", json=BOB, headers=headers)
        if created.status_code != 201:
            raise DemoError(f"HR could not create Bob (HTTP {created.status_code})")
        sent = api.post(f"/api/v1/employees/{created.json()['id']}/invitations", headers=headers)
        if sent.status_code != 201:
            raise DemoError(f"HR could not send Bob's invitation (HTTP {sent.status_code})")

    messages = mail.messages_to(BOB["email"], expected=1, wait_seconds=20)
    links = [m for message in messages for m in INVITE_LINK.finditer(message["Text"])]
    if len(messages) != 1 or len(links) != 1:
        raise DemoError("Bob's invitation e-mail did not arrive in Mailpit")
    if links[0].group("base") != f"{PORTAL}/invite" or not links[0].group("rest").startswith("#"):
        raise DemoError("Bob's invitation link does not point at the demo portal")  # its token: never shown


def self_test(env: SimpleNamespace, http: httpx.Client, master: MasterAdmin) -> list[tuple[str, bool]]:
    name = env.realm.name
    redirect = http.get(f"http://127.0.0.1:{PORTAL_PORT}/")
    authorize = http.get(
        f"{KEYCLOAK}/realms/{name}/protocol/openid-connect/auth",
        params={"client_id": PORTAL_CLIENT, "response_type": "code", "scope": "openid", "redirect_uri": CALLBACK,
                "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
                "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"},
    )  # fmt: skip
    settings = master.request("GET", f"/{name}").json()
    management = master.request("GET", "/master/clients", params={"clientId": f"{name}-realm"}).json()
    subjects = [m["Subject"] for m in env.mail.messages_to(BOB["email"], expected=1)]
    return [
        ("the demo API is ready", http.get(f"{API}/ready").status_code == 200),
        (
            "the portal answers; 127.0.0.1:5173 is sent to localhost:5173",
            redirect.status_code == 307 and redirect.headers.get("location") == f"{PORTAL}/",
        ),
        (
            "Keycloak accepts the portal's callback and shows the passkey sign-in button",
            authorize.status_code == 200 and "authenticateWebAuthnButton" in authorize.text,
        ),
        (f"Keycloak's page is headed '{DISPLAY_NAME}'", DISPLAY_NAME in authorize.text),
        ("no password field on Keycloak's page", 'type="password"' not in authorize.text),
        (
            "passkey policy kept: RP ID localhost, user verification + discoverable passkey required, RS256 allowed",
            settings.get("webAuthnPolicyPasswordlessRpId") == "localhost"
            and settings.get("webAuthnPolicyPasswordlessUserVerificationRequirement") == "required"
            and settings.get("webAuthnPolicyPasswordlessResidentKey") == "required"
            and "RS256" in settings.get("webAuthnPolicyPasswordlessSignatureAlgorithms", []),
        ),
        (
            "Keycloak's temporary management client exists in master while the realm exists",
            len(management) == 1,
        ),
        (
            "exactly one e-mail for Bob: 'Your AccessHub invitation'",
            subjects == ["Your AccessHub invitation"],
        ),
    ]


def self_test_phase5(env: SimpleNamespace, http: httpx.Client) -> list[tuple[str, bool]]:
    """Phase 5: the parts answer, then the WHOLE journey is played in a hidden browser with virtual passkeys - Dana
    in the admin console and Alice in her own browser window - with the same steps as tests/e2e_phase5."""
    redirect = http.get(f"http://127.0.0.1:{PORTAL_PORT}/")
    subjects = [m["Subject"] for m in env.mail.messages_to(ADMIN["email"], expected=1)]
    results = [
        ("the demo API is ready", http.get(f"{API}/ready").status_code == 200),
        (
            "the portal answers; 127.0.0.1:5173 is sent to localhost:5173",
            redirect.status_code == 307 and redirect.headers.get("location") == f"{PORTAL}/",
        ),
        ("the HR application answers", http.get(f"{HR_APP}/").status_code == 200),
        ("the Finance application answers", http.get(f"{FINANCE_APP}/").status_code == 200),
        ("exactly one e-mail for Dana: Keycloak's passkey set-up", len(subjects) == 1),
    ]
    return results + phase5_journey(env)


@contextlib.contextmanager
def dana_and_alice(env: SimpleNamespace) -> Iterator[tuple[PortalPerson, PortalPerson]]:
    """Two people in one hidden browser, each in their own context with a VIRTUAL passkey (self-tests only)."""
    with contextlib.ExitStack() as stack:
        playwright = start_playwright()
        stack.callback(safely("stop the hidden browser", playwright.stop))
        browser = playwright.chromium.launch(headless=True)
        stack.callback(safely("close the hidden browser", browser.close))
        dana = PortalPerson(browser, env.realm.name, RequestLog())  # VIRTUAL passkeys: self-test only
        stack.callback(safely("close Dana's window", dana.close))
        alice = PortalPerson(browser, env.realm.name, RequestLog())
        stack.callback(safely("close Alice's window", alice.close))
        yield dana, alice


def onboarding_steps(
    env: SimpleNamespace, dana: PortalPerson, alice: PortalPerson
) -> list[tuple[str, Callable[[], bool]]]:
    """Dana sets up her passkey and signs in to the console, adds and invites Alice; Alice onboards."""

    def dana_registers() -> bool:
        link = setup_link(env.mail.messages_to(ADMIN["email"], expected=1)[0]["Text"])
        return dana.register_passkey(link) == "registered"

    def alice_onboards() -> bool:
        accept_invitation(alice, phase5.invitation_token(env.mail, ALICE["email"]))
        register_from_setup_mail(alice, env.mail, SimpleNamespace(email=ALICE["email"]))
        sign_in_from_start_page(alice)
        alice.expect_heading("Your account")
        return True

    return [
        ("Dana registers her passkey from Keycloak's e-mail", dana_registers),
        ("Dana signs in to the admin console", lambda: phase5.sign_in_to_console(dana) is None),
        ("Dana adds Alice Demo", lambda: phase5.add_employee(dana, **ALICE) is None),
        ("Dana sends Alice's invitation", lambda: phase5.send_invitation(dana) is None),
        ("Alice accepts it, creates her passkey and is activated by the portal", alice_onboards),
    ]


def play(steps: list[tuple[str, Callable[[], bool]]]) -> list[tuple[str, bool]]:
    """Each step is reported; the first failing one stops the journey (its error TYPE is shown, never a value)."""
    results: list[tuple[str, bool]] = []
    for label, step in steps:
        try:
            ok = bool(step())
        except Exception as error:  # noqa: BLE001 - reported by type only; a message could contain a value
            results.append((f"{label}  ({type(error).__name__})", False))
            break
        results.append((label, ok))
        if not ok:
            break
    return results


def phase5_journey(env: SimpleNamespace) -> list[tuple[str, bool]]:
    with dana_and_alice(env) as (dana, alice):
        state: dict[str, Any] = {}

        def dana_grants() -> bool:
            dana.click("Refresh")
            phase5.select_employee(dana, f"{ALICE['first_name']} {ALICE['last_name']}")
            phase5.give_hr_access(dana)
            return True

        def alice_uses_hr() -> bool:
            return phase5.visit(alice, f"{HR_APP}/employees", until="Employee directory").prompted is False

        def dana_revokes() -> bool:
            state["explained"] = phase5.remove_hr_access(dana)
            return "ends all of their sign-in sessions" in state["explained"]

        def alice_is_refused_after_a_new_passkey_check() -> bool:
            return phase5.visit(alice, f"{HR_APP}/employees", until="No access").prompted is True

        steps: list[tuple[str, Callable[[], bool]]] = onboarding_steps(env, dana, alice) + [
            (
                "before any grant, HR refuses Alice (single sign-on, no new passkey check)",
                lambda: phase5.visit(alice, f"{HR_APP}/employees", until="No access").prompted is False,
            ),
            ("Dana gives Alice HR access in the console", dana_grants),
            ("Alice opens HR through single sign-on and sees the employee directory", alice_uses_hr),
            (
                "Finance still refuses Alice (HR access does not open it)",
                lambda: phase5.visit(alice, f"{FINANCE_APP}/invoices", until="No access") is not None,
            ),
            ("Dana removes HR access after a confirmation that every session ends", dana_revokes),
            (
                "Alice must use her passkey again, and HR refuses her",
                alice_is_refused_after_a_new_passkey_check,
            ),
        ]
        return play(steps)


def self_test_phase6(env: SimpleNamespace, http: httpx.Client) -> list[tuple[str, bool]]:
    """Phase 6: the parts answer, then the WHOLE journey is played in a hidden browser with virtual passkeys - Dana in
    the admin console and Alice in her own browser window - with the steps of tests/e2e_phase6."""
    redirect = http.get(f"http://127.0.0.1:{PORTAL_PORT}/")
    subjects = [m["Subject"] for m in env.mail.messages_to(ADMIN["email"], expected=1)]
    results = [
        ("the demo API is ready", http.get(f"{API}/ready").status_code == 200),
        (
            "the portal answers; 127.0.0.1:5173 is sent to localhost:5173",
            redirect.status_code == 307 and redirect.headers.get("location") == f"{PORTAL}/",
        ),
        ("the HR application answers", http.get(f"{HR_APP}/").status_code == 200),
        ("exactly one e-mail for Dana: Keycloak's passkey set-up", len(subjects) == 1),
    ]
    return results + phase6_journey(env)


def _tab_text(tab: Any) -> str:
    try:
        return tab.inner_text("body")
    except Exception:  # noqa: BLE001 - a page in the middle of navigating has no body yet
        return ""


def phase6_journey(env: SimpleNamespace) -> list[tuple[str, bool]]:
    with dana_and_alice(env) as (dana, alice):
        alice_name = f"{ALICE['first_name']} {ALICE['last_name']}"

        def alice_asks() -> bool:
            phase6.open_temporary_access(alice)
            phase6.ask_for_access(alice, role="hr_manager", minutes=15, reason=PHASE6_REASON)
            waiting = "Waiting for approval" in phase6.my_open_request(alice).inner_text()
            return waiting and phase6.badge(alice).count() == 0

        def dana_approves() -> bool:
            phase6.refresh_requests(dana)
            phase6.waiting(dana).get_by_text(alice_name).wait_for(timeout=UI_TIMEOUT_MS)
            phase6.approve(dana, alice_name)
            phase5.notice(dana, "Temporary role approved")
            return True

        def alice_role_runs() -> bool:
            alice.click("Check again")
            phase6.my_running_role(alice).wait_for(timeout=UI_TIMEOUT_MS)
            phase6.badge(alice).wait_for(timeout=UI_TIMEOUT_MS)
            return phase6.console_link(alice).count() == 1

        def hr_still_refuses_alice() -> bool:
            # A second tab of Alice's browser (same Keycloak session): her portal tab keeps its in-memory sign-in.
            tab = alice.context.new_page()
            try:
                other = SimpleNamespace(page=tab, body_text=lambda: _tab_text(tab))
                return phase5.visit(other, f"{HR_APP}/employees", until="No access").prompted is False
            finally:
                tab.close()

        def alice_adds_erin() -> bool:
            phase6.console_link(alice).click(timeout=UI_TIMEOUT_MS)
            alice.expect_heading("Admin console")
            phase5.add_employee(alice, **ERIN)
            return True

        def dana_sees_it() -> bool:
            phase6.refresh_requests(dana)
            phase6.running_now(dana).get_by_text(alice_name).wait_for(timeout=UI_TIMEOUT_MS)
            entries = phase6.activity(dana).get_by_role("listitem")
            done = [entries.nth(i).inner_text() for i in range(entries.count())]
            created = [e for e in done if e.startswith("employee.created")]
            viewed = [e for e in done if e.startswith("Viewed the full employee list")]
            return bool(created and viewed) and all(
                "With a temporary role: HR manager" in e for e in created + viewed
            )

        def dana_ends_it_and_alice_is_refused() -> bool:
            phase6.revoke(dana, alice_name)
            with alice.page.expect_response(
                lambda r: r.url == f"{API}/api/v1/employees" and r.request.method == "POST",
                timeout=UI_TIMEOUT_MS,
            ) as add_answer:
                phase6.try_to_add(alice, "Finn", FINN_EMAIL)
            # "You can't do this", or already "Access denied" (the console re-checks /me after a refusal).
            phase6.sees_refusal(alice)
            return add_answer.value.status == 403 and bool(wait_for(lambda: phase6.badge(alice).count() == 0))

        steps: list[tuple[str, Callable[[], bool]]] = onboarding_steps(env, dana, alice) + [
            ("Alice asks for HR manager for 15 minutes, with a reason: nothing changes yet", alice_asks),
            ("Dana approves it in the console (her passkey sign-in is under 5 minutes old)", dana_approves),
            (
                "Alice checks again: the role runs, the header shows it, the console link appears",
                alice_role_runs,
            ),
            (
                "the HR application still refuses Alice (a temporary role is for AccessHub only)",
                hr_still_refuses_alice,
            ),
            ("Alice adds Erin Demo in the console with her temporary role", alice_adds_erin),
            ("Dana sees the running role and what Alice did and viewed, under her request", dana_sees_it),
            (
                "Dana ends it early: Alice's next attempt is refused and the badge goes",
                dana_ends_it_and_alice_is_refused,
            ),
        ]
        return play(steps)


# ------------------------------------------------------------------ Phase 7 (--phase7)

# TEST-SIDE (self-test only, as in tests/e2e_phase7): a grant in the exact shape the API writes for an approved permission
# request - approved 14.5 minutes ago for 15 minutes, so the DATABASE clock ends it 30 seconds from now. No audit event
# is written for it (none is invented); the request it stands for is labelled as a self-test.
EXPIRING_GRANT = text(
    "INSERT INTO accesshub.privileged_access_requests (company_id, employee_id, role, permissions, duration_minutes,"
    " reason, status, requested_at, decided_by_employee_id, decided_at, expires_at)"
    " VALUES (:c, :e, NULL, CAST(:p AS text[]), 15, 'Self-test: a grant that the database clock ends', 'approved',"
    " now() - interval '16 minutes', :by, now() - interval '870 seconds',"
    " now() - interval '870 seconds' + interval '15 minutes') RETURNING id"
)


def me_after(person: PortalPerson, action: Callable[[], None]) -> dict[str, Any]:
    """The portal's own `GET /api/v1/me` that `action` causes, as the API answered it: the person's permissions and
    running grants. (The answer carries no token; nothing of it is printed.)"""
    with person.page.expect_response(
        lambda r: r.url == f"{API}/api/v1/me" and r.request.method == "GET", timeout=UI_TIMEOUT_MS
    ) as answer:
        action()
    return answer.value.json()


def passkey_ids(realm: SimpleNamespace, keycloak_user_id: uuid.UUID) -> set[str]:
    """The WebAuthn credential ids of a person's passkeys in Keycloak - public identifiers, not keys."""
    return {
        json.loads(credential["credentialData"])["credentialId"]
        for credential in realm.api.get(f"/users/{keycloak_user_id}/credentials")
        if credential.get("type") == "webauthn-passwordless"
    }


def self_test_phase7(env: SimpleNamespace, http: httpx.Client) -> list[tuple[str, bool]]:
    """Phase 7: the parts answer and the demo has its own database; then the WHOLE journey is played in a hidden browser
    with virtual passkeys - Dana in the admin console and Alice in her own browser window (tests/e2e_phase7's steps)."""
    redirect = http.get(f"http://127.0.0.1:{PORTAL_PORT}/")
    subjects = [m["Subject"] for m in env.mail.messages_to(ADMIN["email"], expected=1)]
    with env.engine.connect() as conn:
        name, revision, public_connect, api_sessions = conn.execute(
            text(
                "SELECT current_database(), (SELECT version_num FROM accesshub.alembic_version),"
                " has_database_privilege('public', current_database(), 'CONNECT'),"
                " (SELECT count(*) FROM pg_stat_activity"
                "   WHERE datname = current_database() AND application_name = 'accesshub-api')"
            )
        ).one()
    results = [
        ("the demo API is ready", http.get(f"{API}/ready").status_code == 200),
        (
            "the portal answers; 127.0.0.1:5173 is sent to localhost:5173",
            redirect.status_code == 307 and redirect.headers.get("location") == f"{PORTAL}/",
        ),
        ("the HR application answers", http.get(f"{HR_APP}/").status_code == 200),
        (
            f"the demo's own database {env.database}: neither accesshub nor accesshub_test",
            name == env.database
            and DEMO_DATABASE.fullmatch(name) is not None
            and name not in ("accesshub", TEST_DATABASE),
        ),
        (
            f"it is at the latest migration ({revision}), closed to PUBLIC, and the demo API is connected to it",
            revision == head_revision() and public_connect is False and api_sessions >= 1,
        ),
        ("exactly one e-mail for Dana: Keycloak's passkey set-up", len(subjects) == 1),
    ]
    return results + phase7_journey(env)


def phase7_journey(env: SimpleNamespace) -> list[tuple[str, bool]]:
    database = SimpleNamespace(superuser=env.engine)  # what the browser tests' helpers read through
    alice_name, dana_name = (
        f"{ALICE['first_name']} {ALICE['last_name']}",
        f"{ADMIN['first_name']} {ADMIN['last_name']}",
    )
    granted = set(PHASE7_GRANTED)
    with dana_and_alice(env) as (dana, alice):
        facts: dict[str, Any] = {}

        def employee(email: str) -> dict[str, Any]:
            return one(
                database,
                "SELECT id, company_id, keycloak_user_id, status FROM accesshub.employees WHERE email = :e",
                e=email,
            )

        def standing_roles(employee_id: uuid.UUID) -> int:
            sql = "SELECT count(*) AS n FROM accesshub.employee_roles WHERE employee_id = :e"
            return one(database, sql, e=employee_id)["n"]

        def denied(reason: str) -> list[dict[str, Any]]:
            refusals = done_by(database, facts["company"], "authz.denied", facts["alice"])
            return [e for e in refusals if e["reason"] == reason]

        def probe(method: str, url: str) -> int:
            """Alice's console sends its NEXT employee-list request as `method url` instead - with her own session (the
            browser adds her token; the self-test never sees it), as a hand-made request would be. The portal itself
            never offers these requests. Returns the backend's HTTP status."""
            listing = f"{API}/api/v1/employees"
            phase7.send_once_instead(alice, listing, method=method, url=url)
            try:
                with alice.page.expect_response(
                    lambda r: r.url in (listing, url) and r.request.method != "OPTIONS", timeout=UI_TIMEOUT_MS
                ) as answer:
                    alice.click("Refresh")
                return answer.value.status
            finally:
                alice.page.unroute(listing)
                alice.page.get_by_role("button", name="Refresh", exact=True).wait_for(timeout=UI_TIMEOUT_MS)

        def alice_is_an_ordinary_employee() -> bool:
            # The account page can show before the portal's activation call has finished: wait for both.
            alice.page.get_by_text(ALICE["email"], exact=True).wait_for(timeout=UI_TIMEOUT_MS)
            wait_for(lambda: employee(ALICE["email"])["status"] == "active")
            a, d = employee(ALICE["email"]), employee(ADMIN["email"])
            facts.update(alice=a["id"], alice_sub=a["keycloak_user_id"], company=a["company_id"])
            facts.update(dana=d["id"], dana_sub=d["keycloak_user_id"])
            facts["keycloak_before"] = env.realm.api.get(f"/users/{a['keycloak_user_id']}/role-mappings")
            return (
                a["status"] == "active"
                and standing_roles(a["id"]) == 0
                and phase6.console_link(alice).count() == 0
            )

        def separate_passkeys() -> bool:
            dana_keys, alice_keys = (
                passkey_ids(env.realm, facts["dana_sub"]),
                passkey_ids(env.realm, facts["alice_sub"]),
            )
            return len(dana_keys) == 1 and len(alice_keys) == 1 and not dana_keys & alice_keys

        def alice_asks() -> bool:
            phase6.open_temporary_access(alice)
            summary = phase7.ask_for_permissions(
                alice, PHASE7_ASKED, minutes=PHASE7_MINUTES, reason=PHASE7_REASON
            )
            listed = phase7.requested_permissions(alice)
            (asked,) = requests_of(database, facts["alice"])
            facts["request"] = asked["id"]
            (requested,) = events(database, facts["company"], "privileged_access.requested")
            return (
                summary.count("(you chose it)") == 2
                and summary.count("(required)") == 1
                # employee:read - needed by employee:invite (the invitation needs the employee's record)
                and "View full employee records (required)" in summary
                and all(name in listed for name in PHASE7_GRANTED)
                and (
                    asked["role"],
                    asked["permissions"],
                    asked["duration_minutes"],
                    asked["reason"],
                    asked["status"],
                )
                == (None, PHASE7_GRANTED, PHASE7_MINUTES, PHASE7_REASON, "pending")
                and asked["expires_at"] is None
                and requested["actor_id"] == facts["alice"]
                and requested["details"]["requested_permissions"] == PHASE7_ASKED  # what she ticked
                and requested["details"]["permissions"] == PHASE7_GRANTED  # what she would receive
            )

        def nothing_before_approval() -> bool:
            me = me_after(alice, lambda: alice.click("Check again"))
            facts["roles_before"] = me["roles"]
            return (
                me["elevations"] == []
                and not granted & set(me["permissions"])
                and phase6.console_link(alice).count() == 0
                and phase7.badge(alice, 3).count() == 0
            )

        def dana_approves_after_a_fresh_passkey_check() -> bool:
            phase6.refresh_requests(dana)
            phase6.waiting(dana).get_by_text(alice_name).wait_for(timeout=UI_TIMEOUT_MS)
            shown = phase6.waiting(dana).inner_text()
            reviewed = (
                PHASE7_REASON in shown
                and "3 specific permissions" in shown
                and "Exactly these permissions, approved together:" in shown
            )
            url = f"{API}/api/v1/privileged-access-requests/{facts['request']}/approve"
            # Test-side: her sign-in is under 5 minutes old, so the backend would not ask yet (see the step's label).
            answer_step_up_once(dana.page, url)
            phase6.approve(dana, alice_name)
            dana.page.get_by_role("alert").get_by_text("Please confirm it's you").wait_for(
                timeout=UI_TIMEOUT_MS
            )
            dana.page.unroute(url)
            unchanged = requests_of(database, facts["alice"])[0]["status"] == "pending"
            dana.sign_in_with_portal_button("Confirm with your passkey")  # a NEW passkey ceremony at Keycloak
            dana.expect_heading("Admin console")
            phase6.waiting(dana).get_by_text(alice_name).wait_for(timeout=UI_TIMEOUT_MS)
            phase6.approve(dana, alice_name)
            phase5.notice(dana, "Temporary permissions approved")
            return reviewed and unchanged

        def exactly_the_set_for_15_minutes() -> bool:
            (grant,) = requests_of(database, facts["alice"])
            (approved,) = events(database, facts["company"], "privileged_access.approved")
            keycloak_now = env.realm.api.get(f"/users/{facts['alice_sub']}/role-mappings")
            return (
                (grant["status"], grant["role"], grant["permissions"], grant["decided_by_employee_id"])
                == ("approved", None, PHASE7_GRANTED, facts["dana"])
                and grant["expires_at"] - grant["decided_at"] == timedelta(minutes=PHASE7_MINUTES)
                and (approved["actor_id"], approved["target_id"]) == (facts["dana"], facts["request"])
                and standing_roles(facts["alice"]) == 0
                and keycloak_now == facts["keycloak_before"]
                and not keycloak_now.get("clientMappings")
            )

        def alice_sees_her_grant() -> bool:
            me = me_after(alice, lambda: alice.click("Check again"))
            running = phase6.my_running_role(alice)
            running.wait_for(timeout=UI_TIMEOUT_MS)
            phase7.badge(alice, 3).wait_for(timeout=UI_TIMEOUT_MS)
            shown, grants = running.inner_text(), me["elevations"]
            return (
                len(grants) == 1
                and grants[0]["access_request_id"] == str(facts["request"])
                and grants[0]["role"] is None
                and grants[0]["permissions"] == PHASE7_GRANTED
                and 0 < grants[0]["seconds_left"] <= PHASE7_MINUTES * 60
                and granted <= set(me["permissions"])
                and me["roles"] == facts["roles_before"]
                and f"Approved by {dana_name}" in shown
                and all(name in shown for name in PHASE7_GRANTED)
                and phase6.console_link(alice).count() == 1
            )

        def alice_adds_and_invites_erin() -> bool:
            phase6.console_link(alice).click(timeout=UI_TIMEOUT_MS)
            alice.expect_heading("Admin console")
            alice.page.get_by_role("list", name="Employees").get_by_text(dana_name).wait_for(
                timeout=UI_TIMEOUT_MS
            )
            phase5.add_employee(alice, **ERIN)
            alice.page.get_by_role("region", name="Onboarding invitation").wait_for(timeout=UI_TIMEOUT_MS)
            phase5.send_invitation(alice)
            # Exactly one invitation e-mail arrived for Erin (its link is never shown).
            phase5.invitation_token(env.mail, ERIN["email"])
            erin = employee(ERIN["email"])
            facts["erin"] = erin["id"]
            return erin["status"] == "invited"

        def each_action_names_its_permission() -> bool:
            company, alice_id, request = facts["company"], facts["alice"], facts["request"]
            listed = done_by(database, company, "employee.listed", alice_id)
            created = [
                e
                for e in done_by(database, company, "employee.created", alice_id)
                if e["target_id"] == facts["erin"]
            ]
            invited = done_by(database, company, "invitation.created", alice_id)
            sent = done_by(database, company, "invitation.sent", alice_id)
            return (
                bool(listed)
                and all(e["details"]["elevation"] == tag(request, "employee:read") for e in listed)
                and len(created) == 1
                and created[0]["details"]["elevation"] == tag(request, "employee:create")
                and len(invited) == len(sent) == 1
                and invited[0]["details"]["elevation"] == tag(request, "employee:invite")
                and sent[0]["details"]["elevation"] == tag(request, "employee:invite")
            )

        def least_privilege() -> bool:
            # No HR access section (role:read/role:assign), no decisions (privileged:approve), no activity log
            # (audit:read_privileged).
            offered_nothing_else = (
                alice.page.get_by_role("region", name="HR application access").count() == 0
                and alice.page.get_by_role("heading", name="Temporary access").count() == 0
                and alice.page.get_by_role("list", name="Privileged activity").count() == 0
            )
            suspend = probe("POST", f"{API}/api/v1/employees/{facts['erin']}/suspend")
            approve_own = probe("POST", f"{API}/api/v1/privileged-access-requests/{facts['request']}/approve")
            alice.click("Refresh")  # the console's own list again
            alice.page.get_by_role("list", name="Employees").get_by_text("Erin Demo").wait_for(
                timeout=UI_TIMEOUT_MS
            )
            refused = wait_for(lambda: denied("missing_permission:employee:suspend")) + wait_for(
                lambda: denied("missing_permission:privileged:approve")
            )
            (request_now,) = requests_of(database, facts["alice"])
            return (
                offered_nothing_else
                and (suspend, approve_own) == (403, 403)
                and len(refused) == 2
                and all("elevation" not in e["details"] for e in refused)  # no grant allowed them
                and employee(ERIN["email"])["status"] == "invited"  # nothing changed
                and events(database, facts["company"], "employee.suspended") == []
                and request_now["decided_by_employee_id"] == facts["dana"]
            )

        def dana_sees_each_action_with_its_permission() -> bool:
            phase6.refresh_requests(dana)
            phase6.running_now(dana).get_by_text(alice_name).wait_for(timeout=UI_TIMEOUT_MS)
            entries = phase6.activity(dana).get_by_role("listitem")
            seen = [entries.nth(i).inner_text() for i in range(entries.count())]
            ref = f"Request {str(facts['request'])[:8].upper()}"

            def by(start: str, who: str) -> list[str]:
                return [entry for entry in seen if entry.startswith(start) and f"By {who}" in entry]

            added, mailed = by("employee.created", alice_name), by("invitation.sent", alice_name)
            viewed = by("Viewed the full employee list", alice_name)
            return (
                bool(by("Asked for a temporary role", alice_name))
                and bool(by("Approved a temporary role", dana_name))
                and len(added) == 1
                and all(part in added[0] for part in ("With temporary permissions", "(employee:create)", ref))
                and len(mailed) == 1
                and "(employee:invite)" in mailed[0]
                and bool(viewed)
                and all("(employee:read)" in entry for entry in viewed)
            )

        def dana_ends_it_early() -> bool:
            phase7.end_permission_grant(dana, alice_name)
            (ended,) = requests_of(database, facts["alice"])
            (revoked,) = events(database, facts["company"], "privileged_access.revoked")
            return (ended["status"], ended["close_reason"], ended["closed_by_employee_id"]) == (
                "revoked", "administrator", facts["dana"]
            ) and (revoked["actor_id"], revoked["target_id"]) == (facts["dana"], facts["request"])  # fmt: skip

        def alice_is_refused_and_loses_it() -> bool:
            adding = f"{API}/api/v1/employees"
            with alice.page.expect_response(  # the console asks /me again after the refusal (Stage 7.6)
                lambda r: r.url == f"{API}/api/v1/me" and r.request.method == "GET", timeout=UI_TIMEOUT_MS
            ) as me_answer:
                with alice.page.expect_response(
                    lambda r: r.url == adding and r.request.method == "POST", timeout=UI_TIMEOUT_MS
                ) as add_answer:
                    phase6.try_to_add(alice, "Finn", FINN_EMAIL)  # her console still shows the button
                alice.page.get_by_text("Access denied", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
            me, refused = me_answer.value.json(), denied("missing_permission:employee:create")
            return (
                add_answer.value.status == 403
                and len(refused) == 1
                and "elevation" not in refused[0]["details"]
                and employees_named(database, FINN_EMAIL) == 0
                and me["elevations"] == []
                and not granted & set(me["permissions"])
                and alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 0
                and bool(wait_for(lambda: phase7.badge(alice, 3).count() == 0))
                and phase6.console_link(alice).count() == 0
            )

        def a_grant_ends_by_the_database_clock() -> bool:
            with env.engine.begin() as conn:  # TEST-SIDE (see EXPIRING_GRANT)
                facts["expiring"] = conn.execute(
                    EXPIRING_GRANT,
                    {"c": facts["company"], "e": facts["alice"], "p": PHASE7_GRANTED, "by": facts["dana"]},
                ).scalar_one()
            alice.page.get_by_role("link", name="Your account").click(timeout=UI_TIMEOUT_MS)
            alice.expect_heading("Your account")
            me = me_after(alice, lambda: phase6.open_temporary_access(alice))
            phase6.my_running_role(alice).wait_for(timeout=UI_TIMEOUT_MS)
            phase7.badge(alice, 3).wait_for(timeout=UI_TIMEOUT_MS)
            phase6.console_link(alice).click(timeout=UI_TIMEOUT_MS)
            alice.expect_heading("Admin console")
            alice.page.get_by_role("list", name="Employees").wait_for(timeout=UI_TIMEOUT_MS)
            worked = alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 1
            # The portal has no clock of its own: it asks /me again when the DATABASE's time is up; the console follows.
            ended = bool(wait_for(lambda: phase7.badge(alice, 3).count() == 0, timeout=75))
            alice.page.get_by_text("Access denied", exact=True).wait_for(timeout=UI_TIMEOUT_MS)
            stored = one(
                database,
                "SELECT status, expires_at < now() AS over FROM accesshub.privileged_access_requests WHERE id = :i",
                i=facts["expiring"],
            )
            grants = me["elevations"]
            return (
                len(grants) == 1
                and grants[0]["access_request_id"] == str(facts["expiring"])
                and 0 < grants[0]["seconds_left"] <= 30
                and worked
                and ended
                and phase6.console_link(alice).count() == 0
                and alice.page.get_by_role("button", name="Add an employee", exact=True).count() == 0
                # Nothing wrote "expired": the database time alone decides.
                and stored == {"status": "approved", "over": True}
            )

        def the_ended_grant_opens_nothing() -> bool:
            # With her own session, Alice's browser sends what only the grant had allowed: Erin's invitation again
            # (employee:invite). (Not the employee list: every employee may list active colleagues - the directory,
            # employee:read_directory - so that answers 200 with the short records, as it should.)
            def invitations() -> int:
                sql = "SELECT count(*) AS n FROM accesshub.invitations WHERE employee_id = :e"
                return one(database, sql, e=facts["erin"])["n"]

            before, sent_before = len(denied("missing_permission:employee:invite")), invitations()
            alice.page.get_by_role("link", name="Your account").click(timeout=UI_TIMEOUT_MS)
            alice.expect_heading("Your account")
            mine = f"{API}/api/v1/me/privileged-access-requests"
            invite = f"{API}/api/v1/employees/{facts['erin']}/invitations"
            phase7.send_once_instead(alice, mine, method="POST", url=invite)
            try:
                with alice.page.expect_response(
                    lambda r: r.url in (mine, invite) and r.request.method != "OPTIONS", timeout=UI_TIMEOUT_MS
                ) as answer:
                    phase6.open_temporary_access(alice)
            finally:
                alice.page.unroute(mine)
            recorded = wait_for(lambda: len(denied("missing_permission:employee:invite")) > before)
            refused = denied("missing_permission:employee:invite")
            return (
                answer.value.status == 403
                and bool(recorded)
                and "elevation" not in refused[-1]["details"]
                and invitations() == sent_before  # nothing was sent or revoked
            )

        def audit_trail_complete_and_append_only() -> bool:
            company, request = facts["company"], facts["request"]

            def actors(action: str) -> list[Any]:
                return [e["actor_id"] for e in events(database, company, action) if e["target_id"] == request]

            reasons = {e["reason"] for e in done_by(database, company, "authz.denied", facts["alice"])}
            phase6.refresh_requests(dana)
            entries = phase6.activity(dana).get_by_role("listitem")
            seen = [entries.nth(i).inner_text() for i in range(entries.count())]
            with env.engine.connect() as conn:
                rights = conn.execute(
                    text(
                        "SELECT has_any_column_privilege(:r, 'accesshub.audit_events', 'INSERT'),"
                        " has_any_column_privilege(:r, 'accesshub.audit_events', 'UPDATE'),"
                        " has_table_privilege(:r, 'accesshub.audit_events', 'DELETE'),"
                        " has_table_privilege(:r, 'accesshub.audit_events', 'TRUNCATE')"
                    ),
                    {"r": env.app_role},
                ).one()
            return (
                actors("privileged_access.requested") == [facts["alice"]]
                and actors("privileged_access.approved") == [facts["dana"]]
                and actors("privileged_access.revoked") == [facts["dana"]]
                and {
                    "missing_permission:employee:suspend",
                    "missing_permission:privileged:approve",
                    "missing_permission:employee:create",
                    "missing_permission:employee:invite",
                }
                <= reasons
                and any(e.startswith("Temporary role ended early") and f"By {dana_name}" in e for e in seen)
                and tuple(rights) == (True, False, False, False)  # the API may only ADD audit events
            )

        def nothing_leaked_and_keycloak_unchanged() -> bool:
            assert_clean_browser(dana)
            assert_clean_browser(alice)
            return env.realm.api.get(f"/users/{facts['alice_sub']}/role-mappings") == facts["keycloak_before"]

        steps: list[tuple[str, Callable[[], bool]]] = onboarding_steps(env, dana, alice) + [
            ("Alice is active, with no permanent role and no admin console", alice_is_an_ordinary_employee),
            (
                "Dana and Alice each have their OWN passkey (one each, different credentials)",
                separate_passkeys,
            ),
            (
                "Alice ticks employee:create + employee:invite for 15 minutes with a reason;"
                " employee:read is added as the required companion",
                alice_asks,
            ),
            (
                "before approval nothing changes: no temporary permission in /me, no badge, no console",
                nothing_before_approval,
            ),
            (
                "Dana reviews the 3 permissions and the reason, and approves after a fresh passkey check (the backend's"
                " step-up answer is played once test-side - her sign-in is under 5 minutes old; the new passkey"
                " ceremony is real)",
                dana_approves_after_a_fresh_passkey_check,
            ),
            (
                "approved: exactly the 3 permissions, for 15 minutes by the database clock;"
                " no permanent role and no Keycloak role added",
                exactly_the_set_for_15_minutes,
            ),
            (
                "Alice checks again: /me and her screen show the 3 permissions, 'Approved by Dana Admin',"
                " the end time, and the console link",
                alice_sees_her_grant,
            ),
            (
                "Alice lists employees (employee:read), adds Erin (employee:create) and sends her invitation"
                " (employee:invite); it arrives in Mailpit",
                alice_adds_and_invites_erin,
            ),
            (
                "every action is recorded with the request and the exact permission it used",
                each_action_names_its_permission,
            ),
            (
                "least privilege: nothing else is offered; suspending Erin and approving her own request are refused"
                " by the backend (HTTP 403), recorded, and nothing changes",
                least_privilege,
            ),
            (
                "Dana sees the running grant, and in 'Privileged activity' each action with its permission",
                dana_sees_each_action_with_its_permission,
            ),
            ("Dana ends the grant early: the request is 'revoked' by an administrator", dana_ends_it_early),
            (
                "Alice's next attempt is refused (HTTP 403); /me has no temporary permission;"
                " the console, badge and link are gone",
                alice_is_refused_and_loses_it,
            ),
            (
                "a grant that the DATABASE clock ends in 30 seconds (written test-side): it works, then ends by itself",
                a_grant_ends_by_the_database_clock,
            ),
            (
                "after it ended, the backend refuses what it had allowed (HTTP 403, recorded)",
                the_ended_grant_opens_nothing,
            ),
            (
                "audit trail: asked, approved, ended early and every refusal are recorded; the API may only add events",
                audit_trail_complete_and_append_only,
            ),
            (
                "Keycloak roles unchanged; neither browser stored or leaked a token",
                nothing_leaked_and_keycloak_unchanged,
            ),
        ]
        return play(steps)


def ready_banner_phase5(env: SimpleNamespace, hello: bool | None) -> None:
    hello_text = {
        True: "available",
        False: "NOT available - set up a Windows Hello PIN",
        None: "could not be checked",
    }
    say()
    say("=" * 78)
    say(f"  AccessHub PHASE 5 DEMO is ready (admin console + HR access)   realm: {env.realm.name}")
    say("=" * 78)
    say(f"  Portal:          {PORTAL}            Admin console: {PORTAL}/admin")
    say(f"  Mailpit (inbox): {MAILPIT_UI}")
    say(f"  HR application:  {HR_APP}            Finance application: {FINANCE_APP}")
    say(f"  Administrator:   Dana Admin <{ADMIN['email']}>")
    say(f"  Employee to add: Alice Demo <{ALICE['email']}>")
    say(f"  Windows Hello:   {hello_text[hello]}")
    say()
    say("  Window A = Dana: a normal Chrome window.")
    say("  Window B = Alice: a Chrome Guest window (or Microsoft Edge) - it never shares cookies with A.")
    say("  To open a Mailpit link in B: right-click it, 'Copy link address', paste it into B.")
    say()
    say("  1. A: in Mailpit open Keycloak's e-mail to Dana, click its link (valid 30 minutes) and")
    say("     register her passkey with Windows Hello. Open the admin console, Sign in, pick Dana.")
    say("  2. A: 'Add an employee': Alice / Demo / alice.demo@demo.accesshub.invalid; 'Send invitation'.")
    say("  3. B: open Alice's invitation link (Mailpit), Continue; open Keycloak's e-mail to Alice")
    say("     (valid 10 minutes), register her passkey; in the portal sign in: Alice is now active.")
    say("  4. B: open the HR application: 'No access' (Alice has no HR access yet).")
    say("  5. A: 'Refresh', select Alice (Active), 'Give HR access'.")
    say("  6. B: open the HR application again: signed in with NO new passkey prompt (single sign-on).")
    say("     Open the Finance application: 'No access' - HR access does not open Finance.")
    say("  7. A: 'Remove HR access...' and confirm: every sign-in session of Alice's ends.")
    say("  8. B: reload the HR application: the passkey is asked for again, then 'No access'.")
    if hello is False:
        say()
        say("  NOTE: Windows Hello cannot create passkeys yet: Settings > Accounts > Sign-in options > PIN.")
    say()
    say("  Press Ctrl+C here to stop the demo and remove everything it created.")
    say("=" * 78)


def ready_banner_phase6(env: SimpleNamespace, hello: bool | None) -> None:
    hello_text = {
        True: "available",
        False: "NOT available - set up a Windows Hello PIN",
        None: "could not be checked",
    }
    say()
    say("=" * 78)
    say(f"  AccessHub PHASE 6 DEMO is ready (temporary roles)   realm: {env.realm.name}")
    say("=" * 78)
    say(f"  Portal:          {PORTAL}            Admin console: {PORTAL}/admin")
    say(f"  Mailpit (inbox): {MAILPIT_UI}")
    say(f"  HR application:  {HR_APP}")
    say(f"  Administrator:   Dana Admin <{ADMIN['email']}>")
    say(f"  Employee to add: Alice Demo <{ALICE['email']}>")
    say(f"  Windows Hello:   {hello_text[hello]}")
    say()
    say("  Window A = Dana: a normal Chrome window.")
    say("  Window B = Alice: a Chrome Guest window (or Microsoft Edge) - it never shares cookies with A.")
    say("  To open a Mailpit link in B: right-click it, 'Copy link address', paste it into B.")
    say()
    say("  1. A: in Mailpit open Keycloak's e-mail to Dana, click its link (valid 30 minutes) and")
    say("     register her passkey with Windows Hello. Open the admin console, Sign in, pick Dana.")
    say("  2. A: 'Add an employee': Alice / Demo / alice.demo@demo.accesshub.invalid; 'Send invitation'.")
    say("  3. B: open Alice's invitation link (Mailpit), Continue; open Keycloak's e-mail to Alice")
    say("     (valid 10 minutes), register her passkey; in the portal sign in: Alice is now active.")
    say("  4. B: 'Manage temporary access': HR manager, 15 minutes, a reason; 'Ask for access'.")
    say("  5. A: 'Refresh requests', 'Approve'. If Dana signed in over 5 minutes ago: 'Confirm with your")
    say("     passkey' (Windows Hello), then 'Approve' again - the step-up check.")
    say("  6. B: 'Check again': 'Temporary role: HR manager' in the header, and an 'Admin console' link.")
    say(f"  7. B: Admin console, 'Add an employee': Erin / Demo / {ERIN['email']}.")
    say(f"  8. B: open {HR_APP}/employees in a new tab: still 'No access' (AccessHub only).")
    say("  9. A: 'Refresh requests': Alice is under 'Running now'; 'Privileged activity' shows what she did")
    say("     and viewed, each with her request. 'Show only this request' filters it.")
    say(" 10. A: 'End Alice Demo's temporary role now'. B: 'Add an employee' again: refused, badge gone.")
    if hello is False:
        say()
        say("  NOTE: Windows Hello cannot create passkeys yet: Settings > Accounts > Sign-in options > PIN.")
    say()
    say("  Press Ctrl+C here to stop the demo and remove everything it created.")
    say("=" * 78)


def ready_banner_phase7(env: SimpleNamespace, hello: bool | None) -> None:
    hello_text = {
        True: "available",
        False: "NOT available - set up a Windows Hello PIN",
        None: "could not be checked",
    }
    say()
    say("=" * 78)
    say(f"  AccessHub PHASE 7 DEMO is ready (specific temporary permissions)   realm: {env.realm.name}")
    say("=" * 78)
    say(f"  Portal:          {PORTAL}            Admin console: {PORTAL}/admin")
    say(f"  Mailpit (inbox): {MAILPIT_UI}")
    say(f"  HR application:  {HR_APP}")
    say(f"  Database:        {env.database} (this demo's own; dropped at the end)")
    say(f"  Dana Admin  <{ADMIN['email']}>  company administrator (permanent) - Window A")
    say(f"  Alice Demo  <{ALICE['email']}>  ordinary employee, added in step 2 - Window B")
    say(f"  Erin Demo   <{ERIN['email']}>  new employee, added by Alice in step 7")
    say(f"  Windows Hello:   {hello_text[hello]}")
    say()
    say("  Window A = Dana: a normal Chrome window.")
    say("  Window B = Alice: a Chrome Guest window (or Microsoft Edge) - it never shares cookies with A.")
    say("  To open a Mailpit link in B: right-click it, 'Copy link address', paste it into B.")
    say()
    say("  1. A: in Mailpit open Keycloak's e-mail to Dana, click its link (valid 30 minutes) and register")
    say("     HER passkey with Windows Hello. Open the admin console, 'Sign in', pick Dana.")
    say(f"  2. A: 'Add an employee': Alice / Demo / {ALICE['email']}; 'Send invitation'.")
    say("  3. B: open Alice's invitation link (Mailpit), Continue; open Keycloak's e-mail to Alice (valid")
    say("     10 minutes) and register HER OWN passkey; sign in. Alice is active - and has no console link.")
    say("  4. B: 'Manage temporary access' > 'Specific permissions' > 'HR permissions'. Tick employee:create")
    say("     and employee:invite: 'You will receive' adds employee:read (required). 15 minutes; Reason:")
    say(f"     {PHASE7_REASON}")
    say("     'Ask for access'. Then 'Check again': still waiting - nothing is granted before approval.")
    say(
        "  5. A: 'Refresh requests': the 3 permissions and the reason. 'Approve Alice Demo's request'. If Dana"
    )
    say("     signed in over 5 minutes ago: 'Confirm with your passkey' (Windows Hello), then Approve again.")
    say("  6. B: 'Check again': 'Temporary: 3 permissions' in the header, the 3 permissions, 'Approved by")
    say("     Dana Admin', the end time - and an 'Admin console' link.")
    say("  7. B: Admin console: the employee list (employee:read). 'Add an employee': Erin / Demo /")
    say(f"     {ERIN['email']} (employee:create); 'Send invitation' (employee:invite).")
    say("     Mailpit: Erin's invitation.")
    say("  8. B: least privilege: the console offers only that - no suspend, no HR access, no approvals,")
    say(f"     no activity log. Open {HR_APP}/employees in a new tab of B: 'No access'.")
    say(
        "  9. A: 'Refresh requests': Alice under 'Running now'; 'Privileged activity': each of her actions with"
    )
    say("     its exact permission and her request. 'Show only this request' filters it.")
    say(" 10. A: 'End Alice Demo's temporary role now'. B (console still open): 'Add an employee' again -")
    say("     refused by the backend ('Access denied'); the badge and the console link disappear.")
    say(" 11. A: 'Refresh requests': 'Privileged activity' now also shows 'Temporary role ended early'.")
    say("  Optional, 15 minutes (e.g. during questions): B asks again for 15 minutes, A approves; it ends by")
    say("     itself by the database clock - the badge goes and the console closes.")
    say("  The backend's 403 for actions the portal never offers (suspend, self-approval) and a grant ending")
    say("  by the database clock are proven by:  python -m tests.live_demo --phase7 --self-test")
    if hello is False:
        say()
        say("  NOTE: Windows Hello cannot create passkeys yet: Settings > Accounts > Sign-in options > PIN.")
    say()
    say("  Press Ctrl+C here to stop the demo and remove everything it created.")
    say("=" * 78)


def ready_banner(env: SimpleNamespace, hello: bool | None) -> None:
    hello_text = {
        True: "available",
        False: "NOT available - see the note below",
        None: "could not be checked",
    }[hello]
    say()
    say("=" * 78)
    say(f"  AccessHub LIVE PASSKEY DEMO is ready        realm: {env.realm.name}")
    say("=" * 78)
    say(f"  Portal (open in Chrome):  {PORTAL}")
    say(f"  Mailpit (the inbox):      {MAILPIT_UI}")
    say(f"  Demo employee:            Bob Demo <{BOB['email']}>")
    say(f"  Windows Hello:            {hello_text}")
    say()
    say("  1. In Mailpit open 'Your AccessHub invitation' (to Bob) and click the link. Click Continue.")
    say("  2. In Mailpit open Keycloak's e-mail and click its link (valid 10 minutes). Register the passkey:")
    say("     Chrome / Windows Hello asks to save a passkey for 'localhost' - confirm with your PIN, face or")
    say("     fingerprint, then give it a label (for example 'My laptop').")
    say("  3. Back in the portal tab: 'I have created my passkey: sign in' -> Windows Hello -> your account.")
    say("  4. Windows: Settings > Accounts > Passkeys shows 'localhost' - bob.demo@demo.accesshub.invalid.")
    say("  5. 'Your account' shows the Profile and 'Your passkeys' (the passkey you just made).")
    say("  6. Sign out (confirm on Keycloak's page), then 'Sign in with your passkey' again.")
    if hello is False:
        say()
        say("  NOTE: Windows says Windows Hello cannot create passkeys yet. Set up a PIN first:")
        say("        Settings > Accounts > Sign-in options > PIN (Windows Hello) > Set up.")
        say("        Otherwise Chrome offers a phone or a security key instead.")
    say()
    say("  Time limits: invitation 30 min, Keycloak's set-up link 10 min, idle session 30 min.")
    say("  Press Ctrl+C here to stop the demo and remove everything it created.")
    say("=" * 78)


def verify_cleanup(
    master: MasterAdmin, realm_name: str | None, *, phase5_mode: bool = False, database: str | None = None
) -> bool:
    checks = [
        ("port 8011 is free", not port_in_use(API_PORT)),
        ("port 5173 is free", not port_in_use(PORTAL_PORT)),
    ]
    for port in APP_PORTS if phase5_mode else ():
        checks.append((f"port {port} is free", not port_in_use(port)))
    if database:  # Phase 7: the demo's own database
        checks.append((f"database {database} is dropped", not demo_database_exists(database)))
    if realm_name:
        checks.append((f"realm {realm_name} is deleted", realm_name not in master.realm_names()))
        leftover = master.request("GET", "/master/clients", params={"clientId": f"{realm_name}-realm"}).json()
        checks.append(("Keycloak's temporary management client is gone from master", leftover == []))
    for label, ok in checks:
        say(f"  {'OK ' if ok else 'NO '} {label}")
    return all(ok for _, ok in checks)


def run_demo(args: argparse.Namespace) -> int:
    hello = windows_hello_available()
    http = httpx.Client(timeout=15, trust_env=False, follow_redirects=False)
    node, vite = preflight(http, phase5_mode=args.phase5)
    master = MasterAdmin()  # before anything is created: if Keycloak refuses, nothing is left behind
    state: dict[str, Any] = {
        "started": time.strftime("%Y-%m-%d %H:%M:%S"),
        "mail": demo_addresses(args),
        "phase5": args.phase5,
    }
    save_state(state)
    stack = contextlib.ExitStack()
    exit_code = 0
    shown_ready = False  # only then can a real passkey exist
    try:
        env = set_up(args, stack, state, http, node, vite, master)
        if args.self_test:
            if args.phase7:
                say("\nSelf-test (the whole journey, in a hidden browser with VIRTUAL passkeys):")
                results = self_test_phase7(env, http)
            elif args.phase6:
                say("\nSelf-test (the whole journey, in a hidden browser with VIRTUAL passkeys):")
                results = self_test_phase6(env, http)
            elif args.phase5:
                say("\nSelf-test (the whole journey, in a hidden browser with VIRTUAL passkeys):")
                results = self_test_phase5(env, http)
            else:
                say("\nSelf-test (no passkey is registered, nothing is typed into Keycloak):")
                results = self_test(env, http, master)
            for label, ok in results:
                say(f"  {'OK ' if ok else 'NO '} {label}")
            if not all(ok for _, ok in results):
                raise DemoError("the self-test found a problem")
            say("Self-test passed. Removing the demo again ...")
        else:
            banner = (
                ready_banner_phase7
                if args.phase7
                else ready_banner_phase6
                if args.phase6
                else ready_banner_phase5
                if args.phase5
                else ready_banner
            )
            banner(env, hello)
            shown_ready = True
            while True:  # until Ctrl+C
                time.sleep(1)
                for child, what in ((env.api, "the demo API"), (env.portal, "the demo portal")):
                    if child.process.poll() is not None:
                        raise DemoError(f"{what} stopped unexpectedly - its log: {child.log_path}")
                if any(not server.thread.is_alive() for server in env.apps):
                    raise DemoError("the HR or Finance demo application stopped unexpectedly")
    except KeyboardInterrupt:
        say("\nCtrl+C - stopping the demo ...")
    except DemoError as error:
        say(f"\nThe demo stopped: {error}")
        exit_code = 1
    except Exception as error:  # noqa: BLE001 - whatever happens, clean up; never print values (could be secret)
        frame = traceback.extract_tb(error.__traceback__)[-1]
        say(
            f"\nUnexpected {type(error).__name__} at {Path(frame.filename).name}:{frame.lineno} - cleaning up."
        )
        exit_code = 1
    finally:
        for sig in (signal.SIGINT, getattr(signal, "SIGBREAK", None)):
            if sig is not None:
                signal.signal(sig, signal.SIG_IGN)  # a second Ctrl+C must not interrupt the clean-up
        say(
            f"Cleaning up: portal, API,{' HR and Finance,' if args.phase5 else ''} temporary realm,"
            f"{' demo database,' if args.phase7 else ''} demo e-mails ..."
        )
        try:
            stack.close()
        except Exception as error:  # noqa: BLE001
            say(f"  ! a clean-up step failed ({type(error).__name__})")
        http.close()
        try:
            complete = verify_cleanup(
                master, state.get("realm"), phase5_mode=args.phase5, database=state.get("database")
            )
        except Exception as error:  # noqa: BLE001 - e.g. Keycloak unreachable: keep the state file for --cleanup
            say(f"  ! could not check the clean-up ({type(error).__name__})")
            complete = False
        if complete:
            STATE_FILE.unlink(missing_ok=True)
            if args.phase7:
                say("Clean-up complete. (The demo database is dropped; accesshub_test was not used.)")
            else:
                say("Clean-up complete. (accesshub_test stays; every test run recreates it.)")
            if shown_ready:
                who = (
                    "Dana's and Alice's 'localhost' passkeys" if args.phase5 else "Bob's 'localhost' passkey"
                )
                say(f"Remember: remove {who} in Settings > Accounts > Passkeys.")
        else:
            say("Clean-up incomplete: run  .venv/Scripts/python -m tests.live_demo --cleanup")
            exit_code = 1
    return exit_code


def cleanup_after_crash() -> int:
    if not STATE_FILE.exists():
        say("No unfinished demo is recorded: nothing to clean up.")
        return 0
    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    say("Cleaning up the demo recorded in " + str(STATE_FILE))
    markers = {
        "portal_pid": ("vite", str(FRONTEND_DIR.name)),
        "api_pid": ("app.main:create_app", str(API_PORT)),
    }
    for key, needed in markers.items():
        pid = state.get(key)
        if pid and all(part in command_line(pid) for part in needed):  # only OUR process, never a reused PID
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"] if sys.platform == "win32" else ["kill", str(pid)],
                           capture_output=True, timeout=30)  # fmt: skip
            say(f"  stopped the demo {'portal' if key == 'portal_pid' else 'API'} (PID {pid})")
    master = MasterAdmin()
    name = state.get("realm")
    if name and TEST_REALM.fullmatch(name) and name in master.realm_names():
        master.delete_test_realm(name)  # refuses anything that is not aht-realm-<12 hex>
        say(f"  deleted the temporary realm {name}")
    database = state.get("database")  # Phase 7 only; dropped only if it is a demo database that still exists
    if database and DEMO_DATABASE.fullmatch(database) and demo_database_exists(database):
        drop_demo_database(database)  # refuses anything that is not accesshub_demo_<12 hex>
        say(f"  dropped the demo database {database}")
    mail = Mailpit()
    for address in state.get("mail", []):
        mail.watch(address)
    mail.cleanup()
    time.sleep(1)
    if verify_cleanup(master, name, phase5_mode=bool(state.get("phase5")), database=database):
        STATE_FILE.unlink(missing_ok=True)
        say("Clean-up complete.")
        return 0
    say(
        "Something is still left (see above). Ports in use may belong to another program - check before stopping it."
    )
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.live_demo", description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--self-test", action="store_true", help="start, check every part, then remove it all"
    )
    parser.add_argument("--cleanup", action="store_true", help="remove what a crashed demo left behind")
    parser.add_argument(
        "--phase5",
        action="store_true",
        help="Phase 5: the admin console, HR access, and the HR/Finance applications",
    )
    parser.add_argument(
        "--phase6",
        action="store_true",
        help="Phase 6: temporary roles with approval (the --phase5 environment)",
    )
    parser.add_argument(
        "--phase7",
        action="store_true",
        help="Phase 7: specific temporary permissions with approval (the --phase5 environment, its own database)",
    )
    parser.add_argument(
        "--simulate-failure-after", choices=STEPS, help="(testing) fail after a step, then clean up"
    )
    args = parser.parse_args()
    if args.phase6 and args.phase7:
        parser.error("choose one of --phase6 and --phase7")
    if args.phase6 or args.phase7:
        args.phase5 = (
            True  # Phase 6 and 7 run in the Phase 5 environment (same company, people, applications)
        )

    def interrupt(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, signal.default_int_handler)
    if hasattr(signal, "SIGBREAK"):  # Windows Ctrl+Break: the same orderly stop
        signal.signal(signal.SIGBREAK, interrupt)
    try:
        return cleanup_after_crash() if args.cleanup else run_demo(args)
    except DemoError as error:  # refused before anything was created
        say(f"The demo {error}")
        return 1
    except Exception as error:  # noqa: BLE001 - only the type: a message could contain a value
        say(
            f"The demo could not start ({type(error).__name__}): is Docker (Keycloak, Postgres, Mailpit) running?"
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
