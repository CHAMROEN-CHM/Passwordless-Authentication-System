"""Structural guarantees of the demo applications.

* E2: from the AccessHub API package, `demo_apps` imports ONLY `app.auth.jwks`.
* No duplicated authentication: HR and Finance contain no token, cookie, session or CSRF code of their own -
  they only plug content into the shared relying party.
* No secret ever reaches a log line, a page or a cookie during a full journey (sign-in, renewal, sign-out,
  back-channel logout, refusals).
* No script on any page (nothing could read tokens even if they were there; there is no localStorage use at
  all).
"""

from __future__ import annotations

import ast
import logging
from pathlib import Path

import pytest

from tests.support.demo_apps import add_people, build_world

DEMO_APPS = Path(__file__).resolve().parents[2] / "demo_apps"


def imports_of(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_demo_apps_import_only_the_jwks_cache_from_the_api() -> None:
    offenders = {}
    for path in DEMO_APPS.rglob("*.py"):
        from_api = {name for name in imports_of(path) if name == "app" or name.startswith("app.")}
        if from_api - {"app.auth.jwks"}:
            offenders[path.name] = from_api
    assert offenders == {}


@pytest.mark.parametrize("application", ["hr", "finance"])
def test_applications_contain_no_authentication_code_of_their_own(application: str) -> None:
    source_files = list((DEMO_APPS / application).rglob("*.py"))
    assert source_files
    for path in source_files:
        imported = imports_of(path)
        assert imported.isdisjoint({"jwt", "secrets", "hmac", "hashlib"}), path
        assert not {m for m in imported if m.startswith("demo_apps.oidc.")} - {
            "demo_apps.oidc.app", "demo_apps.oidc.config"
        }, path
        text = path.read_text(encoding="utf-8").lower()
        for word in ("set_cookie", "refresh_token", "id_token", "csrf", "nonce", "code_verifier"):
            assert word not in text, (path, word)


def test_hr_and_finance_share_one_relying_party_implementation() -> None:
    from demo_apps.finance import main as finance
    from demo_apps.hr import main as hr

    assert hr.create_relying_party_app is finance.create_relying_party_app


def test_no_page_contains_a_script() -> None:
    for path in (DEMO_APPS / "oidc").rglob("*.py"):
        text = path.read_text(encoding="utf-8").lower()
        assert "<script" not in text and "localstorage" not in text and "sessionstorage" not in text


def test_no_secret_reaches_a_log_line_page_or_cookie(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    world_iter = build_world()
    world = next(world_iter)
    try:
        add_people(world)
        browser = world.browser()
        authorization_url = browser.start_sign_in(world.hr)
        from urllib.parse import parse_qs, urlsplit

        params = {k: v[0] for k, v in parse_qs(urlsplit(authorization_url).query).items()}
        callback = world.provider.authorize(authorization_url, browser=browser.id, user="alice")
        code = parse_qs(urlsplit(callback).query)["code"][0]
        pre_login_cookie = browser.session_value(world.hr)
        transaction = next(iter(world.hr.rp.store.lookup(pre_login_cookie).session.transactions.values()))
        browser.follow_callback(world.hr, callback)
        session = browser.signed_in_session(world.hr)
        captured = {
            "id_token": session.id_token,
            "access_token": session.access_token,
            "refresh_token_1": session.refresh_token,
            "code": code,
            "state": params["state"],
            "nonce": params["nonce"],
            "verifier": transaction.code_verifier,
            "csrf": session.csrf_token,
            "cookie_pre_login": pre_login_cookie,
            "cookie_signed_in": browser.session_value(world.hr),
            "client_secret": world.hr.settings.client_secret.get_secret_value(),
        }
        pages = [browser.get(world.hr, p).text for p in ("/", "/employees")]
        world.clock.advance(301)
        pages.append(browser.get(world.hr, "/employees").text)  # renewal
        captured["refresh_token_2"] = browser.signed_in_session(world.hr).refresh_token
        captured["access_token_2"] = browser.signed_in_session(world.hr).access_token
        browser.sign_out(world.hr, csrf="wrong")  # a refusal is logged too
        browser.sign_out(world.hr)
        world.deliver_backchannel()
        browser.sign_in(world.hr, "dual")  # an access-denied path
        # Requests TO the applications are logged by the test's own fake browser (httpx), not by the applications;
        # the applications' outgoing requests (to Keycloak, localhost:8080) stay in.
        app_hosts = ("http://localhost:8001", "http://localhost:8002")
        logs = "\n".join(
            message
            for record in caplog.records
            if not (
                (message := record.getMessage()).startswith("HTTP Request: ")
                and message.split(" ")[3].startswith(app_hosts)
            )
        )
        assert "audit app=HR action=sign_in outcome=succeeded" in logs  # the log WAS captured
        for name, value in captured.items():
            assert value not in logs, f"{name} leaked into the logs"
            if name not in {"csrf"}:  # the CSRF token is meant to be in the page's sign-out form
                assert all(value not in page for page in pages), f"{name} leaked into a page"
        for cookie in browser.cookies.jar:
            for name, value in captured.items():
                if not name.startswith("cookie_"):
                    assert value not in (cookie.value or ""), f"{name} leaked into a cookie"
    finally:
        world_iter.close()


def test_the_access_log_never_contains_the_callback_query() -> None:
    from demo_apps.oidc.audit import redact_access_log_queries

    redactor = redact_access_log_queries("test.access")
    assert redact_access_log_queries("test.access") is redactor  # installed once
    record = logging.LogRecord(
        "test.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:5000", "GET", "/callback?state=abc&code=SECRET-CODE", "1.1", 303), None,
    )
    assert redactor.filter(record)
    assert "SECRET-CODE" not in record.getMessage() and "/callback?<redacted>" in record.getMessage()


def test_creating_an_application_installs_the_access_log_redactor() -> None:
    from demo_apps.oidc.audit import QueryStringRedactor

    world_iter = build_world()
    next(world_iter)
    try:
        assert any(isinstance(f, QueryStringRedactor) for f in logging.getLogger("uvicorn.access").filters)
    finally:
        world_iter.close()
