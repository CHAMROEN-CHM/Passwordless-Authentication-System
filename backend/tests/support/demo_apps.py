"""Test harness for the demo applications: real FastAPI apps, a fake Keycloak, and a "browser".

The browser keeps ONE cookie jar for every application, exactly like a real browser on `localhost`, where
cookies are scoped by host and NOT by port (decision E8): the HR cookie is also sent to Finance. That lets the
tests prove that one application's session can never authorize the other.
"""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from demo_apps.finance.main import create_app as create_finance_app
from demo_apps.hr.main import create_app as create_hr_app
from demo_apps.oidc.app import RelyingParty
from demo_apps.oidc.config import FinanceSettings, HrSettings, RelyingPartySettings
from tests.support.fake_oidc import FakeOidcProvider
from tests.support.tokens import FakeClock

ACME = ("acme", uuid.UUID("11111111-1111-4111-8111-111111111111"))
BETA = ("beta-corp", uuid.UUID("22222222-2222-4222-8222-222222222222"))


def new_secret() -> str:
    return secrets.token_urlsafe(32)  # 43 characters, like a generated client secret


def settings_for(cls: type[RelyingPartySettings], provider: FakeOidcProvider, **overrides: Any) -> Any:
    values: dict[str, Any] = {
        "environment": "test",
        "issuer": provider.issuer,
        "client_secret": SecretStr(new_secret()),
    }
    values.update(overrides)
    return cls(_env_file=None, **values)  # type: ignore[call-arg]


@dataclass
class App:
    name: str
    settings: RelyingPartySettings
    client: TestClient

    @property
    def rp(self) -> RelyingParty:
        return self.client.app.state.rp  # type: ignore[attr-defined]

    @property
    def cookie_name(self) -> str:
        return self.settings.cookie_name


@dataclass
class World:
    """One fake Keycloak, the HR and Finance applications, and a shared fake clock."""

    provider: FakeOidcProvider
    clock: FakeClock
    hr: App
    finance: App
    _stack: ExitStack = field(repr=False)

    def app(self, client_id: str) -> App:
        return {"hr-app": self.hr, "finance-app": self.finance}[client_id]

    def deliver_backchannel(self) -> list[tuple[str, int]]:
        """Deliver Keycloak's queued logout tokens to each application's back-channel endpoint."""
        results = []
        while self.provider.outbox:
            client_id, token = self.provider.outbox.pop(0)
            response = post_logout_token(self.app(client_id).client, token)
            results.append((client_id, response.status_code))
        return results

    def browser(self, name: str = "browser") -> Browser:
        return Browser(self, name)


def post_logout_token(client: TestClient, token: str, **extra: str) -> httpx.Response:
    return client.post(
        "/backchannel-logout",
        content=httpx.QueryParams({"logout_token": token, **extra}).__str__(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )


class Browser:
    """A browser: one cookie jar for all `localhost` ports, and one Keycloak SSO cookie."""

    def __init__(self, world: World, name: str) -> None:
        self.world = world
        self.id = f"{name}-{uuid.uuid4().hex[:8]}"
        self.cookies = httpx.Cookies()

    def _use(self, app: App) -> TestClient:
        app.client._cookies = self.cookies  # share ONE jar across ports, like a real browser (E8)
        return app.client

    def get(self, app: App, path: str, **kwargs: Any) -> httpx.Response:
        return self._use(app).get(path, **kwargs)

    def post(self, app: App, path: str, **kwargs: Any) -> httpx.Response:
        return self._use(app).post(path, **kwargs)

    def start_sign_in(self, app: App, path: str = "/login") -> str:
        response = self.get(app, path)
        assert response.status_code == 303, response.text
        return response.headers["location"]

    def sign_in(self, app: App, user: str | None = None, *, next_path: str | None = None) -> httpx.Response:
        """The whole round trip: /login -> Keycloak (silent if this browser has an SSO session) -> /callback."""
        authorization_url = self.start_sign_in(app, "/login" + (f"?next={next_path}" if next_path else ""))
        callback = self.world.provider.authorize(authorization_url, browser=self.id, user=user)
        return self.follow_callback(app, callback)

    def follow_callback(self, app: App, callback_url: str) -> httpx.Response:
        parts = urlsplit(callback_url)
        assert f"{parts.scheme}://{parts.netloc}" == app.settings.base_url
        return self.get(app, f"{parts.path}?{parts.query}")

    def sign_out(self, app: App, *, csrf: str | None = None, headers: dict[str, str] | None = None) -> httpx.Response:
        token = csrf if csrf is not None else self.csrf_token(app)
        return self.post(
            app,
            "/logout",
            content=f"csrf_token={token}",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": app.settings.base_url,
                     **(headers or {})},
        )

    def session_value(self, app: App) -> str | None:
        return self.cookies.get(app.cookie_name)

    def csrf_token(self, app: App) -> str:
        lookup = app.rp.store.lookup(self.session_value(app))
        assert lookup.session is not None and lookup.session.signed_in is not None, "not signed in"
        return lookup.session.signed_in.csrf_token

    def signed_in_session(self, app: App):
        lookup = app.rp.store.lookup(self.session_value(app))
        return lookup.session.signed_in if lookup.session is not None else None


def build_world(*, clock: FakeClock | None = None) -> Iterator[World]:
    clock = clock or FakeClock(start=1_900_000_000.0)
    provider = FakeOidcProvider(clock=clock)
    stack = ExitStack()
    apps = {}
    for name, cls, factory in (("hr", HrSettings, create_hr_app), ("finance", FinanceSettings, create_finance_app)):
        settings = settings_for(cls, provider)
        provider.register_client(settings.client_id, settings.client_secret.get_secret_value(), settings.base_url)
        http = httpx.AsyncClient(transport=provider.transport(), follow_redirects=False)
        app = factory(settings, http_client=http, clock=clock)
        client = stack.enter_context(TestClient(app, base_url=settings.base_url, follow_redirects=False))
        apps[name] = App(name, settings, client)
    world = World(provider=provider, clock=clock, hr=apps["hr"], finance=apps["finance"], _stack=stack)
    try:
        yield world
    finally:
        stack.close()


def add_people(world: World) -> dict[str, Any]:
    """The standard cast: role and organization combinations used across the tests."""
    p = world.provider
    return {
        "alice": p.add_user("alice", organizations=dict([ACME]), roles={"hr-app": {"user"}, "finance-app": {"user"}}),
        "hana": p.add_user("hana", organizations=dict([ACME]), roles={"hr-app": {"user"}}),
        "fred": p.add_user("fred", organizations=dict([ACME]), roles={"finance-app": {"user"}}),
        "bob": p.add_user("bob", organizations=dict([BETA]), roles={"hr-app": {"user"}, "finance-app": {"user"}}),
        "dual": p.add_user("dual", organizations=dict([ACME, BETA]),
                           roles={"hr-app": {"user"}, "finance-app": {"user"}}),
        "nobody": p.add_user("nobody", organizations={}, roles={"hr-app": {"user"}, "finance-app": {"user"}}),
        "norole": p.add_user("norole", organizations=dict([ACME]), roles={}),
    }
