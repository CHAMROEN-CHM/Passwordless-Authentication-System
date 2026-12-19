"""The application factory every demo application uses (HR, Finance): ONE implementation of sign-in, sessions,
CSRF, sign-out, back-channel logout and the refresh backstop. An application supplies only its content (pages
and data) through `AppContent`; it never touches tokens or cookies.

Routes provided here: `GET /` (home or sign-in page), `GET /login`, `GET /callback`, `POST /logout`, `GET
/signed-out`, `POST /backchannel-logout`, `GET /health`, `GET /styles.css`.
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.middleware.trustedhost import TrustedHostMiddleware

from demo_apps.oidc import pages
from demo_apps.oidc.audit import AuditLog, redact_access_log_queries, reference
from demo_apps.oidc.backchannel import LogoutTokenVerifier, ReplayCache
from demo_apps.oidc.config import RelyingPartySettings
from demo_apps.oidc.csrf import (
    CSRF_FIELD,
    BadForm,
    read_form,
    same_origin_request,
    single_value,
    token_matches,
)
from demo_apps.oidc.flow import SignInFailed, SignInFlow, safe_return_path
from demo_apps.oidc.freshness import SessionEnded, ensure_fresh
from demo_apps.oidc.logout import browser_logout_url, end_keycloak_session
from demo_apps.oidc.provider import Provider, ProviderUnavailable, new_http_client
from demo_apps.oidc.sessions import BrowserSession, SessionStore, SignedIn, StoreFull
from demo_apps.oidc.tokens import AccessDenied, TokenRejected, TokenVerifier

Clock = Callable[[], float]


@dataclass(frozen=True, slots=True)
class CurrentUser:
    """A signed-in person whose Keycloak session was confirmed fresh for this request."""

    session: BrowserSession
    signed_in: SignedIn


class AppContent(Protocol):
    """What an application adds on top of the shared relying party."""

    def home(self, rp: RelyingParty, user: CurrentUser) -> str:
        """Safe HTML for the signed-in home page."""
        ...

    def routes(self, rp: RelyingParty) -> APIRouter:
        """The application's protected pages; each one depends on `rp.current_user`."""
        ...


class NotSignedIn(Exception):
    def __init__(self, reason: str, *, clear_cookie: bool) -> None:
        super().__init__(reason)
        self.reason = reason
        self.clear_cookie = clear_cookie


class PageError(Exception):
    def __init__(
        self,
        status: int,
        title: str,
        message: str,
        *,
        action_href: str | None = None,
        action_label: str = "Sign in",
        clear_cookie: bool = False,
    ) -> None:
        super().__init__(title)
        self.status = status
        self.title = title
        self.message = message
        self.action_href = action_href
        self.action_label = action_label
        self.clear_cookie = clear_cookie


class RelyingParty:
    """Everything one application needs at run time. Created once per application process."""

    def __init__(
        self, settings: RelyingPartySettings, http: httpx.AsyncClient, *, clock: Clock = time.time
    ) -> None:
        self.settings = settings
        self.clock = clock
        self.provider = Provider(settings, http)
        self.verifier = TokenVerifier(
            keys=self.provider.jwks,
            issuer=settings.issuer,
            client_id=settings.client_id,
            clock=clock,
            leeway_seconds=settings.clock_skew_seconds,
            max_lifetime_seconds=settings.max_token_lifetime_seconds,
        )
        self.logout_verifier = LogoutTokenVerifier(self.verifier)
        self.replay = ReplayCache(clock=clock)
        self.store = SessionStore(
            idle_timeout_seconds=settings.idle_timeout_seconds,
            absolute_timeout_seconds=settings.absolute_timeout_seconds,
            clock=clock,
        )
        self.flow = SignInFlow(settings, self.provider, self.verifier, self.store)
        self.audit = AuditLog(settings.application_name)

    # ------------------------------------------------------------------ helpers for pages and routes

    @property
    def name(self) -> str:
        return self.settings.application_name

    def set_cookie(self, response: Response, value: str) -> None:
        response.set_cookie(
            self.settings.cookie_name,
            value,
            path="/",
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="lax",  # Keycloak's redirect back to /callback is a top-level GET
        )

    def clear_cookie(self, response: Response) -> None:
        response.delete_cookie(
            self.settings.cookie_name,
            path="/",
            secure=self.settings.secure_cookies,
            httponly=True,
            samesite="lax",
        )

    def page(
        self, title: str, body: str, user: CurrentUser | None = None, *, status: int = 200
    ) -> HTMLResponse:
        header_extra = ""
        if user is not None:
            who = pages.escape(user.signed_in.name or "Signed in")
            org = pages.escape(user.signed_in.organization.alias)
            header_extra = f'<span class="muted">{who} &middot; {org}</span>' + pages.sign_out_form(
                user.signed_in.csrf_token
            )
        html = pages.html_page(app_name=self.name, title=title, body=body, header_extra=header_extra)
        return HTMLResponse(html, status_code=status)

    def audit_user(self, user: CurrentUser) -> dict[str, str]:
        return {
            "subject": user.signed_in.subject,
            "organization": str(user.signed_in.organization.id),
            "session": user.session.reference,
            "keycloak_session": reference(user.signed_in.session_id),
        }

    async def current_user(self, request: Request) -> CurrentUser:
        """FastAPI dependency for every protected page: a live local session AND a live Keycloak session."""
        cookie = request.cookies.get(self.settings.cookie_name)
        lookup = self.store.lookup(cookie)
        if lookup.expired is not None:
            self.audit.record("session", "expired", reason=lookup.expired)
        session = lookup.session
        if session is None or session.signed_in is None:
            raise NotSignedIn("not_signed_in", clear_cookie=cookie is not None and session is None)
        user = CurrentUser(session, session.signed_in)
        try:
            renewed = await ensure_fresh(
                session.signed_in, settings=self.settings, provider=self.provider, verifier=self.verifier
            )
        except SessionEnded as exc:
            self.store.drop(session)
            self.audit.record("session", "ended", reason=exc.reason, **self.audit_user(user))
            raise NotSignedIn("session_ended", clear_cookie=True) from None
        except ProviderUnavailable as exc:
            self.audit.record("session", "unverifiable", reason=exc.reason, **self.audit_user(user))
            raise PageError(
                503,
                "Temporarily unavailable",
                "The sign-in service cannot be reached. Please try again in a moment.",
            ) from None
        if renewed:
            self.audit.record("session", "renewed", **self.audit_user(user))
        self.store.touch(session)
        return user


def create_relying_party_app(
    settings: RelyingPartySettings,
    content: AppContent,
    *,
    http_client: httpx.AsyncClient | None = None,
    clock: Clock = time.time,
) -> FastAPI:
    redact_access_log_queries()  # the callback's code and state never reach the access log
    owns_client = http_client is None
    http = http_client or new_http_client(settings)
    rp = RelyingParty(settings, http, clock=clock)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if owns_client:
            await http.aclose()

    app = FastAPI(
        title=settings.display_name, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan
    )
    app.state.rp = rp
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(
        pages.SecurityHeaders, keycloak_origin=settings.keycloak_origin, hsts=settings.secure_cookies
    )

    @app.exception_handler(NotSignedIn)
    async def not_signed_in(request: Request, exc: NotSignedIn) -> Response:
        if request.method == "GET":
            response: Response = RedirectResponse(
                "/login?" + urlencode({"next": safe_return_path(request.url.path)}), status_code=303
            )
        else:
            response = HTMLResponse(
                pages.message_page(
                    app_name=rp.name,
                    title="Please sign in",
                    message="Your session has ended.",
                    action_href="/login",
                ),
                status_code=401,
            )
        if exc.clear_cookie:
            rp.clear_cookie(response)
        return response

    @app.exception_handler(PageError)
    async def page_error(_: Request, exc: PageError) -> Response:
        response = HTMLResponse(
            pages.message_page(
                app_name=rp.name,
                title=exc.title,
                message=exc.message,
                action_href=exc.action_href,
                action_label=exc.action_label,
            ),
            status_code=exc.status,
        )
        if exc.clear_cookie:
            rp.clear_cookie(response)
        return response

    # ------------------------------------------------------------------ home

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request) -> Response:
        try:
            user = await rp.current_user(request)
        except NotSignedIn as exc:
            body = (
                f'<div class="card"><h1>{pages.escape(settings.display_name)}</h1>'
                "<p>Sign in with your AccessHub passkey to continue.</p>"
                '<p><a class="button" href="/login">Sign in</a></p></div>'
            )
            response = rp.page("Sign in", body)
            if exc.clear_cookie:
                rp.clear_cookie(response)
            return response
        return rp.page("Home", content.home(rp, user), user)

    # ------------------------------------------------------------------ sign-in

    @app.get("/login")
    async def login(request: Request, next: str | None = None) -> Response:
        cookie = request.cookies.get(settings.cookie_name)
        lookup = rp.store.lookup(cookie)
        session = lookup.session
        if session is not None and session.signed_in is not None:
            return RedirectResponse(safe_return_path(next), status_code=303)
        try:
            if session is None:
                cookie, session = rp.store.create_pre_login()
            authorization_url = await rp.flow.begin(session, next)
        except StoreFull:
            rp.audit.record("sign_in", "refused", reason="session_store_full")
            raise PageError(503, "Temporarily unavailable", "Please try again in a moment.") from None
        except ProviderUnavailable as exc:
            rp.audit.record("sign_in", "unavailable", reason=exc.reason)
            raise PageError(
                503,
                "Temporarily unavailable",
                "The sign-in service cannot be reached. Please try again in a moment.",
            ) from None
        response = RedirectResponse(authorization_url, status_code=303)
        rp.set_cookie(response, cookie)
        return response

    @app.get("/callback")
    async def callback(request: Request) -> Response:
        cookie = request.cookies.get(settings.cookie_name)
        lookup = rp.store.lookup(cookie)
        pre_login = lookup.session
        failed = PageError(
            400,
            "Sign-in not completed",
            "The sign-in could not be completed. Please start again.",
            action_href="/login",
        )
        if pre_login is None or pre_login.signed_in is not None:
            rp.audit.record("sign_in", "failed", reason="no_pre_login_session")
            raise failed
        params: dict[str, list[str]] = {}
        for key, value in request.query_params.multi_items():
            params.setdefault(key, []).append(value)
        try:
            identity, signed_in, transaction = await rp.flow.finish(pre_login, params)
        except (SignInFailed, TokenRejected) as exc:
            rp.audit.record("sign_in", "failed", reason=exc.reason, session=pre_login.reference)
            raise failed from None
        except AccessDenied as exc:
            rp.store.drop(pre_login)
            rp.audit.record("access", "denied", reason=exc.reason, session=pre_login.reference)
            raise PageError(
                403,
                "No access",
                f"Your AccessHub account does not have access to the {rp.name} application.",
                action_href=None,
                clear_cookie=True,
            ) from None
        except ProviderUnavailable as exc:
            rp.audit.record("sign_in", "unavailable", reason=exc.reason, session=pre_login.reference)
            raise PageError(
                503,
                "Temporarily unavailable",
                "The sign-in service cannot be reached. Please try again in a moment.",
                action_href="/login",
            ) from None
        new_cookie, session = rp.store.sign_in(pre_login, signed_in)  # NEW id: fixation defence
        rp.audit.record(
            "sign_in",
            "succeeded",
            **rp.audit_user(CurrentUser(session, signed_in)),
            roles=",".join(sorted(identity.roles)),
        )
        response = RedirectResponse(transaction.return_to, status_code=303)  # the code leaves the address bar
        rp.set_cookie(response, new_cookie)
        return response

    # ------------------------------------------------------------------ sign-out

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        try:
            form = await read_form(request)
        except BadForm as exc:
            rp.audit.record("sign_out", "refused", reason=exc.reason)
            raise PageError(400, "Request refused", "This request could not be processed.") from None
        cookie = request.cookies.get(settings.cookie_name)
        lookup = rp.store.lookup(cookie)
        session = lookup.session
        if session is None or session.signed_in is None:
            # No live local session (expired, app restarted, never signed in): no refresh token is left to end
            # the Keycloak session with, but that session may still be alive (kept alive by another app).
            # Never claim "single sign-on ended" here: hand over to Keycloak's own logout page WITHOUT
            # id_token_hint - Keycloak asks the person to confirm when a session exists (so a cross-site
            # POST cannot sign anyone out) and redirects straight back when there is none (measured, 4.1).
            # Independent review finding F1.
            if not same_origin_request(request, settings.origin):
                rp.audit.record("csrf", "rejected", attempted="sign_out", reason="no_local_session")
                raise PageError(
                    403,
                    "Request refused",
                    "This request could not be verified. Please try again from the application's own page.",
                    action_href="/",
                    action_label="Back",
                )
            try:
                response: Response = RedirectResponse(
                    await browser_logout_url(settings, rp.provider), status_code=303
                )
                rp.audit.record(
                    "sign_out",
                    "partial",
                    keycloak="browser_confirmation",
                    reason=lookup.expired or "no_local_session",
                )
            except ProviderUnavailable:
                rp.audit.record(
                    "sign_out", "partial", keycloak="unreachable", reason=lookup.expired or "no_local_session"
                )
                response = RedirectResponse("/signed-out?incomplete=1", status_code=303)
            rp.clear_cookie(response)
            return response
        user = CurrentUser(session, session.signed_in)
        if not same_origin_request(request, settings.origin) or not token_matches(
            session.signed_in.csrf_token, single_value(form, CSRF_FIELD)
        ):
            rp.audit.record("csrf", "rejected", attempted="sign_out", **rp.audit_user(user))
            raise PageError(
                403,
                "Request refused",
                "This request could not be verified. Please try again from the application's own page.",
                action_href="/",
                action_label="Back",
            )
        rp.store.drop(session)  # 1. local session first
        # 2. the Keycloak session, server to server
        ended = await end_keycloak_session(settings, rp.provider, session.signed_in.refresh_token)
        if ended.ended:
            rp.audit.record(
                "sign_out",
                "succeeded",
                keycloak="session_ended",
                keycloak_answer=ended.answer,
                **rp.audit_user(user),
            )
            response = RedirectResponse("/signed-out", status_code=303)
        else:  # 3. fallback: Keycloak's own page, without id_token_hint
            try:
                response = RedirectResponse(await browser_logout_url(settings, rp.provider), status_code=303)
                rp.audit.record(
                    "sign_out",
                    "partial",
                    keycloak="browser_confirmation",
                    keycloak_answer=ended.answer,
                    **rp.audit_user(user),
                )
            except ProviderUnavailable:
                rp.audit.record(
                    "sign_out",
                    "partial",
                    keycloak="unreachable",
                    keycloak_answer=ended.answer,
                    **rp.audit_user(user),
                )
                response = RedirectResponse("/signed-out?incomplete=1", status_code=303)
        rp.clear_cookie(response)
        return response

    @app.get("/signed-out", response_class=HTMLResponse)
    async def signed_out(incomplete: str | None = None) -> Response:
        if incomplete is not None:
            message = (
                "You are signed out of this application, but the sign-in service could not be reached. "
                "Close the browser to make sure your single sign-on session ends."
            )
        else:
            message = "You have signed out. Your AccessHub single sign-on session has ended."
        return HTMLResponse(
            pages.message_page(
                app_name=rp.name, title="Signed out", message=message, action_href="/", action_label="Home"
            )
        )

    @app.post("/backchannel-logout")
    async def backchannel_logout(request: Request) -> Response:
        refused = JSONResponse({"error": "invalid_request"}, status_code=400)
        try:
            form = await read_form(request)
        except BadForm as exc:
            rp.audit.record("backchannel_logout", "rejected", reason=exc.reason)
            return refused
        token = single_value(form, "logout_token")
        if token is None:
            rp.audit.record("backchannel_logout", "rejected", reason="logout_token_missing")
            return refused
        try:
            claims = await rp.logout_verifier.verify(token)
        except TokenRejected as exc:
            rp.audit.record("backchannel_logout", "rejected", reason=exc.reason)
            return refused
        except ProviderUnavailable as exc:
            rp.audit.record("backchannel_logout", "unavailable", reason=exc.reason)
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)
        if not rp.replay.first_use(claims.jti, keep_until=claims.expires_at + settings.clock_skew_seconds):
            rp.audit.record(
                "backchannel_logout",
                "rejected",
                reason="replayed_jti",
                keycloak_session=reference(claims.session_id),
            )
            return refused
        ended = rp.store.drop_keycloak_session(claims.session_id, subject=claims.subject)
        rp.audit.record(
            "backchannel_logout",
            "accepted",
            keycloak_session=reference(claims.session_id),
            subject=claims.subject,
            sessions_ended=len(ended),
        )
        return JSONResponse({}, status_code=200)

    # ------------------------------------------------------------------ plumbing

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok", "application": settings.client_id})

    @app.get("/styles.css")
    async def styles() -> Response:
        return Response(pages.STYLESHEET, media_type="text/css", headers={"Cache-Control": "max-age=300"})

    app.include_router(content.routes(rp))
    return app
