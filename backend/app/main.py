"""AccessHub API entry point.

Run with:  uvicorn app.main:create_app --factory
The factory pattern lets tests build the app with their own settings.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api import health
from app.api.v1 import routes as v1_routes
from app.auth.jwks import JwksCache, fetch_jwks
from app.auth.tokens import TokenValidator
from app.core.config import Settings, get_settings
from app.core.http import build_keycloak_http_client
from app.core.logging import install_log_redaction
from app.core.request_context import RequestIdMiddleware
from app.core.security_headers import SecurityHeadersMiddleware
from app.db.session import build_engine, build_session_factory
from app.keycloak.admin import KeycloakAdminClient
from app.mail.mailer import SmtpMailer


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    engine = build_engine(settings)
    http_client = build_keycloak_http_client(settings)
    app.state.engine = engine
    app.state.session_factory = build_session_factory(engine)
    app.state.http_client = http_client

    jwks = JwksCache(
        lambda: fetch_jwks(http_client, settings.jwks_path),
        ttl_seconds=settings.jwks_cache_ttl_seconds,
        refresh_cooldown_seconds=settings.jwks_refresh_cooldown_seconds,
    )
    app.state.token_validator = TokenValidator(
        jwks=jwks,
        issuer=settings.keycloak_issuer,
        audience=settings.api_audience,
        allowed_clients=settings.allowed_token_clients,
        leeway_seconds=settings.token_clock_skew_seconds,
        max_lifetime_seconds=settings.access_token_max_lifetime_seconds,
    )
    app.state.keycloak_admin = KeycloakAdminClient(
        http_client,
        realm=settings.keycloak_realm,
        client_id=settings.keycloak_client_id,
        client_secret=settings.keycloak_client_secret,
        hr_app_client_uuid=settings.hr_app_client_uuid,  # Phase 5 (D5); None: HR access answers 409
    )
    app.state.mailer = SmtpMailer.from_settings(settings)  # Mailpit in development (decision D3)
    try:
        yield
    finally:
        # Close pooled HTTP and database connections cleanly on shutdown.
        await http_client.aclose()
        await engine.dispose()


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    install_log_redaction()  # scrub token-like values from every log record

    app = FastAPI(
        title="AccessHub API",
        version="0.1.0",
        lifespan=lifespan,
        # Hide the API map (OpenAPI schema + Swagger UI) in production.
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
    )
    app.state.settings = settings

    # The portal sends tokens in the Authorization header (not cookies), so credentials=False.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        # Step 3.7: the portal must be able to read an RFC 9470 step-up challenge on a cross-origin 401.
        expose_headers=["WWW-Authenticate"],
        max_age=600,
    )
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(RequestIdMiddleware)  # added last = outermost: every response gets an id

    app.include_router(health.router)
    app.include_router(v1_routes.router)
    return app
