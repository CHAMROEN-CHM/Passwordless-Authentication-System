"""AccessHub Phase 4 demo applications (docs/phase-4-plan.md sections 24-26).

* `demo_apps.oidc`    - ONE shared, server-side OpenID Connect relying-party module (sign-in, sessions, CSRF,
  server-side logout, back-channel logout, refresh backstop, security headers, audit).
* `demo_apps.hr`      - the HR demo application (http://localhost:8001, Keycloak client `hr-app`).
* `demo_apps.finance` - the Finance demo application (http://localhost:8002, Keycloak client `finance-app`).

The applications contain no authentication code of their own: each one is a small "content" module plugged
into `demo_apps.oidc.app.create_relying_party_app`. From the AccessHub API package they import only the
generic JWKS cache (`app.auth.jwks`); a unit test enforces that boundary.
"""
