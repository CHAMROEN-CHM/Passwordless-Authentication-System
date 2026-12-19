"""Shared server-side OpenID Connect relying party for the demo applications (decisions E1-E8, section 24.1).

Security properties (each one is unit-tested, see tests/unit/test_demo_apps_*.py):
* Authorization Code flow with PKCE S256, `state` (single use, bound to THIS browser's pre-login session) and
  `nonce`; only `scope=openid` is requested (P4-D1 - never an `organization` scope).
* The code is exchanged server to server with the client secret; tokens never reach the browser - the browser
  holds only an opaque, random session id in an HttpOnly cookie, and the server stores only its SHA-256.
* ID and access tokens: RS256 only, keys only from the configured issuer's JWKS, exact issuer, audience /
  authorized party, token type, times with a 30 s clock-skew tolerance, at most 300 s lifetime, nonce in
  constant time.
* Exactly ONE organization (identical in both tokens) and the application's client role are required.
* New session id at sign-in (fixation defence), 30-minute idle and 10-hour absolute limits, CSRF token +
  Origin check on every state-changing request.
* Sign-out ends the Keycloak session server to server; back-channel logout tokens are fully verified and each
  `jti` is accepted once; a refresh backstop catches a missed notification within the access-token lifetime.
"""
