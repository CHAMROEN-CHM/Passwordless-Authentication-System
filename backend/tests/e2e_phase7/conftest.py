"""Phase 7 fixtures: Alice's temporary PERMISSIONS (ADR-0017) - asked for in the portal, completed by the server with
the companion permission, approved as a whole by the company administrator with a fresh passkey sign-in, used, and lost.

Everything is reused, unchanged, from the earlier phases, exactly as tests/e2e_phase6 does: the test database
`accesshub_test` (never the development database), Mailpit (relay off), the pinned browser, the portal's production
build on 127.0.0.1:5173, the per-test people, ONE temporary realm `aht-realm-<12 hex>` (the permanent realms `accesshub`
and `master` are fingerprinted before and after the session and must be identical), the test API on 127.0.0.1:8011 and
the company "E2E Acme" with its company administrator (tests/e2e_phase5/conftest.py).

Run it as its own session, with ports 5173 and 8011 free:
    .venv/Scripts/python -m pytest -m portal_e2e tests/e2e_phase7
"""

from __future__ import annotations

from tests.e2e_phase5 import conftest as phase_5

database = phase_5.database
mailpit = phase_5.mailpit
browser = phase_5.browser
portal = phase_5.portal
people = phase_5.people
realm = phase_5.realm
api = phase_5.api
company = phase_5.company
