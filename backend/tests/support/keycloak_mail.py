"""Inspect Keycloak's "set up your passkey" e-mails (test-only).

The link carries an action token (a JWT signed by Keycloak). Tests read its CLAIMS to verify what Keycloak
really issued (lifespan, action, client, redirect); the signature is Keycloak's business, not checked here.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

ACTION_LINK = re.compile(r"https?://\S+/login-actions/action-token\?\S+")


def setup_link(message_text: str) -> str:
    match = ACTION_LINK.search(message_text)
    assert match, "no Keycloak action link in the e-mail"
    return match.group(0)


def link_claims(link: str) -> dict[str, Any]:
    key = re.search(r"[?&]key=([^&\s]+)", link)
    assert key, "no action token in the link"
    payload = key.group(1).split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
