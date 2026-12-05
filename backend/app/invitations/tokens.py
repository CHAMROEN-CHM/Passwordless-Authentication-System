"""Invitation tokens (docs/phase-3-design.md, section 3).

* 256 bits from the operating system's cryptographically secure generator (`secrets`), encoded as
  URL-safe base64: 43 characters, no padding.
* The database stores ONLY SHA-256(token). A fast hash is right here: with 256 random bits there is
  nothing to guess, so a slow password hash would add cost and no security.
* Lookups compare digests inside PostgreSQL (an equality on a unique index). Timing could at most hint
  how much of a *digest* matched, which does not help anyone build a token (that would need a SHA-256
  preimage). Any comparison done in Python must use `hmac.compare_digest`.
* The token travels in the URL FRAGMENT (`/invite#<token>`): browsers never send the fragment to a
  server, so it cannot end up in access logs, proxies or Referer headers.
* The raw token lives only in memory, just long enough to put it into the e-mail. Its repr is hidden,
  so an accidental log line or traceback cannot print it.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import timedelta

TOKEN_BYTES = 32  # 256 bits of entropy
# Decision D2. Migration 0003 enforces the same cap with a CHECK constraint.
INVITATION_LIFETIME = timedelta(minutes=30)


@dataclass(frozen=True)
class InvitationToken:
    value: str = field(repr=False)  # the secret: e-mail only, never stored, never logged
    sha256: bytes = field(repr=False)  # what the database stores


def new_token() -> InvitationToken:
    value = secrets.token_urlsafe(TOKEN_BYTES)
    return InvitationToken(value=value, sha256=hash_token(value))


def hash_token(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def invitation_url(portal_url: str, token: InvitationToken) -> str:
    """The link for the e-mail. The token is in the fragment, never in the query string."""
    return f"{portal_url.rstrip('/')}/invite#{token.value}"
