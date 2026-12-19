"""Server-side sessions of one demo application (section 24.2, `sessions.py`; decision E4).

* The browser holds ONLY an opaque random id (32 random bytes, URL-safe) in an HttpOnly cookie. The store is
  keyed by the id's SHA-256, so a dump of the store yields no usable cookie, and an id the server never issued
  is simply unknown - a client-chosen id is never adopted.
* Two kinds of session: PRE-LOGIN (holds at most 5 open sign-in transactions, 10 minutes) and SIGNED-IN (holds
  the tokens). Signing in always creates a NEW id and discards the pre-login one (session-fixation defence).
* Limits: 30 minutes idle and 10 hours absolute for signed-in sessions (fake-clock tested).
* An index `sid -> sessions` lets a back-channel logout end exactly the sessions of one Keycloak session.
* Memory is bounded: when the store is full, expired sessions are swept and then the OLDEST PRE-LOGIN session
  is evicted - an anonymous flood can never push out signed-in people. Tokens are excluded from every repr.
"""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from demo_apps.oidc.tokens import Organization

Clock = Callable[[], float]
SESSION_ID_BYTES = 32
MAX_COOKIE_VALUE_LENGTH = 128
PRE_LOGIN_LIFETIME_SECONDS = 10 * 60
TRANSACTION_LIFETIME_SECONDS = 10 * 60
MAX_TRANSACTIONS = 5
DEFAULT_MAX_SESSIONS = 10_000
# One person's signed-in sessions in ONE application (one per browser/device in practice). Without a cap, one
# user repeating silent SSO sign-ins could fill the store and lock everyone else out (review finding F2).
MAX_SESSIONS_PER_SUBJECT = 5


class StoreFull(Exception):
    """Every slot holds a live signed-in session; a new anonymous session is refused (503)."""


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@dataclass(slots=True)
class Transaction:
    nonce: str = field(repr=False)
    code_verifier: str = field(repr=False)
    created_at: float
    return_to: str


@dataclass(slots=True)
class SignedIn:
    subject: str
    session_id: str  # Keycloak `sid`
    organization: Organization
    roles: frozenset[str]
    name: str
    auth_time: int
    access_expires_at: float
    csrf_token: str = field(repr=False)
    nonce: str = field(repr=False)
    id_token: str = field(repr=False)
    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    refresh_lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False, compare=False)


@dataclass(slots=True, eq=False)
class BrowserSession:
    key: str  # SHA-256 of the cookie value (not secret on its own)
    created_at: float
    last_seen: float
    transactions: dict[str, Transaction] = field(default_factory=dict, repr=False)
    signed_in: SignedIn | None = None

    @property
    def reference(self) -> str:
        """Short, non-reversible handle for logs and audit events."""
        return self.key[:12]


@dataclass(frozen=True, slots=True)
class Lookup:
    session: BrowserSession | None
    expired: str | None = None  # "idle" / "absolute" / "pre_login" when an existing session just ended


class SessionStore:
    def __init__(
        self,
        *,
        idle_timeout_seconds: float,
        absolute_timeout_seconds: float,
        clock: Clock = time.time,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
    ) -> None:
        self._idle = idle_timeout_seconds
        self._absolute = absolute_timeout_seconds
        self._clock = clock
        self._max = max_sessions
        self._sessions: dict[str, BrowserSession] = {}
        self._by_sid: dict[str, set[str]] = {}

    def __len__(self) -> int:
        return len(self._sessions)

    # ------------------------------------------------------------------ lookup

    def lookup(self, cookie_value: str | None) -> Lookup:
        if not cookie_value or len(cookie_value) > MAX_COOKIE_VALUE_LENGTH:
            return Lookup(None)
        session = self._sessions.get(_digest(cookie_value))
        if session is None:
            return Lookup(None)
        reason = self._expiry_reason(session)
        if reason is not None:
            self._remove(session)
            return Lookup(None, expired=reason)
        return Lookup(session)

    def _expiry_reason(self, session: BrowserSession) -> str | None:
        now = self._clock()
        if session.signed_in is None:
            return "pre_login" if now - session.created_at > PRE_LOGIN_LIFETIME_SECONDS else None
        if now - session.created_at > self._absolute:
            return "absolute"
        if now - session.last_seen > self._idle:
            return "idle"
        return None

    def touch(self, session: BrowserSession) -> None:
        session.last_seen = self._clock()

    # ------------------------------------------------------------------ creation and rotation

    def create_pre_login(self) -> tuple[str, BrowserSession]:
        """A brand-new anonymous session with a fresh id (never one supplied by the browser)."""
        self._make_room()
        return self._insert(signed_in=None)

    def sign_in(self, pre_login: BrowserSession, signed_in: SignedIn) -> tuple[str, BrowserSession]:
        """Rotation: the pre-login session (and its id) is discarded; the signed-in session gets a NEW id. At
        most MAX_SESSIONS_PER_SUBJECT sessions per person: their oldest ones end first."""
        self._remove(pre_login)
        own = sorted(
            (
                s
                for s in self._sessions.values()
                if s.signed_in is not None and s.signed_in.subject == signed_in.subject
            ),
            key=lambda s: s.created_at,
        )
        for oldest in own[: max(0, len(own) - MAX_SESSIONS_PER_SUBJECT + 1)]:
            self._remove(oldest)  # the person's OWN oldest sessions make room; nobody else's
        cookie_value, session = self._insert(signed_in=signed_in)
        self._by_sid.setdefault(signed_in.session_id, set()).add(session.key)
        return cookie_value, session

    def _insert(self, *, signed_in: SignedIn | None) -> tuple[str, BrowserSession]:
        while True:
            cookie_value = secrets.token_urlsafe(SESSION_ID_BYTES)
            key = _digest(cookie_value)
            if key not in self._sessions:  # practically impossible, but never overwrite a session
                break
        now = self._clock()
        session = BrowserSession(key=key, created_at=now, last_seen=now, signed_in=signed_in)
        self._sessions[key] = session
        return cookie_value, session

    def _make_room(self) -> None:
        if len(self._sessions) < self._max:
            return
        self.sweep()
        if len(self._sessions) < self._max:
            return
        pre_login = [s for s in self._sessions.values() if s.signed_in is None]
        if not pre_login:
            raise StoreFull("no free session slot")
        self._remove(min(pre_login, key=lambda s: s.created_at))

    # ------------------------------------------------------------------ ending sessions

    def drop(self, session: BrowserSession) -> None:
        self._remove(session)

    def drop_keycloak_session(self, sid: str, *, subject: str | None = None) -> list[BrowserSession]:
        """Back-channel logout: end every local session of ONE Keycloak session (and, when the logout token
        names a subject, only that subject's). Other sessions are untouched."""
        ended: list[BrowserSession] = []
        for key in sorted(self._by_sid.get(sid, set())):
            session = self._sessions.get(key)
            if session is None or session.signed_in is None:
                continue
            if subject is not None and session.signed_in.subject != subject:
                continue
            self._remove(session)
            ended.append(session)
        return ended

    def sweep(self) -> int:
        expired = [s for s in self._sessions.values() if self._expiry_reason(s) is not None]
        for session in expired:
            self._remove(session)
        return len(expired)

    def _remove(self, session: BrowserSession) -> None:
        self._sessions.pop(session.key, None)
        if session.signed_in is not None:
            keys = self._by_sid.get(session.signed_in.session_id)
            if keys is not None:
                keys.discard(session.key)
                if not keys:
                    del self._by_sid[session.signed_in.session_id]

    # ------------------------------------------------------------------ sign-in transactions (pre-login only)

    def add_transaction(self, session: BrowserSession, state: str, transaction: Transaction) -> None:
        if session.signed_in is not None:
            raise ValueError("a signed-in session holds no sign-in transactions")
        self._expire_transactions(session)
        while len(session.transactions) >= MAX_TRANSACTIONS:
            oldest = min(session.transactions, key=lambda k: session.transactions[k].created_at)
            del session.transactions[oldest]
        session.transactions[_digest(state)] = transaction

    def take_transaction(self, session: BrowserSession, state: str) -> Transaction | None:
        """Single use: the transaction is removed whether or not the rest of the callback succeeds."""
        if session.signed_in is not None or not state:
            return None
        self._expire_transactions(session)
        return session.transactions.pop(_digest(state), None)

    def _expire_transactions(self, session: BrowserSession) -> None:
        now = self._clock()
        limit = TRANSACTION_LIFETIME_SECONDS
        stale = [k for k, t in session.transactions.items() if now - t.created_at > limit]
        for key in stale:
            del session.transactions[key]

    def sessions_of(self, sid: str) -> int:
        """Test and audit helper: how many local sessions belong to one Keycloak session."""
        return len(self._by_sid.get(sid, set()))
