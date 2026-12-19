"""Audit events of the demo applications (structured log lines; the applications have no database).

Every event names the application, the action and the outcome, plus - when known - the Keycloak subject, the
organization id, a short NON-REVERSIBLE reference of the local session and of the Keycloak session (SHA-256
prefixes) and a fixed reason code. Never a token, code, cookie value, state, nonce, PKCE verifier or client
secret: the values that may appear are enumerated here, and unit tests check the log output for leaked
secrets.
"""

from __future__ import annotations

import hashlib
import logging
import re
from collections import deque
from dataclasses import dataclass
from typing import Any

SAFE_VALUE = re.compile(r"^[A-Za-z0-9_.:/-]{1,80}$")


def reference(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True, slots=True)
class AuditEvent:
    application: str
    action: str
    outcome: str
    details: tuple[tuple[str, str], ...]

    def get(self, name: str) -> str | None:
        return dict(self.details).get(name)


class AuditLog:
    def __init__(self, application: str, *, keep: int = 500) -> None:
        self.application = application
        self._logger = logging.getLogger(f"demo_apps.audit.{application.lower()}")
        self.recent: deque[AuditEvent] = deque(maxlen=keep)  # for tests and the demo; bounded

    def record(self, action: str, outcome: str, /, **details: Any) -> AuditEvent:
        safe: list[tuple[str, str]] = []
        for name, value in sorted(details.items()):
            if value is None:
                continue
            text = str(value)
            safe.append((name, text if SAFE_VALUE.fullmatch(text) else "<unsafe-value-dropped>"))
        event = AuditEvent(self.application, action, outcome, tuple(safe))
        self.recent.append(event)
        rendered = " ".join(f"{k}={v}" for k, v in safe)
        self._logger.info("audit app=%s action=%s outcome=%s %s", self.application, action, outcome, rendered)
        return event

    def actions(self) -> list[tuple[str, str]]:
        return [(e.action, e.outcome) for e in self.recent]


class QueryStringRedactor(logging.Filter):
    """Removes query strings from web-server access-log lines.

    The callback's query carries the authorization code and `state`; uvicorn's access log would
    otherwise write them to disk (`GET /callback?state=...&code=...`).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) == 5 and isinstance(args[2], str) and "?" in args[2]:
            path = args[2].split("?", 1)[0] + "?<redacted>"
            record.args = (args[0], args[1], path, args[3], args[4])
        return True


def redact_access_log_queries(logger_name: str = "uvicorn.access") -> QueryStringRedactor:
    """Install the redactor once (idempotent) on the web server's access logger."""
    logger = logging.getLogger(logger_name)
    for existing in logger.filters:
        if isinstance(existing, QueryStringRedactor):
            return existing
    redactor = QueryStringRedactor()
    logger.addFilter(redactor)
    return redactor
