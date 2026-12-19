"""Mail TRANSPORT (docs/phase-3-design.md, section 9 "Mail").

Composition lives in app/mail/templates.py; this module only hands a finished message to a server.
A production provider replaces SmtpMailer by implementing the one-method `Mailer` protocol.

Never logged: message bodies (they contain invitation links), recipients, SMTP credentials, or the
server's error text (it can echo recipients). A failure surfaces as MailDeliveryError carrying only
the exception's class name, with the original exception detached so tracebacks cannot show it.
"""

from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from email.message import EmailMessage
from typing import Protocol

from pydantic import SecretStr

from app.core.config import Settings

logger = logging.getLogger(__name__)


class MailDeliveryError(Exception):
    """The message could not be handed to the mail server (details deliberately left out)."""


class Mailer(Protocol):
    async def send(self, message: EmailMessage) -> None: ...


class SmtpMailer:
    """Standard-library SMTP (no extra dependency), run in a worker thread because smtplib blocks."""

    def __init__(
        self,
        *,
        host: str,
        port: int,
        timeout_seconds: float,
        starttls: bool = False,
        username: str | None = None,
        password: SecretStr | None = None,
    ) -> None:
        self._host, self._port, self._timeout = host, port, timeout_seconds
        self._starttls = starttls
        self._username, self._password = username, password

    @classmethod
    def from_settings(cls, settings: Settings) -> SmtpMailer:
        return cls(
            host=settings.smtp_host,
            port=settings.smtp_port,
            timeout_seconds=settings.smtp_timeout_seconds,
            starttls=settings.smtp_starttls,
            username=settings.smtp_username,
            password=settings.smtp_password,
        )

    async def send(self, message: EmailMessage) -> None:
        await asyncio.to_thread(self._send_blocking, message)

    def _send_blocking(self, message: EmailMessage) -> None:
        try:
            with smtplib.SMTP(self._host, self._port, timeout=self._timeout) as smtp:
                if self._starttls:
                    smtp.starttls(context=ssl.create_default_context())  # verifies the certificate
                if self._username is not None and self._password is not None:
                    smtp.login(self._username, self._password.get_secret_value())
                refused = smtp.send_message(message)
        except (smtplib.SMTPException, OSError) as exc:
            logger.warning("Mail delivery failed: %s", type(exc).__name__)
            raise MailDeliveryError(type(exc).__name__) from None
        if refused:
            logger.warning("Mail delivery failed: a recipient was refused")
            raise MailDeliveryError("recipient_refused")
        logger.info("Mail accepted by the SMTP server (Message-ID %s)", message["Message-ID"])
