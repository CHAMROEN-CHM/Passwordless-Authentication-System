"""In-memory Mailer that RECORDS messages instead of sending them (for API tests).

Real SMTP delivery to Mailpit is tested separately (test_mailpit_delivery.py, test_api_invitations.py).
"""

from __future__ import annotations

from email.message import EmailMessage

from app.mail.mailer import MailDeliveryError


class RecordingMailer:
    def __init__(self) -> None:
        self.sent: list[EmailMessage] = []
        self.fail = False  # simulate an unreachable mail server

    async def send(self, message: EmailMessage) -> None:
        if self.fail:
            raise MailDeliveryError("SMTPServerDisconnected")
        self.sent.append(message)

    def links(self) -> list[str]:
        return [
            line.strip()
            for message in self.sent
            for line in message.get_content().splitlines()
            if "/invite#" in line
        ]
