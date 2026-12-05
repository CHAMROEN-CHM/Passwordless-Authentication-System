"""Real SMTP delivery to the local Mailpit catcher (decision D3). Nothing can leave this machine:
Mailpit's relay is disabled, it listens on 127.0.0.1 only, and recipients use the reserved .test domain."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from urllib.parse import urlsplit

import pytest

from app.invitations.tokens import invitation_url, new_token
from app.mail.mailer import SmtpMailer
from app.mail.templates import INVITATION_SUBJECT, invitation_email
from tests.support.mailpit import Mailpit

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


@pytest.fixture
def mailpit() -> Iterator[Mailpit]:
    client = Mailpit()
    yield client
    client.cleanup()  # removes only this test's messages


def test_mailpit_never_relays_mail_to_the_outside_world(mailpit) -> None:
    assert mailpit.relay_enabled() is False


async def test_invitation_email_reaches_mailpit_with_the_token_in_the_fragment(mailpit) -> None:
    recipient = f"aht-{uuid.uuid4().hex[:12]}@mailpit.test"
    mailpit.watch(recipient)
    token = new_token()
    message = invitation_email(
        sender="AccessHub <no-reply@accesshub.localhost>",
        recipient=recipient,
        first_name="Ada",
        company_name="Acme Ltd",
        link=invitation_url("http://localhost:5173", token),
        lifetime_minutes=30,
    )

    await SmtpMailer(host="127.0.0.1", port=1025, timeout_seconds=10).send(message)

    (delivered,) = mailpit.messages_to(recipient)
    assert delivered["Subject"] == INVITATION_SUBJECT
    assert [to["Address"] for to in delivered["To"]] == [recipient]
    link = next(word for word in delivered["Text"].split() if "/invite#" in word)
    assert urlsplit(link).fragment == token.value and urlsplit(link).query == ""
    assert delivered["HTML"] == ""  # plain text only
