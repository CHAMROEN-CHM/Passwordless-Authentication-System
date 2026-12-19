"""Mail composition and SMTP transport, without any network (a fake SMTP class or a closed local port).

Real delivery to Mailpit is tested in tests/integration/test_mailpit_delivery.py.
"""

from __future__ import annotations

import logging
import smtplib
from urllib.parse import urlsplit

import pytest
from pydantic import SecretStr

from app.invitations.tokens import invitation_url, new_token
from app.mail import mailer as mailer_module
from app.mail.mailer import MailDeliveryError, SmtpMailer
from app.mail.templates import INVITATION_SUBJECT, invitation_email
from tests.conftest import make_settings

RECIPIENT = "new.person@acme.test"
SMTP_PASSWORD = "smtp-password-must-never-be-logged"  # noqa: S105 - fake test secret


def compose(**overrides):
    token = new_token()
    values = {
        "sender": "AccessHub <no-reply@accesshub.localhost>",
        "recipient": RECIPIENT,
        "first_name": "Ada",
        "company_name": "Acme Ltd",
        "link": invitation_url("http://localhost:5173", token),
        "lifetime_minutes": 30,
    }
    values.update(overrides)
    return token, invitation_email(**values)


# ------------------------------------------------------------------ composition


def test_invitation_email_has_the_expected_headers_and_plain_text_only() -> None:
    _, message = compose()

    assert message["Subject"] == INVITATION_SUBJECT
    assert message["To"] == RECIPIENT
    assert message["From"] == "AccessHub <no-reply@accesshub.localhost>"
    assert message["Message-ID"].endswith("@accesshub.localhost>")
    assert message.get_content_type() == "text/plain" and not message.is_multipart()


def test_invitation_email_carries_the_link_with_the_token_in_the_fragment() -> None:
    token, message = compose()
    body = message.get_content()

    link = next(line for line in body.splitlines() if "/invite#" in line).strip()
    assert urlsplit(link).fragment == token.value
    assert urlsplit(link).query == "" and "?" not in link
    assert "30 minutes" in body and "ONCE" in body
    assert 'click "Continue"' in body  # explicit action: e-mail scanners cannot use up the invitation
    assert "Hello Ada," in body and "Acme Ltd" in body


@pytest.mark.parametrize("field", ["recipient", "sender"])
def test_header_injection_is_impossible(field) -> None:
    with pytest.raises(ValueError, match="linefeed or carriage return"):
        compose(**{field: "victim@acme.test\r\nBcc: attacker@evil.test"})


def test_names_cannot_turn_into_headers() -> None:
    _, message = compose(first_name="Eve\r\nBcc: attacker@evil.test", company_name="X\nCc: y@evil.test")

    assert message["Bcc"] is None and message["Cc"] is None
    assert list(message.keys()) == ["Subject", "From", "To", "Date", "Message-ID", "Content-Type",
                                    "Content-Transfer-Encoding", "MIME-Version"]  # fmt: skip


# ------------------------------------------------------------------ transport


class FakeSMTP:
    """Stands in for smtplib.SMTP; records what the mailer does."""

    instances: list[FakeSMTP] = []
    fail_with: Exception | None = None

    def __init__(self, host, port, timeout) -> None:
        self.host, self.port, self.timeout = host, port, timeout
        self.actions: list[tuple] = []
        FakeSMTP.instances.append(self)
        if FakeSMTP.fail_with is not None:
            raise FakeSMTP.fail_with

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.actions.append(("quit",))

    def starttls(self, context):
        self.actions.append(("starttls", context.verify_mode))

    def login(self, user, password):
        self.actions.append(("login", user, password))

    def send_message(self, message):
        self.actions.append(("send", message["To"]))
        return {}


@pytest.fixture
def fake_smtp(monkeypatch):
    FakeSMTP.instances, FakeSMTP.fail_with = [], None
    monkeypatch.setattr(mailer_module.smtplib, "SMTP", FakeSMTP)
    return FakeSMTP


@pytest.mark.anyio
async def test_default_settings_deliver_to_local_mailpit_without_tls_or_login(fake_smtp) -> None:
    mailer = SmtpMailer.from_settings(make_settings())
    _, message = compose()

    await mailer.send(message)

    (smtp,) = fake_smtp.instances
    assert (smtp.host, smtp.port, smtp.timeout) == ("127.0.0.1", 1025, 10.0)
    assert smtp.actions == [("send", RECIPIENT), ("quit",)]


@pytest.mark.anyio
async def test_starttls_verifies_certificates_and_login_uses_the_secret(fake_smtp) -> None:
    import ssl

    mailer = SmtpMailer(
        host="smtp.example.test",
        port=587,
        timeout_seconds=5,
        starttls=True,
        username="api",
        password=SecretStr(SMTP_PASSWORD),
    )

    await mailer.send(compose()[1])

    actions = fake_smtp.instances[0].actions
    assert actions[0] == ("starttls", ssl.CERT_REQUIRED)
    assert actions[1] == ("login", "api", SMTP_PASSWORD)
    assert SMTP_PASSWORD not in repr(mailer)


@pytest.mark.anyio
async def test_smtp_failure_raises_a_safe_error_and_logs_nothing_sensitive(fake_smtp, caplog) -> None:
    token, message = compose()
    fake_smtp.fail_with = smtplib.SMTPRecipientsRefused({RECIPIENT: (550, f"no {token.value}".encode())})
    mailer = SmtpMailer(
        host="localhost", port=1025, timeout_seconds=5, username="api", password=SecretStr(SMTP_PASSWORD)
    )

    with caplog.at_level(logging.DEBUG), pytest.raises(MailDeliveryError) as raised:
        await mailer.send(message)

    assert str(raised.value) == "SMTPRecipientsRefused"
    assert raised.value.__cause__ is None and raised.value.__suppress_context__  # original detached
    logged = " ".join(r.getMessage() for r in caplog.records)
    assert "SMTPRecipientsRefused" in logged
    for secret in (token.value, RECIPIENT, SMTP_PASSWORD, "/invite#"):
        assert secret not in logged


@pytest.mark.anyio
async def test_an_unreachable_server_is_a_delivery_error_not_a_crash() -> None:
    mailer = SmtpMailer(host="127.0.0.1", port=1, timeout_seconds=3)  # nothing listens on port 1

    with pytest.raises(MailDeliveryError):
        await mailer.send(compose()[1])
