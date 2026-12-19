"""Mail COMPOSITION: pure functions that build messages; nothing here talks to a server.

Plain text only (no HTML, so nothing to inject or render). `EmailMessage` uses the modern e-mail policy,
which refuses carriage returns and line feeds in header values, so a crafted name or address cannot add
headers such as Bcc. Names only ever appear in the body.
"""

from __future__ import annotations

from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

MESSAGE_ID_DOMAIN = "accesshub.localhost"
INVITATION_SUBJECT = "Your AccessHub invitation"

_INVITATION_BODY = """\
Hello {first_name},

{company_name} has invited you to AccessHub, the company's sign-in portal.
AccessHub uses passkeys (your fingerprint, face or device PIN). It never asks for a password.

Open this link to start setting up your passkey:

{link}

On that page, click "Continue" - the link does nothing until you do.
The link works ONCE and expires in {lifetime_minutes} minutes.

If you did not expect this e-mail, do not open the link and tell your IT team.
"""


def invitation_email(
    *,
    sender: str,
    recipient: str,
    first_name: str,
    company_name: str,
    link: str,
    lifetime_minutes: int,
) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = INVITATION_SUBJECT
    message["From"] = sender
    message["To"] = recipient
    message["Date"] = format_datetime(datetime.now(UTC))
    message["Message-ID"] = make_msgid(domain=MESSAGE_ID_DOMAIN)
    message.set_content(
        _INVITATION_BODY.format(
            first_name=first_name,
            company_name=company_name,
            link=link,
            lifetime_minutes=lifetime_minutes,
        )
    )
    return message


# --------------------------------------------------------------------------- step 3.7: passkeys

PASSKEY_RESET_INVITATION_SUBJECT = "Set up a new AccessHub passkey"
PASSKEY_RESET_NOTICE_SUBJECT = "Your AccessHub passkeys were reset"
PASSKEY_ADDED_SUBJECT = "A passkey was added to your AccessHub account"
PASSKEY_REMOVED_SUBJECT = "A passkey was removed from your AccessHub account"

_PASSKEY_RESET_INVITATION_BODY = """Hello {first_name},

Your IT team at {company_name} has reset your AccessHub passkeys. Your old passkeys no longer work.

Open this link to set up a new passkey:

{link}

On that page, click "Continue" - the link does nothing until you do.
The link works ONCE and expires in {lifetime_minutes} minutes.

If you did not ask for this, do not open the link and contact your security team.
"""

_PASSKEY_RESET_NOTICE_BODY = """Hello {first_name},

All passkeys of your AccessHub account at {company_name} were reset.

Reset by:  {actor_name}
When:      {when}
Ticket:    {ticket_reference}

You were signed out everywhere. A separate e-mail contains the link to set up a new passkey.

If this was not you or you did not ask for it, contact your security team immediately.
"""

_PASSKEY_ADDED_BODY = """Hello {first_name},

A new passkey was added to your AccessHub account at {company_name}:

{labels}

When AccessHub noticed it: {when}

If you did not add it, contact your IT team immediately.
"""

_PASSKEY_REMOVED_BODY = """Hello {first_name},

A passkey was removed from your AccessHub account at {company_name}:

{labels}

When: {when}

If you did not remove it, contact your IT team immediately.
"""


def _message(*, sender: str, recipient: str, subject: str, body: str) -> EmailMessage:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message["Date"] = format_datetime(datetime.now(UTC))
    message["Message-ID"] = make_msgid(domain=MESSAGE_ID_DOMAIN)
    message.set_content(body)
    return message


def _when(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _labels(labels: list[str | None]) -> str:
    return "\n".join(f"  - {label or 'Unnamed passkey'}" for label in labels)


def passkey_reset_invitation_email(
    *, sender: str, recipient: str, first_name: str, company_name: str, link: str, lifetime_minutes: int
) -> EmailMessage:
    body = _PASSKEY_RESET_INVITATION_BODY.format(
        first_name=first_name, company_name=company_name, link=link, lifetime_minutes=lifetime_minutes
    )
    return _message(sender=sender, recipient=recipient, subject=PASSKEY_RESET_INVITATION_SUBJECT, body=body)


def passkey_reset_notice_email(
    *,
    sender: str,
    recipient: str,
    first_name: str,
    company_name: str,
    actor_name: str,
    when: datetime,
    ticket_reference: str,
) -> EmailMessage:
    body = _PASSKEY_RESET_NOTICE_BODY.format(
        first_name=first_name,
        company_name=company_name,
        actor_name=actor_name,
        when=_when(when),
        ticket_reference=ticket_reference,
    )
    return _message(sender=sender, recipient=recipient, subject=PASSKEY_RESET_NOTICE_SUBJECT, body=body)


def passkey_added_email(
    *,
    sender: str,
    recipient: str,
    first_name: str,
    company_name: str,
    labels: list[str | None],
    when: datetime,
) -> EmailMessage:
    body = _PASSKEY_ADDED_BODY.format(
        first_name=first_name, company_name=company_name, labels=_labels(labels), when=_when(when)
    )
    return _message(sender=sender, recipient=recipient, subject=PASSKEY_ADDED_SUBJECT, body=body)


def passkey_removed_email(
    *,
    sender: str,
    recipient: str,
    first_name: str,
    company_name: str,
    labels: list[str | None],
    when: datetime,
) -> EmailMessage:
    body = _PASSKEY_REMOVED_BODY.format(
        first_name=first_name, company_name=company_name, labels=_labels(labels), when=_when(when)
    )
    return _message(sender=sender, recipient=recipient, subject=PASSKEY_REMOVED_SUBJECT, body=body)
