"""Invitation token service (docs/phase-3-design.md, section 3)."""

from __future__ import annotations

import base64
import hashlib
import inspect
import logging
import re
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from app.core.logging import install_log_redaction
from app.core.redaction import redact_text
from app.invitations import tokens
from app.invitations.tokens import INVITATION_LIFETIME, hash_token, invitation_url, new_token

URL_SAFE = re.compile(r"^[A-Za-z0-9_-]+$")


def test_tokens_come_from_the_secrets_module_with_256_bits(monkeypatch) -> None:
    calls = []
    real = secrets.token_urlsafe

    def spy(nbytes: int) -> str:
        calls.append(nbytes)
        return real(nbytes)

    monkeypatch.setattr(tokens.secrets, "token_urlsafe", spy)
    new_token()

    assert calls == [32]  # 32 bytes = 256 bits from the OS CSPRNG


def test_the_module_never_uses_the_ordinary_random_generator() -> None:
    source = inspect.getsource(tokens)
    assert not re.search(r"^\s*(import random|from random )", source, re.M)


def test_token_value_really_carries_32_random_bytes() -> None:
    token = new_token()

    assert len(token.value) == 43 and URL_SAFE.fullmatch(token.value)
    assert len(base64.urlsafe_b64decode(token.value + "=")) == 32


def test_tokens_do_not_repeat() -> None:
    values = {new_token().value for _ in range(2000)}
    assert len(values) == 2000


def test_only_the_sha256_digest_is_meant_for_storage() -> None:
    token = new_token()

    assert token.sha256 == hashlib.sha256(token.value.encode()).digest() == hash_token(token.value)
    assert len(token.sha256) == 32
    assert token.value.encode() not in token.sha256


def test_one_changed_character_gives_a_different_digest() -> None:
    token = new_token()
    changed = ("A" if token.value[0] != "A" else "B") + token.value[1:]
    assert hash_token(changed) != token.sha256


def test_the_secret_never_appears_in_repr_or_str() -> None:
    token = new_token()
    for rendering in (repr(token), str(token), f"{token}", f"{token!r}"):
        assert token.value not in rendering
        assert token.sha256.hex() not in rendering


def test_the_link_carries_the_token_in_the_fragment_only() -> None:
    token = new_token()

    url = invitation_url("http://localhost:5173/", token)

    parts = urlsplit(url)
    assert url == f"http://localhost:5173/invite#{token.value}"
    assert parts.fragment == token.value
    assert parts.query == "" and "?" not in url
    assert token.value not in parts.path


def test_lifetime_is_exactly_the_approved_30_minutes() -> None:
    assert timedelta(minutes=30) == INVITATION_LIFETIME


def test_invitation_links_are_redacted_from_any_text() -> None:
    url = invitation_url("http://localhost:5173", new_token())

    redacted = redact_text(f"could not deliver {url} to someone")

    assert "/invite#[REDACTED]" in redacted
    assert url not in redacted and url.split("#")[1] not in redacted


def test_invitation_links_are_redacted_from_every_log_record(caplog) -> None:
    install_log_redaction()
    token = new_token()
    url = invitation_url("http://localhost:5173", token)

    with caplog.at_level(logging.DEBUG):
        logging.getLogger("accesshub.test").warning("sending %s", url)

    assert caplog.records, "the log call was captured"
    assert all(token.value not in r.getMessage() for r in caplog.records)
