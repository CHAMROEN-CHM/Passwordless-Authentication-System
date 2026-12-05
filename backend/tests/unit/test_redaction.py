"""Secrets must never reach the audit table or the logs."""

from __future__ import annotations

import logging
import uuid
from datetime import UTC, datetime

from fastapi.testclient import TestClient

from app.audit.service import Outcome
from app.core.logging import install_log_redaction
from app.core.redaction import REDACTED, TRUNCATED, sanitize_details
from tests.support.tokens import TokenFactory, new_signing_key

# A realistic signed JWT, generated at runtime (never stored in the repository).
JWT = TokenFactory(new_signing_key()).issue()


def test_sensitive_keys_are_redacted_at_any_depth() -> None:
    details = {
        "role": "it_admin",
        "password": "hunter2",
        "Authorization": "Bearer abc",
        "nested": {"client_secret": "s3cr3t", "items": [{"access_token": "x"}, {"refresh_token": "y"}]},
        "privateKey": "-----BEGIN PRIVATE KEY-----",
        "code_verifier": "abc",
    }

    assert sanitize_details(details) == {
        "role": "it_admin",
        "password": REDACTED,
        "Authorization": REDACTED,
        "nested": {
            "client_secret": REDACTED,
            "items": [{"access_token": REDACTED}, {"refresh_token": REDACTED}],
        },
        "privateKey": REDACTED,
        "code_verifier": REDACTED,
    }


def test_tokens_hidden_under_innocent_keys_are_redacted() -> None:
    cleaned = sanitize_details({"note": f"user pasted {JWT} into a form", "header": f"Bearer {JWT}"})

    assert JWT not in str(cleaned)
    assert REDACTED in cleaned["note"] and REDACTED in cleaned["header"]


def test_unusual_values_become_safe_strings() -> None:
    cleaned = sanitize_details(
        {
            "id": uuid.UUID(int=1),
            "when": datetime(2026, 1, 1, tzinfo=UTC),
            "outcome": Outcome.DENIED,
            "obj": object(),
        }
    )

    assert cleaned["id"] == "00000000-0000-0000-0000-000000000001"
    assert cleaned["when"].startswith("2026-01-01")
    assert cleaned["outcome"] == "denied"
    assert isinstance(cleaned["obj"], str)


def test_sizes_and_depth_are_capped() -> None:
    deep: dict = {}
    cursor = deep
    for _ in range(10):
        cursor["next"] = {}
        cursor = cursor["next"]

    assert len(sanitize_details({"text": "a" * 5000})["text"]) == 500
    assert TRUNCATED in str(sanitize_details(deep))
    assert sanitize_details({f"k{i}": "v" * 400 for i in range(40)}) == {"truncated": True}
    assert sanitize_details(None) == {}


def test_tokens_in_log_messages_are_redacted(caplog) -> None:
    install_log_redaction()
    logger = logging.getLogger("app.test")

    with caplog.at_level(logging.INFO):
        logger.info("Request with header Authorization: Bearer %s", JWT)
        logger.info("raw token %s", JWT)

    assert JWT not in caplog.text
    assert caplog.text.count(REDACTED) == 2


def test_every_response_carries_a_server_generated_request_id(client: TestClient) -> None:
    first = client.get("/health", headers={"X-Request-ID": "attacker-chosen"})
    second = client.get("/health")

    for response in (first, second):
        assert uuid.UUID(response.headers["x-request-id"])  # a UUID we generated...
    assert first.headers["x-request-id"] != "attacker-chosen"  # ...never the client's value
    assert first.headers["x-request-id"] != second.headers["x-request-id"]


def test_unparseable_client_address_is_stored_as_null_not_dropped() -> None:
    from app.audit.service import _valid_ip

    assert _valid_ip("203.0.113.7") == "203.0.113.7"
    assert _valid_ip("::1") == "::1"
    assert _valid_ip("testclient") is None
    assert _valid_ip("1.2.3.4, 5.6.7.8") is None  # a forwarded-for list is not an address
    assert _valid_ip(None) is None
