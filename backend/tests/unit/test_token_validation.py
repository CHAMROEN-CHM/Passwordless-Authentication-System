"""Access-token validation: every forged, expired or misdirected token must be rejected.

All keys are generated in memory for this test module. "Attacker" keys are separate RSA keys
the API has never seen.
"""

from __future__ import annotations

import time
import uuid

import jwt
import pytest

from app.auth.jwks import JwksCache
from app.auth.tokens import InvalidTokenError, OrganizationClaim, TokenValidator
from tests.support.tokens import (
    AUDIENCE,
    ISSUER,
    PORTAL_CLIENT,
    REMOVE,
    FakeClock,
    FakeJwksSource,
    TokenFactory,
    b64url_json,
    hs256_signed_with_public_key,
    jwks_document,
    new_signing_key,
    unsigned_token,
)

pytestmark = pytest.mark.anyio

REAL_KEY = new_signing_key("kid-real")
ROTATED_KEY = new_signing_key("kid-rotated")
ENCRYPTION_KEY = new_signing_key("kid-enc", use="enc", alg="RSA-OAEP")
ATTACKER_KEY = new_signing_key("kid-attacker")


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def source() -> FakeJwksSource:
    # Like Keycloak: one signing key and one encryption key.
    return FakeJwksSource(jwks_document(REAL_KEY, ENCRYPTION_KEY))


@pytest.fixture
def validator(source: FakeJwksSource, clock: FakeClock) -> TokenValidator:
    return TokenValidator(
        jwks=JwksCache(source, ttl_seconds=300, refresh_cooldown_seconds=30, clock=clock),
        issuer=ISSUER,
        audience=AUDIENCE,
        allowed_clients=[PORTAL_CLIENT],
    )


@pytest.fixture
def tokens() -> TokenFactory:
    return TokenFactory(REAL_KEY)


async def rejection_reason(validator: TokenValidator, token: str) -> str:
    with pytest.raises(InvalidTokenError) as exc_info:
        await validator.validate(token)
    return exc_info.value.reason


# ------------------------------------------------------------------ accepted tokens


async def test_valid_token_is_accepted_and_fully_parsed(validator, tokens) -> None:
    subject = str(uuid.uuid4())

    result = await validator.validate(tokens.issue(sub=subject))

    assert result.subject == uuid.UUID(subject)
    assert result.client_id == PORTAL_CLIENT
    assert result.organization == OrganizationClaim(alias="acme", id=tokens.organization_id)
    assert result.auth_time is not None
    assert result.expires_at > result.issued_at


async def test_audience_list_containing_this_api_is_accepted(validator, tokens) -> None:
    await validator.validate(tokens.issue(aud=["account", AUDIENCE]))


async def test_small_clock_difference_is_tolerated(validator, tokens) -> None:
    # 10 s after expiry is inside the 30 s leeway (servers' clocks are never perfectly equal).
    # A realistic five-minute token: issued 310 s ago, expired 10 s ago.
    now = int(time.time())
    await validator.validate(tokens.issue(iat=now - 310, exp=now - 10))


async def test_token_without_organization_claim_is_accepted_here(validator, tokens) -> None:
    # Whether an organization is REQUIRED is decided later, against the database.
    result = await validator.validate(tokens.issue(organization=REMOVE))

    assert result.organization is None


# ------------------------------------------------------------------ time-based attacks


async def test_expired_token_is_rejected(validator, tokens) -> None:
    assert await rejection_reason(validator, tokens.issue(exp=int(time.time()) - 120)) == "expired"


async def test_not_yet_valid_token_is_rejected(validator, tokens) -> None:
    token = tokens.issue(nbf=int(time.time()) + 120)
    assert await rejection_reason(validator, token) == "not_yet_valid"


async def test_token_issued_in_the_future_is_rejected(validator, tokens) -> None:
    token = tokens.issue(iat=int(time.time()) + 120)
    assert await rejection_reason(validator, token) == "not_yet_valid"


# ------------------------------------------------------------------ wrong issuer / audience


@pytest.mark.parametrize(
    "issuer",
    [
        "http://localhost:8080/realms/master",  # another realm on the SAME Keycloak
        "https://evil.example/realms/accesshub",
        "http://localhost:8080/realms/accesshub/",  # trailing slash = different string
    ],
)
async def test_wrong_issuer_is_rejected(validator, tokens, issuer) -> None:
    assert await rejection_reason(validator, tokens.issue(iss=issuer)) == "wrong_issuer"


@pytest.mark.parametrize("audience", ["account", "hr-app", ["account", "finance-app"]])
async def test_token_for_another_audience_is_rejected(validator, tokens, audience) -> None:
    assert await rejection_reason(validator, tokens.issue(aud=audience)) == "wrong_audience"


@pytest.mark.parametrize("claim", ["sub", "aud", "azp", "typ", "exp", "iat", "iss"])
async def test_missing_required_claim_is_rejected(validator, tokens, claim) -> None:
    # Keycloak "lightweight" tokens really do omit sub and aud (verified in Phase 2 design, F2).
    token = tokens.issue(**{claim: REMOVE})
    assert await rejection_reason(validator, token) == f"missing_claim:{claim}"


# ------------------------------------------------------------------ algorithm attacks


@pytest.mark.parametrize("alg", ["none", "None", "NONE"])
async def test_unsigned_alg_none_token_is_rejected(validator, tokens, alg) -> None:
    token = unsigned_token({"alg": alg, "kid": REAL_KEY.kid, "typ": "JWT"}, tokens.claims())
    assert await rejection_reason(validator, token) == "algorithm_not_allowed"


async def test_hs256_signed_with_our_public_key_is_rejected(validator, tokens) -> None:
    # The classic "algorithm confusion" attack: the public key is public, so if a library
    # accepted HS256 it would verify this HMAC using the public key as the shared secret.
    token = hs256_signed_with_public_key(
        {"alg": "HS256", "kid": REAL_KEY.kid, "typ": "JWT"}, tokens.claims(), REAL_KEY.public_pem
    )
    assert await rejection_reason(validator, token) == "algorithm_not_allowed"


async def test_other_rsa_algorithm_is_rejected(validator, tokens) -> None:
    token = tokens.sign(tokens.claims(), algorithm="RS512")
    assert await rejection_reason(validator, token) == "algorithm_not_allowed"


async def test_token_without_key_id_is_rejected(validator, tokens) -> None:
    token = jwt.encode(tokens.claims(), REAL_KEY.private_key, algorithm="RS256")
    assert await rejection_reason(validator, token) == "missing_kid"


# ------------------------------------------------------------------ forged signatures


async def test_attacker_key_using_the_real_key_id_is_rejected(validator, tokens) -> None:
    impostor = new_signing_key(REAL_KEY.kid)  # same kid, different private key
    token = tokens.sign(tokens.claims(), key=impostor)
    assert await rejection_reason(validator, token) == "bad_signature"


async def test_payload_changed_after_signing_is_rejected(validator, tokens) -> None:
    header, _, signature = tokens.issue().split(".")
    forged_payload = b64url_json(tokens.claims(sub=str(uuid.uuid4())))

    assert await rejection_reason(validator, f"{header}.{forged_payload}.{signature}") == "bad_signature"


async def test_jku_header_pointing_to_attacker_keys_is_ignored(validator, tokens, source) -> None:
    token = tokens.sign(tokens.claims(), key=ATTACKER_KEY, headers={"jku": "https://evil.example/jwks.json"})

    assert await rejection_reason(validator, token) == "unknown_kid"
    assert source.calls >= 1  # keys only ever came from OUR configured source


async def test_key_embedded_in_the_token_header_is_ignored(validator, tokens) -> None:
    impostor = new_signing_key(REAL_KEY.kid)
    token = tokens.sign(tokens.claims(), key=impostor, headers={"jwk": impostor.public_jwk})
    assert await rejection_reason(validator, token) == "bad_signature"


async def test_encryption_key_is_never_used_to_verify_signatures(validator, tokens) -> None:
    # Keycloak publishes an RSA-OAEP *encryption* key in the same JWKS (design fact F1).
    token = tokens.sign(tokens.claims(), key=ENCRYPTION_KEY)
    assert await rejection_reason(validator, token) == "unknown_kid"


# ------------------------------------------------------------------ wrong kind of token


@pytest.mark.parametrize("token_type", ["ID", "Refresh", "Logout", "bearer"])
async def test_id_and_refresh_tokens_are_rejected(validator, tokens, token_type) -> None:
    assert await rejection_reason(validator, tokens.issue(typ=token_type)) == "wrong_token_type"


@pytest.mark.parametrize("client", ["hr-app", "accesshub-backend", "admin-cli", ""])
async def test_token_issued_to_another_client_is_rejected(validator, tokens, client) -> None:
    assert await rejection_reason(validator, tokens.issue(azp=client)) == "client_not_allowed"


@pytest.mark.parametrize(
    "subject",
    [
        "admin",
        "",
        "not-a-uuid",
        "{6f1c0e46-6f3a-4c4c-8a7c-1a2b3c4d5e6f}",
        "6F1C0E46-6F3A-4C4C-8A7C-1A2B3C4D5E6F",
    ],
)
async def test_malformed_subject_is_rejected(validator, tokens, subject) -> None:
    assert await rejection_reason(validator, tokens.issue(sub=subject)) == "invalid_subject"


async def test_non_string_subject_is_rejected(validator, tokens) -> None:
    assert await rejection_reason(validator, tokens.issue(sub=12345)) in {"invalid", "invalid_subject"}


# ------------------------------------------------------------------ malformed input


@pytest.mark.parametrize("token", ["", "abc", "a.b", "a.b.c.d", "!!!.!!!.!!!"])
async def test_malformed_token_is_rejected(validator, token) -> None:
    assert await rejection_reason(validator, token) == "malformed"


async def test_oversized_token_is_rejected_before_parsing(validator, source) -> None:
    assert await rejection_reason(validator, "a" * 9000) == "too_large"
    assert source.calls == 0  # rejected without touching Keycloak


# ------------------------------------------------------------------ organization claim


@pytest.mark.parametrize(
    ("organization", "reason"),
    [
        (
            {"acme": {"id": str(uuid.uuid4())}, "beta": {"id": str(uuid.uuid4())}},
            "organization_count_invalid",
        ),
        ({}, "organization_count_invalid"),
        (["acme"], "organization_malformed"),  # what Keycloak sends BEFORE the mapper is fixed
        ("acme", "organization_malformed"),
        ({"acme": {"id": "not-a-uuid"}}, "organization_malformed"),
        ({"acme": {}}, "organization_malformed"),
        ({"acme": "6f1c0e46-6f3a-4c4c-8a7c-1a2b3c4d5e6f"}, "organization_malformed"),
        ({"ACME": {"id": str(uuid.uuid4())}}, "organization_malformed"),
    ],
)
async def test_missing_invalid_or_ambiguous_organization_is_rejected(
    validator, tokens, organization, reason
) -> None:
    assert await rejection_reason(validator, tokens.issue(organization=organization)) == reason


async def test_non_numeric_auth_time_is_rejected(validator, tokens) -> None:
    assert await rejection_reason(validator, tokens.issue(auth_time="yesterday")) == "invalid_auth_time"


# ------------------------------------------------------------------ key rotation


async def test_rotated_key_is_accepted_after_one_refresh(validator, tokens, source, clock) -> None:
    await validator.validate(tokens.issue())  # cache now holds REAL_KEY
    source.document = jwks_document(REAL_KEY, ROTATED_KEY)  # Keycloak adds a new key
    clock.advance(31)

    await validator.validate(TokenFactory(ROTATED_KEY).issue())

    assert source.calls == 2


async def test_unknown_key_refresh_is_rate_limited(validator, tokens, source, clock) -> None:
    await validator.validate(tokens.issue())
    clock.advance(31)
    stranger = TokenFactory(new_signing_key("kid-unknown-1"))

    assert await rejection_reason(validator, stranger.issue()) == "unknown_kid"
    assert source.calls == 2  # exactly one refresh for the unknown key
    for i in range(5):  # a burst of random key ids within the cooldown...
        flood = TokenFactory(new_signing_key(f"kid-flood-{i}"))
        assert await rejection_reason(validator, flood.issue()) == "unknown_kid"
    assert source.calls == 2  # ...does not reach Keycloak at all


async def test_removed_key_stops_working_after_the_cache_ttl(validator, tokens, source, clock) -> None:
    await validator.validate(tokens.issue())
    source.document = jwks_document(ROTATED_KEY)  # Keycloak removed REAL_KEY (e.g. compromised)
    clock.advance(301)

    assert await rejection_reason(validator, tokens.issue()) == "unknown_kid"


# ------------------------------------------------------------------ the Keycloak session id (`sid`, R-M2)


async def test_the_session_id_is_read_from_sid(validator, tokens) -> None:
    result = await validator.validate(tokens.issue(sid="0f3c9a7e-55b1-4d0e-9c1f-6b2d8e4a1c3f"))

    assert result.session_id == "0f3c9a7e-55b1-4d0e-9c1f-6b2d8e4a1c3f"


@pytest.mark.parametrize(
    "sid",
    [REMOVE, None, "", 42, ["a"], "..", "../users", "a/b", "a?b", "a b", "x" * 256, "abc.def"],
)
async def test_a_missing_or_odd_sid_never_refuses_a_valid_token_it_is_just_unknown(validator, tokens, sid) -> None:
    result = await validator.validate(tokens.issue(sid=sid))

    assert result.session_id is None  # the caller then fails safe (ends every session)
    assert result.subject is not None  # every other check unchanged: the token itself is still valid
