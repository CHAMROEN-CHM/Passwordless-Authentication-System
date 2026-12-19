"""Access-token lifetime policy (Phase 2.11) - the 12 required cases, numbered as in the request.

Every token below is CORRECTLY SIGNED with a key the API trusts, except where the test is about the
signature itself (case 10). So each rejection proves that one specific rule fired - not that the
token was garbage. Times are real (PyJWT checks exp/iat against the system clock).
"""

from __future__ import annotations

import time
import uuid

import pytest

from app.auth.jwks import JwksCache
from app.auth.tokens import InvalidTokenError, TokenValidator
from tests.support.tokens import (
    AUDIENCE,
    ISSUER,
    PORTAL_CLIENT,
    REMOVE,
    FakeClock,
    FakeJwksSource,
    TokenFactory,
    b64url_json,
    jwks_document,
    new_signing_key,
)

pytestmark = pytest.mark.anyio

MAX_LIFETIME = 300  # the approved five-minute policy
SKEW = 30
KEY = new_signing_key("kid-lifetime")
NEXT_KEY = new_signing_key("kid-lifetime-next")


def now() -> int:
    return int(time.time())


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def source() -> FakeJwksSource:
    return FakeJwksSource(jwks_document(KEY))


def make_validator(source, clock, *, max_lifetime: int = MAX_LIFETIME) -> TokenValidator:
    return TokenValidator(
        jwks=JwksCache(source, ttl_seconds=300, refresh_cooldown_seconds=30, clock=clock),
        issuer=ISSUER,
        audience=AUDIENCE,
        allowed_clients=[PORTAL_CLIENT],
        leeway_seconds=SKEW,
        max_lifetime_seconds=max_lifetime,
    )


@pytest.fixture
def validator(source, clock) -> TokenValidator:
    return make_validator(source, clock)


@pytest.fixture
def tokens() -> TokenFactory:
    return TokenFactory(KEY)


async def reason(validator: TokenValidator, token: str) -> str:
    with pytest.raises(InvalidTokenError) as exc_info:
        await validator.validate(token)
    return exc_info.value.reason


# 1 ----------------------------------------------------------------------------------------------
async def test_01_valid_five_minute_token_is_accepted(validator, tokens) -> None:
    issued = now()
    result = await validator.validate(tokens.issue(iat=issued, exp=issued + MAX_LIFETIME))
    assert (result.expires_at - result.issued_at).total_seconds() == MAX_LIFETIME


# 2 ----------------------------------------------------------------------------------------------
async def test_02_expired_token_is_rejected(validator, tokens) -> None:
    issued = now() - 400
    assert await reason(validator, tokens.issue(iat=issued, exp=issued + MAX_LIFETIME)) == "expired"


# 3 ----------------------------------------------------------------------------------------------
async def test_03_token_without_iat_is_rejected(validator, tokens) -> None:
    assert await reason(validator, tokens.issue(iat=REMOVE)) == "missing_claim:iat"


# 4 ----------------------------------------------------------------------------------------------
async def test_04_token_without_exp_is_rejected(validator, tokens) -> None:
    assert await reason(validator, tokens.issue(exp=REMOVE)) == "missing_claim:exp"


# 5 ----------------------------------------------------------------------------------------------
async def test_05_token_issued_in_the_future_is_rejected(validator, tokens) -> None:
    issued = now() + 120  # beyond the 30 s clock-skew tolerance
    assert await reason(validator, tokens.issue(iat=issued, exp=issued + 200)) == "not_yet_valid"


async def test_05b_tiny_clock_difference_on_iat_is_tolerated(validator, tokens) -> None:
    issued = now() + 10  # issuer's clock 10 s ahead: within the skew tolerance
    await validator.validate(tokens.issue(iat=issued, exp=issued + 200))


# 6 ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize("gap", [-10, 0], ids=["exp-before-iat", "exp-equals-iat"])
async def test_06_exp_not_later_than_iat_is_rejected(validator, tokens, gap) -> None:
    # iat slightly ahead (inside the skew) and exp still in the future, so PyJWT's own checks pass:
    # only our "exp must be later than iat" rule can reject it.
    issued = now() + 20
    assert await reason(validator, tokens.issue(iat=issued, exp=issued + gap)) == "exp_not_after_iat"


# 7 ----------------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "lifetime",
    [MAX_LIFETIME + 1, MAX_LIFETIME + SKEW - 1, 3600, 30 * 24 * 3600],
    ids=["301s", "329s-within-skew", "1-hour", "30-days"],
)
async def test_07_correctly_signed_long_lived_token_is_rejected(validator, tokens, lifetime) -> None:
    issued = now()
    assert await reason(validator, tokens.issue(iat=issued, exp=issued + lifetime)) == "lifetime_too_long"


# 8 ----------------------------------------------------------------------------------------------
async def test_08_wrong_issuer_is_rejected(validator, tokens) -> None:
    assert await reason(validator, tokens.issue(iss="http://localhost:8080/realms/master")) == "wrong_issuer"


# 9 ----------------------------------------------------------------------------------------------
async def test_09_wrong_audience_is_rejected(validator, tokens) -> None:
    assert await reason(validator, tokens.issue(aud="hr-app")) == "wrong_audience"


# 10 ---------------------------------------------------------------------------------------------
async def test_10_invalid_signature_is_rejected(validator, tokens) -> None:
    impostor = TokenFactory(new_signing_key(KEY.kid))  # attacker key using the real key id
    assert await reason(validator, impostor.issue()) == "bad_signature"


async def test_10b_extending_exp_by_editing_the_token_breaks_the_signature(validator, tokens) -> None:
    issued = now()
    header, _, signature = tokens.issue(iat=issued, exp=issued + MAX_LIFETIME).split(".")
    longer = b64url_json(tokens.claims(iat=issued, exp=issued + 86400))
    assert await reason(validator, f"{header}.{longer}.{signature}") == "bad_signature"


# 11 ---------------------------------------------------------------------------------------------
async def test_11_id_token_is_not_accepted_as_an_api_credential(validator, tokens) -> None:
    issued = now()  # valid lifetime, valid signature - but it is an ID token
    assert (
        await reason(validator, tokens.issue(typ="ID", iat=issued, exp=issued + MAX_LIFETIME))
        == "wrong_token_type"
    )


# 12 ---------------------------------------------------------------------------------------------
async def test_12_signing_key_rotation(validator, tokens, source, clock) -> None:
    await validator.validate(tokens.issue())  # cache holds KEY

    source.document = jwks_document(KEY, NEXT_KEY)  # Keycloak publishes a new key
    clock.advance(31)
    issued = now()
    await validator.validate(TokenFactory(NEXT_KEY).issue(iat=issued, exp=issued + MAX_LIFETIME))

    source.document = jwks_document(NEXT_KEY)  # ...then retires the old one
    clock.advance(301)
    assert await reason(validator, tokens.issue()) == "unknown_kid"


# configuration ----------------------------------------------------------------------------------
async def test_lifetime_limit_comes_from_configuration(source, clock, tokens) -> None:
    validator = make_validator(source, clock, max_lifetime=600)
    issued = now()

    await validator.validate(tokens.issue(iat=issued, exp=issued + 600))
    assert await reason(validator, tokens.issue(iat=issued, exp=issued + 601)) == "lifetime_too_long"


async def test_lifetime_check_runs_only_after_the_signature_is_verified(validator) -> None:
    # A forged long-lived token is reported as a forgery, never processed as "too long".
    issued = now()
    forged = TokenFactory(new_signing_key(KEY.kid)).issue(
        iat=issued, exp=issued + 86400, sub=str(uuid.uuid4())
    )
    assert await reason(validator, forged) == "bad_signature"
