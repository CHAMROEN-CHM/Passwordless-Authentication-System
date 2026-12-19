"""Demo-app token verification (demo_apps/oidc/tokens.py, backchannel.py): one test per refusal rule."""

from __future__ import annotations

import uuid
from typing import Any

import jwt
import pytest

from app.auth.jwks import JwksCache
from demo_apps.oidc.backchannel import BACKCHANNEL_EVENT, LogoutTokenVerifier, ReplayCache
from demo_apps.oidc.provider import ProviderUnavailable
from demo_apps.oidc.tokens import (
    AccessDenied,
    Organization,
    TokenRejected,
    TokenVerifier,
    client_roles,
    parse_organization,
)
from tests.support.tokens import (
    FakeClock,
    FakeJwksSource,
    hs256_signed_with_public_key,
    jwks_document,
    new_signing_key,
    unsigned_token,
)

pytestmark = pytest.mark.anyio

ISSUER = "http://localhost:8080/realms/aht-realm-0123456789ab"
CLIENT = "hr-app"
KEY = new_signing_key("kc-sig")
OTHER_KEY = new_signing_key("kc-sig")  # same kid, different key: a forgery
UNKNOWN_KEY = new_signing_key("not-published")
NOW = 1_900_000_000
SUB = str(uuid.uuid4())
SID = "c5b9b1a0-5f7e-4a2b-9c3d-0e1f2a3b4c5d"
ORG = {"acme": {"id": "11111111-1111-4111-8111-111111111111"}}
NONCE = "n-0S6_WzA2Mj"


def sign(claims: dict[str, Any], *, key=KEY, headers: dict[str, Any] | None = None) -> str:
    return jwt.encode(claims, key.private_key, algorithm="RS256", headers={"kid": key.kid, **(headers or {})})


def id_claims(**overrides: Any) -> dict[str, Any]:
    claims = {
        "iss": ISSUER, "aud": CLIENT, "azp": CLIENT, "typ": "ID", "sub": SUB, "sid": SID, "iat": NOW,
        "exp": NOW + 300, "auth_time": NOW, "nonce": NONCE, "name": "Alice Example", "organization": ORG,
    }
    return _apply(claims, overrides)


def access_claims(**overrides: Any) -> dict[str, Any]:
    claims = {
        "iss": ISSUER, "azp": CLIENT, "typ": "Bearer", "sub": SUB, "sid": SID, "iat": NOW, "exp": NOW + 300,
        "organization": ORG, "resource_access": {CLIENT: {"roles": ["user"]}}, "aud": CLIENT,
    }
    return _apply(claims, overrides)


def logout_claims(**overrides: Any) -> dict[str, Any]:
    claims = {
        "iss": ISSUER, "aud": CLIENT, "iat": NOW, "exp": NOW + 300, "jti": str(uuid.uuid4()), "sub": SUB,
        "sid": SID, "typ": "Logout", "events": {BACKCHANNEL_EVENT: {}},
    }
    return _apply(claims, overrides)


DROP = object()


def _apply(claims: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    for name, value in overrides.items():
        if value is DROP:
            claims.pop(name, None)
        else:
            claims[name] = value
    return claims


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock(start=NOW + 10)


@pytest.fixture
def verifier(clock: FakeClock) -> TokenVerifier:
    keys = JwksCache(FakeJwksSource(jwks_document(KEY)), clock=clock)
    return TokenVerifier(keys=keys, issuer=ISSUER, client_id=CLIENT, clock=clock)


# --------------------------------------------------------------------------- ID token


async def test_a_genuine_id_token_is_accepted(verifier: TokenVerifier) -> None:
    claims = await verifier.verify_id_token(sign(id_claims()), expected_nonce=NONCE)
    assert claims["sub"] == SUB and claims["sid"] == SID


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"nonce": "something-else"}, "nonce_mismatch"),
        ({"nonce": DROP}, "nonce_mismatch"),
        ({"nonce": 12345}, "nonce_mismatch"),
        ({"iss": "http://localhost:8080/realms/accesshub"}, "wrong_issuer"),
        ({"iss": ISSUER + "/"}, "wrong_issuer"),
        ({"aud": "finance-app"}, "wrong_audience"),
        ({"aud": ["finance-app", "account"]}, "wrong_audience"),
        ({"azp": "finance-app"}, "wrong_authorized_party"),
        ({"typ": "Bearer"}, "wrong_token_type"),
        ({"typ": "Logout"}, "wrong_token_type"),
        ({"sid": DROP}, "missing_claim:sid"),
        ({"sid": ""}, "invalid_session_id"),
        ({"sid": "has space"}, "invalid_session_id"),
        ({"sub": "ALICE"}, "invalid_subject"),
        ({"sub": SUB.upper()}, "invalid_subject"),
        ({"auth_time": DROP}, "missing_claim:auth_time"),
        ({"auth_time": "yesterday"}, "invalid_auth_time"),
        ({"exp": NOW - 31}, "expired"),
        ({"iat": NOW + 100, "exp": NOW + 300}, "issued_in_future"),
        ({"nbf": NOW + 100}, "not_yet_valid"),
        ({"exp": NOW + 301}, "lifetime_too_long"),
        ({"exp": NOW}, "exp_not_after_iat"),
        ({"iat": True}, "invalid_iat"),
        ({"azp": DROP}, "missing_claim:azp"),
        ({"aud": DROP}, "missing_claim:aud"),
        ({"exp": DROP}, "missing_claim:exp"),
    ],
)
async def test_id_token_refusals(verifier: TokenVerifier, clock: FakeClock, overrides, reason) -> None:
    if overrides.get("exp") == NOW - 31:
        clock.now = NOW + 1  # the token expired 32 s ago: beyond the 30 s tolerance
    with pytest.raises(TokenRejected) as refused:
        await verifier.verify_id_token(sign(id_claims(**overrides)), expected_nonce=NONCE)
    assert refused.value.reason == reason


async def test_expiry_tolerance_is_exactly_the_clock_skew(verifier: TokenVerifier, clock: FakeClock) -> None:
    token = sign(id_claims())
    clock.now = NOW + 300 + 29
    await verifier.verify_id_token(token, expected_nonce=NONCE)  # within 30 s of exp
    clock.now = NOW + 300 + 30
    with pytest.raises(TokenRejected, match="expired"):
        await verifier.verify_id_token(token, expected_nonce=NONCE)


@pytest.mark.parametrize(
    ("token_factory", "reason"),
    [
        (lambda: unsigned_token({"alg": "none", "kid": KEY.kid}, id_claims()), "algorithm_not_allowed"),
        (lambda: hs256_signed_with_public_key({"alg": "HS256", "kid": KEY.kid}, id_claims(), KEY.public_pem),
         "algorithm_not_allowed"),
        (lambda: sign(id_claims(), key=OTHER_KEY), "bad_signature"),
        (lambda: sign(id_claims(), key=UNKNOWN_KEY), "unknown_kid"),
        (lambda: jwt.encode(id_claims(), KEY.private_key, algorithm="RS256"), "missing_kid"),
        (lambda: "not-a-jwt", "malformed"),
        (lambda: "a.b.c", "malformed"),
        (lambda: "x" * 20_000, "too_large"),
        (lambda: None, "missing"),
        (lambda: sign(id_claims(), key=UNKNOWN_KEY, headers={"jku": "https://evil.example/jwks"}), "unknown_kid"),
    ],
)
async def test_signature_and_structure_refusals(verifier: TokenVerifier, token_factory, reason) -> None:
    with pytest.raises(TokenRejected) as refused:
        await verifier.verify_id_token(token_factory(), expected_nonce=NONCE)
    assert refused.value.reason == reason


async def test_rs512_is_refused_even_with_the_right_key(verifier: TokenVerifier) -> None:
    token = jwt.encode(id_claims(), KEY.private_key, algorithm="RS512", headers={"kid": KEY.kid})
    with pytest.raises(TokenRejected, match="algorithm_not_allowed"):
        await verifier.verify_id_token(token, expected_nonce=NONCE)


async def test_keys_that_were_never_loaded_make_verification_unavailable_not_valid(clock: FakeClock) -> None:
    source = FakeJwksSource(jwks_document(KEY))
    source.fail = True
    verifier = TokenVerifier(keys=JwksCache(source, clock=clock), issuer=ISSUER, client_id=CLIENT, clock=clock)
    with pytest.raises(ProviderUnavailable):
        await verifier.verify_id_token(sign(id_claims()), expected_nonce=NONCE)


# --------------------------------------------------------------------------- access token


async def test_a_genuine_access_token_is_accepted(verifier: TokenVerifier) -> None:
    claims = await verifier.verify_access_token(sign(access_claims()))
    assert client_roles(claims, CLIENT) == {"user"}


async def test_access_token_audience_is_not_required(verifier: TokenVerifier) -> None:
    # Keycloak adds this client to `aud` only when the token carries its roles; azp is what binds it (E7).
    await verifier.verify_access_token(sign(access_claims(aud=DROP)))


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"azp": "finance-app"}, "wrong_authorized_party"),
        ({"azp": "accesshub-portal"}, "wrong_authorized_party"),
        ({"typ": "ID"}, "wrong_token_type"),
        ({"typ": "Refresh"}, "wrong_token_type"),
        ({"iss": "http://evil.example/realms/aht-realm-0123456789ab"}, "wrong_issuer"),
        ({"sid": 5}, "invalid_session_id"),
        ({"exp": NOW + 3600}, "lifetime_too_long"),
        ({"sub": DROP}, "missing_claim:sub"),
    ],
)
async def test_access_token_refusals(verifier: TokenVerifier, overrides, reason) -> None:
    with pytest.raises(TokenRejected) as refused:
        await verifier.verify_access_token(sign(access_claims(**overrides)))
    assert refused.value.reason == reason


# --------------------------------------------------------------------------- identity: organization and role


async def _identity(verifier: TokenVerifier, id_over: dict | None = None, access_over: dict | None = None):
    ic = await verifier.verify_id_token(sign(id_claims(**(id_over or {}))), expected_nonce=NONCE)
    ac = await verifier.verify_access_token(sign(access_claims(**(access_over or {}))))
    return verifier.identity(ic, ac, required_role="user")


async def test_identity_combines_both_tokens(verifier: TokenVerifier) -> None:
    identity = await _identity(verifier)
    assert identity.subject == SUB and identity.session_id == SID
    assert identity.organization == Organization("acme", uuid.UUID(ORG["acme"]["id"]))
    assert identity.roles == {"user"} and identity.name == "Alice Example"


@pytest.mark.parametrize(
    ("id_over", "access_over", "error", "reason"),
    [
        ({"organization": DROP}, {"organization": DROP}, AccessDenied, "organization_missing"),
        ({"organization": {}}, {"organization": {}}, AccessDenied, "organization_count_invalid"),
        (
            {"organization": {**ORG, "beta": {"id": str(uuid.uuid4())}}},
            {"organization": {**ORG, "beta": {"id": str(uuid.uuid4())}}},
            AccessDenied,
            "organization_count_invalid",
        ),
        ({}, {"organization": {"beta": {"id": str(uuid.uuid4())}}}, TokenRejected, "organization_mismatch"),
        ({"organization": ["acme"]}, {}, TokenRejected, "organization_malformed"),
        ({"organization": {"acme": {"id": "not-a-uuid"}}}, {}, TokenRejected, "organization_malformed"),
        ({"organization": {"Bad Alias": {"id": ORG["acme"]["id"]}}}, {}, TokenRejected, "organization_malformed"),
        ({}, {"resource_access": DROP}, AccessDenied, "missing_role"),
        ({}, {"resource_access": {"finance-app": {"roles": ["user"]}}}, AccessDenied, "missing_role"),
        ({}, {"resource_access": {CLIENT: {"roles": ["viewer"]}}}, AccessDenied, "missing_role"),
        ({}, {"resource_access": {CLIENT: {"roles": "user"}}}, TokenRejected, "resource_access_malformed"),
        ({}, {"resource_access": ["user"]}, TokenRejected, "resource_access_malformed"),
        ({}, {"sub": str(uuid.uuid4())}, TokenRejected, "subject_mismatch"),
        ({}, {"sid": "another-session"}, TokenRejected, "session_mismatch"),
    ],
)
async def test_identity_refusals(verifier: TokenVerifier, id_over, access_over, error, reason) -> None:
    with pytest.raises(error) as refused:
        await _identity(verifier, id_over, access_over)
    assert refused.value.reason == reason


def test_a_realm_role_named_user_does_not_count() -> None:
    claims = {"realm_access": {"roles": ["user"]}, "resource_access": {"account": {"roles": ["user"]}}}
    assert client_roles(claims, CLIENT) == frozenset()


def test_organization_rule_matches_the_api() -> None:
    assert parse_organization(ORG).alias == "acme"
    with pytest.raises(AccessDenied):
        parse_organization(None)


# --------------------------------------------------------------------------- logout tokens


@pytest.fixture
def logout_verifier(verifier: TokenVerifier) -> LogoutTokenVerifier:
    return LogoutTokenVerifier(verifier)


def logout_token(*, headers: dict | None = None, key=KEY, **overrides: Any) -> str:
    return sign(logout_claims(**overrides), key=key, headers={"typ": "logout+jwt", **(headers or {})})


async def test_a_genuine_logout_token_is_accepted(logout_verifier: LogoutTokenVerifier) -> None:
    claims = await logout_verifier.verify(logout_token())
    assert claims.session_id == SID and claims.subject == SUB


async def test_a_logout_token_without_sub_is_accepted(logout_verifier: LogoutTokenVerifier) -> None:
    claims = await logout_verifier.verify(logout_token(sub=DROP))
    assert claims.subject is None


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"headers": {"typ": "JWT"}}, "wrong_header_type"),
        ({"headers": {"typ": DROP}}, "wrong_header_type"),
        ({"key": OTHER_KEY}, "bad_signature"),
        ({"key": UNKNOWN_KEY}, "unknown_kid"),
        ({"iss": "http://localhost:8080/realms/accesshub"}, "wrong_issuer"),
        ({"aud": "finance-app"}, "wrong_audience"),
        ({"aud": DROP}, "missing_claim:aud"),
        ({"jti": DROP}, "missing_claim:jti"),
        ({"jti": ""}, "invalid_jti"),
        ({"jti": "x" * 300}, "invalid_jti"),
        ({"events": DROP}, "missing_claim:events"),
        ({"events": {"http://other/event": {}}}, "logout_event_missing"),
        ({"events": {BACKCHANNEL_EVENT: "yes"}}, "logout_event_missing"),
        ({"sid": DROP}, "missing_claim:sid"),
        ({"nonce": "abc"}, "logout_token_has_nonce"),
        ({"sub": "not-a-uuid"}, "invalid_subject"),
        ({"iat": NOW - 400, "exp": NOW + 300}, "logout_token_too_old"),
        ({"iat": NOW + 100}, "issued_in_future"),
        ({"exp": NOW - 60}, "expired"),
        ({"iat": DROP}, "missing_claim:iat"),
        ({"exp": DROP}, "missing_claim:exp"),
    ],
)
async def test_logout_token_refusals(logout_verifier: LogoutTokenVerifier, clock: FakeClock, kwargs, reason) -> None:
    kwargs = dict(kwargs)
    headers = kwargs.pop("headers", None)
    key = kwargs.pop("key", KEY)
    if headers and headers.get("typ") is DROP:
        token = jwt.encode(logout_claims(), KEY.private_key, algorithm="RS256", headers={"kid": KEY.kid})
    else:
        token = logout_token(headers=headers, key=key, **kwargs)
    with pytest.raises(TokenRejected) as refused:
        await logout_verifier.verify(token)
    assert refused.value.reason == reason


async def test_an_id_token_is_not_a_logout_token(logout_verifier: LogoutTokenVerifier) -> None:
    with pytest.raises(TokenRejected):
        await logout_verifier.verify(sign(id_claims()))


def test_replay_cache_accepts_each_jti_once(clock: FakeClock) -> None:
    cache = ReplayCache(clock=clock)
    assert cache.first_use("jti-1", keep_until=clock.now + 330)
    assert not cache.first_use("jti-1", keep_until=clock.now + 330)
    assert cache.first_use("jti-2", keep_until=clock.now + 330)


def test_replay_cache_forgets_only_after_the_token_could_no_longer_be_accepted(clock: FakeClock) -> None:
    cache = ReplayCache(clock=clock)
    cache.first_use("jti-1", keep_until=clock.now + 330)
    clock.advance(329)
    assert not cache.first_use("jti-1", keep_until=clock.now + 330)
    clock.advance(2)
    assert cache.first_use("jti-1", keep_until=clock.now + 330)  # the token itself is expired by now anyway


def test_a_full_replay_cache_refuses_instead_of_forgetting(clock: FakeClock) -> None:
    cache = ReplayCache(clock=clock, capacity=2)
    assert cache.first_use("a", keep_until=clock.now + 100)
    assert cache.first_use("b", keep_until=clock.now + 100)
    assert not cache.first_use("c", keep_until=clock.now + 100)  # fail closed
    clock.advance(101)
    assert cache.first_use("c", keep_until=clock.now + 100)  # expired entries make room


# --------------------------------------------------------------------------- independent review (2026-12-06)


def _raw_token(header: dict[str, Any], payload: dict[str, Any]) -> str:
    import base64
    import json

    def part(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"{part(header)}.{part(payload)}.c2lnbmF0dXJl"


@pytest.mark.parametrize("kid", [123, ["kc-sig"], {"k": 1}])
async def test_a_header_that_pyjwt_itself_refuses_is_malformed_not_a_crash(
    verifier: TokenVerifier, logout_verifier: LogoutTokenVerifier, kid: Any
) -> None:
    """Review F3: a non-string `kid` made PyJWT raise InvalidTokenError (not DecodeError) - it escaped as a 500 from
    the unauthenticated back-channel endpoint."""
    token = _raw_token({"alg": "RS256", "typ": "logout+jwt", "kid": kid}, logout_claims())
    with pytest.raises(TokenRejected) as refused:
        await logout_verifier.verify(token)
    assert refused.value.reason == "malformed"
    with pytest.raises(TokenRejected) as refused:
        await verifier.verify_id_token(_raw_token({"alg": "RS256", "kid": kid}, id_claims()), expected_nonce=NONCE)
    assert refused.value.reason == "malformed"


@pytest.mark.parametrize(
    ("claim", "value", "reason"),
    [
        ("exp", float("nan"), "invalid_exp"),
        ("exp", float("inf"), "invalid_exp"),
        ("iat", float("nan"), "invalid_iat"),
        ("iat", float("-inf"), "invalid_iat"),
        ("nbf", float("nan"), "invalid_nbf"),
    ],
)
async def test_non_finite_times_are_refused(verifier: TokenVerifier, claim: str, value: float, reason: str) -> None:
    """Review I2: JSON parsers accept NaN/Infinity, and NaN passes every comparison (`NaN <= now` is False)."""
    with pytest.raises(TokenRejected) as refused:
        await verifier.verify_id_token(sign(id_claims(**{claim: value})), expected_nonce=NONCE)
    assert refused.value.reason == reason


async def test_a_logout_token_with_a_nan_expiry_cannot_disable_replay_protection(
    logout_verifier: LogoutTokenVerifier,
) -> None:
    with pytest.raises(TokenRejected) as refused:
        await logout_verifier.verify(logout_token(exp=float("nan")))
    assert refused.value.reason == "invalid_exp"
