"""JWKS cache: key filtering, refresh policy, outage behaviour, single-flight refresh."""

from __future__ import annotations

import anyio
import httpx
import pytest

from app.auth.jwks import JwksCache, JwksUnavailableError, fetch_jwks, parse_signing_keys
from tests.support.tokens import FakeClock, FakeJwksSource, jwks_document, new_signing_key

pytestmark = pytest.mark.anyio

SIG = new_signing_key("kid-sig")
OTHER_SIG = new_signing_key("kid-sig-2")
ENC = new_signing_key("kid-enc", use="enc", alg="RSA-OAEP")


def test_only_rs256_signing_keys_are_kept() -> None:
    document = jwks_document(SIG, ENC)
    document["keys"] += [
        {**OTHER_SIG.public_jwk, "alg": "RS512"},  # wrong algorithm
        {**OTHER_SIG.public_jwk, "kid": ""},  # no key id
        {"kty": "EC", "kid": "kid-ec", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "a", "y": "b"},
        "garbage",
        {"kty": "RSA", "kid": "kid-broken", "use": "sig", "alg": "RS256", "n": "!!", "e": "AQAB"},
    ]

    assert set(parse_signing_keys(document)) == {"kid-sig"}


@pytest.mark.parametrize("document", [None, [], {}, {"keys": "nope"}, {"keys": [1, 2]}])
def test_unexpected_documents_yield_no_keys(document) -> None:
    assert parse_signing_keys(document) == {}


async def test_keys_are_loaded_once_and_reused_within_ttl() -> None:
    source, clock = FakeJwksSource(jwks_document(SIG)), FakeClock()
    cache = JwksCache(source, ttl_seconds=300, clock=clock)

    for _ in range(3):
        assert await cache.get_signing_key("kid-sig") is not None
        clock.advance(60)

    assert source.calls == 1


async def test_keys_are_refreshed_after_ttl() -> None:
    source, clock = FakeJwksSource(jwks_document(SIG)), FakeClock()
    cache = JwksCache(source, ttl_seconds=300, clock=clock)
    await cache.get_signing_key("kid-sig")

    clock.advance(301)
    await cache.get_signing_key("kid-sig")

    assert source.calls == 2


async def test_outage_keeps_last_good_keys() -> None:
    source, clock = FakeJwksSource(jwks_document(SIG)), FakeClock()
    cache = JwksCache(source, ttl_seconds=300, refresh_cooldown_seconds=30, clock=clock)
    await cache.get_signing_key("kid-sig")

    source.fail = True
    clock.advance(301)

    assert await cache.get_signing_key("kid-sig") is not None  # still verifies tokens
    assert await cache.get_signing_key("kid-sig") is not None
    assert source.calls == 2  # failed refresh is not retried on every request (cooldown)


async def test_fails_closed_when_keys_were_never_loaded() -> None:
    source = FakeJwksSource(jwks_document(SIG))
    source.fail = True
    cache = JwksCache(source, clock=FakeClock())

    with pytest.raises(JwksUnavailableError):
        await cache.get_signing_key("kid-sig")


async def test_document_without_signing_keys_never_counts_as_loaded() -> None:
    cache = JwksCache(FakeJwksSource(jwks_document(ENC)), clock=FakeClock())

    with pytest.raises(JwksUnavailableError):
        await cache.get_signing_key("kid-enc")


async def test_concurrent_requests_share_one_refresh() -> None:
    class SlowSource(FakeJwksSource):
        async def __call__(self):
            await anyio.sleep(0.05)
            return await super().__call__()

    source = SlowSource(jwks_document(SIG))
    cache = JwksCache(source, clock=FakeClock())

    async with anyio.create_task_group() as group:
        for _ in range(20):
            group.start_soon(cache.get_signing_key, "kid-sig")

    assert source.calls == 1


# ------------------------------------------------------------------ fetching


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url="http://keycloak.test", transport=httpx.MockTransport(handler))


async def test_fetch_uses_the_configured_path() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=jwks_document(SIG))

    async with _client(handler) as client:
        document = await fetch_jwks(client, "/realms/accesshub/protocol/openid-connect/certs")

    assert seen == ["http://keycloak.test/realms/accesshub/protocol/openid-connect/certs"]
    assert set(parse_signing_keys(document)) == {"kid-sig"}


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"Location": "https://evil.example/jwks.json"}),
        httpx.Response(500),
        httpx.Response(200, json=["not", "an", "object"]),
        httpx.Response(200, content=b"{" + b" " * (70 * 1024) + b"}"),
    ],
    ids=["redirect", "server-error", "not-an-object", "oversized"],
)
async def test_fetch_rejects_unexpected_responses(response) -> None:
    async with _client(lambda request: response) as client:
        with pytest.raises((httpx.HTTPError, ValueError)):
            await fetch_jwks(client, "/certs")
