"""Test-only token toolkit: throwaway RSA keys (memory only) and forged/attack tokens.

Nothing here is ever written to disk, so no private key can end up in Git.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ISSUER = "http://localhost:8080/realms/accesshub"
AUDIENCE = "accesshub-api"
PORTAL_CLIENT = "accesshub-portal"
REMOVE = object()  # pass as a claim override to delete that claim


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_json(value: dict[str, Any]) -> str:
    return b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))


@dataclass
class SigningKey:
    kid: str
    private_key: rsa.RSAPrivateKey
    use: str = "sig"
    alg: str = "RS256"

    @property
    def public_jwk(self) -> dict[str, Any]:
        jwk = RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        return {**jwk, "kid": self.kid, "use": self.use, "alg": self.alg}

    @property
    def public_pem(self) -> bytes:
        return self.private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )


def new_signing_key(kid: str | None = None, *, use: str = "sig", alg: str = "RS256") -> SigningKey:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return SigningKey(kid=kid or f"test-{uuid.uuid4().hex[:8]}", private_key=private_key, use=use, alg=alg)


def jwks_document(*keys: SigningKey) -> dict[str, Any]:
    return {"keys": [k.public_jwk for k in keys]}


@dataclass
class TokenFactory:
    key: SigningKey
    organization_alias: str = "acme"
    organization_id: uuid.UUID = field(default_factory=uuid.uuid4)

    def claims(self, **overrides: Any) -> dict[str, Any]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "azp": PORTAL_CLIENT,
            "typ": "Bearer",
            "sub": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 300,
            "auth_time": now,
            "organization": {self.organization_alias: {"id": str(self.organization_id)}},
        }
        for name, value in overrides.items():
            if value is REMOVE:
                claims.pop(name, None)
            else:
                claims[name] = value
        return claims

    def sign(
        self,
        claims: dict[str, Any],
        *,
        key: SigningKey | None = None,
        algorithm: str = "RS256",
        headers: dict[str, Any] | None = None,
    ) -> str:
        signer = key or self.key
        return jwt.encode(
            claims, signer.private_key, algorithm=algorithm, headers={"kid": signer.kid, **(headers or {})}
        )

    def issue(self, **overrides: Any) -> str:
        return self.sign(self.claims(**overrides))


def unsigned_token(header: dict[str, Any], payload: dict[str, Any]) -> str:
    """An `alg: none` style token: valid structure, empty signature."""
    return f"{b64url_json(header)}.{b64url_json(payload)}."


def hs256_signed_with_public_key(header: dict[str, Any], payload: dict[str, Any], public_pem: bytes) -> str:
    """Algorithm-confusion attack: HMAC-sign using the server's PUBLIC key as the shared secret."""
    signing_input = f"{b64url_json(header)}.{b64url_json(payload)}"
    signature = hmac.new(public_pem, signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url(signature)}"


class FakeJwksSource:
    """Stands in for Keycloak's JWKS endpoint; counts how often it is called."""

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.calls = 0
        self.fail = False

    async def __call__(self) -> dict[str, Any]:
        import httpx

        self.calls += 1
        if self.fail:
            raise httpx.ConnectError("Keycloak is down (simulated)")
        return self.document


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds
