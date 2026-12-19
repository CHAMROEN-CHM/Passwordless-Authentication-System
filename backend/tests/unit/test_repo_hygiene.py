"""Repository safety checks: secrets stay out of Git, infrastructure stays on localhost.

These read the project files directly, so a risky change to them fails the test suite.
"""

from __future__ import annotations

import json
import re
import subprocess

import pytest

from tests.conftest import PROJECT_ROOT

COMPOSE_FILE = PROJECT_ROOT / "docker-compose.yml"
REALM_FILE = PROJECT_ROOT / "infra" / "keycloak" / "realm" / "accesshub-realm.json"
ENV_EXAMPLE = PROJECT_ROOT / ".env.example"


@pytest.mark.parametrize("path", [".env", "backend/.venv/x", "frontend/node_modules/x", "secret.pem"])
def test_sensitive_paths_are_git_ignored(path: str) -> None:
    result = subprocess.run(
        ["git", "check-ignore", "--quiet", "--no-index", path],
        cwd=PROJECT_ROOT,
        check=False,
    )
    assert result.returncode == 0, f"{path} must be ignored by Git"


def test_env_example_contains_no_real_secrets() -> None:
    for line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        name, sep, value = line.partition("=")
        if not sep or line.lstrip().startswith("#"):
            continue
        # Secret variables END with one of these words ("KEY" must not match "KEYCLOAK", and
        # "ALLOWED_TOKEN_CLIENTS" is a setting, not a token).
        if re.search(r"(?:^|_)(?:PASSWORD|SECRET|TOKEN|KEY)$", name.strip()):
            assert value == "__GENERATE__", f"{name} in .env.example must be the __GENERATE__ placeholder"


def test_every_published_port_is_bound_to_localhost() -> None:
    port_mappings = re.findall(r'^\s*-\s*"([^"]*:\d+)"\s*$', COMPOSE_FILE.read_text(encoding="utf-8"), re.M)

    assert port_mappings, "expected port mappings in docker-compose.yml"
    for mapping in port_mappings:
        assert mapping.startswith("127.0.0.1:"), f"port {mapping} would be reachable from the network"


def test_every_image_is_pinned_by_digest() -> None:
    images = re.findall(r"^\s*image:\s*(\S+)\s*$", COMPOSE_FILE.read_text(encoding="utf-8"), re.M)
    external = [image for image in images if not image.startswith("accesshub-")]

    assert external
    for image in external:
        assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"{image} is not pinned by digest"


def test_compose_requires_secrets_instead_of_defaulting_them() -> None:
    text = COMPOSE_FILE.read_text(encoding="utf-8")

    for match in re.finditer(r"\$\{(\w*(?:PASSWORD|SECRET)\w*)(:?[-?])", text):
        variable, operator = match.groups()
        assert operator == ":?", f"{variable} must use :? (fail if missing), never a default value"


def test_keycloak_realm_has_secure_baseline() -> None:
    realm = json.loads(REALM_FILE.read_text(encoding="utf-8"))

    assert realm["registrationAllowed"] is False  # nobody can self-register; HR invites
    assert realm["resetPasswordAllowed"] is False  # there are no passwords to reset
    assert realm["sslRequired"] == "external"  # HTTPS required except from localhost/private IPs
    assert realm["bruteForceProtected"] is True
    assert realm["organizationsEnabled"] is True  # one Organization per company (ADR-0004)
    assert realm["duplicateEmailsAllowed"] is False
    assert realm["accessTokenLifespan"] <= 300  # short-lived access tokens
    assert realm["revokeRefreshToken"] is True and realm["refreshTokenMaxReuse"] == 0
    assert realm["eventsEnabled"] is True and realm["adminEventsEnabled"] is True


def test_keycloak_realm_file_contains_no_secrets() -> None:
    def walk(node: object, path: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                # Boolean switches such as "resetPasswordAllowed" are settings, not secrets.
                holds_value = not isinstance(value, bool)
                if holds_value and re.search(r"secret|password|credential", key, re.IGNORECASE):
                    raise AssertionError(f"realm file must not contain {path}/{key}")
                walk(value, f"{path}/{key}")
        elif isinstance(node, list):
            for item in node:
                walk(item, path)

    walk(json.loads(REALM_FILE.read_text(encoding="utf-8")))


def test_uvicorn_never_rewrites_the_client_address_from_proxy_headers() -> None:
    # The rate limit of the public redeem endpoint relies on the app's own trusted-proxy rule.
    dockerfile = (PROJECT_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    cmd = next(line for line in dockerfile.splitlines() if line.startswith("CMD "))
    assert '"--no-proxy-headers"' in cmd
