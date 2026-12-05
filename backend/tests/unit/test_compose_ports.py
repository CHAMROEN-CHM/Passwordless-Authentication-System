"""The port checker itself, and the Mailpit lines in docker-compose.yml (no Docker needed).

The effective configuration and the running container are checked in
tests/integration/test_compose_ports.py.
"""

from __future__ import annotations

import re

import pytest

from tests.conftest import PROJECT_ROOT
from tests.support.compose_ports import exposure_problems, published_ports


def _config(host_ip: str | None) -> dict:
    port = {"mode": "ingress", "target": 1025, "published": "1025", "protocol": "tcp"}
    if host_ip is not None:
        port["host_ip"] = host_ip
    return {"services": {"mailpit": {"ports": [port]}}}


@pytest.mark.parametrize(
    "host_ip",
    [
        None,  # short syntax "1025:1025": Compose omits host_ip = every interface
        "",
        "0.0.0.0",  # noqa: S104 - test INPUT: proves the checker rejects all-interface binding
        "::",
        "192.168.1.20",  # a LAN address is still reachable from the network
    ],
)
def test_any_non_loopback_smtp_binding_is_reported(host_ip) -> None:
    problems = exposure_problems(published_ports(_config(host_ip)))
    assert len(problems) == 1 and "mailpit" in problems[0] and "1025" in problems[0]


def test_loopback_binding_is_accepted() -> None:
    assert exposure_problems(published_ports(_config("127.0.0.1"))) == []


def test_mailpit_publishes_exactly_the_web_inbox_and_smtp_on_loopback() -> None:
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = re.search(r"^  mailpit:\n(.*?)(?=^  \S)", compose, re.M | re.S)
    assert block, "mailpit service not found"

    ports = re.findall(r'^\s*-\s*"([^"]+)"\s*$', block.group(1), re.M)

    assert sorted(ports) == ["127.0.0.1:1025:1025", "127.0.0.1:8025:8025"]
