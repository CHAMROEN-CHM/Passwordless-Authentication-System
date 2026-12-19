"""Decision D3: Mailpit SMTP is reachable from this machine only, checked where it really matters:
Docker Compose's EFFECTIVE configuration and the RUNNING container's port bindings."""

from __future__ import annotations

import pytest

from tests.support.compose_ports import effective_compose_ports, exposure_problems, running_container_bindings

pytestmark = pytest.mark.integration


def test_effective_compose_config_publishes_nothing_beyond_loopback() -> None:
    ports = effective_compose_ports()

    assert ports, "expected published ports"
    assert exposure_problems(ports) == []


def test_effective_mailpit_ports_are_exactly_web_inbox_and_smtp() -> None:
    ports = effective_compose_ports()

    mailpit = {(p.host_ip, p.published, p.target, p.protocol) for p in ports if p.service == "mailpit"}
    assert mailpit == {("127.0.0.1", "8025", 8025, "tcp"), ("127.0.0.1", "1025", 1025, "tcp")}
    others_on_smtp = [
        str(p) for p in ports if p.service != "mailpit" and 1025 in (p.target, int(p.published))
    ]
    assert others_on_smtp == []


def test_running_mailpit_container_binds_smtp_to_loopback_only() -> None:
    bindings = running_container_bindings("mailpit")

    published = {name: hosts for name, hosts in bindings.items() if hosts}
    assert published == {"1025/tcp": [("127.0.0.1", "1025")], "8025/tcp": [("127.0.0.1", "8025")]}
