"""Published ports as Docker Compose will REALLY apply them (`docker compose config`), not as the YAML
looks: override files, variable interpolation and defaults are all resolved by Compose itself.

The full config output contains interpolated secrets from .env, so only the port entries are kept;
nothing else is returned, stored or printed.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any

from tests.conftest import PROJECT_ROOT

LOOPBACK = "127.0.0.1"


@dataclass(frozen=True)
class PublishedPort:
    service: str
    host_ip: str  # "" means every interface
    published: str
    target: int
    protocol: str

    def __str__(self) -> str:
        where = self.host_ip or "all-interfaces"
        return f"{self.service}: {where}:{self.published}->{self.target}/{self.protocol}"


def published_ports(config: dict[str, Any]) -> list[PublishedPort]:
    found = []
    for service, spec in (config.get("services") or {}).items():
        for port in spec.get("ports") or []:
            found.append(
                PublishedPort(
                    service=service,
                    host_ip=str(port.get("host_ip") or ""),
                    published=str(port.get("published") or ""),
                    target=int(port["target"]),
                    protocol=str(port.get("protocol") or "tcp"),
                )
            )
    return found


def exposure_problems(ports: list[PublishedPort]) -> list[str]:
    """Every port that would be reachable from anything other than this machine."""
    return [str(port) for port in ports if port.host_ip != LOOPBACK]


def effective_compose_ports() -> list[PublishedPort]:
    result = subprocess.run(
        ["docker", "compose", "config", "--format", "json"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if result.returncode != 0:  # stderr names missing variables, never their values
        raise RuntimeError(f"docker compose config failed: {result.stderr.strip()[-300:]}")
    return published_ports(json.loads(result.stdout))


def running_container_bindings(service: str) -> dict[str, list[tuple[str, str]]]:
    """{"1025/tcp": [("127.0.0.1", "1025")], ...} for the service's running container."""
    container = subprocess.run(
        ["docker", "compose", "ps", "--quiet", service],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout.strip()
    if not container:
        raise RuntimeError(f"the {service} container is not running")
    inspected = subprocess.run(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", container],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    ports = json.loads(inspected) or {}
    return {
        name: [(b["HostIp"], b["HostPort"]) for b in bindings or []]  # None = exposed, not published
        for name, bindings in ports.items()
    }
