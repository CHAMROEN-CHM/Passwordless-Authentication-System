"""Read the local Mailpit catcher through its HTTP API (loopback only).

Tests send to unique test recipients (reserved .test domains) and register each one with `watch()` (or
implicitly via `messages_to()`). `cleanup()` deletes every message to those recipients - even if the
test failed before reading them - and never touches anything else in the inbox.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

MAILPIT_API = "http://127.0.0.1:8025/api/v1"


class Mailpit:
    def __init__(self) -> None:
        self._http = httpx.Client(base_url=MAILPIT_API, timeout=10, trust_env=False)
        self._addresses: set[str] = set()

    def relay_enabled(self) -> bool:
        return bool(self._http.get("/webui").raise_for_status().json()["MessageRelay"]["Enabled"])

    def watch(self, address: str) -> None:
        """Register a recipient for cleanup BEFORE sending, so a failing test leaves nothing behind."""
        self._addresses.add(address)

    def _summaries(self, address: str) -> list[dict[str, Any]]:
        found = self._http.get("/search", params={"query": f'to:"{address}"'}).raise_for_status().json()
        return found["messages"]

    def messages_to(
        self, address: str, *, expected: int = 1, wait_seconds: float = 5.0
    ) -> list[dict[str, Any]]:
        """Full messages sent to `address` (waits briefly until `expected` have arrived)."""
        self.watch(address)
        deadline = time.monotonic() + wait_seconds
        while len(summaries := self._summaries(address)) < expected and time.monotonic() < deadline:
            time.sleep(0.1)
        return [self._http.get(f"/message/{m['ID']}").raise_for_status().json() for m in summaries]

    def cleanup(self) -> None:
        try:
            ids = [m["ID"] for address in sorted(self._addresses) for m in self._summaries(address)]
            if ids:
                self._http.request("DELETE", "/messages", json={"IDs": ids}).raise_for_status()
        finally:
            self._addresses.clear()
            self._http.close()
