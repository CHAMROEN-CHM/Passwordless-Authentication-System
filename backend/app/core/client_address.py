"""Which client address does a request come from? (rate limiting of the public redeem endpoint)

* Default: the DIRECT peer address. `X-Forwarded-For` is ignored completely - any client can write it.
* Only when the direct peer is a configured trusted proxy (`trusted_proxies`, CIDR list) is the header
  read, from RIGHT to LEFT: the first address that is not itself a trusted proxy is the client. Entries
  further left were written by the client and cannot be trusted.
* A peer that is not an IP address (e.g. a test client) maps to None; callers put all of those into one
  shared bucket, so an unparseable address can never earn a private, unlimited allowance.
* Uvicorn must not rewrite the peer from proxy headers itself (Dockerfile: --no-proxy-headers).
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from fastapi import Request

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _ip(value: str | None) -> IPAddress | None:
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def client_ip(request: Request, trusted_proxies: Sequence[IPNetwork]) -> IPAddress | None:
    peer = _ip(request.client.host if request.client else None)
    if peer is None or not any(peer in net for net in trusted_proxies):
        return peer
    hops = [hop for header in request.headers.getlist("x-forwarded-for") for hop in header.split(",")]
    for hop in reversed(hops):
        address = _ip(hop)
        if address is None:
            return peer  # a malformed chain: fall back to the proxy itself (fails closed: one shared bucket)
        if not any(address in net for net in trusted_proxies):
            return address
    return peer


def rate_limit_network(address: IPAddress | None) -> str:
    """The unit that gets its own allowance: one IPv4 address, or one IPv6 /64 (a single customer
    usually owns a whole /64, so per-address IPv6 limits would be trivial to dodge)."""
    if address is None:
        return "unknown"
    prefix = 32 if address.version == 4 else 64
    return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
