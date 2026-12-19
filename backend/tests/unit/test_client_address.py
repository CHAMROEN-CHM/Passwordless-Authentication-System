"""Client address for rate limiting: X-Forwarded-For is believed only from configured trusted proxies."""

from __future__ import annotations

import ipaddress

import pytest
from pydantic import ValidationError
from starlette.requests import Request

from app.core.client_address import client_ip, rate_limit_network
from tests.conftest import make_settings

PROXY = [ipaddress.ip_network("10.0.0.0/24")]


def request(peer: str, *forwarded_for: str) -> Request:
    headers = [(b"x-forwarded-for", value.encode()) for value in forwarded_for]
    return Request({"type": "http", "client": (peer, 40000), "headers": headers})


def test_without_trusted_proxies_the_direct_peer_is_used_and_the_header_ignored() -> None:
    assert str(client_ip(request("203.0.113.7", "198.51.100.1"), [])) == "203.0.113.7"


def test_a_spoofed_header_from_an_untrusted_peer_is_ignored() -> None:
    assert str(client_ip(request("203.0.113.7", "198.51.100.1, 10.0.0.5"), PROXY)) == "203.0.113.7"


def test_behind_a_trusted_proxy_the_rightmost_untrusted_hop_is_the_client() -> None:
    # The client wrote "1.2.3.4" itself (spoof attempt); the proxy appended the real address.
    spoofed = request("10.0.0.5", "1.2.3.4, 198.51.100.9")
    assert str(client_ip(spoofed, PROXY)) == "198.51.100.9"


def test_several_trusted_proxies_are_skipped() -> None:
    chain = request("10.0.0.5", "198.51.100.9, 10.0.0.7", "10.0.0.6")
    assert str(client_ip(chain, PROXY)) == "198.51.100.9"


@pytest.mark.parametrize("header", ["not-an-ip", "198.51.100.9, garbage", ""])
def test_a_malformed_chain_falls_back_to_the_proxy_address(header) -> None:
    assert str(client_ip(request("10.0.0.5", header), PROXY)) == "10.0.0.5"


def test_a_non_ip_peer_has_no_address() -> None:
    assert client_ip(request("testclient"), []) is None
    assert rate_limit_network(None) == "unknown"  # all such clients share ONE allowance


def test_ipv4_is_limited_per_address_and_ipv6_per_64() -> None:
    assert rate_limit_network(ipaddress.ip_address("203.0.113.7")) == "203.0.113.7/32"
    a = rate_limit_network(ipaddress.ip_address("2001:db8:1:2::1"))
    b = rate_limit_network(ipaddress.ip_address("2001:db8:1:2:ffff::9"))
    assert a == b == "2001:db8:1:2::/64"  # rotating addresses inside one /64 does not help


def test_redeem_limit_defaults_are_the_approved_values() -> None:
    settings = make_settings()
    assert (settings.redeem_rate_limit_attempts, settings.redeem_rate_limit_window_seconds) == (10, 60)
    assert settings.trusted_proxies == []  # believe no forwarding header unless configured


@pytest.mark.parametrize("proxies", [["not-a-network"], ["10.0.0.1/24"], ["0.0.0.0/0"], ["::/0"]])
def test_bad_trusted_proxy_settings_are_refused(proxies) -> None:
    with pytest.raises(ValidationError):
        make_settings(trusted_proxies=proxies)


def test_valid_trusted_proxies_are_accepted() -> None:
    settings = make_settings(trusted_proxies=["10.0.0.0/24", "2001:db8::/32"])
    assert [str(n) for n in settings.trusted_proxy_networks] == ["10.0.0.0/24", "2001:db8::/32"]
