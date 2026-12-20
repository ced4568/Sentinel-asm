import ipaddress

import pytest

from sentinel.scope import ScopeError, parse_ip, parse_scope_target


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("8.8.8.8", "8.8.8.8"),
        (" 1.1.1.1 ", "1.1.1.1"),
        ("2606:4700:4700::1111", "2606:4700:4700::1111"),
        ("2606:4700:4700:0:0:0:0:1111", "2606:4700:4700::1111"),
        ("::ffff:8.8.8.8", "8.8.8.8"),
    ],
)
def test_public_addresses_are_accepted_and_canonicalised(raw, expected):
    assert str(parse_scope_target(raw)) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "10.0.0.1",  # private
        "172.16.5.4",
        "192.168.1.1",
        "127.0.0.1",  # loopback
        "::1",
        "169.254.1.1",  # link-local
        "fe80::1",
        "100.64.0.1",  # shared / CGNAT
        "224.0.1.1",  # multicast (is_global is True for this one)
        "ff0e::1",
        "240.0.0.1",  # reserved
        "0.0.0.0",  # unspecified
        "::",
        "fc00::1",  # unique local
        "255.255.255.255",
    ],
)
def test_non_public_addresses_are_refused(raw):
    with pytest.raises(ScopeError):
        parse_scope_target(raw)


@pytest.mark.parametrize(
    "raw, fragment",
    [
        ("example.com", "hostnames are not supported"),
        ("203.0.113.0/24", "CIDR"),
        ("1.2.3.4/../../account", "CIDR"),
        ("1.2.3.4?key=x", "not an IP"),
        ("", "empty"),
        ("fe80::1%eth0", "scoped"),
    ],
)
def test_non_ip_targets_are_refused_with_reason(raw, fragment):
    with pytest.raises(ScopeError, match=fragment):
        parse_ip(raw)


def test_documentation_addresses_need_explicit_opt_in():
    with pytest.raises(ScopeError, match="documentation"):
        parse_scope_target("203.0.113.10")
    assert parse_scope_target("203.0.113.10", allow_documentation=True) == ipaddress.ip_address(
        "203.0.113.10"
    )
    assert str(parse_scope_target("2001:db8::10", allow_documentation=True)) == "2001:db8::10"
