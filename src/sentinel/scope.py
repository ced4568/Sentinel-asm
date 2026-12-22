"""Target validation: the single trust boundary for what Sentinel may look up.

Two levels:
- `parse_ip` — syntax only: a single IPv4/IPv6 address, nothing else. Used for
  legacy config/--target targets so nothing but a bare IP ever reaches a
  provider URL.
- `parse_scope_target` — inventory admission: `parse_ip` plus a public,
  globally routable address. Private, loopback, link-local, multicast,
  reserved, shared (CGNAT) and unspecified addresses are refused.

Hostnames and CIDR ranges are deliberately unsupported until v0.4.0.
"""

from __future__ import annotations

import ipaddress

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# RFC 5737 / RFC 3849 documentation ranges: never real hosts. Allowed into the
# inventory only when explicitly enabled (tests, demos, local trials).
DOCUMENTATION_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


class ScopeError(ValueError):
    """Raised when a target is not an acceptable single IP address."""


def parse_ip(raw: str) -> IPAddress:
    """Parse a single IPv4/IPv6 address, normalising IPv4-mapped IPv6 to IPv4."""
    text = (raw or "").strip()
    if not text:
        raise ScopeError("empty target")
    if "/" in text:
        raise ScopeError(f"{text!r}: CIDR ranges are not supported yet (planned for v0.4.0)")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise ScopeError(
            f"{text!r}: not an IP address (hostnames are not supported yet; planned for v0.4.0)"
        ) from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
        raise ScopeError(f"{text!r}: scoped IPv6 addresses are not allowed")
    return ip


def is_documentation(ip: IPAddress) -> bool:
    return any(ip in net for net in DOCUMENTATION_NETS)


def parse_scope_target(raw: str, *, allow_documentation: bool = False) -> IPAddress:
    """Validate a target for admission into the monitored inventory."""
    ip = parse_ip(raw)
    if is_documentation(ip):
        if allow_documentation:
            return ip
        raise ScopeError(f"{ip}: documentation address (RFC 5737/3849), not a real host")
    # is_global alone admits e.g. some multicast ranges, so check explicitly too.
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise ScopeError(
            f"{ip}: not a public, globally routable address "
            "(private, loopback, link-local, multicast, reserved and shared ranges are refused)"
        )
    return ip
