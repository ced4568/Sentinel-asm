"""Target validation: the single trust boundary for what Sentinel may look up.

Two levels:
- `parse_ip` — syntax only: a single IPv4/IPv6 address, nothing else. Used for
  legacy config/--target targets so nothing but a bare IP ever reaches a
  provider URL.
- `parse_scope_target` — inventory admission: `parse_ip` plus a public,
  globally routable address. Private, loopback, link-local, multicast,
  reserved, shared (CGNAT) and unspecified addresses are refused.

- `expand_cidr` / `resolve_hostname` — authorized scope entries (v0.4.0).
  A CIDR block expands to at most MAX_BLOCK_ADDRESSES addresses (IPv4 /24,
  IPv6 /120 or smaller), every one of which must pass `parse_scope_target`.
  A hostname never adds targets on its own: its addresses are only looked up
  if they are already authorized (an inventory asset or an authorized CIDR).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

MAX_BLOCK_ADDRESSES = 256  # IPv4 /24, IPv6 /120
MAX_LOOKUPS_PER_SCAN = 256
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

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
        raise ScopeError(
            f"{text!r}: a CIDR block, not a single address (use `sentinel scope add cidr`)"
        )
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise ScopeError(
            f"{text!r}: not an IP address (for hostnames use `sentinel scope add host`)"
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


def expand_cidr(raw: str, *, allow_documentation: bool = False) -> list[IPAddress]:
    """Expand an authorized CIDR block into its public addresses.

    Refuses (never truncates) blocks larger than MAX_BLOCK_ADDRESSES, host bits
    set, or any block containing an address that fails `parse_scope_target`.
    """
    text = (raw or "").strip()
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError:
        raise ScopeError(f"{text!r}: not a CIDR block (host bits must be zero)") from None
    if net.num_addresses > MAX_BLOCK_ADDRESSES:
        limit = "/24" if net.version == 4 else "/120"
        raise ScopeError(
            f"{net}: {net.num_addresses} addresses; blocks are limited to "
            f"{MAX_BLOCK_ADDRESSES} addresses ({limit} or smaller)"
        )
    # IPv4: skip network/broadcast (except /31, /32). IPv6 has no broadcast: keep all.
    use_hosts = net.version == 4 and net.num_addresses > 2
    addresses: list[IPAddress] = list(net.hosts() if use_hosts else net)
    for ip in addresses:
        parse_scope_target(str(ip), allow_documentation=allow_documentation)
    return addresses


def parse_hostname(raw: str) -> str:
    """Validate a DNS hostname (not an IP literal, not a wildcard)."""
    name = (raw or "").strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise ScopeError(f"{name!r}: an IP address, not a hostname; use `sentinel asset add`")
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(_HOST_LABEL.match(x) for x in labels):
        raise ScopeError(f"{raw!r}: not a valid hostname")
    return name


Resolver = Callable[[str], list[str]]

DNS_TIMEOUT_SECONDS = 5
_MAX_ANSWERS = 64
_MAX_ANSWER_BYTES = 16384
# Environment the resolver child keeps: what libc's resolver reads, nothing else
# (in particular never SHODAN_API_KEY).
_RESOLVER_ENV = ("PATH", "LOCALDOMAIN", "RES_OPTIONS", "HOSTALIASES", "LANG", "LC_ALL")
# Runs in a separate, isolated interpreter (-I -S) so a stalled getaddrinfo can be
# killed. Prints a JSON list of address strings, or {"error": "<exception class>"}.
_RESOLVER_CHILD = (
    "import json, socket, sys\n"
    "try:\n"
    "    infos = socket.getaddrinfo(sys.argv[1], None, type=socket.SOCK_STREAM)\n"
    "except OSError as exc:\n"
    "    print(json.dumps({'error': exc.__class__.__name__}))\n"
    "else:\n"
    "    print(json.dumps(sorted({str(i[4][0]) for i in infos})))\n"
)


def system_resolver(name: str, timeout_s: float = DNS_TIMEOUT_SECONDS) -> list[str]:
    """Resolve `name` with the system resolver, killed after `timeout_s` seconds.

    getaddrinfo cannot be cancelled from a thread, so a thread with a timeout would
    return while the lookup kept running. Instead the lookup runs in a child
    process; on timeout subprocess.run kills it (SIGKILL) and reaps it before
    raising, so no resolver work outlives the deadline. Cost: one short-lived
    interpreter per hostname (tens of milliseconds).
    """
    if timeout_s <= 0:
        raise ScopeError(f"{name}: not resolved (scan time budget exhausted)")
    env = {k: os.environ[k] for k in _RESOLVER_ENV if k in os.environ}
    try:
        proc = subprocess.run(  # noqa: S603  (fixed argv, no shell; name is validated)
            [sys.executable, "-I", "-S", "-c", _RESOLVER_CHILD, name],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_s,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ScopeError(f"{name}: DNS resolution timed out after {timeout_s:g}s") from None
    except OSError as exc:
        raise ScopeError(
            f"{name}: DNS resolver could not start ({exc.__class__.__name__})"
        ) from None
    return _parse_resolver_output(name, proc.returncode, proc.stdout)


def _parse_resolver_output(name: str, returncode: int, stdout: bytes) -> list[str]:
    """Validate the child's answer. Anything unexpected is an error, never 'no addresses'."""
    bad = ScopeError(f"{name}: DNS resolver returned an invalid answer")
    if returncode != 0 or len(stdout) > _MAX_ANSWER_BYTES:
        raise bad
    try:
        data = json.loads(stdout)
    except ValueError:
        raise bad from None
    if isinstance(data, dict) and isinstance(data.get("error"), str):
        cls = data["error"] if data["error"].isidentifier() else "error"
        raise ScopeError(f"{name}: DNS resolution failed ({cls})")
    if not isinstance(data, list) or len(data) > _MAX_ANSWERS:
        raise bad
    if not all(isinstance(x, str) for x in data):
        raise bad
    return data


def resolve_hostname(name: str, resolver: Resolver = system_resolver) -> list[IPAddress]:
    """Resolve a hostname to canonical addresses. Authorization is checked by the caller."""
    addresses = []
    for raw in resolver(name):
        try:
            addresses.append(parse_ip(raw))
        except ScopeError:
            continue  # scoped/garbage answers are dropped, never looked up
    return sorted(set(addresses), key=lambda ip: (ip.version, int(ip)))
