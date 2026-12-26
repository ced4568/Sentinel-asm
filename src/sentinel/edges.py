"""Classify hostname answers that fall outside the authorized inventory.

Used for report severity only. Nothing here adds targets or triggers lookups.
"""

from ipaddress import ip_network

from sentinel.scope import IPAddress

# ponytail: static lists, refreshed by hand at release time. Upgrade path: fetch
# the published lists (cloudflare.com/ips, api.github.com/meta) during the release.
SHARED_EDGES = {
    "Cloudflare": (
        "173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 "
        "108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 "
        "162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 "
        "2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 "
        "2a06:98c0::/29 2c0f:f248::/32"
    ),
    # Vercel publishes no full list: documented apex/anycast ranges plus the
    # 216.150.1.0/24 and 216.150.16.0/24 blocks (ARIN VERCEL-09 and VERCEL-08).
    "Vercel": "76.76.21.0/24 216.198.79.0/24 64.29.17.0/24 216.150.1.0/24 216.150.16.0/24",
    "GitHub Pages": "185.199.108.0/22 2606:50c0:8000::/46",
}
_EDGE_NETS = [
    (name, ip_network(cidr)) for name, cidrs in SHARED_EDGES.items() for cidr in cidrs.split()
]
# Explicit, so the result doesn't depend on the Python version's is_private rules.
_NON_PUBLIC = [
    ip_network(c)
    for c in (
        "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 "
        "::1/128 fc00::/7 fe80::/10"
    ).split()
]


def classify(ip: IPAddress) -> str:
    """Return 'edge:<provider>', 'non-public' or 'other'."""
    for name, net in _EDGE_NETS:
        if ip.version == net.version and ip in net:
            return f"edge:{name}"
    if any(ip.version == net.version and ip in net for net in _NON_PUBLIC):
        return "non-public"
    return "other"
