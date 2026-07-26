"""IP address helpers."""

from __future__ import annotations

import ipaddress

# Explicit RFC1918 + loopback + link-local. Avoid ipaddress.is_private alone:
# Python 3.13+ treats RFC5737 documentation nets (TEST-NET) as private, which
# would break sample logs and exclude_private_ips demos using 203.0.113.0/24.
_V4_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)


def is_private_ip(ip: str | None) -> bool:
    """True for RFC1918, loopback, link-local, unique-local (IPv6), unspecified.

    Documentation addresses (RFC5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    are **not** treated as private.
    """
    if not ip:
        return False
    text = ip.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return False

    if addr.version == 4:
        return any(addr in net for net in _V4_PRIVATE_NETS)

    return bool(
        addr.is_private  # ULA fc00::/7 etc.
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
    )
