"""Protected-infrastructure allowlist (PRD 5.1). Enforced in code, never delegated to the LLM.

Used at proposal time here and must be called again at execution time by the containment service.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

from app.security.validators import is_public_unicast, parse_ip

# Well-known public resolvers that must never be blocked.
PROTECTED_DNS = frozenset(
    {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112"}
)


def parse_ip_list(csv: str) -> list[str]:
    return [item.strip() for item in csv.split(",") if item.strip()]


def protected_reason(
    value: str,
    *,
    session_ips: Iterable[str] = (),
    extra_protected: Iterable[str] = (),
) -> str | None:
    """Return why `value` may not be blocked, or None if it is an eligible public address."""
    try:
        ip = parse_ip(value)
    except ValueError:
        return "not a valid IP address"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    text = str(ip)
    if text in PROTECTED_DNS:
        return "critical public DNS resolver"
    if ip.is_loopback:
        return "loopback address"
    if ip.is_link_local:
        return "link-local address"
    if ip.is_private:
        return "private (RFC1918/ULA) address"
    if not is_public_unicast(ip):
        return "non-public/multicast/reserved address"
    if text in {_norm(x) for x in session_ips}:
        return "operator's own session IP"
    if text in {_norm(x) for x in extra_protected}:
        return "configured protected IP"
    return None


def _norm(value: str) -> str:
    try:
        return str(parse_ip(value))
    except ValueError:
        return value
