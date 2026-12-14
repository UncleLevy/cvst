"""Safety checks applied before any scanner touches the network.

CVST runs on a server on behalf of several users, so a scan target must not be
usable to reach the server's own loopback services or cloud metadata endpoints.
Private LAN ranges stay allowed because scanning internal networks is a core use.

IPv6 gets extra care because many addresses *embed* an IPv4 address (IPv4-mapped
``::ffff:a.b.c.d``, NAT64 ``64:ff9b::/96``, 6to4, Teredo). Those are unwrapped and
checked as the IPv4 address they really point at, so ``::ffff:169.254.169.254``
cannot be used to dodge the metadata block.
"""
import ipaddress
import socket

from django.conf import settings

# IPv6 metadata / link-local endpoints that are not covered by `is_link_local`.
_BLOCKED_V6_NETWORKS = [
    ipaddress.ip_network("fd00:ec2::/32"),  # AWS IPv6 instance metadata (fd00:ec2::254)
    ipaddress.ip_network("fe80::/10"),  # link-local
]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class TargetNotAllowed(ValueError):
    """Raised when a target resolves somewhere scanners must not go."""


def _embedded_ipv4(ip):
    """The IPv4 address an IPv6 address wraps, if any."""
    if ip.version != 6:
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip in _NAT64:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]  # (server, client): the client is the reachable peer
    return None


def _blocked_reason(ip) -> str | None:
    # Loopback first: Python also files ::1 under "reserved", which would hide the opt-in flag.
    if ip.is_loopback:
        if settings.CVST_ALLOW_LOOPBACK_TARGETS:
            return None
        return "loopback targets are disabled (set CVST_ALLOW_LOOPBACK_TARGETS=True to test your own machine)"
    if ip.is_link_local:  # includes 169.254.169.254 cloud metadata
        return "link-local / cloud metadata addresses are never scanned"
    if ip.version == 6 and any(ip in net for net in _BLOCKED_V6_NETWORKS):
        return "link-local / cloud metadata addresses are never scanned"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return "multicast, unspecified and reserved addresses are not scannable"
    return None


def _check_ip(ip) -> None:
    # An address that wraps an IPv4 address is judged by the IPv4 address it points at.
    reason = _blocked_reason(_embedded_ipv4(ip) or ip)
    if reason:
        raise TargetNotAllowed(f"Target {ip} refused: {reason}.")


def assert_scannable(host: str) -> None:
    """Raise TargetNotAllowed if `host` (IP, CIDR range or hostname) is off limits."""
    if not host:
        raise TargetNotAllowed("Empty target.")
    host = host.strip("[]")

    if "/" in host:
        net = ipaddress.ip_network(host, strict=False)
        _check_ip(net.network_address)
        _check_ip(net.broadcast_address)
        if net.version == 6 and any(net.overlaps(blocked) for blocked in _BLOCKED_V6_NETWORKS):
            raise TargetNotAllowed(f"Target {host} refused: it overlaps link-local / metadata space.")
        return

    try:
        _check_ip(ipaddress.ip_address(host))
        return
    except TargetNotAllowed:
        raise
    except ValueError:
        pass  # a hostname: resolve it below

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"Could not resolve {host!r}: {exc}") from exc
    for info in infos:
        _check_ip(ipaddress.ip_address(info[4][0].split("%")[0]))  # drop any IPv6 zone id


def resolve_addresses(host: str) -> dict[int, str]:
    """First IPv4 and first IPv6 address a hostname resolves to: {4: '1.2.3.4', 6: '2001:db8::1'}."""
    found: dict[int, str] = {}
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise TargetNotAllowed(f"Could not resolve {host!r}: {exc}") from exc
    for info in infos:
        addr = info[4][0].split("%")[0]
        found.setdefault(6 if ":" in addr else 4, addr)
    return found
