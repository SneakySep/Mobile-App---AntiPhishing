"""SSRF guard.

Every outbound connection the scanner makes goes through `resolve_and_validate`
first. The check is done on the *resolved IP*, not the hostname, because a
hostname is attacker-controlled and can resolve to 127.0.0.1.

Two layers:
  1. Literal check — the hostname itself is an IP or a known-bad name.
  2. DNS check — resolve A/AAAA and reject if any answer is in a blocked range.
     We then connect to the validated IP with the Host header preserved, so a
     DNS-rebinding race cannot swap the address between check and connect.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpcore

from app.core.errors import BlockedTargetError, UnresolvableHostError
from app.core.logging import get_logger

log = get_logger(__name__)

BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),      # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),     # link-local / cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),        # multicast
    ipaddress.ip_network("240.0.0.0/4"),        # reserved
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),           # unique local
    ipaddress.ip_network("fe80::/10"),          # link-local
    ipaddress.ip_network("ff00::/8"),           # multicast
    ipaddress.ip_network("64:ff9b::/96"),       # NAT64
    ipaddress.ip_network("2001:db8::/32"),      # documentation
)

BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)

BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".intranet",
    ".lan",
    ".home.arpa",
    ".in-addr.arpa",
    ".ip6.arpa",
    ".onion",
)


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_blocked_ip(ip.ipv4_mapped)
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        return True
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    return any(ip in network for network in BLOCKED_NETWORKS)


def validate_hostname(host: str) -> None:
    """Reject obviously internal hostnames before any DNS work."""
    lowered = host.strip().lower().rstrip(".")
    if not lowered:
        raise BlockedTargetError("Empty hostname.")
    if lowered in BLOCKED_HOSTNAMES:
        raise BlockedTargetError(f"Blocked hostname: {lowered}")
    if any(lowered.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise BlockedTargetError(f"Blocked internal hostname: {lowered}")

    # Literal IP in the hostname position.
    try:
        literal = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return
    if is_blocked_ip(literal):
        raise BlockedTargetError(f"Blocked IP literal: {lowered}")


async def resolve_host(host: str, *, timeout: float = 3.0) -> list[str]:
    """Resolve A/AAAA records, returning validated public IP strings."""
    validate_hostname(host)

    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]

    addresses: list[str] = []
    for record_type in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(host, record_type, raise_on_no_answer=False)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            continue
        except (dns.exception.Timeout, dns.resolver.NoNameservers):
            log.warning("dns_resolution_failed", host=host, record_type=record_type)
            continue
        except Exception as exc:  # noqa: BLE001
            log.warning("dns_unexpected_error", host=host, error=str(exc))
            continue
        if answer.rrset is None:
            continue
        for rr in answer:
            addresses.append(rr.address)

    if not addresses:
        # Fall back to the system resolver (some container DNS setups block
        # direct 1.1.1.1 access). Still validated below.
        try:
            # getaddrinfo is blocking; run it off the event loop so one slow
            # resolver answer cannot stall every concurrent scan.
            infos = await asyncio.to_thread(
                socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP
            )
            addresses = sorted({info[4][0] for info in infos})
        except socket.gaierror:
            raise UnresolvableHostError(f"Could not resolve host: {host}") from None

    if not addresses:
        raise UnresolvableHostError(f"Could not resolve host: {host}")

    validated: list[str] = []
    for address in addresses:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue
        if is_blocked_ip(ip):
            raise BlockedTargetError(
                f"Host {host} resolves to a blocked address ({address})."
            )
        validated.append(address)

    if not validated:
        raise UnresolvableHostError(f"No public address for host: {host}")

    return validated


async def resolve_and_validate(host: str, *, timeout: float = 3.0) -> str:
    """Return a single validated IP to connect to."""
    addresses = await resolve_host(host, timeout=timeout)
    return addresses[0]


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """An httpcore network backend that connects to a pre-validated IP.

    This closes the DNS-rebinding window described in the module docstring.
    httpcore normally resolves the hostname again at connect time, so an
    attacker who controls the DNS answer can return a public IP for our
    validation lookup and an internal IP for the connect that follows. By
    registering the validated IP for a host, every socket for that host is
    opened against the address we actually checked.

    The TLS layer is unaffected: httpcore still uses the request's hostname for
    the SNI and certificate check, so pinning the socket does not weaken TLS.
    """

    def __init__(self) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._pins: dict[str, str] = {}

    def pin(self, host: str, ip: str) -> None:
        """Force connections for ``host`` to go to ``ip``."""
        self._pins[host.lower()] = ip

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object | None = None,
    ) -> httpcore.AsyncNetworkStream:
        target = self._pins.get(host.lower(), host)
        return await self._inner.connect_tcp(
            target,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: object | None = None,
    ) -> httpcore.AsyncNetworkStream:
        return await self._inner.connect_unix_socket(
            path, timeout=timeout, socket_options=socket_options
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


__all__ = [
    "PinnedNetworkBackend",
    "resolve_and_validate",
    "resolve_host",
    "validate_hostname",
]
