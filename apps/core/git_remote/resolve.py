"""Resolve the host of a repository and refuse it unless every address is public."""

import os
import queue
import re
import socket
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import InitVar, dataclass, field
from enum import StrEnum
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Any, NoReturn

from contracts.remotes import Remote

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network
Resolver = Callable[..., Iterable[tuple[Any, ...]]]

MAX_ADDRESSES = 16
EXTRA_BLOCKED_ENV = "GIT_EXTRA_BLOCKED_CIDRS"
"""Ranges that look public but lead inside, separated by commas or spaces.

Examples are the site's own public address, its IPv6 network and the NAT64
prefix of its provider.
"""

EXTRA_BLOCKED: tuple[IPv4Network, ...] = (
    # Azure answers metadata requests on this public-looking address.
    IPv4Network("168.63.129.16/32"),
    # The former 6to4 relay anycast range.
    IPv4Network("192.88.99.0/24"),
)

BLOCKED_IPV4_CIDRS: tuple[IPv4Network, ...] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv4Network("100.64.0.0/10"),
    IPv4Network("169.254.0.0/16"),
    IPv4Network("127.0.0.0/8"),
    IPv4Network("0.0.0.0/8"),
    IPv4Network("192.0.0.0/24"),
    IPv4Network("198.18.0.0/15"),
    IPv4Network("224.0.0.0/4"),
    IPv4Network("240.0.0.0/4"),
    *EXTRA_BLOCKED,
)
"""The ranges for a network policy. ``is_public`` refuses all of them as well."""

_GLOBAL_UNICAST = IPv6Network("2000::/3")
# Parts of it that are not the public internet. ``is_global`` does not know all of
# them in every Python version.
_BLOCKED_IPV6_CIDRS = (
    # Protocol assignments, among them Teredo, which carries an IPv4 address.
    IPv6Network("2001::/23"),
    # Documentation.
    IPv6Network("2001:db8::/32"),
    IPv6Network("3fff::/20"),
    # 6to4, which carries an IPv4 address.
    IPv6Network("2002::/16"),
)

# getaddrinfo cannot be cancelled, so a stuck lookup keeps its place until the
# system gives up. At most four run at once. Their threads are daemons, so a stuck
# one never keeps the process from ending.
_LOOKUPS = threading.BoundedSemaphore(4)
_SEAL = object()


class RefusalReason(StrEnum):
    """Why a host was refused. For logs only: it tells an internal name from an unknown one."""

    NO_ANSWER = "no_answer"
    BLOCKED_ADDRESS = "blocked_address"
    TOO_MANY_ADDRESSES = "too_many_addresses"
    DEADLINE = "deadline"


class ExtraBlockedError(ValueError):
    """``GIT_EXTRA_BLOCKED_CIDRS`` holds something that is not a network."""


class HostRefused(Exception):
    """The host cannot be used. The text is the same whatever the reason."""

    def __init__(self, reason: RefusalReason) -> None:
        super().__init__("the repository host does not resolve to a public address")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class PinnedRemote:
    """A remote with the addresses that passed the check.

    Only ``resolve_public`` makes one. It cannot be copied or pickled, because it
    is worthless after a minute.
    """

    remote: Remote
    addresses: tuple[IPAddress, ...]
    resolved_at: float = field(repr=False)
    seal: InitVar[object]

    def __post_init__(self, seal: object) -> None:
        if seal is not _SEAL:
            raise TypeError("only resolve_public makes a PinnedRemote")

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError("a PinnedRemote must not be stored: resolve the host again")


def extra_blocked_from_env(
    environ: Mapping[str, str] | None = None,
) -> tuple[IPNetwork, ...]:
    """Read ``GIT_EXTRA_BLOCKED_CIDRS``. An entry that is not a network raises."""
    text = (os.environ if environ is None else environ).get(EXTRA_BLOCKED_ENV, "")
    networks: list[IPNetwork] = []
    for entry in re.split(r"[,\s]+", text):
        if not entry:
            continue
        try:
            networks.append(ip_network(entry))
        except ValueError as error:
            raise ExtraBlockedError(f"{EXTRA_BLOCKED_ENV}: {error}") from None
    return tuple(networks)


def is_public(address: IPAddress, extra_blocked: Iterable[IPNetwork] = ()) -> bool:
    """Return whether ``address`` lies on the public internet.

    ``ipaddress.is_global`` alone also accepts multicast, NAT64 and other forms
    that lead to a private IPv4 address.
    """
    blocked = tuple(_unmapped(network) for network in extra_blocked)
    if _in_any(address, blocked):
        return False
    if isinstance(address, IPv6Address):
        if address.scope_id is not None:
            return False
        if address.ipv4_mapped is None:
            return (
                address in _GLOBAL_UNICAST
                and address.is_global
                and not _in_any(address, _BLOCKED_IPV6_CIDRS)
            )
        address = address.ipv4_mapped
    return (
        address.is_global
        and not _in_any(address, BLOCKED_IPV4_CIDRS)
        and not _in_any(address, blocked)
    )


def _unmapped(network: IPNetwork) -> IPNetwork:
    """Turn a range of IPv4-mapped addresses into the IPv4 range it stands for."""
    if isinstance(network, IPv6Network):
        first = network.network_address.ipv4_mapped
        if first is not None:
            return IPv4Network((first, network.prefixlen - 96))
    return network


def _in_any(address: IPAddress, networks: Iterable[IPNetwork]) -> bool:
    # ``in`` is False for a network of the other IP version.
    return any(address in network for network in networks)


def resolve_public(
    remote: Remote,
    *,
    extra_blocked: Iterable[IPNetwork] | None = None,
    resolver: Resolver | None = None,
    deadline_s: float = 5,
) -> PinnedRemote:
    """Look the host up now and return its addresses, or raise ``HostRefused``.

    One blocked address refuses the host even when others are public. Nothing is
    cached. ``extra_blocked`` defaults to ``GIT_EXTRA_BLOCKED_CIDRS``, so a caller
    cannot forget the setting.
    """
    blocked = extra_blocked_from_env() if extra_blocked is None else extra_blocked
    lookup = socket.getaddrinfo if resolver is None else resolver
    # Taken before the lookup, so a slow answer counts towards the age.
    started = time.monotonic()
    addresses = _look_up(lookup, remote, started + deadline_s)
    if not addresses:
        raise HostRefused(RefusalReason.NO_ANSWER)
    if len(addresses) > MAX_ADDRESSES:
        raise HostRefused(RefusalReason.TOO_MANY_ADDRESSES)
    blocked = tuple(blocked)
    if not all(is_public(address, blocked) for address in addresses):
        raise HostRefused(RefusalReason.BLOCKED_ADDRESS)
    return PinnedRemote(remote, addresses, started, _SEAL)


def _look_up(lookup: Resolver, remote: Remote, limit: float) -> tuple[IPAddress, ...]:
    answer: queue.SimpleQueue[tuple[IPAddress, ...]] = queue.SimpleQueue()

    def work() -> None:
        try:
            answer.put(_addresses(lookup, remote))
        except (OSError, ValueError):
            # UnicodeError and an address that does not parse are ValueErrors.
            answer.put(())
        finally:
            _LOOKUPS.release()

    if not _LOOKUPS.acquire(timeout=max(0, limit - time.monotonic())):
        raise HostRefused(RefusalReason.DEADLINE)
    try:
        threading.Thread(target=work, name="git-remote-dns", daemon=True).start()
    except RuntimeError:
        _LOOKUPS.release()
        raise
    try:
        return answer.get(timeout=max(0, limit - time.monotonic()))
    except queue.Empty:
        raise HostRefused(RefusalReason.DEADLINE) from None


def _addresses(lookup: Resolver, remote: Remote) -> tuple[IPAddress, ...]:
    answers = lookup(
        remote.host, remote.port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )
    found = {ip_address(answer[4][0]): None for answer in answers}
    return tuple(found)
