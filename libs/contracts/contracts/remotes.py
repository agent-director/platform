"""The address of a git repository, parsed without touching the network.

``parse_remote`` accepts one narrow form of ``https`` and ``ssh`` address and
refuses everything else. It says nothing about where the host leads: resolve the
name with ``git_remote`` before every connection.

A refusal never repeats the address, because a refused address may hold a
password.

This module imports only the standard library.
"""

import re
from dataclasses import dataclass
from typing import Literal

RemoteScheme = Literal["https", "ssh"]

MAX_REMOTE_LENGTH = 2048
_MAX_HOST_LENGTH = 253
_DEFAULT_PORTS: dict[RemoteScheme, int] = {"https": 443, "ssh": 22}

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
# The last label starts with a letter, which no form of a numeric address does.
_LAST_LABEL = r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_SEGMENT = r"(?!-)(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._~+@:=,-]+"
_REMOTE = re.compile(
    r"(?P<scheme>https|ssh)://"
    r"(?:(?P<user>[A-Za-z0-9_][A-Za-z0-9._-]*)@)?"
    rf"(?P<host>(?:{_LABEL}\.)+{_LAST_LABEL})"
    r"(?::(?P<port>[1-9][0-9]{0,4}))?"
    rf"(?P<path>(?:/{_SEGMENT})+)/?"
)
_SCP_FORM = re.compile(
    r"[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9.-]+:(?!//).*", re.DOTALL
)

# Names that lead into this machine, this cluster or the local network.
_PRIVATE_SUFFIXES = (
    "localhost",
    "local",
    "internal",
    "svc",
    "cluster.local",
    "home.arpa",
    "arpa",
)


class RemoteAddressError(ValueError):
    """The text is not a repository address that the platform accepts."""


@dataclass(frozen=True, slots=True)
class Remote:
    """A parsed repository address. ``str()`` gives the form to store."""

    scheme: RemoteScheme
    user: str | None
    host: str
    port: int
    path: str

    def __post_init__(self) -> None:
        # A Remote built by hand obeys the same rules as a parsed one.
        if _fields(str(self)) != (
            self.scheme,
            self.user,
            self.host,
            self.port,
            self.path,
        ):
            raise RemoteAddressError("the parts do not form a repository address")

    def __str__(self) -> str:
        user = "" if self.user is None else f"{self.user}@"
        port = "" if self.port == _DEFAULT_PORTS.get(self.scheme) else f":{self.port}"
        return f"{self.scheme}://{user}{self.host}{port}{self.path}"


def parse_remote(text: str) -> Remote:
    """Return the parsed address, or raise ``RemoteAddressError``."""
    return Remote(*_fields(text))


def _fields(text: str) -> tuple[RemoteScheme, str | None, str, int, str]:
    if len(text) > MAX_REMOTE_LENGTH:
        raise RemoteAddressError(
            f"a repository address has at most {MAX_REMOTE_LENGTH} characters"
        )
    match = _REMOTE.fullmatch(text)
    if match is None:
        if _SCP_FORM.fullmatch(text):
            raise RemoteAddressError(
                "write the address as ssh://git@host/path, not git@host:path"
            )
        raise RemoteAddressError(
            "a repository address is https://host/path or ssh://git@host/path, with a"
            " full host name and without a password, query, fragment or escape"
        )
    scheme: RemoteScheme = "https" if match["scheme"] == "https" else "ssh"
    user = match["user"]
    if scheme == "https" and user is not None:
        raise RemoteAddressError("an https address must not name a user")
    host = match["host"].lower()
    if len(host) > _MAX_HOST_LENGTH:
        raise RemoteAddressError("the host name is too long")
    if any(host.endswith(f".{suffix}") for suffix in _PRIVATE_SUFFIXES):
        raise RemoteAddressError("the host name belongs to a private network")
    port = int(match["port"]) if match["port"] else _DEFAULT_PORTS[scheme]
    if port > 65535:
        raise RemoteAddressError("the port must be between 1 and 65535")
    return scheme, user, host, port, match["path"]
