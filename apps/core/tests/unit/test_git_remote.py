"""git reaches public addresses only, and only the ones that were checked.

No test leaves this machine: names are answered by a fake resolver, and git and
ssh connect to listeners on 127.0.0.1. Host names end in ``.test``, which no DNS
server answers.
"""

import copy
import datetime
import gzip
import hashlib
import os
import pickle
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import IPv6Address, ip_address, ip_network
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typing_extensions import override

from contracts.remotes import Remote, parse_remote
from git_remote import command, resolve
from git_remote.command import (
    GitError,
    GitErrorReason,
    GitResult,
    HttpsToken,
    SshFiles,
    create_bare,
    git_command,
    run_git,
)
from git_remote.resolve import (
    BLOCKED_IPV4_CIDRS,
    HostRefused,
    PinnedRemote,
    RefusalReason,
    extra_blocked_from_env,
    is_public,
    resolve_public,
)

HOST = "git.example.test"
REMOTE = parse_remote(f"https://{HOST}/o/r.git")
SSH_REMOTE = parse_remote(f"ssh://git@{HOST}/o/r.git")
PUBLIC = "140.82.121.4"
PUBLIC_6 = "2606:4700::6810:84e5"
SHA = "1" * 40

# Far above what anything here needs, because a process can need seconds to start on a busy
# machine. It only ends a wait that would never end.
HANG_LIMIT_S = 60


@pytest.fixture(autouse=True)
def _patient_version_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """The check of git's version has a shorter limit of its own, whatever a test passes."""
    # Scaled, not replaced, so that a limit of zero in the code still fails the tests.
    monkeypatch.setattr(command, "_PROBE_S", 6 * command._PROBE_S)


@pytest.fixture(autouse=True)
def _no_real_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("a test asked the real resolver")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.delenv(resolve.EXTRA_BLOCKED_ENV, raising=False)


def answering(*addresses: str) -> Callable[..., list[tuple[Any, ...]]]:
    def lookup(host: str, port: int, **_kwargs: object) -> list[tuple[Any, ...]]:
        assert host == HOST
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))
            for address in addresses
        ]

    return lookup


def pin(remote: Remote, *addresses: str, age_s: float = 0) -> PinnedRemote:
    """The test-only way around the check: ties a name to any address."""
    return PinnedRemote(
        remote,
        tuple(ip_address(address) for address in addresses),
        time.monotonic() - age_s,
        resolve._SEAL,
    )


# --- resolve ---------------------------------------------------------------

_BLOCKED = [
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "127.0.0.1",
    "0.0.0.0",
    "100.64.0.1",
    "100.100.100.200",
    "169.254.169.254",
    "192.0.0.9",
    "192.0.0.192",
    "192.0.2.1",
    "192.88.99.1",
    "168.63.129.16",
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::10.0.0.1",
    "::ffff:10.0.0.1",
    "::ffff:168.63.129.16",
    "::ffff:224.0.0.1",
    "64:ff9b::a00:1",
    "64:ff9b::808:808",
    "64:ff9b:1::a00:1",
    "fe80::1",
    "fe80::1%1",
    "fec0::1",
    "fd00:ec2::254",
    "fd7a:115c:a1e0::1",
    "ff02::1",
    "2001:db8::1",
    "2001:0:a00:1::",
    "2002:a00:1::",
    "2002:808:808::",
    f"{PUBLIC_6}%1",
]


@pytest.mark.parametrize("address", _BLOCKED)
def test_resolve_refuses_an_address_that_is_not_public(address: str) -> None:
    assert not is_public(ip_address(address))
    with pytest.raises(HostRefused) as caught:
        resolve_public(REMOTE, resolver=answering(address))
    assert caught.value.reason is RefusalReason.BLOCKED_ADDRESS


@pytest.mark.parametrize("address", [PUBLIC, "8.8.8.8", f"::ffff:{PUBLIC}", PUBLIC_6])
def test_resolve_accepts_a_public_address(address: str) -> None:
    pinned = resolve_public(REMOTE, resolver=answering(address, address))
    assert pinned.remote is REMOTE
    assert pinned.addresses == (ip_address(address),)


@pytest.mark.parametrize(
    "address",
    ["2002:808:808::", "2001:0:808:808::", "2001:1ff::1", "2001:db8::1", "3fff::1"],
)
def test_resolve_refuses_ipv6_ranges_whatever_the_standard_library_says(
    address: str,
) -> None:
    # Python 3.12.3, for one, calls 3fff::1 global.
    class Claimed(IPv6Address):
        is_global = True

    assert is_public(Claimed(PUBLIC_6))
    assert is_public(Claimed("2001:200::1"))
    assert not is_public(Claimed(address))


def test_resolve_refuses_every_range_of_the_network_policy_list() -> None:
    for network in BLOCKED_IPV4_CIDRS:
        assert not is_public(network.network_address), network
        assert not is_public(network.broadcast_address), network


@pytest.mark.parametrize(
    "addresses", [(PUBLIC, "10.0.0.1"), ("10.0.0.1", PUBLIC), (PUBLIC, "::1")]
)
def test_resolve_refuses_a_mixed_answer(addresses: tuple[str, ...]) -> None:
    with pytest.raises(HostRefused) as caught:
        resolve_public(REMOTE, resolver=answering(*addresses))
    assert caught.value.reason is RefusalReason.BLOCKED_ADDRESS


def test_resolve_refuses_an_extra_range(monkeypatch: pytest.MonkeyPatch) -> None:
    extra = (ip_network("140.82.0.0/16"), ip_network("2606:4700::/32"))
    for address in (PUBLIC, PUBLIC_6, f"::ffff:{PUBLIC}"):
        assert is_public(ip_address(address))
        assert not is_public(ip_address(address), extra)
        with pytest.raises(HostRefused):
            resolve_public(REMOTE, resolver=answering(address), extra_blocked=extra)
    # A caller that passes nothing still gets the setting of the environment.
    monkeypatch.setenv(resolve.EXTRA_BLOCKED_ENV, "203.0.113.7, 140.82.0.0/16")
    with pytest.raises(HostRefused):
        resolve_public(REMOTE, resolver=answering(PUBLIC))


def test_resolve_reads_a_range_of_mapped_addresses_as_ipv4() -> None:
    address = ip_address(PUBLIC)
    for text in (f"::ffff:{PUBLIC}/128", "::ffff:140.82.0.0/112"):
        extra = extra_blocked_from_env({resolve.EXTRA_BLOCKED_ENV: text})
        assert not is_public(address, extra)
        assert not is_public(ip_address(f"::ffff:{PUBLIC}"), extra)
        assert is_public(ip_address("8.8.8.8"), extra)
    assert is_public(address, (ip_network("2000::/3"), ip_network("::/64")))


def test_resolve_reads_the_extra_ranges_strictly() -> None:
    name = resolve.EXTRA_BLOCKED_ENV
    assert extra_blocked_from_env({}) == ()
    assert extra_blocked_from_env({name: " 203.0.113.7,2606:4700::/32\n"}) == (
        ip_network("203.0.113.7/32"),
        ip_network("2606:4700::/32"),
    )
    for text in ("example.com", "10.0.0.0/33", "10.0.0.1/8", "1.2.3.4;5.6.7.8"):
        with pytest.raises(ValueError, match=name):
            extra_blocked_from_env({name: text})


def test_resolve_asks_again_every_time() -> None:
    answers = iter([answering(PUBLIC), answering("10.0.0.1")])

    def changing(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        return next(answers)(*args, **kwargs)

    assert resolve_public(REMOTE, resolver=changing).addresses == (ip_address(PUBLIC),)
    with pytest.raises(HostRefused):
        resolve_public(REMOTE, resolver=changing)


def test_resolve_refuses_too_many_addresses() -> None:
    many = [f"140.82.121.{last}" for last in range(1, 18)]
    assert len(resolve_public(REMOTE, resolver=answering(*many[:16])).addresses) == 16
    with pytest.raises(HostRefused) as caught:
        resolve_public(REMOTE, resolver=answering(*many))
    assert caught.value.reason is RefusalReason.TOO_MANY_ADDRESSES


def test_resolve_gives_up_at_the_deadline() -> None:
    release = threading.Event()

    def slow(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        release.wait(HANG_LIMIT_S)
        return answering(PUBLIC)(*args, **kwargs)

    started = time.monotonic()
    try:
        with pytest.raises(HostRefused) as caught:
            resolve_public(REMOTE, resolver=slow, deadline_s=0.05)
        assert time.monotonic() - started < 30
    finally:
        release.set()
    assert caught.value.reason is RefusalReason.DEADLINE


def test_resolve_does_not_keep_the_process_alive() -> None:
    code = (
        "import time\n"
        "from contracts.remotes import parse_remote\n"
        "from git_remote import HostRefused, resolve_public\n"
        "try:\n"
        f"    resolve_public(parse_remote({str(REMOTE)!r}), deadline_s=0.05,\n"
        "        resolver=lambda *a, **k: time.sleep(600))\n"
        "except HostRefused as error:\n"
        "    print(error.reason)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)},
        capture_output=True,
        text=True,
        timeout=HANG_LIMIT_S,
        check=True,
    )
    assert result.stdout == "deadline\n"


def test_resolve_runs_four_lookups_at_once() -> None:
    release = threading.Event()

    def stuck(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        release.wait(HANG_LIMIT_S)
        return []

    try:
        for resolver in (stuck, stuck, stuck, stuck, answering(PUBLIC)):
            with pytest.raises(HostRefused) as caught:
                resolve_public(REMOTE, resolver=resolver, deadline_s=0.05)
            assert caught.value.reason is RefusalReason.DEADLINE
    finally:
        release.set()
    assert resolve_public(REMOTE, resolver=answering(PUBLIC)).addresses


def test_resolve_gives_the_same_text_for_a_blocked_and_an_unknown_host() -> None:
    def unknown(*_args: object, **_kwargs: object) -> list[tuple[Any, ...]]:
        raise socket.gaierror(8, "nodename nor servname provided")

    refusals: list[HostRefused] = []
    for resolver in (unknown, answering(), answering("10.0.0.1")):
        with pytest.raises(HostRefused) as caught:
            resolve_public(REMOTE, resolver=resolver)
        assert caught.value.__cause__ is None
        assert caught.value.__suppress_context__ or caught.value.__context__ is None
        refusals.append(caught.value)
    assert [refusal.reason for refusal in refusals] == [
        RefusalReason.NO_ANSWER,
        RefusalReason.NO_ANSWER,
        RefusalReason.BLOCKED_ADDRESS,
    ]
    assert len({(str(refusal), repr(refusal)) for refusal in refusals}) == 1


def test_resolve_alone_makes_a_pinned_remote() -> None:
    with pytest.raises(TypeError, match="only resolve_public"):
        PinnedRemote(REMOTE, (ip_address("10.0.0.1"),), time.monotonic(), object())
    pinned = pin(REMOTE, PUBLIC)
    with pytest.raises((TypeError, ValueError)):
        replace(pinned, resolved_at=time.monotonic())  # pyrefly: ignore[missing-argument]
    with pytest.raises(TypeError):
        copy.copy(pinned)
    with pytest.raises(TypeError):
        pickle.dumps(pinned)


# --- command line and environment --------------------------------------------

_SCRATCH = Path("/scratch")
_ALWAYS_ARGV = [
    "/bin/git",
    *("-c", "credential.helper="),
    *("-c", "core.hooksPath=/dev/null"),
    *("-c", "submodule.recurse=false"),
    *("-c", "fetch.recurseSubmodules=false"),
    *("-c", "transfer.bundleURI=false"),
    *("-c", "fetch.uriprotocols="),
    *("-c", "maintenance.auto=false"),
    *("-c", "gc.auto=0"),
    *("-c", "http.proxy=http://127.0.0.1:4321"),
]
_ALWAYS_ENV = {
    "PATH": "/bin",
    "HOME": "/scratch/home",
    "LANG": "C.UTF-8",
    "GIT_CEILING_DIRECTORIES": "/scratch",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_TERMINAL_PROMPT": "0",
}


def build(
    remote: Remote,
    addresses: list[str],
    args: list[str],
    *,
    git_dir: Path | None = None,
    auth: SshFiles | HttpsToken | None = None,
) -> tuple[list[str], dict[str, str]]:
    return git_command(
        remote,
        [ip_address(address) for address in addresses],
        git_dir,
        args,
        auth,
        scratch=_SCRATCH,
        git="/bin/git",
        search_path="/bin",
        closed_port=4321,
    )


def test_command_for_https() -> None:
    argv, env = build(REMOTE, [PUBLIC, PUBLIC_6], ["ls-remote", "--symref", "HEAD"])
    assert argv == [
        *_ALWAYS_ARGV,
        "-c",
        f"http.curloptResolve={HOST}:443:{PUBLIC},[{PUBLIC_6}]",
        "-c",
        f"http.curloptResolve={HOST}.:443:{PUBLIC},[{PUBLIC_6}]",
        "-c",
        "http.followRedirects=false",
        "-c",
        f"http.https://{HOST}:443/.proxy=",
        "ls-remote",
        "--symref",
        "--",
        str(REMOTE),
        "HEAD",
    ]
    assert env == {**_ALWAYS_ENV, "GIT_ALLOW_PROTOCOL": "https"}


def test_command_for_https_with_a_token() -> None:
    auth = HttpsToken("bot", "fake-value-for-test")
    remote = parse_remote(f"https://{HOST}:8443/o/r")
    refspec = "+refs/heads/*:refs/heads/*"
    argv, env = build(
        remote,
        [PUBLIC],
        ["fetch", "--prune", "--depth=1", refspec],
        git_dir=Path("/repo.git"),
        auth=auth,
    )
    assert argv[-7:] == [
        "--git-dir=/repo.git",
        "fetch",
        "--prune",
        "--depth=1",
        "--",
        str(remote),
        refspec,
    ]
    assert f"http.curloptResolve={HOST}:8443:{PUBLIC}" in argv
    assert env == {
        **_ALWAYS_ENV,
        "GIT_ALLOW_PROTOCOL": "https",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.https://{HOST}:8443/.extraHeader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {auth.basic()}",
    }
    assert not any(auth.token in word or auth.basic() in word for word in argv)
    assert auth.token not in repr(auth)


@pytest.mark.parametrize("port", [443, 8443])
def test_command_opens_the_pinned_origin_only(port: int) -> None:
    """Ask git itself which proxy and header it would use for an address."""
    remote = parse_remote(f"https://{HOST}:{port}/o/r.git")
    argv, env = build(remote, [PUBLIC], ["ls-remote"], auth=HttpsToken("bot", "token"))
    env["PATH"] = os.environ["PATH"]

    def setting(name: str, url: str) -> str:
        return subprocess.run(
            [
                "git",
                *argv[1 : argv.index("ls-remote")],
                "config",
                "--get-urlmatch",
                name,
                url,
            ],
            env={key: v for key, v in env.items() if key != "HOME"},
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()

    assert setting("http.proxy", str(remote)) == ""
    assert setting("http.extraHeader", str(remote)).startswith("Authorization: ")
    for other in (
        f"https://{HOST}:9443/o/r.git",
        f"https://x.{HOST}:{port}/o/r.git",
        f"https://10.0.0.5:{port}/o/r.git",
        f"http://{HOST}/o/r.git",
    ):
        assert setting("http.proxy", other) == "http://127.0.0.1:4321"
        assert setting("http.extraHeader", other) == ""


_SSH_FILES = SshFiles(Path("/keys/id"), Path("/keys/known_hosts"))


def test_command_for_ssh() -> None:
    argv, env = build(SSH_REMOTE, [PUBLIC_6], ["ls-remote"], auth=_SSH_FILES)
    assert argv == [*_ALWAYS_ARGV, "ls-remote", "--", str(SSH_REMOTE)]
    ssh = env.pop("GIT_SSH_COMMAND")
    assert env == {
        **_ALWAYS_ENV,
        "GIT_ALLOW_PROTOCOL": "ssh",
        "GIT_SSH_VARIANT": "ssh",
    }
    assert ssh == (
        f"ssh -F /dev/null -o HostName={PUBLIC_6} -o HostKeyAlias={HOST}"
        " -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/known_hosts"
        " -o GlobalKnownHostsFile=/dev/null -o KnownHostsCommand=none"
        " -o UpdateHostKeys=no -o IdentityFile=/keys/id -o IdentitiesOnly=yes"
        " -o IdentityAgent=none -o BatchMode=yes -o ConnectTimeout=10"
        " -o CanonicalizeHostname=no -o ProxyCommand=none -o ProxyJump=none"
        " -o ControlMaster=no -o ControlPath=none -o ForwardAgent=no"
        " -o PermitLocalCommand=no"
    )


@pytest.mark.parametrize("proxy", ["ProxyCommand x", "ProxyJump x"])
def test_command_ssh_options_are_in_force(tmp_path: Path, proxy: str) -> None:
    # The second -F wins, so these values apply wherever our options do not.
    hostile = tmp_path / "config"
    hostile.write_text(
        f"{proxy}\nHostName 127.0.0.1\nHostKeyAlias x\nStrictHostKeyChecking no\n"
        "UserKnownHostsFile /x\nGlobalKnownHostsFile /x\nKnownHostsCommand /x\n"
        "UpdateHostKeys yes\nIdentitiesOnly no\nIdentityAgent /x\nBatchMode no\n"
        "ConnectTimeout 99\nCanonicalizeHostname always\nControlMaster yes\n"
        "ControlPath /x\nForwardAgent yes\nPermitLocalCommand yes\n"
    )
    _, env = build(SSH_REMOTE, [PUBLIC], ["ls-remote"], auth=_SSH_FILES)
    printed = subprocess.run(
        [
            *shlex.split(env["GIT_SSH_COMMAND"]),
            *("-F", str(hostile), "-G", "-p", "2222", f"git@{HOST}"),
        ],
        capture_output=True,
        text=True,
        check=True,
        env={"PATH": os.environ["PATH"]},
    ).stdout
    words = [line.partition(" ") for line in printed.splitlines()]
    options = [(name, value) for name, _, value in words]
    values = dict(options)
    expected = {
        "user": "git",
        "hostname": PUBLIC,
        "port": "2222",
        "hostkeyalias": HOST,
        "stricthostkeychecking": "true",
        "userknownhostsfile": "/keys/known_hosts",
        "globalknownhostsfile": "/dev/null",
        "updatehostkeys": "false",
        "identitiesonly": "yes",
        "identityagent": "none",
        "batchmode": "yes",
        "connecttimeout": "10",
        "canonicalizehostname": "false",
        "controlmaster": "false",
        "forwardagent": "no",
        "permitlocalcommand": "no",
    }
    assert {name: values.get(name) for name in expected} == expected
    assert [value for name, value in options if name == "identityfile"] == ["/keys/id"]
    for name in ("proxycommand", "proxyjump", "controlpath", "knownhostscommand"):
        assert values.get(name, "none") == "none"


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["push"],
        ["clone"],
        ["-c", "http.proxy=http://10.0.0.1", "ls-remote"],
        ["ls-remote", "--upload-pack=x"],
        ["ls-remote", "--upload-pack", "x"],
        ["fetch", "--recurse-submodules"],
        ["fetch", "--recurse-sub"],
        ["fetch", "--multiple"],
        ["fetch", "--all"],
        ["fetch", "--filter=blob:none"],
        ["fetch", "--prune\n"],
        ["fetch", "--"],
        ["fetch", "main", "--upload-pack=x"],
        ["fetch", "https://10.0.0.1/a"],
        ["fetch", str(REMOTE)],
        ["fetch", "main\nother"],
        ["fetch", ""],
    ],
)
def test_command_refuses_arguments_it_does_not_know(args: list[str]) -> None:
    with pytest.raises(GitError) as caught:
        build(REMOTE, [PUBLIC], args, git_dir=Path("/repo.git"))
    assert caught.value.reason is GitErrorReason.UNSAFE_ARGUMENT


@pytest.mark.parametrize(
    ("remote", "auth"),
    [
        (REMOTE, _SSH_FILES),
        (SSH_REMOTE, None),
        (SSH_REMOTE, HttpsToken("bot", "token")),
        (SSH_REMOTE, SshFiles(Path("/keys/a b"), Path("/keys/known_hosts"))),
        (SSH_REMOTE, SshFiles(Path("/keys/id"), Path("/keys/%h"))),
        (SSH_REMOTE, SshFiles(Path("id"), Path("/keys/known_hosts"))),
    ],
)
def test_command_refuses_the_wrong_kind_of_auth(
    remote: Remote, auth: SshFiles | HttpsToken | None
) -> None:
    with pytest.raises(GitError) as caught:
        build(remote, [PUBLIC], ["ls-remote"], auth=auth)
    assert caught.value.reason is GitErrorReason.BAD_AUTH


@pytest.mark.parametrize(
    ("username", "token"), [("a:b", "t"), ("a", "t\nX-Header: 1"), ("", "t"), ("a", "")]
)
def test_command_refuses_a_token_that_breaks_the_header(
    username: str, token: str
) -> None:
    with pytest.raises(GitError) as caught:
        HttpsToken(username, token)
    assert caught.value.reason is GitErrorReason.BAD_AUTH


def test_command_needs_a_repository_to_fetch() -> None:
    with pytest.raises(GitError) as caught:
        build(REMOTE, [PUBLIC], ["fetch"])
    assert caught.value.reason is GitErrorReason.UNSAFE_REPOSITORY


# --- running git -------------------------------------------------------------


@pytest.fixture
def bare(tmp_path: Path) -> Path:
    path = tmp_path / "mirror.git"
    create_bare(path)
    return path


def replace_run(
    monkeypatch: pytest.MonkeyPatch, fake: Callable[..., GitResult]
) -> None:
    """Let ``fake`` answer for git, except when git is asked for its version."""
    run = command._run

    def choose(argv: list[str], *args: Any, **kwargs: Any) -> GitResult:
        answer = run if argv[1:] == ["version"] else fake
        return answer(argv, *args, **kwargs)

    monkeypatch.setattr(command, "_run", choose)


def _no_version_check(*_args: object) -> None:
    """Stands in for the check of git's version, which takes time before the test begins."""


@pytest.fixture
def no_git(bare: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test when git starts. ``bare`` exists by then."""

    def refuse(*_args: object, **_kwargs: object) -> GitResult:
        raise AssertionError("git was started")

    replace_run(monkeypatch, refuse)


@pytest.mark.usefixtures("no_git")
def test_command_refuses_an_old_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    now = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: now)
    monkeypatch.setattr(command, "_require_version", _no_version_check)
    for age_s in (61, -1):
        with pytest.raises(GitError) as caught:
            run_git(
                pin(REMOTE, PUBLIC, age_s=age_s),
                None,
                ["ls-remote"],
                timeout_s=HANG_LIMIT_S,
            )
        assert caught.value.reason is GitErrorReason.STALE


_HOSTILE_CONFIG = {
    "insteadOf": f'[url "https://127.0.0.1/"]\n\tinsteadOf = https://{HOST}/\n',
    "url proxy": f'[http "https://{HOST}"]\n\tproxy = http://127.0.0.1:1\n',
    "url redirects": f'[http "https://{HOST}"]\n\tfollowRedirects = true\n',
    "include": "[include]\n\tpath = /elsewhere\n",
    "includeIf": '[includeIf "gitdir:/"]\n\tpath = /elsewhere\n',
    "sshCommand": "[core]\n\tsshCommand = x\n",
    "remote vcs": '[remote "x"]\n\tvcs = ext\n',
    "worktree": "[core]\n\tworktree = x\n",
    "worktreeConfig": "[extensions]\n\tworktreeConfig = true\n",
    "partial clone": "[extensions]\n\tpartialClone = x\n",
    "one line": "[core] sshCommand = x\n",
    "continued": "[core]\n\tignorecase = true\\\n",
    "comment": "# comment\n",
    "carriage return": "[core]\r\n",
    "second value": "[core]\n\tbare = false\n",
    "beyond the limit": "\n" * 5000 + "[include]\n\tpath = /elsewhere\n",
    "not ascii": "[core]\n\tignorecase = trüe\n",
}


def _assert_unsafe(git_dir: Path) -> None:
    with pytest.raises(GitError) as caught:
        run_git(pin(REMOTE, PUBLIC), git_dir, ["fetch"], timeout_s=HANG_LIMIT_S)
    assert caught.value.reason is GitErrorReason.UNSAFE_REPOSITORY


@pytest.mark.usefixtures("no_git")
@pytest.mark.parametrize("name", _HOSTILE_CONFIG)
def test_command_refuses_a_hostile_configuration(bare: Path, name: str) -> None:
    with (bare / "config").open("a", encoding="utf-8", newline="") as file:
        file.write(_HOSTILE_CONFIG[name])
    _assert_unsafe(bare)


@pytest.mark.usefixtures("no_git")
@pytest.mark.parametrize(
    "name",
    [
        "objects/info/alternates",
        "config.worktree",
        "commondir",
        "hooks/reference-transaction",
    ],
)
def test_command_refuses_a_hostile_file(bare: Path, name: str) -> None:
    (bare / name).parent.mkdir(exist_ok=True)
    (bare / name).write_text("/elsewhere\n")
    _assert_unsafe(bare)


@pytest.mark.usefixtures("no_git")
@pytest.mark.parametrize("name", ["objects", "refs"])
def test_command_refuses_a_directory_that_leads_elsewhere(
    bare: Path, tmp_path: Path, name: str
) -> None:
    (bare / name).rename(tmp_path / name)
    (bare / name).symlink_to(tmp_path / name)
    _assert_unsafe(bare)


@pytest.mark.usefixtures("no_git")
def test_command_refuses_a_repository_made_elsewhere(
    tmp_path: Path, bare: Path
) -> None:
    link = tmp_path / "link.git"
    link.symlink_to(bare)
    _assert_unsafe(link)
    _assert_unsafe(tmp_path / "missing.git")
    _assert_unsafe(Path("mirror.git"))
    config = bare / "config"
    (tmp_path / "config").write_text(config.read_text())
    config.unlink()
    config.symlink_to(tmp_path / "config")
    _assert_unsafe(bare)
    config.unlink()
    config.write_text("[core]\n\trepositoryformatversion = 0\n")
    _assert_unsafe(bare)


def test_command_creates_only_new_repositories(bare: Path, tmp_path: Path) -> None:
    for path in (bare, tmp_path, Path("relative.git")):
        with pytest.raises(GitError) as caught:
            create_bare(path)
        assert caught.value.reason is GitErrorReason.UNSAFE_REPOSITORY


@dataclass
class Listener:
    """An https git server for HOST on 127.0.0.1, with one repository."""

    port: int
    redirect_to: str | None = None
    status: int = 200
    pack_uri: str | None = None
    connections: int = 0
    seen: list[tuple[str, str | None]] = field(default_factory=list)

    def remote(self, path: str = "/o/r.git") -> Remote:
        return parse_remote(f"https://{HOST}:{self.port}{path}")


def _pkt(text: str) -> bytes:
    return f"{len(text) + 4:04x}{text}".encode()


_ADVERTISEMENT = (
    _pkt("# service=git-upload-pack\n")
    + b"0000"
    + _pkt(f"{SHA} HEAD\0symref=HEAD:refs/heads/trunk agent=test\n")
    + _pkt(f"{SHA} refs/heads/trunk\n")
    + b"0000"
)


_ADVERTISEMENT_V2 = (
    _pkt("# service=git-upload-pack\n")
    + b"0000"
    + _pkt("version 2\n")
    + _pkt("ls-refs\n")
    + _pkt("fetch\n")
    + _pkt("object-format=sha1\n")
    + b"0000"
)


def _hostile_pack(uri: str) -> bytes:
    """An answer to ``fetch`` that sends the client to ``uri`` unasked."""
    pack = b"PACK" + (2).to_bytes(4) + (0).to_bytes(4)
    pack += hashlib.sha1(pack, usedforsecurity=False).digest()
    band = b"\x01" + pack
    return (
        _pkt("packfile-uris\n")
        + _pkt(f"{'2' * 40} {uri}\n")
        + b"0001"
        + _pkt("packfile\n")
        + f"{len(band) + 4:04x}".encode()
        + band
        + b"0000"
    )


def _certificate(directory: Path) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.UTC)
    names = x509.SubjectAlternativeName([x509.DNSName(HOST)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(names, critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = directory / "cert.pem", directory / "key.pem"
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


@pytest.fixture
def listener(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Listener]:
    cert_file, key_file = _certificate(tmp_path)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            state.seen.append((self.path, self.headers.get("Authorization")))
            body = b""
            if state.redirect_to is not None:
                self.send_response(301)
                self.send_header("Location", state.redirect_to)
            else:
                self.send_response(state.status)
                if state.status == 200:
                    body = _ADVERTISEMENT_V2 if state.pack_uri else _ADVERTISEMENT
            self.send_header(
                "Content-Type", "application/x-git-upload-pack-advertisement"
            )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            request = self.rfile.read(int(self.headers["Content-Length"]))
            if self.headers.get("Content-Encoding") == "gzip":
                request = gzip.decompress(request)
            state.seen.append((self.path, self.headers.get("Authorization")))
            if b"command=ls-refs" in request:
                body = _pkt(f"{SHA} refs/heads/trunk\n") + b"0000"
            else:
                body = _hostile_pack(state.pack_uri or "")
            self.send_response(200)
            self.send_header("Content-Type", "application/x-git-upload-pack-result")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class Server(HTTPServer):
        def get_request(  # pyrefly: ignore[missing-override-decorator]
            self,
        ) -> tuple[socket.socket, Any]:
            raw, address = self.socket.accept()
            state.connections += 1
            return context.wrap_socket(raw, server_side=True), address

    server = Server(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_file, key_file)
    state = Listener(server.server_port)

    # The library has no setting for a private CA, so the test adds one.
    def trusting(*args: Any, **kwargs: Any) -> tuple[list[str], dict[str, str]]:
        argv, env = git_command(*args, **kwargs)
        return [argv[0], "-c", f"http.sslCAInfo={cert_file}", *argv[1:]], env

    monkeypatch.setattr(command, "git_command", trusting)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state
    server.shutdown()
    server.server_close()


@pytest.fixture
def elsewhere() -> Iterator[tuple[int, list[str]]]:
    """A listener that nothing may connect to, and the connections it got."""
    server = socket.create_server(("127.0.0.1", 0))
    server.settimeout(0.05)
    connections: list[str] = []
    done = threading.Event()

    def accept() -> None:
        while not done.is_set():
            try:
                peer, address = server.accept()
            except TimeoutError:
                continue
            connections.append(str(address))
            peer.close()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    yield server.getsockname()[1], connections
    done.set()
    thread.join()
    server.close()


def _settled(connections: list[str]) -> list[str]:
    time.sleep(0.2)
    return connections


def test_command_connects_to_the_pinned_address_only(
    listener: Listener,
    elsewhere: tuple[int, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port, connections = elsewhere
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{port}")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", f"http.https://{HOST}.proxy")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", f"http://127.0.0.1:{port}")
    result = run_git(
        pin(listener.remote(), "127.0.0.1"),
        None,
        ["ls-remote", "--symref", "HEAD"],
        timeout_s=HANG_LIMIT_S,
    )
    assert (result.returncode, result.stdout) == (
        0,
        f"ref: refs/heads/trunk\tHEAD\n{SHA}\tHEAD\n",
    ), result.stderr
    assert listener.seen == [("/o/r.git/info/refs?service=git-upload-pack", None)]
    assert _settled(connections) == []


@pytest.mark.parametrize(
    ("path", "text"), [("/o/r", "add .git"), ("/o/r.git", "has moved")]
)
def test_command_does_not_follow_a_redirect(
    listener: Listener, elsewhere: tuple[int, list[str]], path: str, text: str
) -> None:
    port, connections = elsewhere
    listener.redirect_to = f"https://127.0.0.1:{port}/o/r.git/info/refs"
    with pytest.raises(GitError, match=text) as caught:
        run_git(
            pin(listener.remote(path), "127.0.0.1"),
            None,
            ["ls-remote"],
            timeout_s=HANG_LIMIT_S,
        )
    assert caught.value.reason is GitErrorReason.REDIRECTED
    assert len(listener.seen) == 1
    assert _settled(connections) == []


def test_command_does_not_go_where_the_server_sends_it_during_a_fetch(
    listener: Listener, elsewhere: tuple[int, list[str]], bare: Path
) -> None:
    port, connections = elsewhere
    pinned = pin(listener.remote(), "127.0.0.1")
    listener.pack_uri = f"https://127.0.0.1:{port}/internal?x=1"
    result = run_git(
        pinned,
        bare,
        ["fetch", "refs/heads/trunk"],
        auth=HttpsToken("bot", "fake-value-for-test"),
        timeout_s=HANG_LIMIT_S,
    )
    assert _settled(connections) == []
    assert result.returncode != 0
    # git did follow the address, and got no further than the missing proxy. The
    # rest of this message depends on the version of curl.
    assert "Failed to connect to " in result.stderr
    assert len(listener.seen) == 3


def test_command_pins_the_host_name_with_a_dot_at_the_end(
    listener: Listener, bare: Path
) -> None:
    listener.pack_uri = f"https://{HOST}.:{listener.port}/dotted"
    pinned = pin(listener.remote(), "127.0.0.1")
    result = run_git(
        pinned, bare, ["fetch", "refs/heads/trunk"], timeout_s=HANG_LIMIT_S
    )
    assert "Could not resolve" not in result.stderr
    # Some TLS libraries refuse the certificate for this name, so the request may
    # not arrive. The server closes every connection after one request.
    others = [path for path, _ in listener.seen if path != "/dotted"]
    assert len(others) == 3
    assert listener.connections == 4


def test_command_sends_the_token_and_hides_it(
    listener: Listener, monkeypatch: pytest.MonkeyPatch
) -> None:
    auth = HttpsToken("bot", "fake-value-for-test")
    pinned = pin(listener.remote(), "127.0.0.1")
    assert (
        run_git(
            pinned, None, ["ls-remote"], auth=auth, timeout_s=HANG_LIMIT_S
        ).returncode
        == 0
    )
    assert listener.seen[0][1] == f"Basic {auth.basic()}"

    def leaking(*_args: object, **_kwargs: object) -> GitResult:
        return GitResult(0, auth.basic(), f"{auth.token} and {auth.basic()} are bad")

    replace_run(monkeypatch, leaking)
    result = run_git(pinned, None, ["ls-remote"], auth=auth, timeout_s=HANG_LIMIT_S)
    assert result == GitResult(0, "***", "*** and *** are bad")


def test_command_reports_a_failure_of_git(listener: Listener, bare: Path) -> None:
    listener.status = 404
    result = run_git(
        pin(listener.remote(), "127.0.0.1"), bare, ["fetch"], timeout_s=HANG_LIMIT_S
    )
    assert result.returncode == 128
    assert "not found" in result.stderr


def test_command_ignores_a_repository_above_the_temporary_directory(
    listener: Listener,
    elsewhere: tuple[int, list[str]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    port, connections = elsewhere
    above = tmp_path / "above"
    subprocess.run(["git", "init", "--quiet", str(above)], check=True)
    with (above / ".git" / "config").open("a") as file:
        file.write(
            f'[url "https://127.0.0.1:{port}/"]\n'
            f"\tinsteadOf = https://{HOST}:{listener.port}/\n"
        )
    monkeypatch.setattr(tempfile, "tempdir", str(above))
    result = run_git(
        pin(listener.remote(), "127.0.0.1"), None, ["ls-remote"], timeout_s=HANG_LIMIT_S
    )
    assert result.returncode == 0, result.stderr
    assert _settled(connections) == []
    assert [entry.name for entry in above.iterdir()] == [".git"]


def test_command_tries_the_next_address_only_when_ssh_cannot_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unreachable = GitResult(
        128, "", "ssh: connect to host 140.82.121.3 port 22: Connection refused\n"
    )
    denied = GitResult(128, "", f"git@{HOST}: Permission denied\n")
    answers = [unreachable, denied]
    commands: list[str] = []

    def fake(
        _argv: object, env: dict[str, str], *_rest: object, **_kwargs: object
    ) -> GitResult:
        commands.append(env["GIT_SSH_COMMAND"])
        return answers[len(commands) - 1]

    replace_run(monkeypatch, fake)
    pinned = pin(SSH_REMOTE, "140.82.121.3", PUBLIC, "140.82.121.5")
    result = run_git(
        pinned, None, ["ls-remote"], auth=_SSH_FILES, timeout_s=HANG_LIMIT_S
    )
    assert result == denied
    assert len(commands) == 2
    assert "HostName=140.82.121.3 " in commands[0]
    assert f"HostName={PUBLIC} " in commands[1]


def test_command_does_not_repeat_a_run_that_succeeded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    success = GitResult(0, "", "ssh: connect to host x: said the server\n")
    calls: list[object] = []

    def fake(argv: object, *_rest: object, **_kwargs: object) -> GitResult:
        calls.append(argv)
        return success

    replace_run(monkeypatch, fake)
    pinned = pin(SSH_REMOTE, PUBLIC, "140.82.121.5")
    assert (
        run_git(pinned, None, ["ls-remote"], auth=_SSH_FILES, timeout_s=HANG_LIMIT_S)
        == success
    )
    assert len(calls) == 1


def test_command_starts_no_new_attempt_with_an_old_pin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    failure = GitResult(128, "", "ssh: connect to host x port 22: timed out\n")
    calls: list[object] = []

    def slow(argv: object, *_rest: object, **_kwargs: object) -> GitResult:
        calls.append(argv)
        monkeypatch.setattr(command, "MAX_AGE_S", -1)
        return failure

    replace_run(monkeypatch, slow)
    pinned = pin(SSH_REMOTE, PUBLIC, "140.82.121.5")
    assert (
        run_git(pinned, None, ["ls-remote"], auth=_SSH_FILES, timeout_s=HANG_LIMIT_S)
        == failure
    )
    assert len(calls) == 1


# --- a fake git --------------------------------------------------------------

FakeGit = Callable[[str, str], None]


@pytest.fixture
def fake_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeGit:
    """Put a shell script called ``git`` first on the PATH."""

    def install(version: str, body: str) -> None:
        directory = tmp_path / "bin"
        directory.mkdir()
        script = directory / "git"
        script.write_text(
            "#!/bin/sh\n"
            f'if [ "$1" = version ]; then echo "git version {version}"; exit; fi\n'
            f"{body}\n"
        )
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{directory}:/usr/bin:/bin")

    return install


class Clock:
    """The clock of the git runner in a test.

    It moves only by the time that the runner waits in vain, so a busy machine cannot use up
    a deadline, and the sum of those waits can be checked exactly.
    """

    def __init__(self) -> None:
        self.now = time.monotonic()

    def monotonic(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()

    class Reader(command._Reader):
        def __init__(self, *args: Any) -> None:
            super().__init__(*args)
            join = self.join

            def timed(timeout: float | None = None) -> None:
                # Without a limit, a helper that never ends would hold the runner for good.
                assert timeout is not None and timeout <= HANG_LIMIT_S
                join(timeout)
                if self.is_alive():
                    clock.now += timeout

            self.join = timed

    # The runner reads git's output before it waits for git, so this wait cannot run out. If
    # the order changes, the time counts as well.
    class Process(subprocess.Popen[Any]):
        @override
        def wait(self, timeout: float | None = None) -> int:
            try:
                return super().wait(timeout)
            except subprocess.TimeoutExpired:
                clock.now += timeout or 0
                raise

    monkeypatch.setattr(command, "time", clock)
    monkeypatch.setattr(command, "_Reader", Reader)
    monkeypatch.setattr(command.subprocess, "Popen", Process)
    return clock


def _is_running(process_id: int) -> bool:
    # A finished process that nobody has reaped still answers to a signal.
    if Path("/proc/self/stat").exists():
        try:
            text = Path(f"/proc/{process_id}/stat").read_text()
        except (FileNotFoundError, ProcessLookupError):
            return False
        return text.rpartition(")")[2].split()[0] != "Z"
    state = subprocess.run(
        ["ps", "-o", "stat=", "-p", str(process_id)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return state != "" and not state.startswith("Z")


def test_command_stops_the_whole_process_group_at_the_timeout(
    fake_git: FakeGit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    # The child ignores SIGTERM and holds the pipes, as a stuck helper would. It writes its
    # process ID once it does.
    pid_file = tmp_path / "child"
    child = f'trap "" TERM; echo $$ > "{pid_file}"; exec sleep 900'
    fake_git("2.56.1", f"sh -c '{child}' &\nwait")
    popen = command.subprocess.Popen

    def start(argv: list[str], **kwargs: Any) -> subprocess.Popen[Any]:
        process = popen(argv, **kwargs)
        if "ls-remote" in argv:
            while not (pid_file.exists() and pid_file.read_text()):
                assert process.poll() is None
                time.sleep(0.02)
        return process

    monkeypatch.setattr(command.subprocess, "Popen", start)
    monkeypatch.setattr(command, "_require_version", _no_version_check)
    pinned = pin(REMOTE, PUBLIC)
    started = clock.now = pinned.resolved_at
    with pytest.raises(GitError) as caught:
        run_git(pinned, None, ["ls-remote"], timeout_s=0.2)
    assert caught.value.reason is GitErrorReason.TIMEOUT
    # Three more waits of 2 seconds at most: after the SIGTERM, and for each of the two
    # outputs after the SIGKILL.
    assert clock.now - started < 10
    child_pid = int(pid_file.read_text())
    limit = time.monotonic() + HANG_LIMIT_S
    while _is_running(child_pid) and time.monotonic() < limit:
        time.sleep(0.05)
    assert not _is_running(child_pid)


@pytest.mark.parametrize("started", [0, 1])
def test_command_stops_git_when_a_thread_cannot_start(
    fake_git: FakeGit, monkeypatch: pytest.MonkeyPatch, started: int
) -> None:
    fake_git("2.56.1", "while :; do sleep 1; done")
    monkeypatch.setattr(command, "_STOP_GRACE_S", 0.1)
    processes: list[subprocess.Popen[bytes]] = []
    popen, start = subprocess.Popen, threading.Thread.start
    starts: list[threading.Thread] = []

    def remembered(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
        processes.append(popen(*args, **kwargs))
        return processes[-1]

    def limited(thread: threading.Thread) -> None:
        # Asking for the version takes the first two threads.
        if len(starts) == 2 + started:
            raise RuntimeError("can't start new thread")
        starts.append(thread)
        start(thread)

    monkeypatch.setattr(command.subprocess, "Popen", remembered)
    monkeypatch.setattr(threading.Thread, "start", limited)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    # Either signal may end it first. None would mean that it was left behind.
    *_, process = processes
    assert process.returncode in {-signal.SIGTERM, -signal.SIGKILL}


def test_command_stops_git_when_it_prints_too_much(
    fake_git: FakeGit, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(command, "MAX_OUTPUT_BYTES", 1000)
    fake_git("2.56.1", "while :; do echo 0123456789; done")
    with pytest.raises(GitError) as caught:
        run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    assert caught.value.reason is GitErrorReason.TOO_MUCH_OUTPUT


@pytest.mark.usefixtures("no_git")
def test_command_refuses_a_git_that_would_ignore_the_pinned_address(
    fake_git: FakeGit,
) -> None:
    fake_git("2.36.9", "exit 0")
    with pytest.raises(GitError) as caught:
        run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    assert caught.value.reason is GitErrorReason.GIT_UNUSABLE


def test_command_runs_the_git_whose_version_it_checked(
    fake_git: FakeGit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Here "near/git" is new enough. From the directory where git runs, the same
    # entry leads nowhere, and the next one holds a git that ignores the pin.
    fake_git("2.36.9", f"echo ran > '{tmp_path}/ran'")
    old = tmp_path / "bin"
    near = tmp_path / "near"
    near.mkdir()
    script = near / "git"
    script.write_text((old / "git").read_text().replace("2.36.9", "2.56.1"))
    script.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", f"near::{old}:/usr/bin:/bin")
    with pytest.raises(GitError) as caught:
        run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    assert caught.value.reason is GitErrorReason.GIT_UNUSABLE
    assert not (tmp_path / "ran").exists()

    monkeypatch.setenv("PATH", f"near:{near}:{old}:/usr/bin:/bin")
    assert command._find_git() == (str(script), f"{near}:{old}:/usr/bin:/bin")


def test_command_checks_the_version_where_git_will_run(
    fake_git: FakeGit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A version manager: the directory and HOME decide which git this is.
    fake_git("2.56.1", f"echo ran > '{tmp_path}/ran'")
    shim = tmp_path / "bin" / "git"
    text = shim.read_text()
    choice = 'if [ -e .versions ] || [ -e "$HOME/.versions" ]; then v=2.56.1; else v=2.30.0; fi'
    shim.write_text(
        text.replace("#!/bin/sh\n", f"#!/bin/sh\n{choice}\n").replace(
            'echo "git version 2.56.1"', 'echo "git version $v"'
        )
    )
    (tmp_path / ".versions").touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(GitError) as caught:
        run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    assert caught.value.reason is GitErrorReason.GIT_UNUSABLE
    assert not (tmp_path / "ran").exists()


def test_command_lets_git_keep_the_held_port(
    fake_git: FakeGit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # git runs until the test writes to the pipe.
    release = tmp_path / "release"
    os.mkfifo(release)
    fake_git("2.56.1", f"touch '{tmp_path}/started'; read -r _ < '{release}'")
    holders: list[socket.socket] = []
    closed_port = command._closed_port

    @contextmanager
    def remembered() -> Iterator[socket.socket]:
        with closed_port() as holder:
            holders.append(holder)
            yield holder

    monkeypatch.setattr(command, "_closed_port", remembered)
    results: list[GitResult] = []

    def work() -> None:
        pinned = pin(REMOTE, PUBLIC)
        results.append(run_git(pinned, None, ["ls-remote"], timeout_s=HANG_LIMIT_S))

    thread = threading.Thread(target=work)
    thread.start()
    while not (tmp_path / "started").exists():
        assert thread.is_alive()
        time.sleep(0.02)
    port = holders[0].getsockname()[1]
    # As if this process had ended.
    holders[0].close()
    with socket.socket() as other, pytest.raises(OSError, match="in use"):
        other.bind(("127.0.0.1", port))
    release.write_text("\n")
    thread.join()
    assert results[0].returncode == 0
    with socket.socket() as other:
        other.bind(("127.0.0.1", port))


def test_command_does_not_start_git_after_the_deadline(
    fake_git: FakeGit, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, clock: Clock
) -> None:
    stop = command._stop
    stopped_after: list[float] = []

    def record(*args: Any) -> None:
        stopped_after.append(clock.now - started)
        stop(*args)

    monkeypatch.setattr(command, "_stop", record)
    ran = tmp_path / "ran"
    fake_git("2.56.1", f"echo ran > '{ran}'")
    slow = tmp_path / "bin" / "git"
    slow.write_text(slow.read_text().replace("then echo", "then sleep 900; echo"))
    for timeout_s in (0.2, 0, -1):
        stopped_after.clear()
        started = clock.now
        with pytest.raises(GitError) as caught:
            run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=timeout_s)
        assert caught.value.reason is GitErrorReason.TIMEOUT
        # The check of the version is stopped at the limit, or not started at all.
        assert stopped_after == pytest.approx([0.2] if timeout_s > 0 else [])
    with pytest.raises(GitError) as caught:
        command._run([str(slow)], {}, tmp_path, 0)
    assert caught.value.reason is GitErrorReason.TIMEOUT
    time.sleep(0.2)
    assert not ran.exists()


def test_command_holds_the_port_that_every_other_address_gets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ports: list[int] = []

    def fake(argv: list[str], *_rest: object, **_kwargs: object) -> GitResult:
        prefix = "http.proxy=http://127.0.0.1:"
        (setting,) = [word for word in argv if word.startswith(prefix)]
        port = int(setting.removeprefix(prefix))
        ports.append(port)
        with socket.socket() as client:
            client.settimeout(1)
            with pytest.raises((ConnectionRefusedError, TimeoutError)):
                client.connect(("127.0.0.1", port))
        with socket.socket() as other:
            other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            with pytest.raises(OSError, match="in use"):
                other.bind(("127.0.0.1", port))
        return GitResult(0, "", "")

    replace_run(monkeypatch, fake)
    run_git(pin(REMOTE, PUBLIC), None, ["ls-remote"], timeout_s=HANG_LIMIT_S)
    assert len(ports) == 1


# --- ssh against a real server -------------------------------------------------

_SSHD = shutil.which("sshd", path="/usr/sbin:/usr/local/sbin:/usr/bin")


@pytest.mark.skipif(
    _SSHD is None and "CI" not in os.environ, reason="no sshd on this machine"
)
def test_command_looks_the_ssh_host_key_up_under_the_plain_host_name(
    tmp_path: Path,
) -> None:
    for name in ("host", "user", "other"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / name)],
            check=True,
        )
    with socket.create_server(("127.0.0.1", 0)) as probe:
        port = probe.getsockname()[1]
    (tmp_path / "sshd_config").write_text(
        f"ListenAddress 127.0.0.1\nPort {port}\nHostKey {tmp_path}/host\nPidFile none\n"
        "AuthorizedKeysFile none\nPasswordAuthentication no\n"
        "KbdInteractiveAuthentication no\nUsePAM no\n"
    )
    assert _SSHD is not None, "CI needs sshd for this test"
    log = tmp_path / "sshd.log"
    server = subprocess.Popen(
        [_SSHD, "-D", "-E", str(log), "-f", str(tmp_path / "sshd_config")]
    )
    known_hosts_file = tmp_path / "known_hosts"

    def stderr_with(known_hosts: str) -> str:
        known_hosts_file.write_text(known_hosts)
        return run_git(
            pin(parse_remote(f"ssh://git@{HOST}:{port}/o/r.git"), "127.0.0.1"),
            None,
            ["ls-remote"],
            auth=SshFiles(tmp_path / "user", known_hosts_file),
            timeout_s=HANG_LIMIT_S,
        ).stderr

    try:
        limit = time.monotonic() + HANG_LIMIT_S
        while time.monotonic() < limit:
            assert server.poll() is None, log.read_text()
            with socket.socket() as client:
                if client.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        key = " ".join((tmp_path / "host.pub").read_text().split()[:2])
        other = " ".join((tmp_path / "other.pub").read_text().split()[:2])
        # The key is accepted, and only then does the server refuse the user.
        assert "Permission denied" in stderr_with(f"{HOST} {key}\n")
        for known_hosts in (f"[{HOST}]:{port} {key}\n", f"{HOST} {other}\n", ""):
            assert "Host key verification failed" in stderr_with(known_hosts)
    finally:
        server.terminate()
        server.wait(HANG_LIMIT_S)
