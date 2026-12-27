"""Run git against a checked remote, tied to the addresses that passed the check."""

import base64
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import IO

from contracts.remotes import Remote
from git_remote.resolve import IPAddress, PinnedRemote

MAX_AGE_S = 60
# For stdout and stderr each. Nothing here limits the memory git uses or what a
# fetch writes to disk: the pod's own limits must.
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
# The first version that knows http.curloptResolve. An older one ignores the
# setting without a word and resolves the name itself.
MIN_GIT_VERSION = (2, 37)

_STOP_GRACE_S = 2
_PROBE_S = 10
_MAX_CONFIG_BYTES = 4096

# git finds long options by any unique prefix, so only exact, known options pass.
# None may name another repository, run a program or change the configuration.
_OPTIONS: dict[str, re.Pattern[str]] = {
    "ls-remote": re.compile(r"--(?:symref|heads|branches|tags|refs|quiet|exit-code)"),
    "fetch": re.compile(
        r"--(?:prune|prune-tags|tags|no-tags|force|atomic|quiet|porcelain|dry-run"
        r"|refetch|unshallow|no-write-fetch-head|(?:depth|deepen)=[1-9][0-9]{0,9})"
    ),
}
# A ref or refspec. git reads every word after the address as one, so none of them
# can name another repository. "//" is in no valid ref name: refusing it catches a
# caller who passes the address again.
_REF = re.compile(r"(?!.*//)[+^]?[A-Za-z0-9_*/@{][A-Za-z0-9._*/@{}:+-]*")

# The whole syntax that git itself writes into a new bare repository. Quotes,
# comments, continued lines, subsections and includes all fail to match, so this
# reader and git cannot disagree about what a file says.
_CONFIG_SECTION = re.compile(r"\[(core|extensions)\]")
_CONFIG_KEY = re.compile(r"[ \t]*([A-Za-z]+) = ([a-z0-9]+)")
_BOOLEAN = frozenset({"true", "false"})
_CONFIG_VALUES: dict[str, frozenset[str]] = {
    "core.repositoryformatversion": frozenset({"0", "1"}),
    "core.filemode": _BOOLEAN,
    "core.bare": frozenset({"true"}),
    "core.ignorecase": _BOOLEAN,
    "core.precomposeunicode": _BOOLEAN,
    "extensions.objectformat": frozenset({"sha1", "sha256"}),
}
# Each of these makes git read configuration or objects from somewhere else.
_FOREIGN_FILES = (
    "commondir",
    "config.worktree",
    "objects/info/alternates",
)

# No space, quote, "%", "~" or "$": ssh would expand or split such a path.
_SSH_PATH = re.compile(r"/[A-Za-z0-9._/+=@,-]+")
_USERNAME = re.compile(r"[\x21-\x39\x3b-\x7e]+")
_TOKEN = re.compile(r"[\x21-\x7e]+")

_REDIRECT = re.compile(
    r"^fatal: unable to access '[^'\n]*': The requested URL returned error: 30[12378]$",
    re.MULTILINE,
)
_NOT_CONNECTED = re.compile(r"^ssh: connect to host ", re.MULTILINE)

_ALWAYS = (
    "credential.helper=",
    "core.hooksPath=/dev/null",
    "submodule.recurse=false",
    "fetch.recurseSubmodules=false",
    "transfer.bundleURI=false",
    "fetch.uriprotocols=",
    # Automatic maintenance would leave a process behind.
    "maintenance.auto=false",
    "gc.auto=0",
)


class GitErrorReason(StrEnum):
    """Why git was not run, or was stopped."""

    STALE = "stale"
    UNSAFE_REPOSITORY = "unsafe_repository"
    UNSAFE_ARGUMENT = "unsafe_argument"
    BAD_AUTH = "bad_auth"
    GIT_UNUSABLE = "git_unusable"
    TIMEOUT = "timeout"
    TOO_MUCH_OUTPUT = "too_much_output"
    REDIRECTED = "redirected"


class GitError(Exception):
    """git was refused or stopped. A failure of git itself is a ``GitResult``."""

    def __init__(self, reason: GitErrorReason, text: str) -> None:
        super().__init__(text)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class SshFiles:
    """The private key and the known host keys for an ``ssh`` remote.

    ssh looks the host key up under the plain host name, whatever the port. Write
    ``git.example.com ssh-ed25519 AAAA…``. The usual form for another port,
    ``[git.example.com]:2222``, never matches here.
    """

    identity_file: Path
    known_hosts_file: Path


@dataclass(frozen=True, slots=True)
class HttpsToken:
    """A user name and access token for an ``https`` remote."""

    username: str
    token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not _USERNAME.fullmatch(self.username) or not _TOKEN.fullmatch(self.token):
            raise GitError(
                GitErrorReason.BAD_AUTH,
                "a user name and a token are printable ASCII without spaces, and a"
                " user name has no colon",
            )

    def basic(self) -> str:
        return base64.b64encode(f"{self.username}:{self.token}".encode()).decode()

    def hide(self, text: str) -> str:
        return text.replace(self.basic(), "***").replace(self.token, "***")


@dataclass(frozen=True, slots=True)
class GitResult:
    """What git printed. Both texts can hold whatever the server chose to send.

    A token is replaced where it appears as it was sent. A server that knows it can
    send it back in another form, so do not log or show these texts for a remote
    that got one.
    """

    returncode: int
    stdout: str
    stderr: str


def create_bare(path: Path) -> None:
    """Create the bare repository that ``run_git`` accepts, at a new path."""
    if not path.is_absolute() or os.path.lexists(path):
        raise GitError(
            GitErrorReason.UNSAFE_REPOSITORY,
            "a new repository needs an absolute path where nothing exists yet",
        )
    git, search_path = _find_git()
    with _scratch() as scratch:
        _require_version(git, search_path, scratch, _PROBE_S)
        # An empty template keeps sample hooks and local templates out.
        argv = [git, "init", "--bare", "--quiet", "--template="]
        argv += ["--initial-branch=main", "--", str(path)]
        result = _run(argv, _base_env(scratch, search_path), scratch, 30)
    if result.returncode != 0:
        raise GitError(
            GitErrorReason.GIT_UNUSABLE, f"git init failed: {result.stderr.strip()}"
        )
    _check_repository(path)


def run_git(
    pinned: PinnedRemote,
    git_dir: Path | None,
    args: Sequence[str],
    *,
    auth: SshFiles | HttpsToken | None = None,
    timeout_s: float,
) -> GitResult:
    """Run ``ls-remote`` or ``fetch`` against ``pinned`` and nothing else.

    ``args`` is the command, its options and then refs or refspecs. An option
    takes its value after ``=``. The address is added here and must not be in
    ``args``. ``git_dir`` is a repository made by ``create_bare``; ``ls-remote``
    also takes ``None``. Nothing but this function may write to that repository
    while it runs, because its configuration is checked before git starts.

    ``timeout_s`` covers everything here. Stopping a git that does not react takes
    a few seconds more.
    """
    deadline = time.monotonic() + timeout_s
    git, search_path = _find_git()
    attempts = (
        [pinned.addresses]
        if pinned.remote.scheme == "https"
        else [(address,) for address in pinned.addresses]
    )
    result: GitResult | None = None
    with _scratch() as scratch, _closed_port() as holder:
        _require_version(git, search_path, scratch, deadline - time.monotonic())
        for addresses in attempts:
            if not 0 <= time.monotonic() - pinned.resolved_at <= MAX_AGE_S:
                if result is not None:
                    break
                raise GitError(
                    GitErrorReason.STALE,
                    f"the host was resolved more than {MAX_AGE_S} seconds ago",
                )
            if git_dir is not None:
                _check_repository(git_dir)
            argv, env = git_command(
                pinned.remote,
                addresses,
                git_dir,
                args,
                auth,
                scratch=scratch,
                git=git,
                search_path=search_path,
                closed_port=holder.getsockname()[1],
            )
            remaining = deadline - time.monotonic()
            # git keeps the port as well, in case it outlives this process.
            result = _run(argv, env, scratch, remaining, keep=(holder.fileno(),))
            if result.returncode == 0 or not _NOT_CONNECTED.search(result.stderr):
                break
    if result is None:
        raise GitError(GitErrorReason.STALE, "the remote has no checked address")
    if result.returncode != 0 and _REDIRECT.search(result.stderr):
        raise GitError(GitErrorReason.REDIRECTED, _redirect_text(pinned.remote))
    if isinstance(auth, HttpsToken):
        # The server knows the token and can send it back in any text.
        result = GitResult(
            result.returncode, auth.hide(result.stdout), auth.hide(result.stderr)
        )
    return result


def git_command(
    remote: Remote,
    addresses: Sequence[IPAddress],
    git_dir: Path | None,
    args: Sequence[str],
    auth: SshFiles | HttpsToken | None,
    *,
    scratch: Path,
    git: str,
    search_path: str,
    closed_port: int,
) -> tuple[list[str], dict[str, str]]:
    """Return the exact command line and environment. Starts nothing.

    ``scratch`` holds the empty directories ``home`` and ``work``. ``git`` is the
    program whose version was checked. ``closed_port`` comes from ``_closed_port``.
    """
    command, options, refs = _split_args(args)
    if git_dir is None and command != "ls-remote":
        raise GitError(
            GitErrorReason.UNSAFE_REPOSITORY, f"git {command} needs a repository"
        )
    if not addresses:
        raise ValueError("no address to connect to")

    env = _base_env(scratch, search_path)
    env["GIT_ALLOW_PROTOCOL"] = remote.scheme
    # A server can name another address in the middle of a fetch, and git connects to
    # it without being asked to. Every address but the pinned one therefore gets a
    # proxy on a port that this process holds and that answers nobody.
    settings = [*_ALWAYS, f"http.proxy=http://127.0.0.1:{closed_port}"]
    if remote.scheme == "https":
        if isinstance(auth, SshFiles):
            raise GitError(GitErrorReason.BAD_AUTH, "an https remote takes a token")
        pins = ",".join(
            f"[{address}]" if address.version == 6 else str(address)
            for address in addresses
        )
        # To git a name with a dot at the end is the same host, so it goes past the
        # proxy below. To curl it is another name, which needs its own pin.
        for name in (remote.host, f"{remote.host}."):
            settings.append(f"http.curloptResolve={name}:{remote.port}:{pins}")
        settings.append("http.followRedirects=false")
        origin = f"https://{remote.host}:{remote.port}/"
        settings.append(f"http.{origin}.proxy=")
        if auth is not None:
            # argv is visible to every process of the machine; this is not.
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = f"http.{origin}.extraHeader"
            env["GIT_CONFIG_VALUE_0"] = f"Authorization: Basic {auth.basic()}"
    else:
        if not isinstance(auth, SshFiles):
            raise GitError(GitErrorReason.BAD_AUTH, "an ssh remote takes ssh files")
        if len(addresses) != 1:
            raise ValueError("ssh takes one address at a time")
        env["GIT_SSH_VARIANT"] = "ssh"
        env["GIT_SSH_COMMAND"] = _ssh_command(remote, addresses[0], auth)

    argv = [git]
    for setting in settings:
        argv += ["-c", setting]
    if git_dir is not None:
        argv.append(f"--git-dir={git_dir}")
    argv += [command, *options, "--", str(remote), *refs]
    return argv, env


def _split_args(args: Sequence[str]) -> tuple[str, list[str], list[str]]:
    command = args[0] if args else ""
    allowed = _OPTIONS.get(command)
    if allowed is None:
        raise GitError(
            GitErrorReason.UNSAFE_ARGUMENT, "only ls-remote and fetch reach a remote"
        )
    rest = list(args[1:])
    count = next((i for i, a in enumerate(rest) if not a.startswith("-")), len(rest))
    options, refs = rest[:count], rest[count:]
    if not all(allowed.fullmatch(option) for option in options):
        raise GitError(
            GitErrorReason.UNSAFE_ARGUMENT,
            f"git {command} got an option it may not use",
        )
    if not all(_REF.fullmatch(ref) for ref in refs):
        raise GitError(
            GitErrorReason.UNSAFE_ARGUMENT,
            "after the options come refs only",
        )
    return command, options, refs


def _ssh_command(remote: Remote, address: IPAddress, auth: SshFiles) -> str:
    for path in (auth.identity_file, auth.known_hosts_file):
        if not _SSH_PATH.fullmatch(str(path)):
            raise GitError(
                GitErrorReason.BAD_AUTH,
                "an ssh file needs an absolute path of letters, digits and ._/+=@,-",
            )
    options = (
        # For one option given twice, ssh keeps the first value.
        f"HostName={address}",
        f"HostKeyAlias={remote.host}",
        "StrictHostKeyChecking=yes",
        f"UserKnownHostsFile={auth.known_hosts_file}",
        "GlobalKnownHostsFile=/dev/null",
        "KnownHostsCommand=none",
        "UpdateHostKeys=no",
        f"IdentityFile={auth.identity_file}",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "BatchMode=yes",
        "ConnectTimeout=10",
        "CanonicalizeHostname=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        "ControlMaster=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "PermitLocalCommand=no",
    )
    words = ["ssh", "-F", "/dev/null"]
    for option in options:
        words += ["-o", option]
    return shlex.join(words)


def _redirect_text(remote: Remote) -> str:
    if remote.path.endswith(".git"):
        return "the server redirects this address: the repository has moved"
    return "the server redirects this address: add .git to the end of it"


@contextmanager
def _closed_port() -> Generator[socket.socket]:
    """Hold a local port on which nothing listens, and nothing else can.

    No connection to a port that is bound and not listening succeeds. Linux refuses
    it at once, macOS lets it time out after some seconds.
    """
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        yield holder


@contextmanager
def _scratch() -> Generator[Path]:
    """Make a temporary directory with an empty ``home`` and an empty ``work``."""
    with tempfile.TemporaryDirectory(prefix="git-remote-") as name:
        # The real path: git compares it with its own idea of where it runs.
        root = Path(os.path.realpath(name))
        (root / "home").mkdir()
        (root / "work").mkdir()
        yield root


def _base_env(scratch: Path, search_path: str) -> dict[str, str]:
    return {
        "PATH": search_path,
        "HOME": str(scratch / "home"),
        # English messages: a redirect and a failed connection are read from them.
        "LANG": "C.UTF-8",
        "GIT_CEILING_DIRECTORIES": str(scratch),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _find_git() -> tuple[str, str]:
    """Return the path of git, and the PATH for it and its helpers.

    Only absolute entries of ``PATH`` count. git runs in another directory than this
    process, where a relative entry would lead to another program.
    """
    entries = (os.environ.get("PATH") or os.defpath).split(os.pathsep)
    search_path = os.pathsep.join(entry for entry in entries if os.path.isabs(entry))
    git = shutil.which("git", path=search_path) if search_path else None
    if git is None:
        raise GitError(GitErrorReason.GIT_UNUSABLE, "git is not on the PATH")
    return git, search_path


def _require_version(
    git: str, search_path: str, scratch: Path, timeout_s: float
) -> None:
    """Refuse a git that is too old to know every setting it gets.

    It runs where the real command will run and with the same variables. The program
    can be a version manager, which picks a git by its directory and environment.
    """
    env = _base_env(scratch, search_path)
    result = _run([git, "version"], env, scratch, min(timeout_s, _PROBE_S))
    match = re.match(r"git version (\d+)\.(\d+)", result.stdout)
    if (
        result.returncode != 0
        or match is None
        or (int(match[1]), int(match[2])) < MIN_GIT_VERSION
    ):
        wanted = ".".join(str(part) for part in MIN_GIT_VERSION)
        raise GitError(
            GitErrorReason.GIT_UNUSABLE, f"git {wanted} or later is required"
        )


def _check_repository(git_dir: Path) -> None:
    problem = _repository_problem(git_dir)
    if problem is not None:
        raise GitError(
            GitErrorReason.UNSAFE_REPOSITORY,
            f"git does not run in this repository: {problem}",
        )


def _repository_problem(git_dir: Path) -> str | None:
    if not git_dir.is_absolute():
        return "its path is not absolute"
    try:
        for directory in (git_dir, git_dir / "objects", git_dir / "refs"):
            if not stat.S_ISDIR(directory.lstat().st_mode):
                return "it is not a plain bare repository"
        for name in _FOREIGN_FILES:
            if os.path.lexists(git_dir / name):
                return f"it has the file {name}"
        hooks = git_dir / "hooks"
        if os.path.lexists(hooks) and (
            not stat.S_ISDIR(hooks.lstat().st_mode) or any(hooks.iterdir())
        ):
            return "it has hooks"
        config = git_dir / "config"
        if not stat.S_ISREG(config.lstat().st_mode):
            return "its configuration is not a regular file"
        with config.open("rb") as file:
            content = file.read(_MAX_CONFIG_BYTES + 1)
    except OSError:
        return "it cannot be read"
    return _config_problem(content)


def _config_problem(content: bytes) -> str | None:
    if len(content) > _MAX_CONFIG_BYTES or not content.isascii():
        return "its configuration is not one that create_bare writes"
    section = ""
    seen: set[str] = set()
    for line in content.decode("ascii").split("\n"):
        if not line:
            continue
        if header := _CONFIG_SECTION.fullmatch(line):
            section = header[1]
            continue
        entry = _CONFIG_KEY.fullmatch(line)
        if entry is None or not section:
            return "its configuration is not one that create_bare writes"
        key = f"{section}.{entry[1].lower()}"
        if entry[2] not in _CONFIG_VALUES.get(key, frozenset()):
            return "its configuration is not one that create_bare writes"
        seen.add(key)
    if "core.bare" not in seen:
        return "it is not a bare repository"
    return None


def _run(
    argv: Sequence[str],
    env: dict[str, str],
    scratch: Path,
    timeout_s: float,
    *,
    keep: tuple[int, ...] = (),
) -> GitResult:
    if timeout_s <= 0:
        raise GitError(GitErrorReason.TIMEOUT, "no time is left to start git")
    deadline = time.monotonic() + timeout_s
    try:
        # Its own session, so that a timeout stops git's helpers and ssh as well.
        process = subprocess.Popen(
            argv,
            env=env,
            cwd=scratch / "work",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            pass_fds=keep,
        )
    except OSError:
        raise GitError(GitErrorReason.GIT_UNUSABLE, "git cannot be started") from None
    stopped = threading.Event()
    finished = False
    assert process.stdout is not None and process.stderr is not None
    readers = [
        _Reader(process.stdout, process.pid, stopped),
        _Reader(process.stderr, process.pid, stopped),
    ]
    try:
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join(max(0, deadline - time.monotonic()))
        if not any(reader.is_alive() for reader in readers) and not stopped.is_set():
            with suppress(subprocess.TimeoutExpired):
                process.wait(max(0, deadline - time.monotonic()))
                finished = True
    finally:
        if not finished:
            _stop(process, readers)
        if not any(reader.is_alive() for reader in readers):
            process.stdout.close()
            process.stderr.close()
    if stopped.is_set():
        raise GitError(GitErrorReason.TOO_MUCH_OUTPUT, "git printed too much")
    if not finished:
        raise GitError(GitErrorReason.TIMEOUT, "git did not finish in time")
    return GitResult(process.returncode, readers[0].text(), readers[1].text())


class _Reader:
    """Collect one stream, and end git when it exceeds the limit."""

    def __init__(self, stream: IO[bytes], group: int, stopped: threading.Event) -> None:
        self._stream = stream
        self._group = group
        self._stopped = stopped
        self._chunks: list[bytes] = []
        self._thread = threading.Thread(target=self._collect, daemon=True)
        self.start = self._thread.start
        self.join = self._thread.join
        self.is_alive = self._thread.is_alive

    def _collect(self) -> None:
        size = 0
        while chunk := os.read(self._stream.fileno(), 65536):
            size += len(chunk)
            if size > MAX_OUTPUT_BYTES:
                self._stopped.set()
                _signal_group(self._group, signal.SIGKILL)
                return
            self._chunks.append(chunk)

    def text(self) -> str:
        return b"".join(self._chunks).decode("utf-8", "replace")


def _stop(process: subprocess.Popen[bytes], readers: Sequence[_Reader]) -> None:
    # The process is not reaped before the last signal, so its id cannot have been
    # given to another group. SIGTERM first lets git remove its lock files.
    _signal_group(process.pid, signal.SIGTERM)
    limit = time.monotonic() + _STOP_GRACE_S
    # A thread that could not be started cannot be joined.
    running = [reader for reader in readers if reader.is_alive()]
    for reader in running:
        reader.join(max(0, limit - time.monotonic()))
    _signal_group(process.pid, signal.SIGKILL)
    for reader in running:
        reader.join(_STOP_GRACE_S)
    # Ends git itself even when the group could not be signalled.
    process.kill()
    process.wait()


def _signal_group(group: int, number: signal.Signals) -> None:
    # macOS answers EPERM for a group that holds only a finished process.
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(group, number)
