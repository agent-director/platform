"""List and read the files of a repository without trusting anything in it."""

import hashlib
import os
import re
import secrets
import shutil
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Generator, Iterator, Sequence
from contextlib import AbstractContextManager, contextmanager, suppress
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import IO, Protocol, Self

MAX_LISTING_BYTES = 64 * 1024 * 1024
MAX_PATH_BYTES = 16 * 1024
"""Longer than any path a file system takes. Git itself has no limit."""

SKIPPED_DIRECTORIES = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
    }
)
"""Left out only where git cannot say which files belong to the repository."""

# The first version that never fetches a missing object when told not to. Such a fetch
# runs what the repository's configuration says.
MIN_GIT_VERSION = (2, 45)

_OPEN_S = 10
_OBJECT_ID = re.compile(rb"[0-9a-f]{40,64}")

_SETTINGS = (
    # A repository's own configuration can name programs. Of the commands used here,
    # git starts one only for the first two settings and to fetch a missing object, which
    # the environment below rules out.
    "core.fsmonitor=false",
    "core.hooksPath=/dev/null",
    "fetch.bundleURI=",
    # Lets git stream a large file where it can, instead of loading it.
    "core.bigFileThreshold=256k",
)


class ScanGap(StrEnum):
    """Why a scan did not see everything it should have."""

    TOO_MANY_PATHS = "too_many_paths"
    FILE_TOO_LARGE = "file_too_large"
    TOO_MUCH_CONTENT = "too_much_content"
    TOO_SLOW = "too_slow"
    UNREADABLE = "unreadable"


class TreeError(Exception):
    """There is nothing to scan. The text is safe to print."""


class TreeGap(Exception):
    """A file, or the rest of the listing, could not be read."""

    def __init__(self, reason: ScanGap) -> None:
        super().__init__(reason.value)
        self.reason = reason


class EntryKind(StrEnum):
    """What a listed path is. Only a ``FILE`` is ever read."""

    FILE = "file"
    LINK = "link"
    SUBMODULE = "submodule"


@dataclass(frozen=True, slots=True)
class Entry:
    """One listed path, with ``/`` between its parts."""

    path: str
    kind: EntryKind
    object_id: bytes = b""


Reader = Callable[[Entry, int], tuple[bytes, bool]]
"""Return the first bytes of a file, at most as many as asked for, and whether that
is all of it. Raises ``TreeGap``."""


class FileTree(Protocol):
    """The files of one state of a repository. A deadline is a ``time.monotonic()``."""

    def entries(self, deadline: float) -> Generator[Entry]:
        """List every path. Raises ``TreeGap`` if the listing cannot be finished."""
        ...

    def reader(self, deadline: float) -> AbstractContextManager[Reader]:
        """Give the function that reads a listed file."""
        ...


class BareRepoTree:
    """The files of one commit, read from the object store of a repository.

    git does not check that a stored directory matches its id. A fetch does, so the
    result speaks for the commit only if the objects came through one.
    """

    def __init__(self, git_dir: Path, commit: str = "HEAD") -> None:
        self._git_dir = Path(os.path.abspath(git_dir))
        _require_version(self._git_dir)
        wanted = ("rev-parse", "--verify", "--quiet", "--end-of-options")
        with _Git(
            self._git_dir, *wanted, f"{commit}^{{commit}}", deadline=_soon()
        ) as git:
            object_id = git.stdout.read(MAX_PATH_BYTES).strip()
            if not git.succeeded() or not _OBJECT_ID.fullmatch(object_id):
                raise TreeError("this is no git repository, or it has no such commit")
        self.commit = object_id.decode("ascii")

    def entries(self, deadline: float) -> Generator[Entry]:
        args = ("ls-tree", "-r", "-z", "--full-tree", self.commit)
        with _Git(self._git_dir, *args, deadline=deadline) as git:
            for fields, path in _listing(git):
                yield Entry(path, _kind(fields[0]), fields[2])

    @contextmanager
    def reader(self, deadline: float) -> Generator[Reader]:
        batch = _Batch(self._git_dir, deadline)
        try:
            yield batch.read
        finally:
            batch.close()


class DirectoryTree:
    """The files in a directory: the tracked ones if it is a git checkout.

    Any other directory is walked, without ``SKIPPED_DIRECTORIES``.
    """

    def __init__(self, path: Path) -> None:
        self._root = Path(os.path.abspath(path))
        if not self._root.is_dir():
            raise TreeError("there is no such directory")
        self._git_dir = self._root / ".git"
        self._tracked = os.path.lexists(self._git_dir)
        if self._tracked:
            _require_version(self._git_dir)
            with _Git(self._git_dir, "rev-parse", "--git-dir", deadline=_soon()) as git:
                git.stdout.read(MAX_PATH_BYTES)
                if not git.succeeded():
                    raise TreeError("git cannot read this checkout")

    def entries(self, deadline: float) -> Generator[Entry]:
        if not self._tracked:
            yield from self._walk(deadline)
            return
        # With --sparse, git shows a directory that it left folded, instead of dropping
        # one that it cannot unfold. Its mode then ends the listing.
        args = ("ls-files", "--stage", "--sparse", "-z")
        empty = True
        with _Git(self._git_dir, *args, deadline=deadline) as git:
            for fields, path in _listing(git):
                empty = False
                yield Entry(path, _kind(fields[0]))
        if empty:
            # Also what git says when the index is gone.
            raise TreeGap(ScanGap.UNREADABLE)

    def _walk(self, deadline: float) -> Generator[Entry]:
        size = 0
        waiting = [""]
        root = self._open()
        try:
            while waiting:
                if time.monotonic() > deadline:
                    raise TreeGap(ScanGap.TOO_SLOW)
                directory = waiting.pop()
                below = _open_directory(root, directory.split("/")[:-1])
                try:
                    with os.scandir(below) as found:
                        for item in found:
                            path = f"{directory}{item.name}"
                            size += len(path)
                            if size > MAX_LISTING_BYTES:
                                raise TreeGap(ScanGap.TOO_MANY_PATHS)
                            if time.monotonic() > deadline:
                                raise TreeGap(ScanGap.TOO_SLOW)
                            if item.is_symlink():
                                yield Entry(path, EntryKind.LINK)
                            elif not item.is_dir(follow_symlinks=False):
                                yield Entry(path, EntryKind.FILE)
                            elif item.name.lower() not in SKIPPED_DIRECTORIES:
                                waiting.append(f"{path}/")
                finally:
                    os.close(below)
        except OSError:
            raise TreeGap(ScanGap.UNREADABLE) from None
        finally:
            os.close(root)

    def _open(self) -> int:
        try:
            return os.open(self._root, os.O_RDONLY | os.O_DIRECTORY)
        except OSError:
            raise TreeError("the directory cannot be read") from None

    @contextmanager
    def reader(self, deadline: float) -> Generator[Reader]:
        del deadline  # A local file is read in one short step.
        root = self._open()
        try:
            yield lambda entry, limit: _read_beneath(root, entry.path, limit)
        finally:
            os.close(root)


def _open_directory(root: int, parts: Sequence[str]) -> int:
    """Open a directory below ``root`` without passing through any link.

    The disk can change after it was listed, so every part is opened by itself: a
    link in the middle of the path would lead out of the tree.
    """
    directory = os.dup(root)
    try:
        for part in parts:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            below = os.open(part, flags, dir_fd=directory)
            os.close(directory)
            directory = below
    except OSError:
        os.close(directory)
        raise
    return directory


def _read_beneath(root: int, path: str, limit: int) -> tuple[bytes, bool]:
    """Read a regular file below ``root``, never through a link."""
    *parents, name = path.split("/")
    if not {"", ".", ".."}.isdisjoint((*parents, name)):
        raise TreeGap(ScanGap.UNREADABLE)
    try:
        directory = _open_directory(root, parents)
        try:
            # Without O_NONBLOCK, opening a named pipe waits for a writer.
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            opened = os.open(name, flags, dir_fd=directory)
        finally:
            os.close(directory)
        with open(opened, "rb") as file:
            if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
                raise TreeGap(ScanGap.UNREADABLE)
            data = file.read(limit + 1)
    except OSError:
        raise TreeGap(ScanGap.UNREADABLE) from None
    return data[:limit], len(data) <= limit


class _Git:
    """One read-only git command, killed at the deadline."""

    def __init__(
        self,
        git_dir: Path,
        *args: str,
        deadline: float,
        takes_input: bool = False,
    ) -> None:
        self._deadline = deadline
        git, search_path = _find_git()
        argv = [git, "--no-pager", f"--git-dir={git_dir}"]
        for setting in _SETTINGS:
            argv += ["-c", setting]
        try:
            self._process = subprocess.Popen(
                [*argv, *args],
                env=_environment(search_path),
                cwd="/",
                stdin=subprocess.PIPE if takes_input else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                # It can quote the repository, so nobody gets to see it.
                stderr=subprocess.DEVNULL,
            )
        except (OSError, ValueError):
            raise TreeError("git cannot be started") from None
        assert self._process.stdout is not None
        self.stdout: IO[bytes] = self._process.stdout
        remaining = max(0.0, deadline - time.monotonic())
        self._timer = threading.Timer(remaining, self._process.kill)
        self._timer.daemon = True
        self._timer.start()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._process.kill()
        for stream in (self._process.stdin, self.stdout):
            if stream is not None:
                with suppress(OSError):
                    stream.close()
        self._process.wait()
        self._timer.cancel()

    def succeeded(self) -> bool:
        """Wait for the end, after all output was read."""
        return self._process.wait() == 0

    def send(self, line: bytes) -> None:
        assert self._process.stdin is not None
        try:
            self._process.stdin.write(line)
            self._process.stdin.flush()
        except OSError:
            raise self.gap() from None

    def gap(self) -> TreeGap:
        """Say why git gave less than expected."""
        late = time.monotonic() >= self._deadline
        return TreeGap(ScanGap.TOO_SLOW if late else ScanGap.UNREADABLE)


class _Batch:
    """Reads files through one ``git cat-file --batch``.

    It asks by object id, which cannot hold a line break. A path could.
    """

    def __init__(self, git_dir: Path, deadline: float) -> None:
        self._git_dir = git_dir
        self._deadline = deadline
        self._git: _Git | None = None

    def close(self) -> None:
        if self._git is not None:
            self._git.__exit__()
            self._git = None

    def read(self, entry: Entry, limit: int) -> tuple[bytes, bool]:
        if self._git is None:
            self._git = _Git(
                self._git_dir,
                "cat-file",
                "--batch",
                deadline=self._deadline,
                takes_input=True,
            )
        git = self._git
        git.send(entry.object_id + b"\n")
        header = git.stdout.readline(MAX_PATH_BYTES).split()
        if len(header) != 3 or header[1] != b"blob":
            gap = git.gap()
            self.close()
            raise gap
        size = int(header[2])
        wanted = min(size, limit)
        data = git.stdout.read(wanted)
        if len(data) != wanted:
            gap = git.gap()
            self.close()
            raise gap
        if size > limit:
            # Starting git again is cheaper than reading the rest of the file.
            self.close()
        elif git.stdout.read(1) != b"\n" or not _is_blob(entry.object_id, data):
            self.close()
            raise TreeGap(ScanGap.UNREADABLE)
        return data, size <= limit


def _is_blob(object_id: bytes, data: bytes) -> bool:
    """Check that git gave the file it was asked for.

    git does not: a forged object can be longer than it says, and the rest of it
    would then pass for the answer to the next question.
    """
    make = hashlib.sha1 if len(object_id) == 40 else hashlib.sha256
    digest = make(b"blob %d\0" % len(data), usedforsecurity=False)
    digest.update(data)
    return digest.hexdigest().encode() == object_id


def _listing(git: _Git) -> Iterator[tuple[list[bytes], str]]:
    """Yield the fields and the path of each record that ends with a NUL byte."""
    size = 0
    rest = b""
    while chunk := os.read(git.stdout.fileno(), 65536):
        size += len(chunk)
        if size > MAX_LISTING_BYTES:
            raise TreeGap(ScanGap.TOO_MANY_PATHS)
        *records, rest = (rest + chunk).split(b"\0")
        if len(rest) > MAX_PATH_BYTES:
            raise TreeGap(ScanGap.UNREADABLE)
        for record in records:
            meta, _, path = record.partition(b"\t")
            fields = meta.split()
            if len(fields) != 3:
                raise TreeGap(ScanGap.UNREADABLE)
            yield fields, os.fsdecode(path)
    if not git.succeeded():
        raise git.gap()


def _kind(mode: bytes) -> EntryKind:
    if mode.startswith(b"100"):
        return EntryKind.FILE
    if mode == b"120000":
        return EntryKind.LINK
    if mode == b"160000":
        return EntryKind.SUBMODULE
    raise TreeGap(ScanGap.UNREADABLE)


def _soon() -> float:
    return time.monotonic() + _OPEN_S


def _require_version(git_dir: Path) -> None:
    """Refuse a git that is too old to know every setting it gets."""
    with _Git(git_dir, "version", deadline=_soon()) as git:
        match = re.match(rb"git version (\d+)\.(\d+)", git.stdout.read(MAX_PATH_BYTES))
        if match is None or (int(match[1]), int(match[2])) < MIN_GIT_VERSION:
            wanted = ".".join(str(part) for part in MIN_GIT_VERSION)
            raise TreeError(f"git {wanted} or later is required")


def _find_git() -> tuple[str, str]:
    """Return the path of git and the PATH it gets, without relative entries."""
    entries = (os.environ.get("PATH") or os.defpath).split(os.pathsep)
    search_path = os.pathsep.join(entry for entry in entries if os.path.isabs(entry))
    git = shutil.which("git", path=search_path) if search_path else None
    if git is None:
        raise TreeError("git is not on the PATH")
    return git, search_path


def _environment(search_path: str) -> dict[str, str]:
    return {
        "PATH": search_path,
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        # A repository can name a remote, and a program to reach it, for objects that
        # are missing.
        "GIT_NO_LAZY_FETCH": "1",
        # Allows one protocol that does not exist. A fixed name, even an empty one,
        # could be given a program by the repository's configuration.
        "GIT_ALLOW_PROTOCOL": secrets.token_hex(16),
        # refs/replace/* can be pushed. It would show the scan another commit than
        # the one that everybody else gets.
        "GIT_NO_REPLACE_OBJECTS": "1",
    }
