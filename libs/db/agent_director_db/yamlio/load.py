"""The hardened loader and the safe bundle readers.

A bundle is untrusted input. Loading is two steps over the same bytes. The first
walks the parser's events and refuses anchors, aliases, tags, a plain ``<<``
key, NUL and lone surrogates, and any document that nests deeper than 64 levels
or has more than a million nodes, all before a single value is constructed, so an
alias bomb never expands. The second constructs the values with ruamel's safe
loader, which refuses a duplicate key.

The readers take a directory or a ``.tar.gz``. They never extract: each member
is read once, whole, into bounded memory, and the caller hashes and parses those
same bytes. Sizes are counted on the bytes actually read, never on a header.
"""

import fcntl
import gzip
import hashlib
import io
import math
import os
import re
import stat
import zlib
from collections.abc import Callable, Collection, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Final, Protocol

from ruamel.yaml import YAML
from ruamel.yaml.constructor import SafeConstructor
from ruamel.yaml.error import MarkedYAMLError, YAMLError
from ruamel.yaml.events import (
    AliasEvent,
    CollectionEndEvent,
    CollectionStartEvent,
    DocumentStartEvent,
    MappingStartEvent,
    ScalarEvent,
)

from agent_director_db.yamlio.errors import ImportRejectCode, ImportRejected

__all__ = [
    "ARCHIVE_ORDER_MESSAGE",
    "DEFINITIONS_CAPS",
    "MANIFEST_NAME",
    "MEMBER_NAME",
    "RECORDS_CAPS",
    "SIGNATURE_NAME",
    "Budget",
    "BundleSource",
    "Caps",
    "load_document",
    "open_bundle",
    "read_members",
    "sha256_hex",
]

MANIFEST_NAME: Final = "manifest.yaml"
SIGNATURE_NAME: Final = "manifest.yaml.sig"
MEMBER_NAME: Final = re.compile(r"[a-z0-9_]+(\.[0-9]{4})?\.yaml")
SIGNATURE_MAX_BYTES: Final = 16 * 1024
ARCHIVE_ORDER_MESSAGE: Final = (
    "bundle: the archive members are not in the order pack writes them"
)
_BAD_CHARACTER = re.compile("[\x00\ud800-\udfff]")
_BLOCK = 512
_STREAM_BUFFER = 16 * 1024
_TAR_MAGIC = b"ustar\x00"
_TAR_VERSION = b"00"
_REGULAR_TYPES = (b"0", b"\x00")
_TYPE_RULES: Final[dict[bytes, str]] = {
    b"1": "a hard link is not allowed",
    b"2": "a symbolic link is not allowed",
    b"3": "a device is not allowed",
    b"4": "a device is not allowed",
    b"5": "a directory entry is not allowed",
    b"6": "a named pipe is not allowed",
    b"7": "a contiguous-file member is not allowed",
    b"S": "a sparse member is not allowed",
    b"x": "a PAX extended header is not allowed",
    b"g": "a PAX extended header is not allowed",
    b"L": "a GNU long name is not allowed",
    b"K": "a GNU long link name is not allowed",
}


@dataclass(frozen=True)
class Caps:
    """The size limits of one bundle.

    ``max_members`` and ``max_total_bytes`` bound the whole bundle; the per-file
    limits bound one file and the document inside it.
    """

    max_members: int
    max_total_bytes: int
    max_file_bytes: int = 64 * 1024 * 1024
    max_nodes: int = 1_000_000
    max_depth: int = 64


DEFINITIONS_CAPS: Final = Caps(max_members=200, max_total_bytes=512 * 1024 * 1024)
RECORDS_CAPS: Final = Caps(max_members=2000, max_total_bytes=20 * 1024 * 1024 * 1024)
"""The limits of a records bundle. They apply only once its signature has verified
against a trusted key; an unverified bundle is held to ``DEFINITIONS_CAPS``."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _position(error: YAMLError) -> str:
    mark = getattr(error, "problem_mark", None) or getattr(error, "context_mark", None)
    line = getattr(mark, "line", None)
    return f" at line {line + 1}" if isinstance(line, int) else ""


# --- The event pre-pass and the safe load --------------------------------------


def _check_events(data: bytes, caps: Caps) -> None:
    depth = 0
    nodes = 0
    documents = 0
    # For each open collection: True while a mapping expects a key, False while
    # it expects a value, None for a sequence.
    expecting: list[bool | None] = []
    try:
        for event in YAML(typ="safe", pure=True).parse(data):
            if isinstance(event, DocumentStartEvent):
                documents += 1
                if documents > 1:
                    raise ImportRejected("yaml: more than one document")
                if event.version not in (None, (1, 2)):
                    raise ImportRejected("yaml: only YAML 1.2 is accepted")
                if event.tags:
                    raise ImportRejected("yaml: tag directives are not allowed")
                continue
            if isinstance(event, AliasEvent):
                raise ImportRejected("yaml: aliases are not allowed")
            if isinstance(event, CollectionEndEvent):
                depth -= 1
                expecting.pop()
                continue
            if not isinstance(event, (ScalarEvent, CollectionStartEvent)):
                continue
            if event.anchor is not None:
                raise ImportRejected("yaml: anchors are not allowed")
            if event.tag is not None:
                raise ImportRejected("yaml: explicit tags are not allowed")
            nodes += 1
            if nodes > caps.max_nodes:
                raise ImportRejected(
                    f"yaml: more than {caps.max_nodes} nodes in one document"
                )
            is_key = bool(expecting) and expecting[-1] is True
            if isinstance(event, ScalarEvent):
                if _BAD_CHARACTER.search(event.value) is not None:
                    raise ImportRejected(
                        "yaml: NUL and lone surrogates are not allowed"
                    )
                if is_key and event.style is None and event.value == "<<":
                    raise ImportRejected("yaml: a plain '<<' key is not allowed")
                if expecting and expecting[-1] is not None:
                    expecting[-1] = not expecting[-1]
                continue
            depth += 1
            if depth > caps.max_depth:
                raise ImportRejected(
                    f"yaml: nesting deeper than {caps.max_depth} levels"
                )
            if expecting and expecting[-1] is not None:
                expecting[-1] = not expecting[-1]
            expecting.append(True if isinstance(event, MappingStartEvent) else None)
    except YAMLError as error:
        raise ImportRejected(f"yaml: malformed document{_position(error)}") from None
    except (ValueError, OverflowError):
        # An escape such as "\U00110000" that names no character.
        raise ImportRejected("yaml: malformed document") from None
    except AssertionError:
        # The parser asserts on a %YAML version it does not support.
        raise ImportRejected("yaml: only YAML 1.2 is accepted") from None


_UNSUPPORTED_TYPE = "yaml: a value of an unsupported type"


class _Constructor(SafeConstructor):
    """The safe constructor, without dates: a bundle writes a time as text."""


def _refuse_date(_constructor: SafeConstructor, _node: object) -> object:
    # Refused before it is built, so a date that does not exist is refused alike.
    raise ImportRejected(_UNSUPPORTED_TYPE)


_Constructor.add_constructor("tag:yaml.org,2002:timestamp", _refuse_date)


def _require_plain_data(root: object) -> None:
    """Refuse a value a bundle never holds: a non-text key, a non-finite number."""
    stack: list[object] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ImportRejected("yaml: a mapping key must be text")
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, float):
            if not math.isfinite(item):
                raise ImportRejected("yaml: a non-finite number is not allowed")
        elif isinstance(item, int) and not isinstance(item, bool):
            try:
                str(item)
            except ValueError:
                # Longer than the interpreter's decimal conversion limit.
                raise ImportRejected("yaml: a number is too large") from None
        elif item is not None and not isinstance(item, (str, bool)):
            raise ImportRejected(_UNSUPPORTED_TYPE)


def load_document(data: bytes, caps: Caps = DEFINITIONS_CAPS) -> Any:
    """Return the single YAML document in ``data``, or raise ``ImportRejected``.

    The bytes must already be bounded by the caller's reader; a longer document
    is still refused here.
    """
    if len(data) > caps.max_file_bytes:
        raise ImportRejected(f"yaml: a file larger than {caps.max_file_bytes} bytes")
    _check_events(data, caps)
    yaml = YAML(typ="safe", pure=True)
    yaml.Constructor = _Constructor
    try:
        root = yaml.load(data)
    except MarkedYAMLError as error:
        raise ImportRejected(f"yaml: malformed document{_position(error)}") from None
    except YAMLError:
        raise ImportRejected("yaml: malformed document") from None
    except (ValueError, OverflowError):
        # An integer scalar longer than the interpreter's conversion limit.
        raise ImportRejected("yaml: a number is too large") from None
    _require_plain_data(root)
    return root


# --- Bounded reading ------------------------------------------------------------


class Budget:
    """Counts the bytes and the members read against a bundle's total caps.

    A budget handed to several reads of one bundle (and to every rescan of an
    archive) is shared by them, and a bundle is counted once however often it is
    read: a directory member counts its size once by name, and an archive counts
    the furthest point of its decompressed stream any read has reached (a rescan
    decompresses the same bytes again, which is repeated work and not more
    bundle).
    """

    def __init__(self, caps: Caps) -> None:
        self.caps = caps
        self._sizes: dict[str, int] = {}
        self._stream = 0
        self._names: set[str] = set()

    @property
    def members(self) -> int:
        return len(self._names)

    @property
    def total(self) -> int:
        return sum(self._sizes.values()) + self._stream

    def _check_bytes(self) -> None:
        if self.total > self.caps.max_total_bytes:
            raise ImportRejected(
                f"bundle: more than {self.caps.max_total_bytes} bytes uncompressed"
            )

    def add_member_bytes(self, name: str, count: int) -> None:
        """A directory member of ``count`` bytes was read."""
        self._sizes[name] = count
        self._check_bytes()

    def check_ahead(self, position: int) -> None:
        """Refuse an archive member whose declared end lies past the byte cap."""
        if position > self.caps.max_total_bytes:
            raise ImportRejected(
                f"bundle: more than {self.caps.max_total_bytes} bytes uncompressed"
            )

    def note_stream(self, position: int) -> None:
        """An archive read has decompressed ``position`` bytes of its stream."""
        if position > self._stream:
            self._stream = position
            self._check_bytes()

    def add_member(self, name: str) -> None:
        self._names.add(name)
        if len(self._names) > self.caps.max_members:
            raise ImportRejected(f"bundle: more than {self.caps.max_members} members")


def _read_bounded(stream: IO[bytes], limit: int, what: str) -> bytes:
    """Read ``stream`` to its end, refusing more than ``limit`` bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(1 << 20, limit + 1 - total))
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > limit:
            raise ImportRejected(f"bundle: {what} exceeds {limit} bytes")
        chunks.append(chunk)


_OCTAL_FIELD = re.compile(rb"[0-7]{1,11}")


def _octal(field: bytes) -> int:
    """An octal header field: digits only, padded with NUL and space."""
    digits = field.strip(b"\x00 ")
    if _OCTAL_FIELD.fullmatch(digits) is None:
        raise ImportRejected("bundle: a malformed archive header")
    return int(digits, 8)


def _check_name(name: str) -> None:
    if name in (MANIFEST_NAME, SIGNATURE_NAME):
        return
    if MEMBER_NAME.fullmatch(name) is None:
        raise ImportRejected("bundle: a member name is not allowed")


def _open_regular(
    target: str | Path, *, dir_fd: int | None, refusal: str, not_opened: str
) -> IO[bytes]:
    """Open a regular file for reading without ever blocking on a special file.

    ``O_NONBLOCK`` lets the open of a named pipe return at once, the type is
    checked on the descriptor itself (so a file swapped for a pipe after any
    earlier check is still caught), and only then is blocking mode restored.
    """
    try:
        fd = os.open(
            target,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=dir_fd,
        )
    except OSError:
        raise ImportRejected(not_opened) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ImportRejected(refusal)
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


class BundleSource(Protocol):
    """A bundle opened for reading.

    ``head`` returns the manifest bytes and the signature bytes (``None`` when
    absent) and must be called first; ``members`` then yields every other member
    in the source's order, or only those ``only`` accepts (the others are not
    returned, though an archive still has to read past them). Each member is read
    once.
    """

    def head(self) -> tuple[bytes, bytes | None]: ...

    def members(
        self, only: Callable[[str], bool] | None = None
    ) -> Iterator[tuple[str, bytes]]: ...

    def close(self) -> None: ...


class _DirectorySource:
    def __init__(self, path: Path, caps: Caps, budget: Budget | None) -> None:
        self._caps = caps
        self._budget = Budget(caps) if budget is None else budget
        try:
            self._fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise ImportRejected("bundle: not a readable directory") from None
        self._names: list[str] | None = None

    def close(self) -> None:
        os.close(self._fd)

    def _read(self, name: str, *, limit: int) -> bytes:
        self._budget.add_member(name)
        try:
            info = os.stat(name, dir_fd=self._fd, follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode):
                raise ImportRejected("bundle: a member is not a regular file")
        except OSError:
            raise ImportRejected("bundle: a member cannot be opened") from None
        with _open_regular(
            name,
            dir_fd=self._fd,
            refusal="bundle: a member is not a regular file",
            not_opened="bundle: a member cannot be opened",
        ) as handle:
            data = _read_bounded(handle, limit, "a member")
        self._budget.add_member_bytes(name, len(data))
        return data

    def _listing(self) -> list[str]:
        """The sorted names of the entries, each one checked.

        No bundle, signed or not, holds more than the records limit, and the scope
        is not known yet when the manifest is read, so the listing stops there.
        The members that are read count against the caller's own cap.
        """
        if self._names is None:
            limit = max(self._caps.max_members, RECORDS_CAPS.max_members)
            names: list[str] = []
            with os.scandir(self._fd) as entries:
                for entry in entries:
                    if len(names) == limit:
                        raise ImportRejected(f"bundle: more than {limit} members")
                    _check_name(entry.name)
                    names.append(entry.name)
            self._names = sorted(names)
        return self._names

    def head(self) -> tuple[bytes, bytes | None]:
        names = self._listing()
        if MANIFEST_NAME not in names:
            raise ImportRejected("bundle: manifest.yaml is missing")
        manifest = self._read(MANIFEST_NAME, limit=self._caps.max_file_bytes)
        signature = None
        if SIGNATURE_NAME in names:
            signature = self._read(SIGNATURE_NAME, limit=SIGNATURE_MAX_BYTES)
        return manifest, signature

    def members(
        self, only: Callable[[str], bool] | None = None
    ) -> Iterator[tuple[str, bytes]]:
        for name in self._listing():
            if name in (MANIFEST_NAME, SIGNATURE_NAME):
                continue
            if only is not None and not only(name):
                continue
            yield name, self._read(name, limit=self._caps.max_file_bytes)

    def names(self) -> list[str]:
        """Every entry of the directory (each name already checked)."""
        return list(self._listing())

    def read_member(self, name: str) -> bytes | None:
        """Read one named member, or ``None`` when the directory has no such file."""
        if name not in self._listing() or name in (MANIFEST_NAME, SIGNATURE_NAME):
            return None
        return self._read(name, limit=self._caps.max_file_bytes)


class _CountingStream(io.RawIOBase):
    """Counts the bytes read from a decompressed stream against the total cap."""

    def __init__(self, inner: gzip.GzipFile, budget: Budget) -> None:
        super().__init__()
        self._inner = inner
        self._budget = budget
        self._position = 0

    def readable(self) -> bool:  # pyrefly: ignore[missing-override-decorator]
        return True

    def readinto(  # pyrefly: ignore[missing-override-decorator]
        self, buffer: Any
    ) -> int:
        data = self._inner.read(len(buffer))
        self._position += len(data)
        self._budget.note_stream(self._position)
        buffer[: len(data)] = data
        return len(data)


class _ArchiveSource:
    """A reader for a ``.tar.gz`` that parses ustar headers itself.

    Only a regular file whose header is a plain ustar header is accepted, so no
    extended header, long name, sparse map or link can change what a member is
    called, how large it is, or what it points to.
    """

    def __init__(self, path: Path, caps: Caps, budget: Budget | None) -> None:
        self._caps = caps
        self._budget = Budget(caps) if budget is None else budget
        self._file = _open_regular(
            path,
            dir_fd=None,
            refusal="bundle: the source is not a regular file",
            not_opened="bundle: not a readable file",
        )
        # A small buffer: a refused archive has decompressed little past its cap.
        self._stream: IO[bytes] = io.BufferedReader(
            _CountingStream(gzip.GzipFile(fileobj=self._file, mode="rb"), self._budget),
            buffer_size=_STREAM_BUFFER,
        )
        self._seen: set[str] = set()
        self._position = 0
        self._offset = 0  # where the next unread header or body ends in the stream
        self._pending: tuple[str, int] | None = None
        self._finished = False

    def close(self) -> None:
        self._stream.close()
        self._file.close()

    def _read_exact(self, size: int) -> bytes:
        data = self._stream.read(size)
        if len(data) != size:
            raise ImportRejected("bundle: the archive is truncated")
        return data

    def _header(self) -> tuple[str, int] | None:
        block = self._stream.read(_BLOCK)
        if len(block) != _BLOCK:
            raise ImportRejected("bundle: the archive is truncated")
        if block == bytes(_BLOCK):
            if self._read_exact(_BLOCK) != bytes(_BLOCK):
                raise ImportRejected("bundle: a malformed archive end")
            self._drain()
            return None
        return self._parse_header(block)

    def _drain(self) -> None:
        while True:
            chunk = self._stream.read(1 << 20)
            if not chunk:
                return
            if chunk.strip(b"\x00"):
                raise ImportRejected("bundle: data after the end of the archive")

    def _parse_header(self, block: bytes) -> tuple[str, int]:
        expected = _octal(block[148:156])
        computed = sum(block) - sum(block[148:156]) + 8 * 32
        if computed != expected:
            raise ImportRejected("bundle: a malformed archive header")
        kind = block[156:157]
        if kind in _TYPE_RULES:
            raise ImportRejected(f"bundle: {_TYPE_RULES[kind]}")
        if kind not in _REGULAR_TYPES:
            raise ImportRejected("bundle: a member is not a regular file")
        if block[257:263] != _TAR_MAGIC or block[263:265] != _TAR_VERSION:
            raise ImportRejected("bundle: the archive is not in ustar format")
        if block[345:500].strip(b"\x00"):
            raise ImportRejected("bundle: a member name is not allowed")
        size = _octal(block[124:136])
        raw_name = block[:100].split(b"\x00", 1)[0]
        if block[len(raw_name) : 100].strip(b"\x00"):
            raise ImportRejected("bundle: a member name is not allowed")
        try:
            name = raw_name.decode("ascii")
        except ValueError:
            raise ImportRejected("bundle: a member name is not allowed") from None
        _check_name(name)
        if name in self._seen:
            raise ImportRejected("bundle: a duplicate member name")
        self._seen.add(name)
        return name, size

    def _next_header(self) -> tuple[str, int] | None:
        """Read and check the next member header; its body is still unread."""
        if self._finished:
            return None
        header = self._header()
        if header is None:
            self._finished = True
            return None
        name, size = header
        if self._position == 0 and name != MANIFEST_NAME:
            raise ImportRejected("bundle: manifest.yaml must be the first member")
        if self._position > 1 and name == SIGNATURE_NAME:
            raise ImportRejected("bundle: manifest.yaml.sig must be the second member")
        limit = (
            SIGNATURE_MAX_BYTES if name == SIGNATURE_NAME else self._caps.max_file_bytes
        )
        if size > limit:
            raise ImportRejected(f"bundle: a member exceeds {limit} bytes")
        # The body (and its padding) is still to come: refuse a member that cannot
        # fit in what is left of the byte budget before any of it is read.
        self._offset += _BLOCK
        self._offset += size + -size % _BLOCK
        self._budget.check_ahead(self._offset)
        self._budget.add_member(name)
        self._position += 1
        return name, size

    def _body(self, size: int) -> bytes:
        data = self._read_exact(size)
        padding = -size % _BLOCK
        if padding and self._read_exact(padding).strip(b"\x00"):
            raise ImportRejected("bundle: a malformed archive header")
        return data

    def head(self) -> tuple[bytes, bytes | None]:
        try:
            first = self._next_header()
            if first is None or first[0] != MANIFEST_NAME:
                raise ImportRejected("bundle: manifest.yaml must be the first member")
            manifest = self._body(first[1])
            second = self._next_header()
            if second is not None and second[0] == SIGNATURE_NAME:
                return manifest, self._body(second[1])
            # Not the signature: its body stays unread until members() asks.
            self._pending = second
            return manifest, None
        except (OSError, EOFError, zlib.error):
            raise ImportRejected(
                "bundle: the archive is not a valid gzip stream"
            ) from None

    def _skip(self, size: int) -> None:
        """Read past a member's body and padding without keeping it."""
        remaining = size + -size % _BLOCK
        while remaining:
            chunk = self._stream.read(min(1 << 20, remaining))
            if not chunk:
                raise ImportRejected("bundle: the archive is truncated")
            remaining -= len(chunk)

    def members(
        self, only: Callable[[str], bool] | None = None
    ) -> Iterator[tuple[str, bytes]]:
        try:
            while True:
                if self._pending is not None:
                    header, self._pending = self._pending, None
                else:
                    header = self._next_header()
                if header is None:
                    return
                if only is not None and not only(header[0]):
                    self._skip(header[1])
                    continue
                yield header[0], self._body(header[1])
        except (OSError, EOFError, zlib.error):
            raise ImportRejected(
                "bundle: the archive is not a valid gzip stream"
            ) from None


def open_bundle(
    source: Path, caps: Caps = DEFINITIONS_CAPS, budget: Budget | None = None
) -> BundleSource:
    """Open a bundle directory or a ``.tar.gz`` for reading.

    Without ``budget`` the reader counts against a budget of its own; reads that
    must share one set of caps pass the same ``budget`` to each.
    """
    if source.is_dir() and not source.is_symlink():
        return _DirectorySource(source, caps, budget)
    if source.is_symlink():
        raise ImportRejected("bundle: the source is a symbolic link")
    return _ArchiveSource(source, caps, budget)


def read_members(
    source: Path,
    caps: Caps,
    wanted: Sequence[str],
    *,
    manifest_sha256: str | None = None,
    allowed: Collection[str] | None = None,
    budget: Budget | None = None,
    order: Sequence[str] | None = None,
) -> Iterator[tuple[str, bytes]]:
    """Yield ``(name, data)`` for each name in ``wanted``, in that order.

    Only one member is held at a time. Every call opens the source afresh, so a
    second pass over the same bundle is a new read of the bytes on disk, never a
    replay of what the first pass saw. A directory is read by name. Each open
    reads the manifest again and refuses one whose SHA-256 is not
    ``manifest_sha256``.

    Size caps: without ``budget`` every open counts against a budget of its own
    (right for a read whose rescans are bounded by the caller, such as the
    second pass over a signed bundle). With ``budget`` every open, rescans
    included, counts against that one budget, so several reads of one unsigned
    bundle together stay inside one set of caps.

    An archive can only be read forward. Without ``order``, a member that arrives
    before the one wanted next is read past, and when the archive ends with names
    still wanted it is opened again from the start. With ``order`` (every member
    after the manifest and signature, in the sequence ``pack`` writes them) the
    archive is read once: a member out of that sequence is refused with
    ``ARCHIVE_ORDER_MESSAGE`` and nothing is rescanned.

    With ``allowed``, the scan looks at every member of the source (an archive is
    read to its end, past the members it was not asked for) and refuses one that
    is neither the manifest, the signature nor in ``allowed``.
    """
    remaining = list(wanted)
    permitted = None if allowed is None else {*allowed, MANIFEST_NAME, SIGNATURE_NAME}
    while remaining:
        reader = open_bundle(source, caps, budget)
        try:
            manifest_bytes, _signature = reader.head()
            if (
                manifest_sha256 is not None
                and sha256_hex(manifest_bytes) != manifest_sha256
            ):
                raise ImportRejected(
                    "sha256 mismatch: manifest.yaml", ImportRejectCode.HASH_MISMATCH
                )
            if isinstance(reader, _DirectorySource):
                if permitted is not None and not set(reader.names()) <= permitted:
                    raise ImportRejected("bundle: a file is not listed in the manifest")
                while remaining:
                    data = reader.read_member(remaining[0])
                    if data is None:
                        raise ImportRejected(
                            f"bundle: {remaining[0]} is listed but absent"
                        )
                    name = remaining.pop(0)
                    yield name, data
                    # Let go of the member before the next one is read.
                    del data
                return
            progressed = False
            position = 0

            def want(candidate: str) -> bool:
                nonlocal position
                if permitted is not None and candidate not in permitted:
                    raise ImportRejected("bundle: a file is not listed in the manifest")
                if order is not None and candidate not in (
                    MANIFEST_NAME,
                    SIGNATURE_NAME,
                ):
                    if position >= len(order) or order[position] != candidate:
                        raise ImportRejected(ARCHIVE_ORDER_MESSAGE)
                    position += 1
                return bool(remaining) and candidate == remaining[0]

            for name, data in reader.members(only=want):
                remaining.pop(0)
                progressed = True
                yield name, data
                del data
                if not remaining and permitted is None:
                    return
            if order is not None:
                if remaining:
                    raise ImportRejected(f"bundle: {remaining[0]} is listed but absent")
                return
            if not progressed and remaining:
                raise ImportRejected(f"bundle: {remaining[0]} is listed but absent")
        finally:
            reader.close()
