"""Client-side age encryption and single-pass digests for backup files.

Imported only by the backup path; the base package never needs ``pyrage``.
"""

import base64
import contextlib
import errno
import hashlib
import importlib
import os
import re
import stat
from collections.abc import Generator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from agent_director_db.backup_types import BackupConfigError, BackupNotConfigured
from agent_director_db.termination import hold_signals, let_signals_in

# pyrage is a compiled module without type stubs, so its attributes are untyped.
_pyrage: Any = importlib.import_module("pyrage")
_x25519: Any = importlib.import_module("pyrage.x25519")

RECIPIENTS_VARIABLE = "DB_BACKUP_AGE_RECIPIENTS"
_RECIPIENT_PATTERN = re.compile(r"^age1[0-9a-z]{58}$")
_RECIPIENT_SEPARATORS = re.compile(r"[,\n]")
_CHUNK = 1024 * 1024
_PRIVATE_FILE_MODE = 0o600
_AGE_CHUNK = 64 * 1024
_AGE_TAG = 16  # the authentication tag of a chunk, and also the size of the nonce
_AGE_STANZA_ALLOWANCE = 128
_AGE_HEADER_ALLOWANCE = 2048


@dataclass(frozen=True)
class FileDigests:
    """Digests of one file, computed in a single read pass."""

    sha256_hex: str
    md5_b64: str


@dataclass(frozen=True)
class EncryptedFile:
    """Plaintext and ciphertext digests and sizes from one encryption pass."""

    plain_sha256: str
    plain_bytes: int
    cipher: FileDigests
    cipher_bytes: int


def parse_recipients(raw: str) -> tuple[str, ...]:
    """Validate a comma- or newline-separated list of X25519 age recipients.

    Every entry must have the age recipient shape and a valid bech32 checksum.
    Messages never repeat an entry.
    """
    entries = [part.strip() for part in _RECIPIENT_SEPARATORS.split(raw)]
    entries = [entry for entry in entries if entry]
    if not entries:
        raise BackupNotConfigured(RECIPIENTS_VARIABLE)
    for position, entry in enumerate(entries, start=1):
        if entry.startswith("age1pq1"):
            raise BackupConfigError(
                f"{RECIPIENTS_VARIABLE} entry {position} is a post-quantum recipient; "
                "generate an X25519 key with `age-keygen -pq=false`"
            )
        if not _RECIPIENT_PATTERN.fullmatch(entry):
            raise BackupConfigError(
                f"{RECIPIENTS_VARIABLE} entry {position} is not an age X25519 recipient"
            )
        try:
            _x25519.Recipient.from_str(entry)
        except _pyrage.RecipientError:
            raise BackupConfigError(
                f"{RECIPIENTS_VARIABLE} entry {position} has an invalid checksum"
            ) from None
    return tuple(dict.fromkeys(entries))


def recipient_fingerprint(recipient: str) -> str:
    """A stable, public label for a recipient: the first 16 hex of its SHA-256."""
    return hashlib.sha256(recipient.encode("ascii")).hexdigest()[:16]


class _HashingReader:
    """A binary reader that hashes and counts everything read through it.

    Only for use inside ``hold_signals``: a stop signal ends the read.
    """

    def __init__(self, source: BinaryIO) -> None:
        self._source = source
        self.sha256 = hashlib.sha256()
        self.size = 0

    def read(self, size: int = -1, /) -> bytes:
        chunk = let_signals_in(lambda: self._source.read(size))
        self.sha256.update(chunk)
        self.size += len(chunk)
        return chunk


class _HashingWriter:
    """A binary writer that hashes and counts everything written through it.

    ``failure`` keeps the first error, because ``encrypt_io`` ignores one that is
    raised while it drops its buffer, which is how it writes the last bytes.
    """

    def __init__(self, sink: BinaryIO) -> None:
        self._sink = sink
        self.sha256 = hashlib.sha256()
        # MD5 is the S3 Content-MD5 wire format, not a security control.
        self.md5 = hashlib.md5(usedforsecurity=False)
        self.size = 0
        self.failure: BaseException | None = None

    def write(self, data: bytes | bytearray | memoryview, /) -> int:
        with self._recorded():
            written = self._sink.write(data)
            view = memoryview(data)[:written]
            self.sha256.update(view)
            self.md5.update(view)
            self.size += written
            return written

    def flush(self) -> None:
        with self._recorded():
            self._sink.flush()

    @contextlib.contextmanager
    def _recorded(self) -> Generator[None]:
        try:
            yield
        except BaseException as exc:
            self.failure = self.failure or exc
            raise


def max_cipher_bytes(plain_bytes: int, recipients: Sequence[str]) -> int:
    """The most bytes ``encrypt_file`` writes for a file of ``plain_bytes``.

    An age file is a header (a stanza of about 100 bytes per recipient, a random
    filler stanza that the library may add, and a MAC), a 16-byte nonce, and the
    data in 64 KiB chunks with a 16-byte tag each; an empty file has one chunk.
    """
    chunks = max(1, -(-plain_bytes // _AGE_CHUNK))
    header = _AGE_HEADER_ALLOWANCE + _AGE_STANZA_ALLOWANCE * len(recipients)
    return plain_bytes + header + _AGE_TAG * (chunks + 1)


def _open_regular_read(path: Path, *, dir_fd: int | None = None) -> int:
    """Open ``path`` for reading without following symlinks or blocking on FIFOs."""
    target: Path | str = path.name if dir_fd is not None else path
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
    except BaseException:
        os.close(fd)
        raise
    return fd


def encrypt_file(
    plain: Path,
    cipher: Path,
    recipients: Sequence[str],
    *,
    plain_dir_fd: int | None = None,
    cipher_dir_fd: int | None = None,
) -> EncryptedFile:
    """Stream ``plain`` into the new file ``cipher`` and return both digests and sizes.

    ``plain`` is opened without following symlinks and must be a regular file.
    ``cipher`` is created exclusively with mode ``0600``. After an error the caller
    removes it, because only the caller knows whether the path still names its folder.
    """
    parsed = [_x25519.Recipient.from_str(entry) for entry in recipients]
    if not parsed:
        raise BackupNotConfigured(RECIPIENTS_VARIABLE)
    cipher_target: Path | str = cipher.name if cipher_dir_fd is not None else cipher
    with os.fdopen(_open_regular_read(plain, dir_fd=plain_dir_fd), "rb") as source:
        cipher_fd = os.open(
            cipher_target,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            _PRIVATE_FILE_MODE,
            dir_fd=cipher_dir_fd,
        )
        with os.fdopen(cipher_fd, "wb") as sink:
            reader = _HashingReader(source)
            writer = _HashingWriter(sink)
            # A signal in the last write would be ignored as well, even before
            # ``write`` can record it, so signals only end a read or this block.
            with hold_signals():
                try:
                    _pyrage.encrypt_io(reader, writer, parsed)
                finally:
                    # Before a signal ends the block, and in place of the library's
                    # own error, which has no ``errno``: the caller needs to know why.
                    if writer.failure is not None:
                        raise writer.failure
    digests = FileDigests(
        writer.sha256.hexdigest(), base64.b64encode(writer.md5.digest()).decode()
    )
    return EncryptedFile(
        plain_sha256=reader.sha256.hexdigest(),
        plain_bytes=reader.size,
        cipher=digests,
        cipher_bytes=writer.size,
    )


def digest_file(path: Path) -> FileDigests:
    """SHA-256 (hex) and MD5 (base64, for ``Content-MD5``) from one read pass."""
    sha256 = hashlib.sha256()
    # MD5 is the S3 Content-MD5 wire format, not a security control.
    md5 = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as source:
        while chunk := source.read(_CHUNK):
            sha256.update(chunk)
            md5.update(chunk)
    return FileDigests(sha256.hexdigest(), base64.b64encode(md5.digest()).decode())
