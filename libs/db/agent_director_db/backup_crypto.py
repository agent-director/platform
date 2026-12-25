"""Client-side age encryption and single-pass digests for backup files.

Imported only by the backup path; the base package never needs ``pyrage``.
"""

import base64
import hashlib
import importlib
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from agent_director_db.backup_types import BackupConfigError, BackupNotConfigured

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
    """A binary reader that hashes everything read through it."""

    def __init__(self, source: BinaryIO) -> None:
        self._source = source
        self.sha256 = hashlib.sha256()

    def read(self, size: int = -1, /) -> bytes:
        chunk = self._source.read(size)
        self.sha256.update(chunk)
        return chunk


def max_cipher_bytes(plain_bytes: int, recipients: Sequence[str]) -> int:
    """The most bytes ``encrypt_file`` writes for a file of ``plain_bytes``.

    An age file is a header (a stanza of about 100 bytes per recipient, a random
    filler stanza that the library may add, and a MAC), a 16-byte nonce, and the
    data in 64 KiB chunks with a 16-byte tag each; an empty file has one chunk.
    """
    chunks = max(1, -(-plain_bytes // _AGE_CHUNK))
    header = _AGE_HEADER_ALLOWANCE + _AGE_STANZA_ALLOWANCE * len(recipients)
    return plain_bytes + header + _AGE_TAG * (chunks + 1)


def encrypt_file(plain: Path, cipher: Path, recipients: Sequence[str]) -> str:
    """Stream ``plain`` into the new file ``cipher`` and return the plaintext SHA-256.

    ``cipher`` is created exclusively with mode ``0600`` and removed again when
    encryption fails.
    """
    parsed = [_x25519.Recipient.from_str(entry) for entry in recipients]
    if not parsed:
        raise BackupNotConfigured(RECIPIENTS_VARIABLE)
    descriptor = os.open(
        cipher,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        _PRIVATE_FILE_MODE,
    )
    try:
        with os.fdopen(descriptor, "wb") as writer, plain.open("rb") as source:
            reader = _HashingReader(source)
            _pyrage.encrypt_io(reader, writer, parsed)
    except BaseException:
        cipher.unlink(missing_ok=True)
        raise
    return reader.sha256.hexdigest()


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
