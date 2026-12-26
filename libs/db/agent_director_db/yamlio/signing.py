"""Verification of an OpenSSH ``SSHSIG`` detached signature over a manifest.

Authenticity of a bundle comes from ``manifest.yaml.sig``: an ed25519 signature,
in the namespace ``agent-director-export@v1``, over the exact bytes of
``manifest.yaml``. This module only verifies; signing is
``ssh-keygen -Y sign``. Trust anchors come from an operator-supplied
``authorized_keys`` style file and never from the bundle.

Verification is strict. The armor, every length-prefixed field and the end of the
blob are checked, so a malformed signature raises ``SignatureRejected`` and
nothing else. Messages name the rule and never an input.
"""

import base64
import binascii
import hashlib
import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from agent_director_db.yamlio.errors import ImportRejectCode, SignatureRejected

__all__ = [
    "NAMESPACE",
    "SignerInfo",
    "TrustedKeys",
    "fingerprint",
    "load_trusted_keys",
    "parse_trusted_keys",
    "verify_manifest_signature",
]

NAMESPACE: Final = "agent-director-export@v1"
_MAGIC: Final = b"SSHSIG"
_KEY_TYPE: Final = b"ssh-ed25519"
_BEGIN: Final = "-----BEGIN SSH SIGNATURE-----"
_END: Final = "-----END SSH SIGNATURE-----"
_HASHES: Final = {b"sha256": hashlib.sha256, b"sha512": hashlib.sha512}
_TRUSTED_KEYS_MAX_BYTES: Final = 1 << 20


@dataclass(frozen=True)
class SignerInfo:
    """Who signed: the ``SHA256:`` fingerprint of the trusted key."""

    fingerprint: str


@dataclass(frozen=True)
class TrustedKeys:
    """The set of public key blobs a signature may come from."""

    blobs: frozenset[bytes]


def _reject(message: str) -> SignatureRejected:
    return SignatureRejected(f"signature: {message}")


class _Reader:
    """Reads SSH wire fields and refuses anything that overruns or trails."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._offset = 0

    def take(self, count: int) -> bytes:
        end = self._offset + count
        if count < 0 or end > len(self._data):
            raise _reject("truncated field")
        chunk = self._data[self._offset : end]
        self._offset = end
        return chunk

    def uint32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def string(self) -> bytes:
        return self.take(self.uint32())

    def finish(self) -> None:
        if self._offset != len(self._data):
            raise _reject("trailing bytes")


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def fingerprint(public_key_blob: bytes) -> str:
    digest = hashlib.sha256(public_key_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _ed25519_key(blob: bytes) -> bytes:
    """Return the 32 key bytes of an ``ssh-ed25519`` public key blob."""
    reader = _Reader(blob)
    if reader.string() != _KEY_TYPE:
        raise _reject("the key is not an ed25519 key")
    key = reader.string()
    reader.finish()
    if len(key) != 32:
        raise _reject("the key has the wrong length")
    return key


def _dearmor(armored: bytes) -> bytes:
    try:
        text = armored.decode("ascii")
    except UnicodeDecodeError:
        raise _reject("malformed armor") from None
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if len(lines) < 3 or lines[0] != _BEGIN or lines[-1] != _END:
        raise _reject("malformed armor")
    body = lines[1:-1]
    if any(not line or line != line.strip() or " " in line for line in body):
        raise _reject("malformed armor")
    try:
        return base64.b64decode("".join(body), validate=True)
    except (binascii.Error, ValueError):
        raise _reject("malformed armor") from None


def verify_manifest_signature(
    manifest: bytes, armored_signature: bytes, trusted: TrustedKeys
) -> SignerInfo:
    """Verify ``armored_signature`` over ``manifest`` against the trusted keys.

    Checks the armor, the magic and version, the exact namespace, a ``sha256`` or
    ``sha512`` hash, that the embedded public key is a byte-exact member of
    ``trusted``, and that the signature is a 64-byte ``ssh-ed25519`` one.
    """
    reader = _Reader(_dearmor(armored_signature))
    if reader.take(len(_MAGIC)) != _MAGIC:
        raise _reject("bad magic")
    if reader.uint32() != 1:
        raise _reject("unsupported version")
    public_key = reader.string()
    namespace = reader.string()
    reserved = reader.string()
    hash_name = reader.string()
    signature_blob = reader.string()
    reader.finish()

    if namespace != NAMESPACE.encode("ascii"):
        raise _reject("wrong namespace")
    hasher = _HASHES.get(hash_name)
    if hasher is None:
        raise _reject("unsupported hash algorithm")
    if public_key not in trusted.blobs:
        raise _reject("the signer is not trusted")
    key = _ed25519_key(public_key)

    inner = _Reader(signature_blob)
    if inner.string() != _KEY_TYPE:
        raise _reject("the signature is not an ed25519 signature")
    raw = inner.string()
    inner.finish()
    if len(raw) != 64:
        raise _reject("the signature has the wrong length")

    signed = (
        _MAGIC
        + _string(namespace)
        + _string(reserved)
        + _string(hash_name)
        + _string(hasher(manifest).digest())
    )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(raw, signed)
    except (InvalidSignature, ValueError):
        raise _reject("the signature does not verify") from None
    return SignerInfo(fingerprint(public_key))


def parse_trusted_keys(text: str) -> TrustedKeys:
    """Parse ``authorized_keys`` text; anything but an ed25519 key is an error."""
    blobs: set[bytes] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if parts[0].encode("ascii", "replace") != _KEY_TYPE or len(parts) < 2:
            raise SignatureRejected(
                "signature: the trusted keys hold a line that is not an ed25519 key"
            )
        try:
            blob = base64.b64decode(parts[1], validate=True)
        except (binascii.Error, ValueError):
            raise SignatureRejected(
                "signature: the trusted keys hold a malformed key"
            ) from None
        try:
            _ed25519_key(blob)
        except SignatureRejected:
            raise SignatureRejected(
                "signature: the trusted keys hold a malformed key"
            ) from None
        blobs.add(blob)
    if not blobs:
        raise SignatureRejected("signature: the trusted keys file holds no key")
    return TrustedKeys(frozenset(blobs))


def _unusable(reason: str) -> SignatureRejected:
    return SignatureRejected(
        f"signature: the trusted keys file is unusable ({reason})",
        ImportRejectCode.SIGNATURE_INVALID,
    )


def load_trusted_keys(path: Path) -> TrustedKeys:
    """Load the trusted keys, checking where the file is and who can change it.

    The path is resolved with ``realpath``, its directory first, so a ``..`` after a
    link is taken from the link's target, as the system does. A symbolic link is
    followed only when its target stays inside the directory that contains the given
    path, which is how kubelet lays out a mounted Secret
    (``<key> -> ..data/<key>``). A path the system cannot follow is refused. The
    file is opened without following links and checked on that descriptor: a regular
    file, not writable by group or others, owned by the invoking user or root.
    """
    container = os.path.realpath(os.path.dirname(path))
    given = os.path.join(container, os.path.basename(path))
    resolved = os.path.realpath(given)
    if os.path.islink(given) and (
        os.path.commonpath([container, resolved]) != container or resolved == container
    ):
        raise _unusable("a link leaves its directory")
    try:
        # realpath() steps back over a missing directory or a file; the system does not.
        os.stat(path)
        # O_NONBLOCK so that opening a FIFO cannot hang before the type check.
        descriptor = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise _unusable("it cannot be opened") from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise _unusable("it is not a regular file")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise _unusable("it is writable by group or others")
        if info.st_uid not in (os.getuid(), 0):
            raise _unusable("it is owned by another user")
        data = os.read(descriptor, _TRUSTED_KEYS_MAX_BYTES + 1)
    finally:
        os.close(descriptor)
    if len(data) > _TRUSTED_KEYS_MAX_BYTES:
        raise _unusable("it is too large")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise _unusable("it is not text") from None
    return parse_trusted_keys(text)
