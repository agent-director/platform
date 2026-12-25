"""A test-only SSHSIG signer.

Production code only verifies a signature; real signing is ``ssh-keygen -Y sign``.
The tests sign with an in-process ed25519 key so a round trip needs no external
tool, and ``test_signing.py`` checks this signer's byte layout against a
signature that ``ssh-keygen`` made.
"""

import base64
import hashlib
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

NAMESPACE = "agent-director-export@v1"
_HASHES = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}


def wire(value: bytes) -> bytes:
    """An SSH ``string``: a 32-bit length and the bytes."""
    return struct.pack(">I", len(value)) + value


def generate_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_blob(key: Ed25519PrivateKey) -> bytes:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return wire(b"ssh-ed25519") + wire(raw)


def authorized_key_line(key: Ed25519PrivateKey, comment: str = "test-signer") -> str:
    blob = base64.b64encode(public_blob(key)).decode("ascii")
    return f"ssh-ed25519 {blob} {comment}\n"


def armor(blob: bytes) -> bytes:
    encoded = base64.b64encode(blob).decode("ascii")
    lines = [encoded[i : i + 70] for i in range(0, len(encoded), 70)]
    return (
        "\n".join(
            ["-----BEGIN SSH SIGNATURE-----", *lines, "-----END SSH SIGNATURE-----"]
        )
        + "\n"
    ).encode("ascii")


def signature_blob(
    key: Ed25519PrivateKey,
    message: bytes,
    *,
    namespace: str = NAMESPACE,
    hash_name: str = "sha512",
    reserved: bytes = b"",
    signature_field: bytes | None = None,
) -> bytes:
    """The unarmored blob; ``signature_field`` replaces the type-and-bytes field."""
    digest = _HASHES[hash_name](message).digest()
    signed = (
        b"SSHSIG"
        + wire(namespace.encode("ascii"))
        + wire(reserved)
        + wire(hash_name.encode("ascii"))
        + wire(digest)
    )
    raw = key.sign(signed)
    field = (
        wire(b"ssh-ed25519") + wire(raw) if signature_field is None else signature_field
    )
    return (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + wire(public_blob(key))
        + wire(namespace.encode("ascii"))
        + wire(reserved)
        + wire(hash_name.encode("ascii"))
        + wire(field)
    )


def sign(
    key: Ed25519PrivateKey,
    message: bytes,
    *,
    namespace: str = NAMESPACE,
    hash_name: str = "sha512",
) -> bytes:
    """Return the armored ``manifest.yaml.sig`` bytes for ``message``."""
    return armor(signature_blob(key, message, namespace=namespace, hash_name=hash_name))
