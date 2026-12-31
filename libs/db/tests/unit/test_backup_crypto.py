"""age encryption, recipient validation, and single-pass digests."""

import base64
import errno
import hashlib
import os
import stat
from pathlib import Path

import pytest
from _backup_support import (
    AGE_HEADER,
    DecryptError,
    decrypt,
    fail_writes,
    new_identity,
)

from agent_director_db import backup_crypto
from agent_director_db.backup_types import BackupConfigError, BackupNotConfigured

_VALID = str(new_identity().to_public())


def _flip_last_char(recipient: str) -> str:
    last = recipient[-1]
    return recipient[:-1] + ("q" if last != "q" else "p")


@pytest.mark.parametrize(
    "raw",
    [
        "not-a-recipient",
        "age1short",
        "AGE1" + "q" * 58,
        "age1" + "Q" * 58,
        "age1" + "q" * 59,
    ],
)
def test_malformed_recipients_are_rejected(raw: str) -> None:
    with pytest.raises(BackupConfigError) as caught:
        backup_crypto.parse_recipients(raw)
    assert raw not in str(caught.value)


def test_a_bad_checksum_is_rejected() -> None:
    forged = _flip_last_char(_VALID)
    assert forged != _VALID
    with pytest.raises(BackupConfigError, match="checksum"):
        backup_crypto.parse_recipients(forged)


def test_a_post_quantum_recipient_is_rejected_with_a_hint() -> None:
    with pytest.raises(BackupConfigError, match=r"age-keygen -pq=false"):
        backup_crypto.parse_recipients("age1pq1" + "q" * 100)


@pytest.mark.parametrize("raw", ["", "  ", ",\n,"])
def test_no_recipients_is_not_configured(raw: str) -> None:
    with pytest.raises(BackupNotConfigured) as caught:
        backup_crypto.parse_recipients(raw)
    assert caught.value.variable == "DB_BACKUP_AGE_RECIPIENTS"


def test_commas_newlines_and_duplicates_are_normalised() -> None:
    second = str(new_identity().to_public())
    parsed = backup_crypto.parse_recipients(f" {_VALID},\n{second}\n{_VALID}\n")
    assert parsed == (_VALID, second)


def test_fingerprints_are_stable_and_distinct() -> None:
    other = str(new_identity().to_public())
    assert backup_crypto.recipient_fingerprint(_VALID) == (
        backup_crypto.recipient_fingerprint(_VALID)
    )
    assert backup_crypto.recipient_fingerprint(_VALID) != (
        backup_crypto.recipient_fingerprint(other)
    )
    # The README tells the operator to compute it in this way.
    digest = hashlib.sha256(_VALID.encode()).hexdigest()
    assert backup_crypto.recipient_fingerprint(_VALID) == digest[:16]


def test_round_trip_for_every_recipient_and_reports_the_plain_digest(
    tmp_path: Path,
) -> None:
    first, second = new_identity(), new_identity()
    plain = tmp_path / "plain.bin"
    payload = b"PGDMP" + bytes(range(256)) * 5000
    plain.write_bytes(payload)
    cipher = tmp_path / "plain.bin.age"

    encrypted = backup_crypto.encrypt_file(
        plain, cipher, [str(first.to_public()), str(second.to_public())]
    )

    assert encrypted.plain_sha256 == hashlib.sha256(payload).hexdigest()
    assert encrypted.plain_bytes == len(payload)
    data = cipher.read_bytes()
    assert encrypted.cipher_bytes == len(data)
    assert encrypted.cipher == backup_crypto.digest_file(cipher)
    assert data.startswith(AGE_HEADER)
    assert b"PGDMP" not in data
    assert decrypt(data, first) == payload
    assert decrypt(data, second) == payload


@pytest.mark.parametrize("size", [0, 1, 65536, 65537, 3 * 65536, 1_000_000])
@pytest.mark.parametrize("recipients", [1, 5])
def test_the_ciphertext_never_exceeds_its_announced_bound(
    size: int, recipients: int, tmp_path: Path
) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"\0" * size)
    keys = [str(new_identity().to_public()) for _ in range(recipients)]
    bound = backup_crypto.max_cipher_bytes(size, keys)
    for attempt in range(5):
        cipher = tmp_path / f"{attempt}.age"
        backup_crypto.encrypt_file(plain, cipher, keys)
        assert size < cipher.stat().st_size <= bound
    # The bound stays close: a header and 16 bytes for each 64 KiB.
    assert bound - size <= 4096 + 256 * recipients + 16 * (size // 65536 + 2)


def test_a_different_identity_cannot_decrypt(tmp_path: Path) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"secret rows")
    cipher = tmp_path / "plain.bin.age"
    backup_crypto.encrypt_file(plain, cipher, [str(new_identity().to_public())])
    with pytest.raises(DecryptError):
        decrypt(cipher.read_bytes(), new_identity())


def test_a_flipped_ciphertext_byte_fails_authentication(tmp_path: Path) -> None:
    identity = new_identity()
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"x" * 100_000)
    cipher = tmp_path / "plain.bin.age"
    backup_crypto.encrypt_file(plain, cipher, [str(identity.to_public())])
    data = bytearray(cipher.read_bytes())
    data[-5] ^= 0xFF
    with pytest.raises(DecryptError):
        decrypt(bytes(data), identity)


def test_the_ciphertext_file_is_private_and_never_overwritten(tmp_path: Path) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"rows")
    cipher = tmp_path / "plain.bin.age"
    backup_crypto.encrypt_file(plain, cipher, [_VALID])
    assert stat.S_IMODE(cipher.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        backup_crypto.encrypt_file(plain, cipher, [_VALID])


def test_encrypting_for_nobody_is_refused(tmp_path: Path) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"rows")
    with pytest.raises(BackupNotConfigured):
        backup_crypto.encrypt_file(plain, tmp_path / "out.age", [])
    assert not (tmp_path / "out.age").exists()


def test_encrypt_file_rejects_symlink_and_fifo_without_creating_cipher(
    tmp_path: Path,
) -> None:
    target = tmp_path / "real.bin"
    target.write_bytes(b"secret")
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    fifo = tmp_path / "pipe.bin"
    os.mkfifo(fifo)
    for bad in (link, fifo):
        cipher = tmp_path / f"{bad.name}.age"
        with pytest.raises(OSError):
            backup_crypto.encrypt_file(bad, cipher, [_VALID])
        assert not cipher.exists()


def test_encrypt_file_supports_explicit_dir_fds(tmp_path: Path) -> None:
    identity = new_identity()
    plain_dir = tmp_path / "plain"
    cipher_dir = tmp_path / "cipher"
    plain_dir.mkdir()
    cipher_dir.mkdir()
    plain = plain_dir / "data.dump"
    plain.write_bytes(b"PGDMP-dir-fd")
    cipher = cipher_dir / "data.dump.age"
    plain_fd = os.open(plain_dir, os.O_RDONLY | os.O_DIRECTORY)
    cipher_fd = os.open(cipher_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        encrypted = backup_crypto.encrypt_file(
            Path("missing/data.dump"),
            Path("missing/data.dump.age"),
            [str(identity.to_public())],
            plain_dir_fd=plain_fd,
            cipher_dir_fd=cipher_fd,
        )
    finally:
        os.close(plain_fd)
        os.close(cipher_fd)
    assert encrypted.plain_bytes == len(b"PGDMP-dir-fd")
    assert decrypt(cipher.read_bytes(), identity) == b"PGDMP-dir-fd"


@pytest.mark.parametrize("size", [0, 5, 65536 + 5])
@pytest.mark.parametrize(
    "error", [OSError(errno.ENOSPC, "No space left on device"), SystemExit(143)]
)
def test_an_error_in_the_last_write_is_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, size: int, error: BaseException
) -> None:
    """The library writes the last bytes when it drops its buffer, and ignores errors."""
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"x" * size)
    with (
        fail_writes(monkeypatch, error, after=size // 65536 * 65536),
        pytest.raises(type(error)) as caught,
    ):
        backup_crypto.encrypt_file(plain, tmp_path / "plain.bin.age", [_VALID])
    assert caught.value is error


@pytest.mark.parametrize(
    "error", [OSError(errno.ENOSPC, "No space left on device"), SystemExit(143)]
)
def test_an_error_in_flush_is_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: BaseException
) -> None:
    plain = tmp_path / "plain.bin"
    plain.write_bytes(b"rows")
    with (
        fail_writes(monkeypatch, error, on_flush=True),
        pytest.raises(type(error)) as caught,
    ):
        backup_crypto.encrypt_file(plain, tmp_path / "plain.bin.age", [_VALID])
    assert caught.value is error


def test_digest_file_matches_hashlib_in_one_pass(tmp_path: Path) -> None:
    path = tmp_path / "blob"
    payload = b"abc" * 1_000_000
    path.write_bytes(payload)
    digests = backup_crypto.digest_file(path)
    assert digests.sha256_hex == hashlib.sha256(payload).hexdigest()
    expected_md5 = hashlib.md5(payload, usedforsecurity=False).digest()
    assert digests.md5_b64 == base64.b64encode(expected_md5).decode()
