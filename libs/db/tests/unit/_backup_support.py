"""Shared fixtures for the backup tests: an in-memory writer and a valid config."""

import contextlib
import importlib
import io
import os
import stat
from collections.abc import Generator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, override

import pytest

from agent_director_db import restore_load
from agent_director_db.backup import BackupConfig
from agent_director_db.backup_types import BackupUploadError
from agent_director_db.engine import create_sync

AGE_HEADER = b"age-encryption.org/v1"
SENTINEL = "s3cr3t@:/%pw"


@dataclass(frozen=True)
class Put:
    key: str
    data: bytes
    sha256_hex: str
    md5_b64: str
    mode: int


@dataclass
class MemoryWriter:
    """Records every upload and checks the file is private while it is offered."""

    puts: list[Put] = field(default_factory=list)
    raises: Exception | None = None

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        if self.raises is not None:
            raise self.raises
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode == 0o600, oct(mode)
        directory_mode = stat.S_IMODE(path.parent.stat().st_mode)
        assert directory_mode == 0o700, oct(directory_mode)
        self.puts.append(Put(key, path.read_bytes(), sha256_hex, md5_b64, mode))


class RejectingWriter:
    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        raise BackupUploadError("the server did not echo the checksum")


# pyrage is a compiled module without type stubs, so its attributes are untyped.
_pyrage: Any = importlib.import_module("pyrage")
_x25519: Any = importlib.import_module("pyrage.x25519")

DecryptError: Any = _pyrage.DecryptError
Identity = Any


def new_identity() -> Any:
    return _x25519.Identity.generate()


def decrypt(data: bytes, identity: Any) -> bytes:
    return bytes(_pyrage.decrypt(data, [identity]))


def decrypt_file(source: Path, target: Path, identity: Any) -> None:
    _pyrage.decrypt_file(str(source), str(target), [identity])


@contextlib.contextmanager
def fail_writes(
    monkeypatch: pytest.MonkeyPatch,
    error: BaseException,
    *,
    after: int = 0,
    on_flush: bool = False,
) -> Generator[None]:
    """Let files opened for writing raise ``error`` once they hold ``after`` bytes."""
    real = os.fdopen

    class Sink(io.BufferedWriter):
        @override
        def write(self, data: Any, /) -> int:
            if not on_flush and self.tell() >= after:
                raise error
            return super().write(data)

        @override
        def flush(self) -> None:
            if on_flush:
                raise error
            super().flush()

    def fdopen(fd: int, mode: str = "r", *arguments: Any, **options: Any) -> Any:
        if mode == "wb":
            return Sink(io.FileIO(fd, mode))
        return real(fd, mode, *arguments, **options)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fdopen", fdopen)
        yield


def backup_environment(
    tmp_path: Path,
    recipients: list[str],
    base: Mapping[str, str],
    bin_dir: Path,
) -> dict[str, str]:
    """A complete environment: ``PG*`` for the database plus every ``DB_BACKUP_*`` value."""
    scratch = tmp_path / "scratch"
    scratch.mkdir(exist_ok=True)
    ca = tmp_path / "ca.pem"
    ca.write_text("not a real bundle\n", encoding="utf-8")
    return {
        **base,
        "PATH": f"{bin_dir}{os.pathsep}{os.defpath}",
        "PGPASSWORD": SENTINEL,
        "DB_BACKUP_S3_ENDPOINT": "https://rustfs.test:9000",
        "AWS_CA_BUNDLE": str(ca),
        "DB_BACKUP_AGE_RECIPIENTS": ",".join(recipients),
        "DB_BACKUP_BUCKET": "platform-db-backups",
        "DB_BACKUP_SCRATCH_DIR": str(scratch),
        "AWS_ACCESS_KEY_ID": "writer-key",
        "AWS_SECRET_ACCESS_KEY": "writer-secret",
    }


def backup_config(environ: Mapping[str, str]) -> BackupConfig:
    return BackupConfig.from_environment(environ)


def restore_archive(dump: Path, target: Mapping[str, str], bin_dir: Path) -> None:
    """Load ``dump`` as the owner into the empty database that ``target`` names."""
    environ = {**target, "PATH": str(bin_dir)}
    engine = create_sync(environ)
    try:
        with engine.connect() as connection:
            restore_load.load(
                dump,
                connection.execution_options(isolation_level="AUTOCOMMIT"),
                environ=environ,
                privileges=True,
            )
    finally:
        engine.dispose()
