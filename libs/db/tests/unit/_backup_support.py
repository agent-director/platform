"""Shared fixtures for the backup tests: an in-memory writer and a valid config."""

import importlib
import os
import stat
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_director_db.backup import BackupConfig, child_environment
from agent_director_db.backup_types import BackupUploadError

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
    tool = str(bin_dir / "pg_restore")
    listing = subprocess.run(
        [tool, "-l", str(dump)], capture_output=True, text=True, check=True
    ).stdout
    entries = dump.with_name(f"{dump.name}.list")
    entries.write_text(
        "\n".join(
            line for line in listing.splitlines() if " SCHEMA - public" not in line
        ),
        encoding="utf-8",
    )
    options = ["-L", str(entries), "--no-owner", "--exit-on-error"]
    done = subprocess.run(
        [tool, *options, "-d", target["PGDATABASE"], str(dump)],
        env=child_environment({**target, "PATH": str(bin_dir)}),
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
