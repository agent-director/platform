"""Dependency-free backup contracts used by the runner and the CLI."""

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class BackupReceipt:
    """Proof that a pre-migration dump was verified, encrypted and uploaded."""

    key: str
    cipher_sha256: str
    plain_sha256: str
    recipient_fingerprints: tuple[str, ...]


class BackupHook(Protocol):
    """Called once before pending revisions are applied to a managed schema."""

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None: ...


class NoBackupConfigured:
    """Refuses every upgrade that needs a backup, failing closed."""

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        raise RuntimeError(
            "no pre-migration backup is configured; refusing to migrate "
            f"{from_rev} to {to_rev}"
        )
