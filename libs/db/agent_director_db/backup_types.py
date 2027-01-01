"""Dependency-free backup contracts used by the runner and the CLI."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

DEFAULT_DUMP_TIMEOUT_S = 600.0
DEFAULT_UPLOAD_TIMEOUT_S = 600.0
DEFAULT_BACKUP_LOCK_TIMEOUT_S = 300
DEFAULT_CHECK_TIMEOUT_S = 1200.0
DEFAULT_CHECK_MAX_BYTES = 2 * 1024**3
DEFAULT_VIKUNJA_DATABASE = "vikunja"
INSTALLATION_NAME = r"[a-z0-9-]{1,40}"


class UploadProof(StrEnum):
    """How a single-request S3 PutObject upload is verified on a 2xx response."""

    SHA256_ECHO = "sha256-echo"
    ETAG_MD5 = "etag-md5"
    CONTENT_MD5_ONLY = "content-md5-only"


class Tier(StrEnum):
    """Backup retention tier controlling destination buckets."""

    RECENT = "recent"
    DAILY = "daily"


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


class BackupError(Exception):
    """A backup step failed. A migration that needed the backup aborts before any DDL."""


class BackupConfigError(BackupError):
    """A backup setting is invalid. Messages name the variable, never its value."""


class BackupNotConfigured(BackupConfigError):
    """A required backup setting is absent."""

    def __init__(self, variable: str) -> None:
        super().__init__(f"{variable} is required for the backup")
        self.variable = variable


class BackupPreflightError(BackupError):
    """The environment cannot produce a usable dump."""


class BackupVerificationError(BackupError):
    """The dump failed or did not pass the table-of-contents check."""


class BackupTimeoutError(BackupError):
    """A backup step exceeded the time budget."""


class BackupUploadError(BackupError):
    """The object store did not confirm a byte-identical upload."""


class DumpBlockedError(BackupError):
    """``pg_dump`` waited too long for a table that another session wants to change."""


class BackupSetError(BackupError):
    """A set's folder or file is unusable, or its databases do not belong together."""


class RestoreError(Exception):
    """A restore load or scratch-database check failed."""


class RestorePreflightError(RestoreError):
    """The target database, role, tool or dump size cannot be used for a restore."""


class RestoreLoadError(RestoreError):
    """``pg_restore`` failed or the archive could not be listed or loaded."""


class RestoreVerificationError(RestoreError):
    """The restored database does not match the recorded table or sequence digests."""


class NoBackupConfigured:
    """Refuses every upgrade that needs a backup, failing closed."""

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        raise RuntimeError(
            "no pre-migration backup is configured; refusing to migrate "
            f"{from_rev} to {to_rev}"
        )


class LazyBackupHook:
    """Builds the real hook only when a backup is actually needed.

    ``UP_TO_DATE`` and ``FRESH_INSTALL`` runs never call ``before_upgrade``, so
    they never import the operational packages or read the backup settings.
    """

    def __init__(self, factory: Callable[[], BackupHook]) -> None:
        self._factory = factory

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt | None:
        return self._factory().before_upgrade(from_rev, to_rev)
