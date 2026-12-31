"""The steps of a dump, and the pre-migration backup made of them.

Imported lazily by the CLI. ``backup_set`` uses the same steps: the preflight
checks, ``pg_dump``, the check of the archive and the time budget.

``PgDumpBackup`` makes a verified ``pg_dump``, age-encrypted and uploaded
write-only. Its order is fixed: dump, ``pg_restore --list`` verification,
encryption, plaintext removal, upload. Nothing that failed verification is ever
encrypted or uploaded, and the per-run scratch directory is removed whatever
happens. One deadline covers the whole backup, upload included, and the scratch
space is checked before the dump and again before encryption so a dump that
cannot fit fails with a clear error instead of a pod eviction.
"""

import base64
import json
import logging
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any, BinaryIO, Protocol
from urllib.parse import urlsplit

from sqlalchemy import Connection

from agent_director_db import backup_crypto, migrate
from agent_director_db.backup_types import (
    DEFAULT_DUMP_TIMEOUT_S,
    DEFAULT_UPLOAD_TIMEOUT_S,
    BackupConfigError,
    BackupNotConfigured,
    BackupPreflightError,
    BackupReceipt,
    BackupTimeoutError,
    BackupUploadError,
    BackupVerificationError,
    DumpBlockedError,
    UploadProof,
)
from agent_director_db.engine import create_sync, effective_sslmode
from agent_director_db.locks import SERVER_KEEPALIVES
from agent_director_db.termination import (
    hold_signals,
    let_signals_in,
    write_termination_message,
)

ENDPOINT_VARIABLE = "DB_BACKUP_S3_ENDPOINT"
CA_BUNDLE_VARIABLE = "AWS_CA_BUNDLE"
RECIPIENTS_VARIABLE = backup_crypto.RECIPIENTS_VARIABLE
BUCKET_VARIABLE = "DB_BACKUP_BUCKET"
SCRATCH_VARIABLE = "DB_BACKUP_SCRATCH_DIR"
ACCESS_KEY_VARIABLE = "AWS_ACCESS_KEY_ID"
SECRET_KEY_VARIABLE = "AWS_SECRET_ACCESS_KEY"
REGION_VARIABLE = "AWS_REGION"
SCRATCH_LIMIT_VARIABLE = "DB_BACKUP_SCRATCH_LIMIT_BYTES"
REUSE_RECEIPT_VARIABLE = "DB_BACKUP_REUSE_POD_RECEIPT"
DEFAULT_REGION = "us-east-1"
DEFAULT_CONNECT_TIMEOUT_S = 10.0
RECEIPT_FILE = "receipt.json"
UPLOAD_ATTEMPTS = 3
UPLOAD_BACKOFF_S = 1.0

MAX_SINGLE_PUT_BYTES = 5 * 1024**3
_STORAGE_CLASS_PATTERN = re.compile(r"^[\x21-\x7e]+$")
DUMP_ARGS = ("--format=custom", "--schema=public")
ZSTD_ARGS = ("--compress=zstd:3",)
SNAPSHOT_LOCK_WAIT_MS = 10_000
STAMP_FORMAT = "%Y%m%dT%H%M%SZ"
MIGRATOR_SPACE_HINT = "raise dbMigrator.scratchSizeLimit"
# Python cannot wait for a process for longer than about 24 days.
_MAX_WAIT_S = 2_000_000.0

_BUCKET_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_DATABASE_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$")
_IPV4_PATTERN = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_VERSION_PATTERN = re.compile(r"\(PostgreSQL\)\s+(\d+)")
_VERSION_TABLE_PATTERN = re.compile(r"[a-z_]+")
_RUN_DIR_PATTERN = re.compile(r"^backup-[0-9a-f]{32}$")
_STDERR_LIMIT = 300
# "canceling statement due to statement timeout", then "Query was: LOCK TABLE ...".
_LOCK_WAIT_PATTERN = re.compile(r"timeout.*LOCK TABLE", re.DOTALL)
_RELATION_BYTES = (
    "SELECT coalesce(sum(pg_table_size(c.oid)), 0)::bigint FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'm')"
)

_logger = logging.getLogger("agent_director_db.backup")


class PutOutcome(StrEnum):
    """Result of a single S3 PutObject call."""

    UPLOADED = "uploaded"
    ALREADY_EXISTS = "already_exists"


class S3Target(Protocol):
    """Minimal connection settings needed to build an S3 client."""

    @property
    def endpoint(self) -> str: ...

    @property
    def ca_bundle(self) -> Path | None: ...

    @property
    def bucket(self) -> str: ...

    @property
    def access_key_id(self) -> str: ...

    @property
    def secret_access_key(self) -> str: ...

    @property
    def region(self) -> str: ...


@dataclass(frozen=True)
class S3ConnectionConfig:
    """Connection settings for an S3 target. Both keys are hidden from ``repr``."""

    endpoint: str
    bucket: str
    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)
    region: str = DEFAULT_REGION
    ca_bundle: Path | None = None


@dataclass(frozen=True)
class BackupConfig:
    """Validated backup settings. The secret key never appears in ``repr``."""

    endpoint: str
    ca_bundle: Path | None
    recipients: tuple[str, ...]
    bucket: str
    scratch_dir: Path
    access_key_id: str
    secret_access_key: str = field(repr=False)
    region: str = DEFAULT_REGION

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> "BackupConfig":
        """Read and validate the settings; failures name the variable, never its value."""
        endpoint = validate_endpoint(_required(environ, ENDPOINT_VARIABLE))
        ca_bundle = validate_ca_bundle(_required(environ, CA_BUNDLE_VARIABLE))
        recipients = backup_crypto.parse_recipients(
            environ.get(RECIPIENTS_VARIABLE, "")
        )
        bucket = validate_bucket(_required(environ, BUCKET_VARIABLE))
        scratch = _validate_scratch(_required(environ, SCRATCH_VARIABLE))
        return cls(
            endpoint=endpoint,
            ca_bundle=ca_bundle,
            recipients=recipients,
            bucket=bucket,
            scratch_dir=scratch,
            access_key_id=_required(environ, ACCESS_KEY_VARIABLE),
            secret_access_key=_required(environ, SECRET_KEY_VARIABLE),
            region=environ.get(REGION_VARIABLE) or DEFAULT_REGION,
        )


def _required(environ: Mapping[str, str], name: str) -> str:
    value = environ.get(name, "")
    if not value:
        raise BackupNotConfigured(name)
    return value


def validate_endpoint(value: str, *, label: str = ENDPOINT_VARIABLE) -> str:
    if any(char.isspace() for char in value) or "?" in value or "#" in value:
        raise BackupConfigError(f"{label} must not contain whitespace, '?' or '#'")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise BackupConfigError(f"{label} is not a valid URL") from None
    if parts.scheme != "https":
        raise BackupConfigError(f"{label} must be an https:// URL")
    if not parts.hostname:
        raise BackupConfigError(f"{label} must include a host")
    if parts.username is not None or parts.password is not None:
        raise BackupConfigError(f"{label} must not contain credentials")
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise BackupConfigError(f"{label} must be a bare scheme://host[:port] URL")
    if port is not None and not 0 < port < 65536:
        raise BackupConfigError(f"{label} has an invalid port")
    return value.rstrip("/")


def validate_ca_bundle(value: str, *, label: str = CA_BUNDLE_VARIABLE) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise BackupConfigError(f"{label} must be an absolute path")
    if not path.is_file():
        raise BackupConfigError(f"{label} does not name an existing file")
    return path


def validate_bucket(value: str, *, label: str = BUCKET_VARIABLE) -> str:
    if (
        not _BUCKET_PATTERN.fullmatch(value)
        or ".." in value
        or _IPV4_PATTERN.fullmatch(value)
    ):
        raise BackupConfigError(f"{label} is not a valid S3 bucket name")
    return value


def validate_storage_class(value: str, *, label: str = "storage_class") -> str:
    if not _STORAGE_CLASS_PATTERN.fullmatch(value):
        raise BackupConfigError(
            f"{label} must be a non-empty printable ASCII token without whitespace"
        )
    return value


def _validate_scratch(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise BackupConfigError(f"{SCRATCH_VARIABLE} must be an absolute path")
    if not path.is_dir():
        raise BackupConfigError(f"{SCRATCH_VARIABLE} must be an existing directory")
    if not os.access(path, os.W_OK | os.X_OK):
        raise BackupConfigError(f"{SCRATCH_VARIABLE} must be writable")
    return path


class ObjectWriter(Protocol):
    """Stores one ciphertext object and confirms it arrived intact."""

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        """Upload ``path`` under ``key``; anything but verified success raises
        ``BackupUploadError``."""
        ...


def _require_positive_finite(value: float, label: str) -> float:
    if not math.isfinite(value) or value <= 0:
        raise BackupConfigError(f"{label} must be a positive finite number")
    return value


def build_s3_client(
    config: S3Target,
    *,
    timeout_s: float | None = None,
    connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
) -> Any:
    """A path-style S3 client with explicit credentials and verified TLS.

    Without ``timeout_s`` the client retries up to three times with generous
    timeouts. With it the client makes exactly one attempt and both its connect
    and read timeouts (each one socket operation) stay within ``timeout_s``, so
    the caller owns the retries and the deadline. When ``ca_bundle`` is ``None``,
    the system trust store is used (``verify=True``).
    """
    import boto3
    from botocore.config import Config

    _require_positive_finite(connect_timeout_s, "connect_timeout_s")
    retries: Any = {"mode": "standard"}
    if timeout_s is None:
        retries["max_attempts"] = 3
        connect, read = connect_timeout_s, DEFAULT_UPLOAD_TIMEOUT_S
    else:
        _require_positive_finite(timeout_s, "timeout_s")
        retries["total_max_attempts"] = 1
        connect, read = min(connect_timeout_s, timeout_s), timeout_s
    verify: str | bool = str(config.ca_bundle) if config.ca_bundle is not None else True
    session = boto3.session.Session(
        aws_access_key_id=config.access_key_id,
        aws_secret_access_key=config.secret_access_key,
        region_name=config.region,
    )
    return session.client(
        "s3",
        endpoint_url=config.endpoint,
        verify=verify,
        config=Config(
            request_checksum_calculation="when_required",
            response_checksum_validation="when_required",
            s3={"addressing_style": "path"},
            retries=retries,
            connect_timeout=connect,
            read_timeout=read,
        ),
    )


class _Abandoned(Exception):
    """Raised inside an upload whose caller has stopped waiting for it."""


class _AbandonableBody:
    """The open file as a request body that stops reading once abandoned."""

    def __init__(self, handle: BinaryIO, abandoned: threading.Event) -> None:
        self._handle = handle
        self._abandoned = abandoned

    def read(self, size: int = -1) -> bytes:
        if self._abandoned.is_set():
            raise _Abandoned
        return self._handle.read(size)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._handle, name)


class _LocalUploadError(BackupUploadError):
    """Non-retryable local file validation failure before any S3 request."""


def _close_client(client: Any) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        close()


def etag_matches_md5(etag: Any, expected_hex: str) -> bool:
    """Return True when ``etag`` is a single-part ETag matching ``expected_hex``."""
    if not isinstance(etag, str):
        return False
    unquoted = (
        etag[1:-1] if len(etag) >= 2 and etag[0] == '"' and etag[-1] == '"' else etag
    )
    normalized = unquoted.lower()
    return bool(normalized) and "-" not in normalized and normalized == expected_hex


def _verify_etag_md5(key: str, response: Mapping[str, Any], md5_b64: str) -> None:
    expected_hex = base64.b64decode(md5_b64, validate=True).hex().lower()
    etag = response.get("ETag")
    if not isinstance(etag, str):
        raise BackupUploadError(
            f"upload of {key} was not confirmed: the server did not return an ETag"
        )
    if not etag_matches_md5(etag, expected_hex):
        raise BackupUploadError(
            f"upload of {key} was not confirmed: the server ETag did not match "
            "the MD5 digest that was sent"
        )


def _open_upload_handle(
    path: Path,
    key: str,
    *,
    dir_fd: int | None = None,
    expected_stat: tuple[int, int, int] | None = None,
    max_single_put_bytes: int | None = None,
) -> tuple[BinaryIO, int]:
    """Open and validate the local ciphertext file before starting an S3 request."""
    target: Path | str = path.name if dir_fd is not None else path
    try:
        fd = os.open(
            target,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=dir_fd,
        )
    except OSError as exc:
        raise _LocalUploadError(
            f"upload of {key} failed: {type(exc).__name__}"
        ) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise _LocalUploadError(f"upload of {key} failed: not a regular file")
        actual_stat = (info.st_dev, info.st_ino, info.st_size)
        if expected_stat is not None and actual_stat != expected_stat:
            raise _LocalUploadError(
                f"upload of {key} failed: file changed after verification"
            )
        size = info.st_size
        limit = (
            MAX_SINGLE_PUT_BYTES
            if max_single_put_bytes is None
            else max_single_put_bytes
        )
        if size > limit:
            raise _LocalUploadError(
                f"the dump is {size} bytes, above the "
                f"{limit} byte single-request upload limit"
            )
        handle = os.fdopen(fd, "rb")
        fd = -1
        return handle, size
    except BaseException:
        if fd != -1:
            os.close(fd)
        raise


class S3ObjectWriter:
    """Single-request ``PutObject`` of the open file; never a managed transfer.

    The verification mode is controlled by ``proof``:
    - ``SHA256_ECHO`` (default): sends ``Content-MD5`` and ``ChecksumSHA256`` and
      requires the server to echo ``ChecksumSHA256``.
    - ``ETAG_MD5``: sends ``Content-MD5`` only and requires the server ``ETag``
      (optionally wrapped in one pair of double quotes) to equal the lowercase hex
      MD5 digest (multipart ETags with ``-`` are refused).
    - ``CONTENT_MD5_ONLY``: sends ``Content-MD5`` only and accepts any 2xx response.

    The writer never lists, heads or reads.
    """

    def __init__(
        self,
        config: S3Target,
        client: Any | None = None,
        *,
        proof: UploadProof = UploadProof.SHA256_ECHO,
        if_none_match: bool = False,
        storage_class: str | None = None,
        max_single_put_bytes: int | None = None,
        connect_timeout_s: float = DEFAULT_CONNECT_TIMEOUT_S,
    ) -> None:
        if max_single_put_bytes is not None and max_single_put_bytes <= 0:
            raise BackupConfigError("max_single_put_bytes must be positive")
        if storage_class is not None:
            storage_class = validate_storage_class(storage_class)
        _require_positive_finite(connect_timeout_s, "connect_timeout_s")
        self._config = config
        self._bucket = config.bucket
        self._client = client
        self._proof = UploadProof(proof)
        self._if_none_match = if_none_match
        self._storage_class = storage_class
        self._max_single_put_bytes = max_single_put_bytes
        self._connect_timeout_s = connect_timeout_s

    def _build_client(self, *, timeout_s: float | None = None) -> Any:
        kwargs: dict[str, Any] = {}
        if timeout_s is not None:
            kwargs["timeout_s"] = timeout_s
        if self._connect_timeout_s != DEFAULT_CONNECT_TIMEOUT_S:
            kwargs["connect_timeout_s"] = self._connect_timeout_s
        return build_s3_client(self._config, **kwargs)

    def put(
        self,
        path: Path,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        *,
        dir_fd: int | None = None,
        expected_stat: tuple[int, int, int] | None = None,
    ) -> None:
        handle, size = _open_upload_handle(
            path,
            key,
            dir_fd=dir_fd,
            expected_stat=expected_stat,
            max_single_put_bytes=self._max_single_put_bytes,
        )
        owned_client: Any | None = None
        try:
            if self._client is None:
                owned_client = self._build_client()
                client = owned_client
            else:
                client = self._client
            outcome = self._put_handle(
                client,
                handle,
                size,
                key,
                sha256_hex,
                md5_b64,
                threading.Event(),
            )
        finally:
            handle.close()
            if owned_client is not None:
                _close_client(owned_client)
        if outcome is PutOutcome.ALREADY_EXISTS:
            raise BackupUploadError(f"upload of {key} was refused: PreconditionFailed")

    def put_within(
        self,
        path: Path,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        *,
        timeout_s: float,
        stall_s: float,
        dir_fd: int | None = None,
        expected_stat: tuple[int, int, int] | None = None,
    ) -> PutOutcome:
        """One attempt that the caller stops waiting for after ``timeout_s`` seconds.

        ``stall_s`` bounds each socket operation, so an attempt that makes no
        progress fails after ``stall_s`` and leaves time for another one. The
        local file is opened and validated synchronously before starting the
        worker thread so ``dir_fd`` is never accessed after the caller unwinds.
        The S3 upload itself (including client construction when no client was
        injected) runs on a worker thread: when ``timeout_s`` passes the caller
        raises ``BackupTimeoutError`` however slowly the server was accepting
        bytes, and a worker that is still sending the body stops at its next
        read of the file. A worker that has already sent the whole body cannot
        be stopped, so the server may still store the object after
        ``BackupTimeoutError``. The backup fails and no receipt is written, but
        an encrypted object that nothing refers to can remain in the bucket.
        """
        handle, size = _open_upload_handle(
            path,
            key,
            dir_fd=dir_fd,
            expected_stat=expected_stat,
            max_single_put_bytes=self._max_single_put_bytes,
        )
        abandoned = threading.Event()
        failures: list[Exception] = []
        outcomes: list[PutOutcome] = []

        def attempt() -> None:
            owned_client: Any | None = None
            try:
                if self._client is None:
                    owned_client = self._build_client(timeout_s=stall_s)
                    client = owned_client
                else:
                    client = self._client
                if abandoned.is_set():
                    raise _Abandoned
                outcome = self._put_handle(
                    client,
                    handle,
                    size,
                    key,
                    sha256_hex,
                    md5_b64,
                    abandoned,
                )
                outcomes.append(outcome)
            except Exception as exc:  # noqa: BLE001 -- handed to the caller, which raises it
                failures.append(exc)
            finally:
                handle.close()
                if owned_client is not None:
                    _close_client(owned_client)

        worker = threading.Thread(target=attempt, name="backup-upload", daemon=True)
        try:
            worker.start()
        except BaseException:
            handle.close()
            raise
        try:
            worker.join(timeout_s)
        except BaseException:
            abandoned.set()
            raise
        if worker.is_alive():
            abandoned.set()
            raise BackupTimeoutError(
                f"upload of {key} did not finish within the time left of the "
                "backup budget"
            )
        if failures:
            raise failures[0]
        return outcomes[0] if outcomes else PutOutcome.UPLOADED

    def _verify_put_response(
        self,
        key: str,
        response: Mapping[str, Any],
        expected_sha256: str | None,
        md5_b64: str,
    ) -> None:
        # botocore raises ClientError for every non-2xx response, so reaching
        # this point means 2xx; verify according to the configured proof mode.
        if self._proof is UploadProof.SHA256_ECHO:
            if response.get("ChecksumSHA256") != expected_sha256:
                raise BackupUploadError(
                    f"upload of {key} was not confirmed: the server did not echo the "
                    "SHA-256 checksum that was sent"
                )
        elif self._proof is UploadProof.ETAG_MD5:
            _verify_etag_md5(key, response, md5_b64)

    def _put_handle(
        self,
        client: Any,
        handle: BinaryIO,
        size: int,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        abandoned: threading.Event,
    ) -> PutOutcome:
        from botocore.exceptions import BotoCoreError, ClientError

        expected_sha256: str | None = None
        if self._proof is UploadProof.SHA256_ECHO:
            expected_sha256 = base64.b64encode(bytes.fromhex(sha256_hex)).decode(
                "ascii"
            )

        request: dict[str, Any] = {
            "Bucket": self._bucket,
            "Key": key,
            "ContentLength": size,
            "ContentMD5": md5_b64,
            "Body": _AbandonableBody(handle, abandoned),
        }
        if expected_sha256 is not None:
            request["ChecksumSHA256"] = expected_sha256
        if self._if_none_match:
            request["IfNoneMatch"] = "*"
        if self._storage_class is not None:
            request["StorageClass"] = self._storage_class

        try:
            response = client.put_object(**request)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "unknown")
            meta = exc.response.get("ResponseMetadata")
            status = meta.get("HTTPStatusCode") if isinstance(meta, Mapping) else None
            if self._if_none_match and (code == "PreconditionFailed" or status == 412):
                _logger.info("upload of %s returned 412 PreconditionFailed", key)
                return PutOutcome.ALREADY_EXISTS
            raise BackupUploadError(f"upload of {key} was refused: {code}") from None
        except (BotoCoreError, OSError) as exc:
            raise BackupUploadError(
                f"upload of {key} failed: {type(exc).__name__}"
            ) from None
        self._verify_put_response(key, response, expected_sha256, md5_b64)
        return PutOutcome.UPLOADED


def upload_with_retries(
    writer: ObjectWriter,
    cipher: Path,
    key: str,
    sha256_hex: str,
    md5_b64: str,
    budget: "Budget",
    *,
    attempts: int = UPLOAD_ATTEMPTS,
    backoff_s: float = UPLOAD_BACKOFF_S,
    dir_fd: int | None = None,
    expected_stat: tuple[int, int, int] | None = None,
) -> tuple[PutOutcome, int]:
    """At most ``attempts`` single attempts, all inside ``budget``.

    A writer that offers ``put_within`` gets, for each attempt, what is left
    of the budget as a hard limit and an equal share of it (``left`` over the
    attempts still to make) as the limit on a stall. An attempt that stalls
    therefore fails with time left for the next one, and an attempt that is
    still sending when the budget ends is abandoned. An attempt that has
    sent its whole body by then can still be stored (see ``put_within``).

    Returns ``(outcome, attempt_number)`` with a 1-based ``attempt_number`` so
    callers using ``IfNoneMatch="*"`` can tell a pre-existing 412 (attempt 1)
    from a retry 412 (attempt >= 2).
    """
    if attempts < 1:
        raise BackupConfigError("upload attempts must be at least 1")
    put_within = getattr(writer, "put_within", None)
    extra: dict[str, Any] = {}
    if dir_fd is not None or expected_stat is not None:
        extra["dir_fd"] = dir_fd
        extra["expected_stat"] = expected_stat
    failure: BackupUploadError | None = None
    for attempt in range(attempts):
        if attempt:
            _sleep(min(backoff_s * attempt, budget.remaining("a retry")))
        left = budget.remaining("the upload")
        try:
            if put_within is not None:
                result = put_within(
                    cipher,
                    key,
                    sha256_hex,
                    md5_b64,
                    timeout_s=left,
                    stall_s=left / (attempts - attempt),
                    **extra,
                )
                outcome = (
                    result if isinstance(result, PutOutcome) else PutOutcome.UPLOADED
                )
            else:
                writer.put(cipher, key, sha256_hex, md5_b64, **extra)
                outcome = PutOutcome.UPLOADED
            return outcome, attempt + 1
        except _LocalUploadError:
            raise
        except BackupUploadError as exc:
            failure = exc
            _logger.warning(
                "upload attempt %d of %d failed: %s",
                attempt + 1,
                attempts,
                exc,
            )
    assert failure is not None
    raise failure


def _first_line(text: str) -> str:
    for line in text.splitlines():
        if line.strip():
            return line.strip()[:_STDERR_LIMIT]
    return "no output"


def child_environment(environ: Mapping[str, str]) -> dict[str, str]:
    """``PATH`` and ``PG*`` only, with the same TLS default the engine applies."""
    env = {
        name: value
        for name, value in environ.items()
        if name == "PATH" or name.startswith("PG")
    }
    sslmode = effective_sslmode(env)
    if sslmode:
        env["PGSSLMODE"] = sslmode
    return env


def resolve_tool(name: str, path: str | None) -> str:
    found = shutil.which(name, path=path)
    if found is None:
        raise BackupPreflightError(f"{name} was not found on PATH")
    if not os.path.isabs(found):
        raise BackupPreflightError(
            f"{name} resolved to a relative path; PATH must hold absolute directories"
        )
    return found


def _major(version_output: str, tool: str) -> int:
    match = _VERSION_PATTERN.search(version_output)
    if match is None:
        raise BackupPreflightError(f"cannot read the {tool} version")
    return int(match.group(1))


def _monotonic() -> float:
    return time.monotonic()


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


class Budget:
    """One deadline that every step of a backup shares."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self._deadline = _monotonic() + seconds

    def remaining(self, step: str) -> float:
        """The seconds left for ``step``; raises ``BackupTimeoutError`` at zero."""
        left = self._deadline - _monotonic()
        if left <= 0:
            raise BackupTimeoutError(
                f"backup budget exhausted before {step}; the whole backup is "
                f"limited to {self.seconds:g} seconds"
            )
        return left


def _run_process(
    argv: list[str], *, timeout: float, **options: Any
) -> "subprocess.CompletedProcess[str]":
    """Run ``argv`` to its end, and kill it when an error or a signal comes first.

    ``subprocess.run`` leaves the process running when a signal handler raises while
    the process is being started. Here a signal gets in only while it runs.
    """
    with hold_signals():
        process = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            encoding="utf-8",
            errors="replace",
            **options,
        )
        try:
            stdout, stderr = let_signals_in(
                lambda: process.communicate(timeout=min(timeout, _MAX_WAIT_S))
            )
        finally:
            # Closes the pipes and waits. A process that has ended is not signalled.
            with process:
                process.kill()
    return subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)


def _run_tool(
    argv: list[str], label: str, environ: Mapping[str, str], budget: Budget
) -> "subprocess.CompletedProcess[str]":
    try:
        return _run_process(
            argv,
            env=child_environment(environ),
            timeout=budget.remaining(label),
            shell=False,
            umask=0o077,
        )
    except subprocess.TimeoutExpired:
        raise BackupTimeoutError(
            f"{label} exceeded the {budget.seconds:g} second backup budget"
        ) from None


first_line = _first_line
parse_major = _major
run_tool = _run_tool


def scratch_limit(environ: Mapping[str, str], directory: Path) -> int:
    """How many bytes ``directory`` may take: the configured limit, or its free space."""
    raw = environ.get(SCRATCH_LIMIT_VARIABLE, "")
    if not raw:
        return shutil.disk_usage(directory).free
    try:
        limit = int(raw)
    except ValueError:
        limit = 0
    if limit <= 0:
        raise BackupConfigError(
            f"{SCRATCH_LIMIT_VARIABLE} must be a positive integer byte count"
        )
    return limit


def _counted_bytes(environ: Mapping[str, str], used_bytes: int) -> int:
    """How much of ``scratch_limit`` is taken by files of ``used_bytes``.

    The free space already excludes them; the configured limit does not.
    """
    return used_bytes if environ.get(SCRATCH_LIMIT_VARIABLE) else 0


def client_major(pg_dump: str, environ: Mapping[str, str], budget: Budget) -> int:
    """The major version of ``pg_dump``."""
    version = _run_tool([pg_dump, "--version"], "pg_dump --version", environ, budget)
    if version.returncode != 0:
        raise BackupPreflightError("pg_dump --version failed")
    return _major(version.stdout, "pg_dump")


def check_server(
    connection: Connection,
    client: int,
    environ: Mapping[str, str],
    directory: Path,
    *,
    used_bytes: int = 0,
    space_hint: str = MIGRATOR_SPACE_HINT,
) -> None:
    """Refuse a ``pg_dump`` older than the server and a database too big to dump.

    ``used_bytes`` is what earlier dumps of the same run already take of the limit.
    The size query locks each table for a moment, so it waits for a session that
    changes one. A caller that must not wait for long sets a lock timeout on
    ``connection``; the pre-migration backup sets none.
    """
    server_num = connection.exec_driver_sql("SHOW server_version_num").scalar_one()
    relation_bytes = int(connection.exec_driver_sql(_RELATION_BYTES).scalar_one())
    server_major = int(server_num) // 10000
    if client < server_major:
        raise BackupPreflightError(
            f"pg_dump {client} is older than server {server_major}; "
            "it would produce an unusable dump"
        )
    taken = _counted_bytes(environ, used_bytes)
    limit = max(0, scratch_limit(environ, directory) - taken)
    if relation_bytes > limit:
        raise BackupPreflightError(
            f"the public relations total {relation_bytes} bytes, above the "
            f"{limit} byte scratch limit; {space_hint}"
        )


def dump_database(
    pg_dump: str,
    target: Path,
    environ: Mapping[str, str],
    budget: Budget,
    *,
    snapshot: str | None = None,
) -> None:
    """Write a custom-format dump of ``public`` to ``target``, replacing an older file.

    With ``snapshot`` the dump holds what that exported snapshot sees. The session
    that exported it holds locks and is idle, so a ``pg_dump`` that queues behind a
    third session, which itself waits for those locks, would never go on. It gives
    up after ``SNAPSHOT_LOCK_WAIT_MS`` and ``DumpBlockedError`` is raised.

    After an error the caller removes ``target``, which can hold part of a dump.
    """
    args = [*DUMP_ARGS]
    if snapshot is not None:
        args += [
            f"--snapshot={snapshot}",
            f"--lock-wait-timeout={SNAPSHOT_LOCK_WAIT_MS}",
        ]
        # Its table locks must not outlive a lost node by hours either.
        probes = [f"-c {name}={value}" for name, value in SERVER_KEEPALIVES.items()]
        options = " ".join([environ.get("PGOPTIONS", ""), *probes])
        environ = {**environ, "PGOPTIONS": options}
    file_arg = f"--file={target}"
    result = _run_tool(
        [pg_dump, *args, *ZSTD_ARGS, file_arg], "pg_dump", environ, budget
    )
    if result.returncode != 0 and "zstd" in result.stderr.lower():
        _logger.warning("pg_dump lacks zstd support; using its default compression")
        result = _run_tool([pg_dump, *args, file_arg], "pg_dump", environ, budget)
    if result.returncode == 0:
        return
    if snapshot is not None and _LOCK_WAIT_PATTERN.search(result.stderr):
        raise DumpBlockedError(
            "pg_dump could not lock a table that another session wants to change"
        )
    raise BackupVerificationError(
        f"pg_dump exited {result.returncode}: {_first_line(result.stderr)}"
    )


def verify_archive(
    pg_restore: str,
    dump: Path,
    version_table: str,
    environ: Mapping[str, str],
    budget: Budget,
) -> None:
    """Refuse an archive that cannot be listed or lacks ``version_table``."""
    listing = _run_tool(
        [pg_restore, "--list", str(dump)], "pg_restore --list", environ, budget
    )
    if listing.returncode != 0:
        raise BackupVerificationError(
            f"pg_restore --list exited {listing.returncode}: "
            f"{_first_line(listing.stderr)}"
        )
    if not re.search(rf"\bTABLE public {re.escape(version_table)}\b", listing.stdout):
        raise BackupVerificationError(
            f"the dump's table of contents has no public.{version_table} entry"
        )


def format_receipt_line(bucket: str, receipt: BackupReceipt) -> str:
    """The one-line summary of a stored backup."""
    return (
        f"backup s3://{bucket}/{receipt.key} "
        f"sha256(cipher)={receipt.cipher_sha256} sha256(plain)={receipt.plain_sha256}"
    )


def _validate_version_table(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 63
        or _VERSION_TABLE_PATTERN.fullmatch(value) is None
    ):
        raise ValueError(
            "version_table must be 1 to 63 lowercase ASCII letters or underscores"
        )
    return value


class PgDumpBackup:
    """The ``BackupHook`` that dumps, verifies, encrypts and uploads.

    ``dump_timeout_s`` is one budget for the whole backup: the version check,
    the dump, the listing, encryption and the upload share a single deadline.
    The subprocesses and the upload get only the time that is left. Encryption
    cannot be interrupted, so the deadline is checked when it finishes and an
    overrun there is reported before the upload starts.
    """

    def __init__(
        self,
        config: BackupConfig,
        *,
        writer: ObjectWriter,
        environ: Mapping[str, str] | None = None,
        dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        version_table: str = "alembic_version",
    ) -> None:
        self._version_table = _validate_version_table(version_table)
        self._config = config
        self._writer = writer
        self._environ = os.environ if environ is None else environ
        self._timeout = dump_timeout_s
        self._clock = clock

    def _check_cipher_fits(self, dump_bytes: int) -> None:
        """The plain dump and its ciphertext are on disk together."""
        needed = backup_crypto.max_cipher_bytes(dump_bytes, self._config.recipients)
        needed += _counted_bytes(self._environ, dump_bytes)
        limit = scratch_limit(self._environ, self._config.scratch_dir)
        if needed > limit:
            raise BackupPreflightError(
                f"the dump is {dump_bytes} bytes and needs {needed} bytes of scratch "
                f"space with its ciphertext, above the {limit} byte "
                f"limit; {MIGRATOR_SPACE_HINT}"
            )

    def _preflight(self, pg_dump: str, budget: Budget) -> None:
        client = client_major(pg_dump, self._environ, budget)
        engine = create_sync(self._environ)
        try:
            with engine.connect() as connection:
                check_server(
                    connection, client, self._environ, self._config.scratch_dir
                )
        finally:
            engine.dispose()

    def _clear_stale_runs(self) -> None:
        for entry in self._config.scratch_dir.iterdir():
            if not _RUN_DIR_PATTERN.fullmatch(entry.name):
                continue
            if entry.is_symlink() or not entry.is_dir():
                entry.unlink()
            else:
                shutil.rmtree(entry)

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt:
        database = self._environ.get("PGDATABASE", "")
        if not _DATABASE_PATTERN.fullmatch(database) or ".." in database:
            raise BackupNotConfigured("PGDATABASE")
        budget = Budget(self._timeout)
        # First of all: a killed run leaves its plaintext dump, which must not stay
        # when this run is refused, nor count against the space it may use.
        self._clear_stale_runs()
        earlier = self._earlier_receipt(database, to_rev)
        if earlier is not None:
            return earlier
        pg_dump = resolve_tool("pg_dump", self._environ.get("PATH"))
        pg_restore = resolve_tool("pg_restore", self._environ.get("PATH"))
        self._preflight(pg_dump, budget)

        run_dir = self._config.scratch_dir / f"backup-{uuid.uuid4().hex}"
        run_dir.mkdir(mode=0o700)
        try:
            return self._backup(pg_dump, pg_restore, run_dir, from_rev, to_rev, budget)
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)

    def _earlier_receipt(self, database: str, to_rev: str) -> BackupReceipt | None:
        """This pod's earlier backup for ``to_rev``, when reuse is enabled.

        The scratch volume survives restarts of the migrator container and ends
        with the pod, so a migration that keeps failing uploads one dump per pod
        and the dump it kept is also the restore point after a partial apply.
        """
        if self._environ.get(REUSE_RECEIPT_VARIABLE) != "1":
            return None
        try:
            stored = json.loads(
                (self._config.scratch_dir / RECEIPT_FILE).read_text(encoding="utf-8")
            )
            receipt = BackupReceipt(
                key=str(stored["key"]),
                cipher_sha256=str(stored["cipher_sha256"]),
                plain_sha256=str(stored["plain_sha256"]),
                recipient_fingerprints=tuple(
                    str(item) for item in stored["recipient_fingerprints"]
                ),
            )
            taken_at = str(stored["taken_at"])
            matches = stored["to_rev"] == to_rev and receipt.key.startswith(
                f"{database}/"
            )
        except (OSError, ValueError, KeyError, TypeError):
            return None
        if not matches:
            return None
        _logger.info("reusing backup taken at %s key=%s", taken_at, receipt.key)
        self._announce(receipt)
        return receipt

    def _announce(self, receipt: BackupReceipt) -> None:
        line = format_receipt_line(self._config.bucket, receipt)
        sys.stdout.write(f"{line}\n")
        sys.stdout.flush()
        write_termination_message(line)

    def _remember(self, receipt: BackupReceipt, from_rev: str, to_rev: str) -> None:
        """Keep the receipt next to, not inside, the per-run directories."""
        record = {
            "from_rev": from_rev,
            "to_rev": to_rev,
            "key": receipt.key,
            "cipher_sha256": receipt.cipher_sha256,
            "plain_sha256": receipt.plain_sha256,
            "recipient_fingerprints": list(receipt.recipient_fingerprints),
            "taken_at": self._clock().isoformat(),
        }
        target = self._config.scratch_dir / RECEIPT_FILE
        pending = target.with_name(f".{RECEIPT_FILE}.{uuid.uuid4().hex}")
        try:
            descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(record, handle, sort_keys=True)
            os.replace(pending, target)
        except OSError as exc:
            pending.unlink(missing_ok=True)
            _logger.warning(
                "could not record the backup receipt: %s", type(exc).__name__
            )

    def _upload(
        self, cipher: Path, key: str, sha256_hex: str, md5_b64: str, budget: Budget
    ) -> None:
        upload_with_retries(
            self._writer,
            cipher,
            key,
            sha256_hex,
            md5_b64,
            budget,
            attempts=UPLOAD_ATTEMPTS,
            backoff_s=UPLOAD_BACKOFF_S,
        )

    def _backup(
        self,
        pg_dump: str,
        pg_restore: str,
        run_dir: Path,
        from_rev: str,
        to_rev: str,
        budget: Budget,
    ) -> BackupReceipt:
        plain = run_dir / "platform.dump"
        cipher = run_dir / "platform.dump.age"
        dump_database(pg_dump, plain, self._environ, budget)
        verify_archive(pg_restore, plain, self._version_table, self._environ, budget)
        self._check_cipher_fits(plain.stat().st_size)

        encrypted = backup_crypto.encrypt_file(plain, cipher, self._config.recipients)
        plain.unlink()
        budget.remaining("the upload")
        digests = encrypted.cipher
        plain_sha256 = encrypted.plain_sha256

        stamp = self._clock().strftime(STAMP_FORMAT)
        database = self._environ["PGDATABASE"]
        key = (
            f"{database}/{from_rev}_to_{to_rev}/"
            f"{stamp}-{digests.sha256_hex[:12]}.dump.age"
        )
        self._upload(cipher, key, digests.sha256_hex, digests.md5_b64, budget)
        receipt = BackupReceipt(
            key=key,
            cipher_sha256=digests.sha256_hex,
            plain_sha256=plain_sha256,
            recipient_fingerprints=tuple(
                backup_crypto.recipient_fingerprint(r) for r in self._config.recipients
            ),
        )
        self._announce(receipt)
        _logger.info(
            "backup stored key=%s cipher_sha256=%s plain_sha256=%s recipients=%s",
            receipt.key,
            receipt.cipher_sha256,
            receipt.plain_sha256,
            ",".join(receipt.recipient_fingerprints),
        )
        self._remember(receipt, from_rev, to_rev)
        return receipt


def build_hook(
    environ: Mapping[str, str],
    *,
    writer: ObjectWriter | None = None,
    dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
    version_table: str = "alembic_version",
) -> tuple[PgDumpBackup, BackupConfig]:
    """The production hook and the configuration it was built from."""
    _validate_version_table(version_table)
    config = BackupConfig.from_environment(environ)
    hook = PgDumpBackup(
        config,
        writer=writer if writer is not None else S3ObjectWriter(config),
        environ=environ,
        dump_timeout_s=dump_timeout_s,
        version_table=version_table,
    )
    return hook, config


def run_backup_selftest(
    environ: Mapping[str, str] | None = None,
    *,
    writer: ObjectWriter | None = None,
    dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
) -> BackupReceipt:
    """One dump and upload labelled ``<current>_to_<current>``; no DDL.

    Used by the chart's integration test to prove the whole path end to end, so it
    always takes a new dump, whatever ``DB_BACKUP_REUSE_POD_RECEIPT`` says.
    """
    source = {
        name: value
        for name, value in (os.environ if environ is None else environ).items()
        if name != REUSE_RECEIPT_VARIABLE
    }
    hook, _ = build_hook(source, writer=writer, dump_timeout_s=dump_timeout_s)
    engine = create_sync(source)
    try:
        with engine.connect() as connection:
            current = migrate.current_revision(connection)
    finally:
        engine.dispose()
    if current is None:
        raise BackupPreflightError("the database has no alembic_version to back up")
    return hook.before_upgrade(current, current)
