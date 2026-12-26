"""Pre-migration backup: a verified ``pg_dump``, age-encrypted, uploaded write-only.

Imported lazily by the CLI. The order is fixed: dump, ``pg_restore --list``
verification, encryption, plaintext removal, upload. Nothing that failed
verification is ever encrypted or uploaded, and the per-run scratch
directory is removed whatever happens. One deadline covers the whole backup,
upload included, and the scratch space is checked before the dump and again
before encryption so a dump that cannot fit fails with a clear error instead
of a pod eviction.
"""

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Protocol
from urllib.parse import urlsplit

from agent_director_db import backup_crypto, migrate
from agent_director_db.backup_types import (
    DEFAULT_DUMP_TIMEOUT_S,
    BackupConfigError,
    BackupNotConfigured,
    BackupPreflightError,
    BackupReceipt,
    BackupTimeoutError,
    BackupUploadError,
    BackupVerificationError,
)
from agent_director_db.engine import create_sync, effective_sslmode
from agent_director_db.termination import write_termination_message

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
RECEIPT_FILE = "receipt.json"
UPLOAD_ATTEMPTS = 3
UPLOAD_BACKOFF_S = 1.0

MAX_SINGLE_PUT_BYTES = 5 * 1024**3
DUMP_ARGS = ("--format=custom", "--schema=public")
ZSTD_ARGS = ("--compress=zstd:3",)

_BUCKET_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_DATABASE_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$")
_IPV4_PATTERN = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_VERSION_PATTERN = re.compile(r"\(PostgreSQL\)\s+(\d+)")
_VERSION_TABLE_PATTERN = re.compile(r"[a-z_]+")
_RUN_DIR_PATTERN = re.compile(r"^backup-[0-9a-f]{32}$")
_STDERR_LIMIT = 300
_RELATION_BYTES = (
    "SELECT coalesce(sum(pg_table_size(c.oid)), 0)::bigint FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'm')"
)

_logger = logging.getLogger("agent_director_db.backup")


@dataclass(frozen=True)
class BackupConfig:
    """Validated backup settings. The secret key never appears in ``repr``."""

    endpoint: str
    ca_bundle: Path
    recipients: tuple[str, ...]
    bucket: str
    scratch_dir: Path
    access_key_id: str
    secret_access_key: str = field(repr=False)
    region: str = DEFAULT_REGION

    @classmethod
    def from_environment(cls, environ: Mapping[str, str]) -> "BackupConfig":
        """Read and validate the settings; failures name the variable, never its value."""
        endpoint = _validate_endpoint(_required(environ, ENDPOINT_VARIABLE))
        ca_bundle = _validate_ca_bundle(_required(environ, CA_BUNDLE_VARIABLE))
        recipients = backup_crypto.parse_recipients(
            environ.get(RECIPIENTS_VARIABLE, "")
        )
        bucket = _validate_bucket(_required(environ, BUCKET_VARIABLE))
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


def _validate_endpoint(value: str) -> str:
    if any(char.isspace() for char in value) or "?" in value or "#" in value:
        raise BackupConfigError(
            f"{ENDPOINT_VARIABLE} must not contain whitespace, '?' or '#'"
        )
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise BackupConfigError(f"{ENDPOINT_VARIABLE} is not a valid URL") from None
    if parts.scheme != "https":
        raise BackupConfigError(f"{ENDPOINT_VARIABLE} must be an https:// URL")
    if not parts.hostname:
        raise BackupConfigError(f"{ENDPOINT_VARIABLE} must include a host")
    if parts.username is not None or parts.password is not None:
        raise BackupConfigError(f"{ENDPOINT_VARIABLE} must not contain credentials")
    if parts.query or parts.fragment or parts.path not in ("", "/"):
        raise BackupConfigError(
            f"{ENDPOINT_VARIABLE} must be a bare scheme://host[:port] URL"
        )
    if port is not None and not 0 < port < 65536:
        raise BackupConfigError(f"{ENDPOINT_VARIABLE} has an invalid port")
    return value.rstrip("/")


def _validate_ca_bundle(value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        raise BackupConfigError(f"{CA_BUNDLE_VARIABLE} must be an absolute path")
    if not path.is_file():
        raise BackupConfigError(f"{CA_BUNDLE_VARIABLE} does not name an existing file")
    return path


def _validate_bucket(value: str) -> str:
    if (
        not _BUCKET_PATTERN.fullmatch(value)
        or ".." in value
        or _IPV4_PATTERN.fullmatch(value)
    ):
        raise BackupConfigError(f"{BUCKET_VARIABLE} is not a valid S3 bucket name")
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


def build_s3_client(config: BackupConfig, *, timeout_s: float | None = None) -> Any:
    """A path-style S3 client with explicit credentials and verified TLS.

    Without ``timeout_s`` the client retries up to three times with generous
    timeouts. With it the client makes exactly one attempt and both its connect
    and read timeouts (each one socket operation) stay within ``timeout_s``, so
    the caller owns the retries and the deadline.
    """
    import boto3
    from botocore.config import Config

    retries: Any = {"mode": "standard"}
    if timeout_s is None:
        retries["max_attempts"] = 3
        connect, read = 10.0, 600.0
    else:
        retries["total_max_attempts"] = 1
        connect, read = min(10.0, timeout_s), timeout_s
    session = boto3.session.Session(
        aws_access_key_id=config.access_key_id,
        aws_secret_access_key=config.secret_access_key,
        region_name=config.region,
    )
    return session.client(
        "s3",
        endpoint_url=config.endpoint,
        verify=str(config.ca_bundle),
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


class S3ObjectWriter:
    """Single-request ``PutObject`` of the open file; never a managed transfer.

    Success requires a 2xx response that echoes our SHA-256 checksum. The
    ``Content-MD5`` header, computed in the same read pass, lets the server
    reject a corrupted body as well. The writer never lists, heads or reads.
    """

    def __init__(self, config: BackupConfig, client: Any | None = None) -> None:
        self._config = config
        self._bucket = config.bucket
        self._client = client

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        client = self._client or build_s3_client(self._config)
        self._put(client, path, key, sha256_hex, md5_b64, threading.Event())

    def put_within(
        self,
        path: Path,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        *,
        timeout_s: float,
        stall_s: float,
    ) -> None:
        """One attempt that the caller stops waiting for after ``timeout_s`` seconds.

        ``stall_s`` bounds each socket operation, so an attempt that makes no
        progress fails after ``stall_s`` and leaves time for another one. The
        attempt itself runs on a worker thread: when ``timeout_s`` passes the
        caller raises ``BackupTimeoutError`` however slowly the server was
        accepting bytes, and a worker that is still sending the body stops at
        its next read of the file. A worker that has already sent the whole
        body cannot be stopped, so the server may still store the object after
        ``BackupTimeoutError``. The backup fails and no receipt is written, but
        an encrypted object that nothing refers to can remain in the bucket.
        """
        client = self._client or build_s3_client(self._config, timeout_s=stall_s)
        abandoned = threading.Event()
        failures: list[Exception] = []

        def attempt() -> None:
            try:
                self._put(client, path, key, sha256_hex, md5_b64, abandoned)
            except Exception as exc:  # noqa: BLE001 -- handed to the caller, which raises it
                failures.append(exc)

        worker = threading.Thread(target=attempt, name="backup-upload", daemon=True)
        worker.start()
        worker.join(timeout_s)
        if worker.is_alive():
            abandoned.set()
            raise BackupTimeoutError(
                f"upload of {key} did not finish within the time left of the "
                "backup budget"
            )
        if failures:
            raise failures[0]

    def _put(
        self,
        client: Any,
        path: Path,
        key: str,
        sha256_hex: str,
        md5_b64: str,
        abandoned: threading.Event,
    ) -> None:
        from botocore.exceptions import BotoCoreError, ClientError

        size = path.stat().st_size
        if size > MAX_SINGLE_PUT_BYTES:
            raise BackupUploadError(
                f"the dump is {size} bytes, above the {MAX_SINGLE_PUT_BYTES} byte "
                "single-request upload limit"
            )
        expected = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        try:
            with path.open("rb") as handle:
                response = client.put_object(
                    Bucket=self._bucket,
                    Key=key,
                    Body=_AbandonableBody(handle, abandoned),
                    ContentLength=size,
                    ContentMD5=md5_b64,
                    ChecksumSHA256=expected,
                )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "unknown")
            raise BackupUploadError(f"upload of {key} was refused: {code}") from None
        except (BotoCoreError, OSError) as exc:
            raise BackupUploadError(
                f"upload of {key} failed: {type(exc).__name__}"
            ) from None
        # botocore raises ClientError for every non-2xx response, so reaching this
        # point means 2xx; that alone is never trusted.
        if response.get("ChecksumSHA256") != expected:
            raise BackupUploadError(
                f"upload of {key} was not confirmed: the server did not echo the "
                "SHA-256 checksum that was sent"
            )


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


def _resolve_tool(name: str, path: str | None) -> str:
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
        self._version_table_entry = re.compile(
            rf"\bTABLE public {re.escape(self._version_table)}\b"
        )
        self._config = config
        self._writer = writer
        self._environ = os.environ if environ is None else environ
        self._timeout = dump_timeout_s
        self._clock = clock
        self._deadline = 0.0

    def _remaining(self, step: str) -> float:
        left = self._deadline - _monotonic()
        if left <= 0:
            raise BackupTimeoutError(
                f"backup budget exhausted before {step}; the whole backup is "
                f"limited to {self._timeout:g} seconds"
            )
        return left

    def _run(self, argv: list[str], label: str) -> "subprocess.CompletedProcess[str]":
        try:
            return subprocess.run(
                argv,
                env=child_environment(self._environ),
                capture_output=True,
                text=True,
                timeout=self._remaining(label),
                check=False,
                shell=False,
                umask=0o077,
            )
        except subprocess.TimeoutExpired:
            raise BackupTimeoutError(
                f"{label} exceeded the {self._timeout:g} second backup budget"
            ) from None

    def _scratch_limit(self) -> int:
        raw = self._environ.get(SCRATCH_LIMIT_VARIABLE, "")
        if not raw:
            return shutil.disk_usage(self._config.scratch_dir).free
        try:
            limit = int(raw)
        except ValueError:
            limit = 0
        if limit <= 0:
            raise BackupConfigError(
                f"{SCRATCH_LIMIT_VARIABLE} must be a positive integer byte count"
            )
        return limit

    def _check_database_fits(self, relation_bytes: int) -> None:
        limit = self._scratch_limit()
        if relation_bytes > limit:
            raise BackupPreflightError(
                f"the public relations total {relation_bytes} bytes, above the "
                f"{limit} byte scratch limit; raise dbMigrator.scratchSizeLimit"
            )

    def _check_cipher_fits(self, dump_bytes: int) -> None:
        """The plain dump and its ciphertext are on disk together."""
        needed = backup_crypto.max_cipher_bytes(dump_bytes, self._config.recipients)
        limit = self._scratch_limit()
        if self._environ.get(SCRATCH_LIMIT_VARIABLE):
            # The free space already excludes the dump; the volume's limit does not.
            needed += dump_bytes
        if needed > limit:
            raise BackupPreflightError(
                f"the dump is {dump_bytes} bytes and needs {needed} bytes of scratch "
                f"space with its ciphertext, above the {limit} byte limit; "
                "raise dbMigrator.scratchSizeLimit"
            )

    def _preflight(self, pg_dump: str) -> None:
        version = self._run([pg_dump, "--version"], "pg_dump --version")
        if version.returncode != 0:
            raise BackupPreflightError("pg_dump --version failed")
        client_major = _major(version.stdout, "pg_dump")
        engine = create_sync(self._environ)
        try:
            with engine.connect() as connection:
                server_num = connection.exec_driver_sql(
                    "SHOW server_version_num"
                ).scalar_one()
                relation_bytes = connection.exec_driver_sql(
                    _RELATION_BYTES
                ).scalar_one()
        finally:
            engine.dispose()
        server_major = int(server_num) // 10000
        if client_major < server_major:
            raise BackupPreflightError(
                f"pg_dump {client_major} is older than server {server_major}; "
                "it would produce an unusable dump"
            )
        self._check_database_fits(int(relation_bytes))

    def _clear_stale_runs(self) -> None:
        for entry in self._config.scratch_dir.iterdir():
            if not _RUN_DIR_PATTERN.fullmatch(entry.name):
                continue
            if entry.is_symlink() or not entry.is_dir():
                entry.unlink()
            else:
                shutil.rmtree(entry)

    def _dump(self, pg_dump: str, target: Path) -> None:
        file_arg = f"--file={target}"
        result = self._run([pg_dump, *DUMP_ARGS, *ZSTD_ARGS, file_arg], "pg_dump")
        if result.returncode != 0 and "zstd" in result.stderr.lower():
            _logger.warning("pg_dump lacks zstd support; using its default compression")
            target.unlink(missing_ok=True)
            result = self._run([pg_dump, *DUMP_ARGS, file_arg], "pg_dump")
        if result.returncode != 0:
            raise BackupVerificationError(
                f"pg_dump exited {result.returncode}: {_first_line(result.stderr)}"
            )

    def _verify(self, pg_restore: str, dump: Path) -> None:
        listing = self._run([pg_restore, "--list", str(dump)], "pg_restore --list")
        if listing.returncode != 0:
            raise BackupVerificationError(
                f"pg_restore --list exited {listing.returncode}: "
                f"{_first_line(listing.stderr)}"
            )
        if not self._version_table_entry.search(listing.stdout):
            raise BackupVerificationError(
                f"the dump's table of contents has no public.{self._version_table} entry"
            )

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt:
        database = self._environ.get("PGDATABASE", "")
        if not _DATABASE_PATTERN.fullmatch(database) or ".." in database:
            raise BackupNotConfigured("PGDATABASE")
        self._deadline = _monotonic() + self._timeout
        # First of all: a killed run leaves its plaintext dump, which must not stay
        # when this run is refused, nor count against the space it may use.
        self._clear_stale_runs()
        earlier = self._earlier_receipt(database, to_rev)
        if earlier is not None:
            return earlier
        pg_dump = _resolve_tool("pg_dump", self._environ.get("PATH"))
        pg_restore = _resolve_tool("pg_restore", self._environ.get("PATH"))
        self._preflight(pg_dump)

        run_dir = self._config.scratch_dir / f"backup-{uuid.uuid4().hex}"
        run_dir.mkdir(mode=0o700)
        try:
            return self._backup(pg_dump, pg_restore, run_dir, from_rev, to_rev)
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

    def _upload(self, cipher: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        """At most ``UPLOAD_ATTEMPTS`` single attempts, all inside the budget.

        A writer that offers ``put_within`` gets, for each attempt, what is left
        of the budget as a hard limit and an equal share of it (``left`` over the
        attempts still to make) as the limit on a stall. An attempt that stalls
        therefore fails with time left for the next one, and an attempt that is
        still sending when the budget ends is abandoned. An attempt that has
        sent its whole body by then can still be stored (see ``put_within``).
        """
        put_within = getattr(self._writer, "put_within", None)
        failure: BackupUploadError | None = None
        for attempt in range(UPLOAD_ATTEMPTS):
            if attempt:
                _sleep(min(UPLOAD_BACKOFF_S * attempt, self._remaining("a retry")))
            left = self._remaining("the upload")
            try:
                if put_within is not None:
                    put_within(
                        cipher,
                        key,
                        sha256_hex,
                        md5_b64,
                        timeout_s=left,
                        stall_s=left / (UPLOAD_ATTEMPTS - attempt),
                    )
                else:
                    self._writer.put(cipher, key, sha256_hex, md5_b64)
                return
            except BackupUploadError as exc:
                failure = exc
                _logger.warning(
                    "upload attempt %d of %d failed: %s",
                    attempt + 1,
                    UPLOAD_ATTEMPTS,
                    exc,
                )
        assert failure is not None
        raise failure

    def _backup(
        self, pg_dump: str, pg_restore: str, run_dir: Path, from_rev: str, to_rev: str
    ) -> BackupReceipt:
        plain = run_dir / "platform.dump"
        cipher = run_dir / "platform.dump.age"
        self._dump(pg_dump, plain)
        self._verify(pg_restore, plain)
        self._check_cipher_fits(plain.stat().st_size)

        plain_sha256 = backup_crypto.encrypt_file(
            plain, cipher, self._config.recipients
        )
        plain.unlink()
        self._remaining("the upload")
        digests = backup_crypto.digest_file(cipher)

        stamp = self._clock().strftime("%Y%m%dT%H%M%SZ")
        database = self._environ["PGDATABASE"]
        key = (
            f"{database}/{from_rev}_to_{to_rev}/"
            f"{stamp}-{digests.sha256_hex[:12]}.dump.age"
        )
        self._upload(cipher, key, digests.sha256_hex, digests.md5_b64)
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
