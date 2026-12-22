"""Pre-migration backup: a verified ``pg_dump``, age-encrypted, uploaded write-only.

Imported lazily by the CLI. The order is fixed: dump, ``pg_restore --list``
verification, encryption, plaintext removal, upload. Nothing that failed
verification is ever encrypted or uploaded, and the per-run scratch
directory is removed whatever happens.
"""

import base64
import logging
import os
import re
import shutil
import subprocess
import sys
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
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

ENDPOINT_VARIABLE = "DB_BACKUP_S3_ENDPOINT"
CA_BUNDLE_VARIABLE = "AWS_CA_BUNDLE"
RECIPIENTS_VARIABLE = backup_crypto.RECIPIENTS_VARIABLE
BUCKET_VARIABLE = "DB_BACKUP_BUCKET"
SCRATCH_VARIABLE = "DB_BACKUP_SCRATCH_DIR"
ACCESS_KEY_VARIABLE = "AWS_ACCESS_KEY_ID"
SECRET_KEY_VARIABLE = "AWS_SECRET_ACCESS_KEY"
REGION_VARIABLE = "AWS_REGION"
DEFAULT_REGION = "us-east-1"

MAX_SINGLE_PUT_BYTES = 5 * 1024**3
DUMP_ARGS = ("--format=custom", "--schema=public")
ZSTD_ARGS = ("--compress=zstd:3",)

_BUCKET_PATTERN = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_DATABASE_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}$")
_IPV4_PATTERN = re.compile(r"^\d+\.\d+\.\d+\.\d+$")
_VERSION_PATTERN = re.compile(r"\(PostgreSQL\)\s+(\d+)")
_VERSION_TABLE_ENTRY = re.compile(r"\bTABLE public alembic_version\b")
_RUN_DIR_PATTERN = re.compile(r"^backup-[0-9a-f]{32}$")
_STDERR_LIMIT = 300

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


def build_s3_client(config: BackupConfig) -> Any:
    """A path-style S3 client with explicit credentials and verified TLS."""
    import boto3
    from botocore.config import Config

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
            retries={"max_attempts": 3, "mode": "standard"},
            connect_timeout=10,
            read_timeout=600,
        ),
    )


class S3ObjectWriter:
    """Single-request ``PutObject`` of the open file; never a managed transfer.

    Success requires a 2xx response that echoes our SHA-256 checksum. The
    ``Content-MD5`` header, computed in the same read pass, lets the server
    reject a corrupted body as well. The writer never lists, heads or reads.
    """

    def __init__(self, config: BackupConfig, client: Any | None = None) -> None:
        self._bucket = config.bucket
        self._client = client if client is not None else build_s3_client(config)

    def put(self, path: Path, key: str, sha256_hex: str, md5_b64: str) -> None:
        from botocore.exceptions import BotoCoreError, ClientError

        size = path.stat().st_size
        if size > MAX_SINGLE_PUT_BYTES:
            raise BackupUploadError(
                f"the dump is {size} bytes, above the {MAX_SINGLE_PUT_BYTES} byte "
                "single-request upload limit"
            )
        expected = base64.b64encode(bytes.fromhex(sha256_hex)).decode("ascii")
        try:
            with path.open("rb") as body:
                response = self._client.put_object(
                    Bucket=self._bucket,
                    Key=key,
                    Body=body,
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


class PgDumpBackup:
    """The ``BackupHook`` that dumps, verifies, encrypts and uploads."""

    def __init__(
        self,
        config: BackupConfig,
        *,
        writer: ObjectWriter,
        environ: Mapping[str, str] | None = None,
        dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._config = config
        self._writer = writer
        self._environ = os.environ if environ is None else environ
        self._timeout = dump_timeout_s
        self._clock = clock

    def _run(self, argv: list[str], label: str) -> "subprocess.CompletedProcess[str]":
        try:
            return subprocess.run(
                argv,
                env=child_environment(self._environ),
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=False,
                shell=False,
                umask=0o077,
            )
        except subprocess.TimeoutExpired:
            raise BackupTimeoutError(
                f"{label} exceeded the {self._timeout:g} second dump budget"
            ) from None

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
        finally:
            engine.dispose()
        server_major = int(server_num) // 10000
        if client_major < server_major:
            raise BackupPreflightError(
                f"pg_dump {client_major} is older than server {server_major}; "
                "it would produce an unusable dump"
            )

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
        if not _VERSION_TABLE_ENTRY.search(listing.stdout):
            raise BackupVerificationError(
                "the dump's table of contents has no public.alembic_version entry"
            )

    def before_upgrade(self, from_rev: str, to_rev: str) -> BackupReceipt:
        database = self._environ.get("PGDATABASE", "")
        if not _DATABASE_PATTERN.fullmatch(database) or ".." in database:
            raise BackupNotConfigured("PGDATABASE")
        pg_dump = _resolve_tool("pg_dump", self._environ.get("PATH"))
        pg_restore = _resolve_tool("pg_restore", self._environ.get("PATH"))
        self._preflight(pg_dump)
        self._clear_stale_runs()

        run_dir = self._config.scratch_dir / f"backup-{uuid.uuid4().hex}"
        run_dir.mkdir(mode=0o700)
        try:
            return self._backup(pg_dump, pg_restore, run_dir, from_rev, to_rev)
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)

    def _backup(
        self, pg_dump: str, pg_restore: str, run_dir: Path, from_rev: str, to_rev: str
    ) -> BackupReceipt:
        plain = run_dir / "platform.dump"
        cipher = run_dir / "platform.dump.age"
        self._dump(pg_dump, plain)
        self._verify(pg_restore, plain)

        plain_sha256 = backup_crypto.encrypt_file(
            plain, cipher, self._config.recipients
        )
        plain.unlink()
        digests = backup_crypto.digest_file(cipher)

        stamp = self._clock().strftime("%Y%m%dT%H%M%SZ")
        database = self._environ["PGDATABASE"]
        key = (
            f"{database}/{from_rev}_to_{to_rev}/"
            f"{stamp}-{digests.sha256_hex[:12]}.dump.age"
        )
        self._writer.put(cipher, key, digests.sha256_hex, digests.md5_b64)
        receipt = BackupReceipt(
            key=key,
            cipher_sha256=digests.sha256_hex,
            plain_sha256=plain_sha256,
            recipient_fingerprints=tuple(
                backup_crypto.recipient_fingerprint(r) for r in self._config.recipients
            ),
        )
        _logger.info(
            "backup stored key=%s cipher_sha256=%s plain_sha256=%s recipients=%s",
            receipt.key,
            receipt.cipher_sha256,
            receipt.plain_sha256,
            ",".join(receipt.recipient_fingerprints),
        )
        return receipt


def build_hook(
    environ: Mapping[str, str],
    *,
    writer: ObjectWriter | None = None,
    dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
) -> tuple[PgDumpBackup, BackupConfig]:
    """The production hook and the configuration it was built from."""
    config = BackupConfig.from_environment(environ)
    hook = PgDumpBackup(
        config,
        writer=writer if writer is not None else S3ObjectWriter(config),
        environ=environ,
        dump_timeout_s=dump_timeout_s,
    )
    return hook, config


def run_backup_selftest(
    environ: Mapping[str, str] | None = None,
    *,
    writer: ObjectWriter | None = None,
    dump_timeout_s: float = DEFAULT_DUMP_TIMEOUT_S,
) -> BackupReceipt:
    """One dump and upload labelled ``<current>_to_<current>``; no DDL.

    Used by the chart's integration test to prove the whole path end to end.
    """
    source = os.environ if environ is None else environ
    hook, config = build_hook(source, writer=writer, dump_timeout_s=dump_timeout_s)
    engine = create_sync(source)
    try:
        with engine.connect() as connection:
            current = migrate.current_revision(connection)
    finally:
        engine.dispose()
    if current is None:
        raise BackupPreflightError("the database has no alembic_version to back up")
    receipt = hook.before_upgrade(current, current)
    sys.stdout.write(
        f"backup s3://{config.bucket}/{receipt.key} "
        f"sha256(cipher)={receipt.cipher_sha256} sha256(plain)={receipt.plain_sha256}\n"
    )
    return receipt
