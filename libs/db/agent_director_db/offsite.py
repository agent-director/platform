"""Off-site upload of sealed backup sets and S3 target probing.

All Backblaze B2 S3 assumptions live in ``OffsiteProfile`` / ``B2_DEFAULT_PROFILE``.
Unmeasured defaults are marked ``not measured yet`` until measured via
``director-db backup probe-target``.

Imported lazily by the CLI because it needs the ``ops`` extra.
"""

import base64
import contextlib
import hashlib
import logging
import math
import os
import secrets
import stat
from collections.abc import Callable, Generator
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from agent_director_db import backup, backup_set
from agent_director_db.backup_types import (
    DEFAULT_UPLOAD_TIMEOUT_S,
    BackupConfigError,
    BackupSetError,
    BackupTimeoutError,
    BackupVerificationError,
    UploadProof,
)
from agent_director_db.termination import write_termination_message

ACCESS_KEY_FILE = "accessKey"
SECRET_KEY_FILE = "secretKey"
AGE_HEADER_MAGIC = b"age-encryption.org/v1\n"

_MAX_CREDENTIAL_BYTES = 1024
_MAX_UPLOAD_MANIFEST_BYTES = 64 * 1024
_HASH_CHUNK_BYTES = 1024 * 1024
_PROBE_MAX_KEYS = 10

_logger = logging.getLogger("agent_director_db.offsite")


class Tier(StrEnum):
    """Backup retention tier controlling destination buckets."""

    RECENT = "recent"
    DAILY = "daily"


@dataclass(frozen=True)
class OffsiteProfile:
    """Provider-specific S3 settings isolated in one place.

    Backblaze B2 notes:
    - B2 and S3 multipart uploads are limited to 10,000 parts (kept as a
      documentation note rather than a runtime knob until multipart upload exists).
    - Fields marked ``not measured yet`` use conservative defaults pending
      measurement via ``director-db backup probe-target``.
    """

    # not measured yet: conservative default matching B2 MD5 ETag behavior
    proof: UploadProof = UploadProof.ETAG_MD5
    # S3 single-request PutObject limit (5 GiB)
    max_single_put_bytes: int = backup.MAX_SINGLE_PUT_BYTES
    # not measured yet: intended multipart part size (100 MiB) for future large sets
    part_size_bytes: int = 100 * 1024 * 1024
    # not measured yet: overall deadline shared by all uploads in a run
    timeout_s: float = DEFAULT_UPLOAD_TIMEOUT_S
    # not measured yet: per-socket connect timeout
    connect_timeout_s: float = backup.DEFAULT_CONNECT_TIMEOUT_S
    upload_attempts: int = backup.UPLOAD_ATTEMPTS
    upload_backoff_s: float = backup.UPLOAD_BACKOFF_S
    storage_class: str | None = None
    lock_days_recent: int = 2
    lock_days_daily: int = 30
    lock_days_monthly: int = 365
    required_write_capabilities: tuple[str, ...] = (
        "writeFiles",
        "listAllBucketNames",
    )

    def __post_init__(self) -> None:
        if not math.isfinite(self.timeout_s) or self.timeout_s <= 0:
            raise BackupConfigError("profile.timeout_s must be positive and finite")
        if not math.isfinite(self.connect_timeout_s) or self.connect_timeout_s <= 0:
            raise BackupConfigError(
                "profile.connect_timeout_s must be positive and finite"
            )
        if self.max_single_put_bytes <= 0:
            raise BackupConfigError("profile.max_single_put_bytes must be positive")
        if self.part_size_bytes <= 0:
            raise BackupConfigError("profile.part_size_bytes must be positive")
        if self.upload_attempts < 1:
            raise BackupConfigError("profile.upload_attempts must be at least 1")
        if not math.isfinite(self.upload_backoff_s) or self.upload_backoff_s < 0:
            raise BackupConfigError(
                "profile.upload_backoff_s must be non-negative and finite"
            )
        if self.storage_class is not None:
            backup.validate_storage_class(self.storage_class)


B2_DEFAULT_PROFILE = OffsiteProfile()


@dataclass(frozen=True)
class S3Credentials:
    """One bucket's access key pair. Both values are hidden from ``repr``."""

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)


@dataclass(frozen=True)
class OffsiteConfig:
    """Validated settings for one ``director-db backup upload`` run."""

    endpoint: str
    bucket: str
    credentials: S3Credentials
    tier: Tier
    region: str = backup.DEFAULT_REGION
    ca_bundle: Path | None = None
    monthly_bucket: str | None = None
    monthly_credentials: S3Credentials | None = None
    profile: OffsiteProfile = B2_DEFAULT_PROFILE

    def __post_init__(self) -> None:
        object.__setattr__(self, "endpoint", backup.validate_endpoint(self.endpoint))
        backup.validate_bucket(self.bucket, label="bucket")
        if self.ca_bundle is not None:
            backup.validate_ca_bundle(str(self.ca_bundle))
        if self.tier is Tier.DAILY:
            if not self.monthly_bucket:
                raise BackupConfigError(
                    "tier 'daily' requires a monthly bucket on every run"
                )
            backup.validate_bucket(self.monthly_bucket, label="monthly_bucket")
            if self.monthly_bucket == self.bucket:
                raise BackupConfigError(
                    "monthly_bucket must differ from the daily bucket"
                )
            if self.monthly_credentials is None:
                raise BackupConfigError(
                    "tier 'daily' requires monthly credentials on every run"
                )
        elif self.monthly_bucket is not None or self.monthly_credentials is not None:
            raise BackupConfigError(
                "tier 'recent' does not accept monthly bucket or monthly credentials"
            )


@dataclass(frozen=True)
class TargetUpload:
    """Result of uploading a sealed set to one bucket."""

    role: str
    bucket: str
    prefix: str
    keys: tuple[str, ...]


@dataclass(frozen=True)
class UploadReport:
    """Summary of one ``upload_set`` run across all targets."""

    tier: str
    prefix: str
    uploads: tuple[TargetUpload, ...]


@dataclass(frozen=True)
class _VerifiedFile:
    entry: backup_set.UploadFile
    stat_key: tuple[int, int, int]
    size: int


@dataclass(frozen=True)
class _TargetSpec:
    role: str
    bucket: str
    prefix: str
    credentials: S3Credentials


@dataclass(frozen=True)
class ProbeStep:
    """Sanitized result of a single ``probe-target`` check."""

    status: str
    http_status: int | None = None
    error_code: str | None = None
    error_type: str | None = None


@dataclass(frozen=True)
class ProbeReport:
    """Structured JSON-serializable summary of ``probe-target``."""

    bucket: str
    prefix: str
    versioning_enabled: bool
    etag_matches_md5: bool
    valid_md5_put: ProbeStep
    bad_md5_put: ProbeStep
    checksum_sha256_put: ProbeStep
    if_none_match: ProbeStep
    write_key_list: ProbeStep
    write_key_get: ProbeStep
    write_key_delete_version: ProbeStep
    overwrite_put: ProbeStep
    delete_by_name: ProbeStep
    read_key_list_versions: ProbeStep | None
    read_key_get_v1: ProbeStep | None
    read_key_saw_v1: bool | None
    read_key_get_retention: ProbeStep | None
    object_lock: str
    recommended_proof: str
    passed: bool


def _read_credential_file(directory: Path, name: str) -> str:
    """Read one printable line from ``directory/name``. Never include its value."""
    path = directory / name
    try:
        # Kubernetes Secret mounts are symlinks into ..data, so omit O_NOFOLLOW.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise BackupConfigError(f"cannot read {path}: not a regular file")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(_MAX_CREDENTIAL_BYTES + 1)
        finally:
            if fd != -1:
                os.close(fd)
    except OSError as exc:
        raise BackupConfigError(f"cannot read {path}: {exc.strerror}") from None
    if len(data) > _MAX_CREDENTIAL_BYTES:
        raise BackupConfigError(f"{path} must hold one line of printable text")
    try:
        value = data.decode("utf-8").removesuffix("\n")
    except UnicodeDecodeError:
        value = ""
    # botocore puts the access key into a header and names a character it cannot send.
    if not value or not value.isascii() or not value.isprintable():
        raise BackupConfigError(f"{path} must hold one line of printable text")
    return value


def load_credentials(directory: Path) -> S3Credentials:
    """Load ``accessKey`` and ``secretKey`` from a mounted Secret directory."""
    return S3Credentials(
        access_key_id=_read_credential_file(directory, ACCESS_KEY_FILE),
        secret_access_key=_read_credential_file(directory, SECRET_KEY_FILE),
    )


def _open_regular_in_dir(dir_fd: int, name: str, folder_path: Path) -> int:
    """Open ``name`` inside ``dir_fd`` without following symlinks or blocking on FIFOs."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as exc:
        raise BackupSetError(
            f"cannot read {name!a} in {folder_path}: {exc.strerror}"
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupSetError(f"{name!a} in {folder_path} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_manifest(folder: backup_set.Folder) -> backup_set.UploadManifest:
    fd = _open_regular_in_dir(folder.fd, backup_set.UPLOAD_FILE, folder.path)
    with os.fdopen(fd, "rb") as handle:
        raw = handle.read(_MAX_UPLOAD_MANIFEST_BYTES + 1)
    if len(raw) > _MAX_UPLOAD_MANIFEST_BYTES:
        raise BackupSetError(
            f"{backup_set.UPLOAD_FILE} is larger than "
            f"{_MAX_UPLOAD_MANIFEST_BYTES} bytes"
        )
    return backup_set.parse_upload(raw)


def _verify_folder_files(
    folder: backup_set.Folder,
    manifest: backup_set.UploadManifest,
    max_single_put_bytes: int,
    budget: backup.Budget,
) -> list[_VerifiedFile]:
    budget.remaining("folder verification")
    expected = {backup_set.UPLOAD_FILE, *(entry.name for entry in manifest.files)}
    present = set(os.listdir(folder.fd))
    extra = sorted(present - expected)
    if extra:
        shown = ", ".join(ascii(name) for name in extra)
        raise BackupSetError(f"{folder.path} contains unexpected file(s): {shown}")
    missing = sorted(expected - present)
    if missing:
        shown = ", ".join(ascii(name) for name in missing)
        raise BackupSetError(f"{folder.path} is missing expected file(s): {shown}")

    verified: list[_VerifiedFile] = []
    for entry in manifest.files:
        budget.remaining(f"verifying {entry.name}")
        fd = _open_regular_in_dir(folder.fd, entry.name, folder.path)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if info.st_size <= 0:
                raise BackupVerificationError(f"{entry.name} is empty")
            if info.st_size > max_single_put_bytes:
                raise BackupVerificationError(
                    f"{entry.name} is {info.st_size} bytes, above the "
                    f"{max_single_put_bytes} byte single-request upload limit"
                )
            sha256 = hashlib.sha256()
            # MD5 is the S3 Content-MD5 wire format, not a security control.
            md5 = hashlib.md5(usedforsecurity=False)
            header = bytearray()
            while chunk := handle.read(_HASH_CHUNK_BYTES):
                budget.remaining(f"verifying {entry.name}")
                if len(header) < len(AGE_HEADER_MAGIC):
                    need = len(AGE_HEADER_MAGIC) - len(header)
                    header.extend(chunk[:need])
                    if (
                        len(header) == len(AGE_HEADER_MAGIC)
                        and bytes(header) != AGE_HEADER_MAGIC
                    ):
                        raise BackupVerificationError(
                            f"{entry.name} does not start with an age v1 header"
                        )
                sha256.update(chunk)
                md5.update(chunk)
        if bytes(header) != AGE_HEADER_MAGIC:
            raise BackupVerificationError(
                f"{entry.name} does not start with an age v1 header"
            )
        if sha256.hexdigest() != entry.sha256:
            raise BackupVerificationError(
                f"{entry.name} SHA-256 does not match {backup_set.UPLOAD_FILE}"
            )
        computed_md5 = base64.b64encode(md5.digest()).decode("ascii")
        if computed_md5 != entry.md5:
            raise BackupVerificationError(
                f"{entry.name} MD5 does not match {backup_set.UPLOAD_FILE}"
            )
        verified.append(
            _VerifiedFile(
                entry=entry,
                stat_key=(info.st_dev, info.st_ino, info.st_size),
                size=info.st_size,
            )
        )
    return verified


def _build_targets(
    config: OffsiteConfig, manifest: backup_set.UploadManifest
) -> list[_TargetSpec]:
    targets = [
        _TargetSpec(
            role=config.tier.value,
            bucket=config.bucket,
            prefix=manifest.prefix,
            credentials=config.credentials,
        )
    ]
    taken_utc = manifest.taken_at.astimezone(UTC)
    if config.tier is Tier.DAILY and taken_utc.day in (1, 2, 3):
        assert config.monthly_bucket is not None
        assert config.monthly_credentials is not None
        targets.append(
            _TargetSpec(
                role="monthly",
                bucket=config.monthly_bucket,
                prefix=manifest.prefix,
                credentials=config.monthly_credentials,
            )
        )
    return targets


def _format_summary(report: UploadReport) -> str:
    parts = [
        f"{item.role}:s3://{item.bucket}/{item.prefix}({len(item.keys)})"
        for item in report.uploads
    ]
    return f"offsite upload tier={report.tier} " + " ".join(parts)


def upload_set(
    folder: backup_set.Folder,
    config: OffsiteConfig,
    *,
    client: Any | None = None,
) -> UploadReport:
    """Verify a sealed backup folder and upload it to its target bucket(s).

    Dumps are uploaded in exact manifest order with ``set.json.age`` last. On
    ``Tier.DAILY`` when ``manifest.taken_at`` (in UTC) falls on day 1, 2, or 3,
    a second copy is uploaded to ``monthly_bucket`` under the same unique
    per-run prefix. All files and targets share one
    ``backup.Budget(config.profile.timeout_s)``.
    """
    profile = config.profile
    budget = backup.Budget(profile.timeout_s)
    folder.hold(opener=backup_set.open_own_directory)
    budget.remaining("reading upload manifest")
    manifest = _read_manifest(folder)
    verified_files = _verify_folder_files(
        folder, manifest, profile.max_single_put_bytes, budget
    )
    targets = _build_targets(config, manifest)
    uploads: list[TargetUpload] = []

    for target in targets:
        budget.remaining(f"preparing {target.role} target")
        conn = backup.S3ConnectionConfig(
            endpoint=config.endpoint,
            bucket=target.bucket,
            access_key_id=target.credentials.access_key_id,
            secret_access_key=target.credentials.secret_access_key,
            region=config.region,
            ca_bundle=config.ca_bundle,
        )
        writer = backup.S3ObjectWriter(
            conn,
            client=client,
            proof=profile.proof,
            storage_class=profile.storage_class,
            max_single_put_bytes=profile.max_single_put_bytes,
            connect_timeout_s=profile.connect_timeout_s,
        )
        uploaded_keys: list[str] = []
        for item in verified_files:
            folder.require()
            key = f"{target.prefix}{item.entry.name}"
            backup.upload_with_retries(
                writer,
                folder.path / item.entry.name,
                key,
                item.entry.sha256,
                item.entry.md5,
                budget,
                attempts=profile.upload_attempts,
                backoff_s=profile.upload_backoff_s,
                dir_fd=folder.fd,
                expected_stat=item.stat_key,
            )
            uploaded_keys.append(key)
        uploads.append(
            TargetUpload(
                role=target.role,
                bucket=target.bucket,
                prefix=target.prefix,
                keys=tuple(uploaded_keys),
            )
        )

    report = UploadReport(
        tier=config.tier.value,
        prefix=manifest.prefix,
        uploads=tuple(uploads),
    )
    summary = _format_summary(report)
    _logger.info("%s", summary)
    write_termination_message(summary)
    return report


def _error_step(exc: BaseException) -> ProbeStep:
    from botocore.exceptions import ClientError

    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        meta = exc.response.get("ResponseMetadata")
        code = error.get("Code")
        http_status = meta.get("HTTPStatusCode") if isinstance(meta, dict) else None
        return ProbeStep(
            status="error",
            http_status=http_status if isinstance(http_status, int) else None,
            error_code=code if code is not None else "unknown",
            error_type=type(exc).__name__,
        )
    return ProbeStep(status="error", error_type=type(exc).__name__)


def _is_denied(step: ProbeStep) -> bool:
    return step.http_status == 403 or step.error_code in {
        "AccessDenied",
        "Forbidden",
    }


def _refused_client_step(exc: BaseException) -> ProbeStep:
    from botocore.exceptions import ClientError

    step = _error_step(exc)
    if (
        isinstance(exc, ClientError)
        and step.http_status == 400
        and step.error_code in {"BadDigest", "InvalidDigest"}
    ):
        return replace(step, status="refused")
    return step


def _feature_refused_step(exc: BaseException) -> ProbeStep:
    from botocore.exceptions import ClientError

    step = _error_step(exc)
    if isinstance(exc, ClientError) and step.http_status in {400, 501}:
        return replace(step, status="refused")
    return step


def _response_http_status(resp: Any, *, default: int = 200) -> int:
    if isinstance(resp, dict):
        meta = resp.get("ResponseMetadata")
        if isinstance(meta, dict):
            code = meta.get("HTTPStatusCode")
            if isinstance(code, int):
                return code
    return default


def _denied_step(exc: BaseException) -> ProbeStep:
    step = _error_step(exc)
    return replace(step, status="denied") if _is_denied(step) else step


def _digest_bytes(payload: bytes) -> tuple[str, str, str]:
    sha256_b64 = base64.b64encode(hashlib.sha256(payload).digest()).decode("ascii")
    # MD5 is the S3 Content-MD5 wire format, not a security control.
    md5_digest = hashlib.md5(payload, usedforsecurity=False).digest()
    md5_hex = md5_digest.hex().lower()
    md5_b64 = base64.b64encode(md5_digest).decode("ascii")
    return sha256_b64, md5_hex, md5_b64


def _read_bounded_body(body: Any, max_bytes: int) -> bytes:
    if body is None:
        return b""
    with contextlib.closing(body):
        return bytes(body.read(max_bytes))


@dataclass(frozen=True)
class _ProbeContext:
    endpoint: str
    bucket: str
    region: str
    ca_bundle: Path | None
    budget: backup.Budget
    connect_timeout_s: float
    client_factory: Callable[[backup.S3ConnectionConfig, float], Any] | None

    @contextlib.contextmanager
    def client(self, credentials: S3Credentials, step: str) -> Generator[Any]:
        remaining = self.budget.remaining(step)
        conn = backup.S3ConnectionConfig(
            endpoint=self.endpoint,
            bucket=self.bucket,
            access_key_id=credentials.access_key_id,
            secret_access_key=credentials.secret_access_key,
            region=self.region,
            ca_bundle=self.ca_bundle,
        )
        if self.client_factory is not None:
            yield self.client_factory(conn, remaining)
            return
        client = backup.build_s3_client(
            conn, timeout_s=remaining, connect_timeout_s=self.connect_timeout_s
        )
        try:
            yield client
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                close()


def _probe_checksums(
    ctx: _ProbeContext,
    credentials: S3Credentials,
    prefix: str,
    v1_payload: bytes,
) -> tuple[str | None, bool, ProbeStep, ProbeStep, ProbeStep]:
    v1_sha_b64, v1_md5_hex, v1_md5_b64 = _digest_bytes(v1_payload)
    wrong_md5_b64 = base64.b64encode(b"\x00" * 16).decode("ascii")
    v1_key = f"{prefix}step1.bin"

    v1_version_id: str | None = None
    etag_matches_md5 = False
    try:
        with ctx.client(credentials, "valid_md5_put") as client:
            resp = client.put_object(
                Bucket=ctx.bucket,
                Key=v1_key,
                Body=v1_payload,
                ContentLength=len(v1_payload),
                ContentMD5=v1_md5_b64,
            )
        raw_vid = resp.get("VersionId")
        if isinstance(raw_vid, str) and raw_vid and raw_vid != "null":
            v1_version_id = raw_vid
        etag_matches_md5 = backup.etag_matches_md5(resp.get("ETag"), v1_md5_hex)
        valid_md5_put = ProbeStep(status="ok", http_status=_response_http_status(resp))
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe records sanitized failure
        valid_md5_put = _error_step(exc)

    try:
        with ctx.client(credentials, "bad_md5_put") as client:
            resp = client.put_object(
                Bucket=ctx.bucket,
                Key=f"{prefix}bad-md5.bin",
                Body=v1_payload,
                ContentLength=len(v1_payload),
                ContentMD5=wrong_md5_b64,
            )
        bad_md5_put = ProbeStep(
            status="accepted", http_status=_response_http_status(resp)
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies refusal
        bad_md5_put = _refused_client_step(exc)

    try:
        with ctx.client(credentials, "checksum_sha256_put") as client:
            resp = client.put_object(
                Bucket=ctx.bucket,
                Key=f"{prefix}sha256.bin",
                Body=v1_payload,
                ContentLength=len(v1_payload),
                ContentMD5=v1_md5_b64,
                ChecksumSHA256=v1_sha_b64,
            )
        status = "echoed" if resp.get("ChecksumSHA256") == v1_sha_b64 else "ignored"
        checksum_sha256_put = ProbeStep(
            status=status, http_status=_response_http_status(resp)
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies behavior
        checksum_sha256_put = _feature_refused_step(exc)

    return (
        v1_version_id,
        etag_matches_md5,
        valid_md5_put,
        bad_md5_put,
        checksum_sha256_put,
    )


def _probe_if_none_match(
    ctx: _ProbeContext,
    credentials: S3Credentials,
    key: str,
    v1_payload: bytes,
    v2_payload: bytes,
) -> ProbeStep:
    _, _, v1_md5_b64 = _digest_bytes(v1_payload)
    _, _, v2_md5_b64 = _digest_bytes(v2_payload)
    try:
        with ctx.client(credentials, "if_none_match_first") as client:
            client.put_object(
                Bucket=ctx.bucket,
                Key=key,
                Body=v1_payload,
                ContentLength=len(v1_payload),
                ContentMD5=v1_md5_b64,
                IfNoneMatch="*",
            )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies behavior
        return _feature_refused_step(exc)

    try:
        with ctx.client(credentials, "if_none_match_second") as client:
            resp = client.put_object(
                Bucket=ctx.bucket,
                Key=key,
                Body=v2_payload,
                ContentLength=len(v2_payload),
                ContentMD5=v2_md5_b64,
                IfNoneMatch="*",
            )
        return ProbeStep(status="overwrote", http_status=_response_http_status(resp))
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies behavior
        step = _feature_refused_step(exc)
        if step.http_status == 412 or step.error_code == "PreconditionFailed":
            return ProbeStep(
                status="honoured",
                http_status=step.http_status,
                error_code=step.error_code,
            )
        return step


def _probe_write_key_restrictions(
    ctx: _ProbeContext,
    credentials: S3Credentials,
    prefix: str,
    v1_key: str,
    v1_version_id: str | None,
    max_body_bytes: int,
) -> tuple[ProbeStep, ProbeStep, ProbeStep]:
    try:
        with ctx.client(credentials, "write_key_list") as client:
            resp = client.list_objects_v2(
                Bucket=ctx.bucket, Prefix=prefix, MaxKeys=_PROBE_MAX_KEYS
            )
        write_key_list = ProbeStep(
            status="allowed", http_status=_response_http_status(resp)
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies denial
        write_key_list = _denied_step(exc)

    try:
        with ctx.client(credentials, "write_key_get") as client:
            resp = client.get_object(Bucket=ctx.bucket, Key=v1_key)
            _read_bounded_body(resp.get("Body"), max_body_bytes)
        write_key_get = ProbeStep(
            status="allowed", http_status=_response_http_status(resp)
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies denial
        write_key_get = _denied_step(exc)

    if v1_version_id is not None:
        try:
            with ctx.client(credentials, "write_key_delete_version") as client:
                resp = client.delete_object(
                    Bucket=ctx.bucket, Key=v1_key, VersionId=v1_version_id
                )
            write_key_delete_version = ProbeStep(
                status="allowed", http_status=_response_http_status(resp, default=204)
            )
        except BackupTimeoutError:
            raise
        except Exception as exc:  # noqa: BLE001 -- probe classifies denial
            write_key_delete_version = _denied_step(exc)
    else:
        write_key_delete_version = ProbeStep(status="skipped_no_version_id")

    return write_key_list, write_key_get, write_key_delete_version


def _probe_overwrite_and_delete(
    ctx: _ProbeContext,
    credentials: S3Credentials,
    v1_key: str,
    v2_payload: bytes,
) -> tuple[ProbeStep, ProbeStep]:
    _, _, v2_md5_b64 = _digest_bytes(v2_payload)
    try:
        with ctx.client(credentials, "overwrite_put") as client:
            resp = client.put_object(
                Bucket=ctx.bucket,
                Key=v1_key,
                Body=v2_payload,
                ContentLength=len(v2_payload),
                ContentMD5=v2_md5_b64,
            )
        overwrite_put = ProbeStep(status="ok", http_status=_response_http_status(resp))
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe records sanitized failure
        overwrite_put = _error_step(exc)

    try:
        with ctx.client(credentials, "delete_by_name") as client:
            resp = client.delete_object(Bucket=ctx.bucket, Key=v1_key)
        delete_by_name = ProbeStep(
            status="hidden", http_status=_response_http_status(resp, default=204)
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies refusal
        delete_by_name = _denied_step(exc)

    return overwrite_put, delete_by_name


# What S3 servers answer for an object without retention, or a bucket without a lock.
_NO_LOCK_CODES = frozenset(
    {
        "InvalidRequest",
        "NoSuchObjectLockConfiguration",
        "ObjectLockConfigurationNotFoundError",
    }
)


def _classify_retention(retention: Any, *, now: datetime) -> str:
    """``compliance``, ``governance``, ``expired``, or ``missing``."""
    fields = retention if isinstance(retention, dict) else {}
    mode = fields.get("Mode")
    retain_until = fields.get("RetainUntilDate")
    if mode not in ("COMPLIANCE", "GOVERNANCE") or not isinstance(
        retain_until, datetime
    ):
        return "missing"
    if retain_until.tzinfo is None:
        retain_until = retain_until.replace(tzinfo=UTC)
    return str(mode).lower() if retain_until > now else "expired"


def _probe_object_lock(
    ctx: _ProbeContext,
    read_credentials: S3Credentials,
    v1_key: str,
    v1_version_id: str | None,
) -> tuple[ProbeStep, str]:
    """Read the retention that the bucket's default lock gave the ``v1`` version.

    Only an answer from the server counts as a measurement: a key that may not
    read retention gives ``not_measured``, never ``missing``.
    """
    if v1_version_id is None:
        return ProbeStep(status="skipped_no_version_id"), "not_measured"
    try:
        with ctx.client(read_credentials, "read_key_get_retention") as client:
            resp = client.get_object_retention(
                Bucket=ctx.bucket, Key=v1_key, VersionId=v1_version_id
            )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe classifies the missing lock
        step = _denied_step(exc)
        if step.error_code in _NO_LOCK_CODES:
            return replace(step, status="no_lock"), "missing"
        return step, "not_measured"
    return (
        ProbeStep(status="ok", http_status=_response_http_status(resp)),
        _classify_retention(resp.get("Retention"), now=datetime.now(UTC)),
    )


def _probe_read_key_v1(
    ctx: _ProbeContext,
    read_credentials: S3Credentials,
    prefix: str,
    v1_key: str,
    v1_version_id: str | None,
    v1_payload: bytes,
) -> tuple[ProbeStep, ProbeStep, bool]:
    try:
        with ctx.client(read_credentials, "read_key_list_versions") as client:
            listed = client.list_object_versions(
                Bucket=ctx.bucket, Prefix=prefix, MaxKeys=_PROBE_MAX_KEYS
            )
        versions = listed.get("Versions", [])
        saw_v1 = v1_version_id is not None and any(
            item.get("Key") == v1_key and item.get("VersionId") == v1_version_id
            for item in versions
        )
        list_step = ProbeStep(
            status="ok" if saw_v1 else "missing_v1",
            http_status=_response_http_status(listed),
        )
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe records sanitized failure
        saw_v1 = False
        list_step = _error_step(exc)

    if v1_version_id is None:
        return list_step, ProbeStep(status="skipped_no_version_id"), False

    try:
        with ctx.client(read_credentials, "read_key_get_v1") as client:
            got = client.get_object(
                Bucket=ctx.bucket, Key=v1_key, VersionId=v1_version_id
            )
            data = _read_bounded_body(got.get("Body"), len(v1_payload) + 1)
        exact = data == v1_payload
        get_step = ProbeStep(
            status="ok" if exact else "mismatch",
            http_status=_response_http_status(got),
        )
        return list_step, get_step, saw_v1 and exact
    except BackupTimeoutError:
        raise
    except Exception as exc:  # noqa: BLE001 -- probe records sanitized failure
        return list_step, _error_step(exc), False


def probe_target(
    *,
    endpoint: str,
    bucket: str,
    credentials: S3Credentials,
    read_credentials: S3Credentials | None = None,
    region: str = backup.DEFAULT_REGION,
    ca_bundle: Path | None = None,
    timeout_s: float = DEFAULT_UPLOAD_TIMEOUT_S,
    connect_timeout_s: float = backup.DEFAULT_CONNECT_TIMEOUT_S,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    client_factory: Callable[[backup.S3ConnectionConfig, float], Any] | None = None,
) -> ProbeReport:
    """Measure an S3 target's checksum, conditional-put, and lock behaviour.

    Run ONLY against a throwaway bucket (e.g. 1-day Object Lock): the few small
    objects it writes stay there. All list calls are scoped to
    ``Prefix=probe-<UTC>-<8 hex>/`` with ``MaxKeys=10``, and the returned report
    never contains credentials, raw responses, ``str(exc)``, or object payload
    bytes.

    Without ``read_credentials`` the lock cannot be read, so ``object_lock`` is
    ``not_measured`` and ``passed`` is false. ``timeout_s`` is checked before each
    request and limits each of its socket operations, not the request as a whole.
    """
    endpoint = backup.validate_endpoint(endpoint)
    bucket = backup.validate_bucket(bucket, label="bucket")
    if ca_bundle is not None:
        ca_bundle = backup.validate_ca_bundle(str(ca_bundle))
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise BackupConfigError("timeout_s must be positive and finite")
    if not math.isfinite(connect_timeout_s) or connect_timeout_s <= 0:
        raise BackupConfigError("connect_timeout_s must be positive and finite")

    stamp = clock().astimezone(UTC).strftime(backup.STAMP_FORMAT)
    prefix = f"probe-{stamp}-{secrets.token_hex(4)}/"
    ctx = _ProbeContext(
        endpoint=endpoint,
        bucket=bucket,
        region=region,
        ca_bundle=ca_bundle,
        budget=backup.Budget(timeout_s),
        connect_timeout_s=connect_timeout_s,
        client_factory=client_factory,
    )

    v1_payload = b"agent-director-probe-v1\n"
    v2_payload = b"agent-director-probe-v2\n"
    v1_key = f"{prefix}step1.bin"

    (
        v1_version_id,
        etag_matches_md5,
        valid_md5_put,
        bad_md5_put,
        checksum_sha256_put,
    ) = _probe_checksums(ctx, credentials, prefix, v1_payload)
    versioning_enabled = v1_version_id is not None

    if_none_match = _probe_if_none_match(
        ctx, credentials, f"{prefix}if-none-match.bin", v1_payload, v2_payload
    )
    write_key_list, write_key_get, write_key_delete_version = (
        _probe_write_key_restrictions(
            ctx,
            credentials,
            prefix,
            v1_key,
            v1_version_id,
            len(v1_payload) + 1,
        )
    )
    overwrite_put, delete_by_name = _probe_overwrite_and_delete(
        ctx, credentials, v1_key, v2_payload
    )

    read_key_list_versions: ProbeStep | None = None
    read_key_get_v1: ProbeStep | None = None
    read_key_saw_v1: bool | None = None
    read_key_get_retention: ProbeStep | None = None
    object_lock = "not_measured"
    if read_credentials is not None:
        read_key_list_versions, read_key_get_v1, read_key_saw_v1 = _probe_read_key_v1(
            ctx, read_credentials, prefix, v1_key, v1_version_id, v1_payload
        )
        read_key_get_retention, object_lock = _probe_object_lock(
            ctx, read_credentials, v1_key, v1_version_id
        )

    if checksum_sha256_put.status == "echoed":
        recommended_proof = UploadProof.SHA256_ECHO.value
    elif etag_matches_md5:
        recommended_proof = UploadProof.ETAG_MD5.value
    else:
        recommended_proof = UploadProof.CONTENT_MD5_ONLY.value

    passed = (
        valid_md5_put.status == "ok"
        and versioning_enabled
        and bad_md5_put.status == "refused"
        and checksum_sha256_put.status != "error"
        and if_none_match.status != "error"
        and _is_denied(write_key_list)
        and _is_denied(write_key_get)
        and _is_denied(write_key_delete_version)
        and overwrite_put.status == "ok"
        and delete_by_name.status in {"hidden", "denied"}
        and read_key_saw_v1 is True
        and object_lock == "compliance"
    )
    return ProbeReport(
        bucket=bucket,
        prefix=prefix,
        versioning_enabled=versioning_enabled,
        etag_matches_md5=etag_matches_md5,
        valid_md5_put=valid_md5_put,
        bad_md5_put=bad_md5_put,
        checksum_sha256_put=checksum_sha256_put,
        if_none_match=if_none_match,
        write_key_list=write_key_list,
        write_key_get=write_key_get,
        write_key_delete_version=write_key_delete_version,
        overwrite_put=overwrite_put,
        delete_by_name=delete_by_name,
        read_key_list_versions=read_key_list_versions,
        read_key_get_v1=read_key_get_v1,
        read_key_saw_v1=read_key_saw_v1,
        read_key_get_retention=read_key_get_retention,
        object_lock=object_lock,
        recommended_proof=recommended_proof,
        passed=passed,
    )
