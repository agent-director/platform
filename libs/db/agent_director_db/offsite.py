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
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from agent_director_db import backup, backup_crypto, backup_set
from agent_director_db.backup_types import (
    DEFAULT_UPLOAD_TIMEOUT_S,
    BackupConfigError,
    BackupSetError,
    BackupTimeoutError,
    BackupVerificationError,
    Tier,
    UploadProof,
)
from agent_director_db.termination import write_termination_message

ACCESS_KEY_FILE = "accessKey"
SECRET_KEY_FILE = "secretKey"
AGE_HEADER_MAGIC = b"age-encryption.org/v1\n"

_MAX_UPLOAD_MANIFEST_BYTES = 64 * 1024
_HASH_CHUNK_BYTES = 1024 * 1024
_PROBE_MAX_KEYS = 10
_PROBE_MAX_BODY_BYTES = 1024

_logger = logging.getLogger("agent_director_db.offsite")


@dataclass(frozen=True)
class OffsiteProfile:
    """Provider-specific S3 settings isolated in one place.

    Fields marked ``not measured yet`` use conservative defaults pending
    measurement via ``director-db backup probe-target``.
    """

    # not measured yet: conservative default matching B2 MD5 ETag behavior
    proof: UploadProof = UploadProof.ETAG_MD5
    # S3 single-request PutObject limit (5 GiB)
    max_single_put_bytes: int = backup.MAX_SINGLE_PUT_BYTES
    # not measured yet: overall deadline shared by all uploads in a run
    timeout_s: float = DEFAULT_UPLOAD_TIMEOUT_S
    # not measured yet: limits the connect and each write of the body, so it must
    # outlast a short stall of a slow uplink
    connect_timeout_s: float = 60.0
    upload_attempts: int = backup.UPLOAD_ATTEMPTS
    upload_backoff_s: float = backup.UPLOAD_BACKOFF_S
    storage_class: str | None = None

    def __post_init__(self) -> None:
        backup.require_positive_finite(self.timeout_s, "profile.timeout_s")
        backup.require_positive_finite(
            self.connect_timeout_s, "profile.connect_timeout_s"
        )
        if self.max_single_put_bytes <= 0:
            raise BackupConfigError("profile.max_single_put_bytes must be positive")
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
    identity: backup.FileIdentity


@dataclass(frozen=True)
class _TargetSpec:
    role: str
    bucket: str
    credentials: S3Credentials


class StepStatus(StrEnum):
    """What one ``probe-target`` request showed."""

    OK = "ok"
    ERROR = "error"
    ACCEPTED = "accepted"
    REFUSED = "refused"
    ALLOWED = "allowed"
    DENIED = "denied"
    ECHOED = "echoed"
    IGNORED = "ignored"
    HONOURED = "honoured"
    OVERWROTE = "overwrote"
    MISMATCH = "mismatch"
    MISSING_VERSION = "missing_version"
    NO_LOCK = "no_lock"
    SKIPPED_NO_VERSION_ID = "skipped_no_version_id"


class ObjectLock(StrEnum):
    """The lock that the server reported for a version the probe wrote."""

    COMPLIANCE = "compliance"
    GOVERNANCE = "governance"
    EXPIRED = "expired"
    MISSING = "missing"
    NOT_MEASURED = "not_measured"


@dataclass(frozen=True)
class ProbeStep:
    """Sanitized result of a single ``probe-target`` check."""

    status: StepStatus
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
    read_key_get_v2: ProbeStep | None
    read_key_get_retention: ProbeStep | None
    object_lock: ObjectLock
    recommended_proof: UploadProof | None
    passed: bool


def _read_key(directory: Path, name: str) -> str:
    value = backup_set.read_credential(directory, name)
    # botocore puts the access key into a header and names a character it cannot send.
    if not value.isascii():
        raise BackupConfigError(f"{directory / name} must hold ASCII text")
    return value


def load_credentials(directory: Path) -> S3Credentials:
    """Load ``accessKey`` and ``secretKey`` from a mounted Secret directory."""
    return S3Credentials(
        access_key_id=_read_key(directory, ACCESS_KEY_FILE),
        secret_access_key=_read_key(directory, SECRET_KEY_FILE),
    )


def _open_regular_in_dir(dir_fd: int, name: str, folder_path: Path) -> int:
    """Open the regular file ``name`` inside ``dir_fd``; never a link or a FIFO."""
    try:
        return backup_crypto.open_regular_read(Path(name), dir_fd=dir_fd)
    except OSError as exc:
        raise BackupSetError(
            f"cannot read {name!a} in {folder_path}: {exc.strerror}"
        ) from None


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
            header = handle.read(len(AGE_HEADER_MAGIC))
            if header != AGE_HEADER_MAGIC:
                raise BackupVerificationError(
                    f"{entry.name} does not start with an age v1 header"
                )
            sha256 = hashlib.sha256(header)
            # MD5 is the S3 Content-MD5 wire format, not a security control.
            md5 = hashlib.md5(header, usedforsecurity=False)
            while chunk := handle.read(_HASH_CHUNK_BYTES):
                budget.remaining(f"verifying {entry.name}")
                sha256.update(chunk)
                md5.update(chunk)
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
                identity=backup.FileIdentity.of(info),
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
                credentials=config.monthly_credentials,
            )
        )
    return targets


def _format_summary(report: UploadReport) -> str:
    parts = [
        f"{item.role}:s3://{item.bucket}/{report.prefix}({len(item.keys)})"
        for item in report.uploads
    ]
    return f"offsite upload tier={report.tier} " + " ".join(parts)


def upload_set(
    folder: backup_set.Folder,
    config: OffsiteConfig,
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
            proof=profile.proof,
            storage_class=profile.storage_class,
            max_single_put_bytes=profile.max_single_put_bytes,
            connect_timeout_s=profile.connect_timeout_s,
        )
        uploaded_keys: list[str] = []
        for item in verified_files:
            folder.require()
            key = f"{manifest.prefix}{item.entry.name}"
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
                expected_file=item.identity,
                retry_unconfirmed=False,
            )
            uploaded_keys.append(key)
        uploads.append(
            TargetUpload(
                role=target.role,
                bucket=target.bucket,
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
            status=StepStatus.ERROR,
            http_status=http_status if isinstance(http_status, int) else None,
            error_code=code if code is not None else "unknown",
            error_type=type(exc).__name__,
        )
    return ProbeStep(status=StepStatus.ERROR, error_type=type(exc).__name__)


def _denied_step(exc: BaseException) -> ProbeStep:
    step = _error_step(exc)
    if step.http_status == 403 or step.error_code in {"AccessDenied", "Forbidden"}:
        return replace(step, status=StepStatus.DENIED)
    return step


def _bad_digest_step(exc: BaseException) -> ProbeStep:
    step = _error_step(exc)
    if step.http_status == 400 and step.error_code in {"BadDigest", "InvalidDigest"}:
        return replace(step, status=StepStatus.REFUSED)
    return step


def _feature_refused_step(exc: BaseException) -> ProbeStep:
    step = _error_step(exc)
    if step.http_status in {400, 501}:
        return replace(step, status=StepStatus.REFUSED)
    return step


@dataclass(frozen=True)
class _ProbeContext:
    endpoint: str
    bucket: str
    region: str
    ca_bundle: Path | None
    budget: backup.Budget

    def _request(
        self,
        credentials: S3Credentials,
        step: str,
        operation: str,
        parameters: dict[str, Any],
    ) -> dict[str, Any]:
        remaining = self.budget.remaining(step)
        conn = backup.S3ConnectionConfig(
            endpoint=self.endpoint,
            bucket=self.bucket,
            access_key_id=credentials.access_key_id,
            secret_access_key=credentials.secret_access_key,
            region=self.region,
            ca_bundle=self.ca_bundle,
        )
        client = backup.build_s3_client(conn, timeout_s=remaining)
        try:
            response = getattr(client, operation)(Bucket=self.bucket, **parameters)
            if "Body" in response:
                with contextlib.closing(response["Body"]) as body:
                    response["Body"] = body.read(_PROBE_MAX_BODY_BYTES)
            return response
        finally:
            backup.close_client(client)

    def measure(
        self,
        credentials: S3Credentials,
        step: str,
        operation: str,
        *,
        success: StepStatus = StepStatus.OK,
        failure: Callable[[BaseException], ProbeStep] = _error_step,
        **parameters: Any,
    ) -> tuple[dict[str, Any], ProbeStep]:
        """Make one request. The response is empty when the request failed."""
        try:
            response = self._request(credentials, step, operation, parameters)
        except BackupTimeoutError:
            raise
        except Exception as exc:  # noqa: BLE001 -- the report names only code and type
            return {}, failure(exc)
        http_status = response["ResponseMetadata"]["HTTPStatusCode"]
        return response, ProbeStep(status=success, http_status=http_status)

    def put(
        self,
        credentials: S3Credentials,
        step: str,
        key: str,
        payload: bytes,
        *,
        success: StepStatus = StepStatus.OK,
        failure: Callable[[BaseException], ProbeStep] = _error_step,
        **extra: str,
    ) -> tuple[dict[str, Any], ProbeStep]:
        """Put ``payload`` with its ``Content-MD5``, unless ``extra`` replaces it."""
        # MD5 is the S3 Content-MD5 wire format, not a security control.
        md5 = hashlib.md5(payload, usedforsecurity=False).digest()
        request = {"ContentMD5": base64.b64encode(md5).decode("ascii"), **extra}
        return self.measure(
            credentials,
            step,
            "put_object",
            success=success,
            failure=failure,
            Key=key,
            Body=payload,
            ContentLength=len(payload),
            **request,
        )


def _version_id(response: dict[str, Any]) -> str | None:
    """The version that a put created; ``None`` from a bucket without versioning."""
    raw = response.get("VersionId")
    return raw if isinstance(raw, str) and raw and raw != "null" else None


def _probe_if_none_match(
    ctx: _ProbeContext,
    credentials: S3Credentials,
    key: str,
    v1_payload: bytes,
    v2_payload: bytes,
) -> ProbeStep:
    _, first = ctx.put(
        credentials,
        "if_none_match_first",
        key,
        v1_payload,
        failure=_feature_refused_step,
        IfNoneMatch="*",
    )
    if first.status is not StepStatus.OK:
        return first
    _, second = ctx.put(
        credentials,
        "if_none_match_second",
        key,
        v2_payload,
        success=StepStatus.OVERWROTE,
        failure=_feature_refused_step,
        IfNoneMatch="*",
    )
    if second.http_status == 412 or second.error_code == "PreconditionFailed":
        return replace(second, status=StepStatus.HONOURED)
    return second


# What S3 servers answer for an object without retention, or a bucket without a lock.
_NO_LOCK_CODES = frozenset(
    {
        "InvalidRequest",
        "NoSuchObjectLockConfiguration",
        "ObjectLockConfigurationNotFoundError",
    }
)


def _classify_retention(retention: Any, *, now: datetime) -> ObjectLock:
    fields = retention if isinstance(retention, dict) else {}
    mode = fields.get("Mode")
    retain_until = fields.get("RetainUntilDate")
    if mode not in ("COMPLIANCE", "GOVERNANCE") or not isinstance(
        retain_until, datetime
    ):
        return ObjectLock.MISSING
    if retain_until.tzinfo is None:
        retain_until = retain_until.replace(tzinfo=UTC)
    return ObjectLock(mode.lower()) if retain_until > now else ObjectLock.EXPIRED


def _probe_object_lock(
    ctx: _ProbeContext,
    read_credentials: S3Credentials,
    key: str,
    version_id: str | None,
) -> tuple[ProbeStep, ObjectLock]:
    """Read the retention that the bucket's default lock gave the version.

    Only an answer from the server counts as a measurement: a key that may not
    read retention gives ``not_measured``, never ``missing``.
    """
    if version_id is None:
        return ProbeStep(StepStatus.SKIPPED_NO_VERSION_ID), ObjectLock.NOT_MEASURED
    response, step = ctx.measure(
        read_credentials,
        "read_key_get_retention",
        "get_object_retention",
        failure=_denied_step,
        Key=key,
        VersionId=version_id,
    )
    if step.error_code in _NO_LOCK_CODES:
        return replace(step, status=StepStatus.NO_LOCK), ObjectLock.MISSING
    if step.status is not StepStatus.OK:
        return step, ObjectLock.NOT_MEASURED
    return step, _classify_retention(response.get("Retention"), now=datetime.now(UTC))


def _probe_list_versions(
    ctx: _ProbeContext,
    read_credentials: S3Credentials,
    prefix: str,
    key: str,
    version_ids: set[str | None],
) -> ProbeStep:
    response, step = ctx.measure(
        read_credentials,
        "read_key_list_versions",
        "list_object_versions",
        Prefix=prefix,
        MaxKeys=_PROBE_MAX_KEYS,
    )
    found = {
        item.get("VersionId")
        for item in response.get("Versions", [])
        if item.get("Key") == key
    }
    if step.status is StepStatus.OK and not version_ids <= found:
        return replace(step, status=StepStatus.MISSING_VERSION)
    return step


def _probe_get_version(
    ctx: _ProbeContext,
    read_credentials: S3Credentials,
    name: str,
    key: str,
    version_id: str | None,
    payload: bytes,
) -> ProbeStep:
    """``ok`` only when the read key gets exactly ``payload`` for the version."""
    if version_id is None:
        return ProbeStep(StepStatus.SKIPPED_NO_VERSION_ID)
    response, step = ctx.measure(
        read_credentials, name, "get_object", Key=key, VersionId=version_id
    )
    if step.status is StepStatus.OK and response.get("Body") != payload:
        return replace(step, status=StepStatus.MISMATCH)
    return step


def _is_ok(step: ProbeStep | None) -> bool:
    return step is not None and step.status is StepStatus.OK


def probe_target(
    *,
    endpoint: str,
    bucket: str,
    credentials: S3Credentials,
    read_credentials: S3Credentials | None = None,
    region: str = backup.DEFAULT_REGION,
    ca_bundle: Path | None = None,
    timeout_s: float = DEFAULT_UPLOAD_TIMEOUT_S,
) -> ProbeReport:
    """Measure an S3 target's checksum, conditional-put, and lock behaviour.

    Run ONLY against a throwaway bucket (e.g. 1-day Object Lock): the few small
    objects it writes stay there, except what the write key can delete. All list
    calls are scoped to ``Prefix=probe-<UTC>-<8 hex>/`` with ``MaxKeys=10``, and
    the returned report never contains credentials, raw responses, ``str(exc)``,
    or object payload bytes.

    Without ``read_credentials`` the lock cannot be read, so ``object_lock`` is
    ``not_measured`` and ``passed`` is false. ``timeout_s`` is checked before each
    request and limits each of its socket operations, not the request as a whole.
    """
    endpoint = backup.validate_endpoint(endpoint)
    bucket = backup.validate_bucket(bucket, label="bucket")
    if ca_bundle is not None:
        ca_bundle = backup.validate_ca_bundle(str(ca_bundle))
    backup.require_positive_finite(timeout_s, "timeout_s")

    stamp = datetime.now(UTC).strftime(backup.STAMP_FORMAT)
    prefix = f"probe-{stamp}-{secrets.token_hex(4)}/"
    ctx = _ProbeContext(
        endpoint=endpoint,
        bucket=bucket,
        region=region,
        ca_bundle=ca_bundle,
        budget=backup.Budget(timeout_s),
    )

    v1_payload = b"agent-director-probe-v1\n"
    v2_payload = b"agent-director-probe-v2\n"
    v1_key = f"{prefix}step1.bin"

    response, valid_md5_put = ctx.put(credentials, "valid_md5_put", v1_key, v1_payload)
    v1_version_id = _version_id(response)
    versioning_enabled = v1_version_id is not None
    etag_matches_md5 = backup.etag_matches_md5(
        response.get("ETag"),
        hashlib.md5(v1_payload, usedforsecurity=False).hexdigest(),
    )
    _, bad_md5_put = ctx.put(
        credentials,
        "bad_md5_put",
        f"{prefix}bad-md5.bin",
        v1_payload,
        success=StepStatus.ACCEPTED,
        failure=_bad_digest_step,
        ContentMD5=base64.b64encode(b"\x00" * 16).decode("ascii"),
    )
    sha256 = base64.b64encode(hashlib.sha256(v1_payload).digest()).decode("ascii")
    response, checksum_sha256_put = ctx.put(
        credentials,
        "checksum_sha256_put",
        f"{prefix}sha256.bin",
        v1_payload,
        success=StepStatus.IGNORED,
        failure=_feature_refused_step,
        ChecksumSHA256=sha256,
    )
    if response.get("ChecksumSHA256") == sha256:
        checksum_sha256_put = replace(checksum_sha256_put, status=StepStatus.ECHOED)
    if_none_match = _probe_if_none_match(
        ctx, credentials, f"{prefix}if-none-match.bin", v1_payload, v2_payload
    )

    _, write_key_list = ctx.measure(
        credentials,
        "write_key_list",
        "list_objects_v2",
        success=StepStatus.ALLOWED,
        failure=_denied_step,
        Prefix=prefix,
        MaxKeys=_PROBE_MAX_KEYS,
    )
    _, write_key_get = ctx.measure(
        credentials,
        "write_key_get",
        "get_object",
        success=StepStatus.ALLOWED,
        failure=_denied_step,
        Key=v1_key,
    )
    write_key_delete_version = ProbeStep(StepStatus.SKIPPED_NO_VERSION_ID)
    if v1_version_id is not None:
        _, write_key_delete_version = ctx.measure(
            credentials,
            "write_key_delete_version",
            "delete_object",
            success=StepStatus.ALLOWED,
            failure=_denied_step,
            Key=v1_key,
            VersionId=v1_version_id,
        )

    # Put v2 over v1, then delete the name while v2 is current.
    response, overwrite_put = ctx.put(credentials, "overwrite_put", v1_key, v2_payload)
    v2_version_id = _version_id(response)
    _, delete_by_name = ctx.measure(
        credentials,
        "delete_by_name",
        "delete_object",
        success=StepStatus.ACCEPTED,
        failure=_denied_step,
        Key=v1_key,
    )

    read_key_list_versions: ProbeStep | None = None
    read_key_get_v1: ProbeStep | None = None
    read_key_get_v2: ProbeStep | None = None
    read_key_get_retention: ProbeStep | None = None
    object_lock = ObjectLock.NOT_MEASURED
    if read_credentials is not None:
        read_key_list_versions = _probe_list_versions(
            ctx, read_credentials, prefix, v1_key, {v1_version_id, v2_version_id}
        )
        read_key_get_v1 = _probe_get_version(
            ctx, read_credentials, "read_key_get_v1", v1_key, v1_version_id, v1_payload
        )
        read_key_get_v2 = _probe_get_version(
            ctx, read_credentials, "read_key_get_v2", v1_key, v2_version_id, v2_payload
        )
        read_key_get_retention, object_lock = _probe_object_lock(
            ctx, read_credentials, v1_key, v1_version_id
        )

    recommended_proof: UploadProof | None = None
    if checksum_sha256_put.status is StepStatus.ECHOED:
        recommended_proof = UploadProof.SHA256_ECHO
    elif etag_matches_md5:
        recommended_proof = UploadProof.ETAG_MD5
    elif _is_ok(valid_md5_put) and bad_md5_put.status is StepStatus.REFUSED:
        recommended_proof = UploadProof.CONTENT_MD5_ONLY

    passed = (
        _is_ok(valid_md5_put)
        and versioning_enabled
        and bad_md5_put.status is StepStatus.REFUSED
        and checksum_sha256_put.status is not StepStatus.ERROR
        and if_none_match.status is not StepStatus.ERROR
        and write_key_list.status is StepStatus.DENIED
        and write_key_get.status is StepStatus.DENIED
        and write_key_delete_version.status is StepStatus.DENIED
        and _is_ok(overwrite_put)
        and delete_by_name.status in {StepStatus.ACCEPTED, StepStatus.DENIED}
        and _is_ok(read_key_list_versions)
        and _is_ok(read_key_get_v1)
        and _is_ok(read_key_get_v2)
        and object_lock is ObjectLock.COMPLIANCE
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
        read_key_get_v2=read_key_get_v2,
        read_key_get_retention=read_key_get_retention,
        object_lock=object_lock,
        recommended_proof=recommended_proof,
        passed=passed,
    )
