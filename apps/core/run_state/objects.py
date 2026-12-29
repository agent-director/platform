"""Encrypted S3/RustFS object storage for run state and Temporal external storage."""

from __future__ import annotations

import asyncio
import datetime
import inspect
import math
import random
import re
import ssl
import string
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any, Final

import boto3
from botocore.config import Config
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    IncompleteReadError,
    ProxyConnectionError,
    ReadTimeoutError,
    ResponseStreamingError,
)
from botocore.exceptions import SSLError as BotoSSLError
from temporalio.contrib.aws.s3driver import S3StorageDriverClient

from contracts.run_types import ObjectRef
from run_state.crypto import (
    MAX_KEY_ID_LEN,
    NONCE_BYTES,
    TAG_BYTES,
    KeyRing,
    OpenError,
)

MAX_OBJECT_BYTES: Final = 10 * 1024 * 1024
MAX_EXTERNAL_PAYLOAD_BYTES: Final = 50 * 1024 * 1024
CONNECT_TIMEOUT_SECONDS: Final = 5
READ_TIMEOUT_SECONDS: Final = 30
MAX_BACKOFF_SECONDS: Final = 30.0
DEFAULT_INITIAL_BACKOFF_SECONDS: Final = 0.5
DEFAULT_DEADLINE_SECONDS: Final = 60.0
_DELETE_BATCH_SIZE: Final = 1000
_OBJECT_AAD_PREFIX: Final = "run-object-v1:"
_MAX_ENVELOPE_OVERHEAD: Final = 2 + MAX_KEY_ID_LEN + NONCE_BYTES + TAG_BYTES

_RUN_ID_RE: Final = re.compile(r"[A-Za-z0-9._-]{1,128}")
_OBJECT_NAME_RE: Final = re.compile(r"[a-z0-9/_.-]+")
_S3_SAFE_CHARS: Final = frozenset(string.ascii_letters + string.digits + "!-_.*'()")

_RETRYABLE_EXCEPTIONS: Final = (
    EndpointConnectionError,
    ConnectionClosedError,
    ConnectTimeoutError,
    ReadTimeoutError,
    IncompleteReadError,
    ProxyConnectionError,
    ResponseStreamingError,
    OSError,
    TimeoutError,
)
_ACCESS_DENIED_CODES: Final = frozenset(
    {"AccessDenied", "Forbidden", "InvalidAccessKeyId", "SignatureDoesNotMatch", "403"}
)
_NOT_FOUND_CODES: Final = frozenset({"NoSuchKey", "NotFound", "404"})
_RETRYABLE_S3_CODES: Final = frozenset(
    {"InternalError", "ServiceUnavailable", "SlowDown", "RequestTimeout"}
)

WaitingCallback = Callable[[], Awaitable[None] | None]


class RunObjectError(RuntimeError):
    """Base error for run-state object storage failures (content-free messages)."""


class OutputTooLarge(RunObjectError):
    """Raised when an object exceeds the configured maximum plaintext size."""


class ObjectNotFound(RunObjectError):
    """Raised when a requested run object does not exist (HTTP 404)."""


class ObjectAccessDenied(RunObjectError):
    """Raised when object storage refuses access (HTTP 403) or bucket mismatches."""


class ObjectIntegrityError(RunObjectError):
    """Raised when a fetched object fails key-prefix, decryption, MAC, or size checks."""


@dataclass(frozen=True)
class RunObjectSummary:
    """One run present in object storage and the timestamp of its newest object."""

    run_id: str
    newest_modified: datetime.datetime


def default_s3_config(
    *,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
    read_timeout: float = READ_TIMEOUT_SECONDS,
) -> Config:
    """Return a botocore Config with 5 s connect, 30 s read timeouts, and single attempt."""
    return Config(
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        retries={"total_max_attempts": 1, "mode": "standard"},
    )


def create_s3_client(
    *,
    endpoint_url: str,
    access_key: str,
    secret_key: str,
    region_name: str = "us-east-1",
    verify: bool | str = True,
    connect_timeout: float = CONNECT_TIMEOUT_SECONDS,
    read_timeout: float = READ_TIMEOUT_SECONDS,
) -> Any:
    """Create a boto3 S3 client configured with run-state timeouts."""
    return boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region_name,
        verify=verify,
        config=default_s3_config(
            connect_timeout=connect_timeout, read_timeout=read_timeout
        ),
    )


def _validate_run_id(run_id: str) -> str:
    if (
        not isinstance(run_id, str)
        or run_id == "."
        or ".." in run_id
        or _RUN_ID_RE.fullmatch(run_id) is None
    ):
        raise ValueError("invalid run_id for object storage")
    return run_id


def _validate_object_name(name: str) -> str:
    if (
        not isinstance(name, str)
        or not name
        or ".." in name
        or _OBJECT_NAME_RE.fullmatch(name) is None
        or any(segment in {"", ".", ".."} for segment in name.split("/"))
    ):
        raise ValueError("invalid object name: must match [a-z0-9/_.-]+ without '..'")
    return name


def _s3_percent_encode(val: str) -> str:
    """Match Temporal S3StorageDriver's key-segment percent-encoding."""
    return "".join(
        chr(byte) if chr(byte) in _S3_SAFE_CHARS else f"%{byte:02X}"
        for byte in val.encode("utf-8")
    )


def _object_aad(key: str) -> bytes:
    return f"{_OBJECT_AAD_PREFIX}{key}".encode()


def _classify_client_error(exc: ClientError) -> tuple[bool, RunObjectError]:
    """Return ``(is_retryable, sanitized_error)`` for a botocore ClientError."""
    response = exc.response if isinstance(exc.response, Mapping) else None
    error_info = response.get("Error") if response is not None else None
    meta = response.get("ResponseMetadata") if response is not None else None
    raw_code = error_info.get("Code", "") if isinstance(error_info, Mapping) else ""
    code = raw_code if isinstance(raw_code, str) else str(raw_code)
    status = meta.get("HTTPStatusCode") if isinstance(meta, Mapping) else None

    if status == 403 or code in _ACCESS_DENIED_CODES:
        return False, ObjectAccessDenied("object storage access denied")
    if status == 404 or code in _NOT_FOUND_CODES:
        return False, ObjectNotFound("run object does not exist")
    if (
        isinstance(status, int) and (status >= 500 or status in {408, 429})
    ) or code in _RETRYABLE_S3_CODES:
        return True, RunObjectError("object storage temporarily unavailable")
    return False, RunObjectError("object storage request rejected")


def _read_body_bounded(body: Any, max_bytes: int) -> bytes:
    """Read an S3 StreamingBody up to ``max_bytes`` bytes, closing it afterwards."""
    try:
        data = body.read(max_bytes + 1)
    finally:
        close = getattr(body, "close", None)
        if callable(close):
            close()
    if not isinstance(data, bytes):
        raise ObjectIntegrityError("object storage returned non-bytes body")
    if len(data) > max_bytes:
        raise ObjectIntegrityError("stored object exceeds maximum allowed size")
    return data


class RunObjects(S3StorageDriverClient):
    """Encrypted object store for run data and Temporal external storage payloads."""

    def __init__(
        self,
        client: Any,
        bucket: str,
        keys: KeyRing,
        *,
        max_bytes: int = MAX_OBJECT_BYTES,
        temporal_namespace: str | None = None,
        temporal_workflow_type: str | None = None,
        default_deadline: float = DEFAULT_DEADLINE_SECONDS,
        initial_backoff: float = DEFAULT_INITIAL_BACKOFF_SECONDS,
        max_backoff: float = MAX_BACKOFF_SECONDS,
    ) -> None:
        if not isinstance(bucket, str) or not bucket.strip():
            raise ValueError("bucket must be a non-empty string")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if not math.isfinite(default_deadline) or default_deadline < 0:
            raise ValueError("default_deadline must be finite and non-negative")
        if (
            not math.isfinite(initial_backoff)
            or not math.isfinite(max_backoff)
            or initial_backoff <= 0
            or max_backoff < initial_backoff
        ):
            raise ValueError(
                "backoff bounds must be finite and satisfy 0 < initial_backoff <= max_backoff"
            )
        self._client = client
        self._bucket = bucket
        self._keys = keys
        self._max_bytes = max_bytes
        self._temporal_namespace = temporal_namespace
        self._temporal_workflow_type = temporal_workflow_type
        self._default_deadline = default_deadline
        self._initial_backoff = initial_backoff
        self._max_backoff = max_backoff

    @property
    def bucket(self) -> str:
        """Bucket name owned by this store."""
        return self._bucket

    @property
    def max_bytes(self) -> int:
        """Maximum plaintext object size accepted by ``put``."""
        return self._max_bytes

    def describe(self) -> Mapping[str, str]:  # pyrefly: ignore[missing-override-decorator]
        """Return no diagnostic metadata so S3Driver errors never leak configuration."""
        return {}

    async def _run_with_retry(
        self,
        fn: Callable[..., Any],
        /,
        *args: Any,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
        **kwargs: Any,
    ) -> Any:
        loop = asyncio.get_running_loop()
        limit = self._default_deadline if deadline is None else deadline
        end_time = loop.time() + max(0.0, limit)
        delay = self._initial_backoff

        while True:
            try:
                return await asyncio.to_thread(fn, *args, **kwargs)
            except ClientError as exc:
                retryable, sanitized = _classify_client_error(exc)
                if not retryable:
                    raise sanitized from None
                last_error = sanitized
            except (BotoSSLError, ssl.SSLError):
                raise RunObjectError("object storage TLS error") from None
            except _RETRYABLE_EXCEPTIONS:
                last_error = RunObjectError("object storage connection failed")
            except BotoCoreError:
                raise RunObjectError("object storage client error") from None

            remaining = end_time - loop.time()
            if remaining <= 0:
                raise last_error from None

            if waiting is not None:
                res = waiting()
                if inspect.isawaitable(res):
                    await res

            remaining = end_time - loop.time()
            if remaining <= 0:
                raise last_error from None

            pause = min(remaining, random.uniform(delay / 2, delay))
            await asyncio.sleep(pause)
            delay = min(self._max_backoff, delay * 2)

    async def put(
        self,
        run_id: str,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> ObjectRef:
        """Seal ``data`` and store it at ``runs/<run_id>/<name>-<mac_digest>``."""
        valid_run_id = _validate_run_id(run_id)
        valid_name = _validate_object_name(name)
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        if len(data) > self._max_bytes:
            raise OutputTooLarge("run object exceeds maximum allowed size")

        mac = self._keys.mac(data)
        digest = mac.split(":", 1)[1]
        key = f"runs/{valid_run_id}/{valid_name}-{digest}"
        sealed = self._keys.seal(data, aad=_object_aad(key))

        await self._run_with_retry(
            self._client.put_object,
            Bucket=self._bucket,
            Key=key,
            Body=sealed,
            deadline=deadline,
            waiting=waiting,
        )
        return ObjectRef(key=key, mac=mac, size=len(data))

    async def get(
        self,
        ref: ObjectRef,
        run_id: str,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> bytes:
        """Fetch, decrypt, and verify an object belonging to ``run_id``."""
        valid_run_id = _validate_run_id(run_id)
        expected_prefix = f"runs/{valid_run_id}/"
        if not ref.key.startswith(expected_prefix) or ".." in ref.key:
            raise ObjectIntegrityError("object key does not belong to run")
        if ref.size < 0 or ref.size > self._max_bytes:
            raise ObjectIntegrityError(
                "object reference size exceeds maximum allowed size"
            )

        max_sealed = ref.size + _MAX_ENVELOPE_OVERHEAD

        def _fetch_and_read() -> bytes:
            response = self._client.get_object(Bucket=self._bucket, Key=ref.key)
            return _read_body_bounded(response["Body"], max_sealed)

        sealed = await self._run_with_retry(
            _fetch_and_read,
            deadline=deadline,
            waiting=waiting,
        )
        try:
            plaintext = self._keys.open(sealed, aad=_object_aad(ref.key))
        except OpenError:
            raise ObjectIntegrityError("run object authentication failed") from None

        if len(plaintext) > self._max_bytes:
            raise ObjectIntegrityError("run object exceeds maximum allowed size")
        if not self._keys.mac_matches(plaintext, ref.mac):
            raise ObjectIntegrityError("run object MAC mismatch")
        if len(plaintext) != ref.size:
            raise ObjectIntegrityError("run object size mismatch")
        return plaintext

    async def _iter_objects(
        self,
        prefix: str,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> AsyncIterator[Mapping[str, Any]]:
        token: str | None = None
        while True:
            list_kwargs: dict[str, Any] = {"Bucket": self._bucket, "Prefix": prefix}
            if token is not None:
                list_kwargs["ContinuationToken"] = token
            page = await self._run_with_retry(
                self._client.list_objects_v2,
                deadline=deadline,
                waiting=waiting,
                **list_kwargs,
            )
            for item in page.get("Contents") or []:
                yield item
            if not page.get("IsTruncated"):
                break
            next_token = page.get("NextContinuationToken")
            if not isinstance(next_token, str) or not next_token or next_token == token:
                raise RunObjectError(
                    "object storage truncated listing without a new continuation token"
                )
            token = next_token

    async def _delete_prefix(
        self,
        prefix: str,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> int:
        deleted = 0
        pending_keys: list[str] = []

        async def _flush(batch: list[str]) -> int:
            payload = {
                "Objects": [{"Key": k} for k in batch],
                "Quiet": True,
            }
            resp = await self._run_with_retry(
                self._client.delete_objects,
                Bucket=self._bucket,
                Delete=payload,
                deadline=deadline,
                waiting=waiting,
            )
            errors = resp.get("Errors") or []
            if errors:
                for err in errors:
                    code = str(err.get("Code", ""))
                    if code in _ACCESS_DENIED_CODES:
                        raise ObjectAccessDenied("object storage delete denied")
                raise RunObjectError(
                    "object storage delete failed for one or more keys"
                )
            return len(batch)

        async for item in self._iter_objects(
            prefix, deadline=deadline, waiting=waiting
        ):
            key = item.get("Key")
            if isinstance(key, str) and key.startswith(prefix):
                pending_keys.append(key)
                if len(pending_keys) == _DELETE_BATCH_SIZE:
                    deleted += await _flush(pending_keys)
                    pending_keys = []

        if pending_keys:
            deleted += await _flush(pending_keys)
        return deleted

    async def delete_run(
        self,
        run_id: str,
        *,
        namespace: str | None = None,
        workflow_type: str | None = None,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> int:
        """Delete all objects for ``run_id`` under ``runs/<run_id>/`` and Temporal external storage."""
        valid_run_id = _validate_run_id(run_id)
        ns = self._temporal_namespace if namespace is None else namespace
        wt = self._temporal_workflow_type if workflow_type is None else workflow_type
        if wt and not ns:
            raise ValueError("workflow_type requires namespace for delete_run")
        deleted = await self._delete_prefix(
            f"runs/{valid_run_id}/", deadline=deadline, waiting=waiting
        )
        if ns:
            enc_ns = _s3_percent_encode(ns)
            enc_run_id = _s3_percent_encode(valid_run_id)
            workflow_types: list[str] = []
            if wt:
                workflow_types.append(_s3_percent_encode(wt))
            if "null" not in workflow_types:
                workflow_types.append("null")
            for enc_wt in workflow_types:
                temporal_prefix = f"v0/ns/{enc_ns}/wt/{enc_wt}/wi/{enc_run_id}/"
                deleted += await self._delete_prefix(
                    temporal_prefix, deadline=deadline, waiting=waiting
                )
        return deleted

    async def list_runs(
        self,
        after: str | None = None,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> list[RunObjectSummary]:
        """Page through runs in ``runs/`` with each run's newest object timestamp."""
        newest: dict[str, datetime.datetime] = {}

        async for item in self._iter_objects(
            "runs/", deadline=deadline, waiting=waiting
        ):
            key = item.get("Key")
            modified = item.get("LastModified")
            if not isinstance(key, str) or not isinstance(modified, datetime.datetime):
                continue
            parts = key.split("/", 2)
            if len(parts) < 3 or parts[0] != "runs" or not parts[1]:
                continue
            rid = parts[1]
            prev = newest.get(rid)
            if prev is None or modified > prev:
                newest[rid] = modified

        return [
            RunObjectSummary(run_id=rid, newest_modified=newest[rid])
            for rid in sorted(newest)
            if after is None or rid > after
        ]

    # --- S3StorageDriverClient implementation for Temporal ExternalStorage ---

    def _require_own_bucket_and_external_key(self, bucket: str, key: str) -> None:
        if bucket != self._bucket:
            raise ObjectAccessDenied(
                "bucket does not match configured run-state bucket"
            )
        if not isinstance(key, str) or not key.startswith("v0/") or ".." in key:
            raise ObjectIntegrityError("external storage key must start with 'v0/'")

    async def put_object(self, *, bucket: str, key: str, data: bytes) -> None:
        """Upload an already-sealed Temporal payload to external storage."""
        self._require_own_bucket_and_external_key(bucket, key)
        if len(data) > MAX_EXTERNAL_PAYLOAD_BYTES:
            raise OutputTooLarge("external storage payload exceeds maximum size")
        await self._run_with_retry(
            self._client.put_object,
            Bucket=self._bucket,
            Key=key,
            Body=data,
        )

    async def object_exists(self, *, bucket: str, key: str) -> bool:
        """Return True if an external storage payload exists at ``key``."""
        self._require_own_bucket_and_external_key(bucket, key)
        try:
            await self._run_with_retry(
                self._client.head_object,
                Bucket=self._bucket,
                Key=key,
            )
        except ObjectNotFound:
            return False
        return True

    async def get_object(self, *, bucket: str, key: str) -> bytes:
        """Download an already-sealed Temporal payload from external storage."""
        self._require_own_bucket_and_external_key(bucket, key)

        def _fetch() -> bytes:
            response = self._client.get_object(Bucket=self._bucket, Key=key)
            return _read_body_bounded(response["Body"], MAX_EXTERNAL_PAYLOAD_BYTES)

        return await self._run_with_retry(_fetch)


__all__ = [
    "CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_DEADLINE_SECONDS",
    "DEFAULT_INITIAL_BACKOFF_SECONDS",
    "MAX_BACKOFF_SECONDS",
    "MAX_EXTERNAL_PAYLOAD_BYTES",
    "MAX_OBJECT_BYTES",
    "READ_TIMEOUT_SECONDS",
    "ObjectAccessDenied",
    "ObjectIntegrityError",
    "ObjectNotFound",
    "OutputTooLarge",
    "RunObjectError",
    "RunObjectSummary",
    "RunObjects",
    "WaitingCallback",
    "create_s3_client",
    "default_s3_config",
]
