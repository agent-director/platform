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
    _OFFLOAD_THRESHOLD_BYTES,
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
_OBJECT_KEY_MAC_PREFIX: Final = b"run-object-key-v1:"
_READ_CHUNK_BYTES: Final = 256 * 1024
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
    """Return a botocore Config (defaulting to 5 s connect, 30 s read) with single attempt."""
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


def _key_suffix_prefix(run_id: str, name: str) -> bytes:
    """Frame ``(run_id, name)`` unambiguously so S3 key suffixes do not leak cross-run equality."""
    run_bytes = run_id.encode("utf-8")
    name_bytes = name.encode("utf-8")
    return (
        _OBJECT_KEY_MAC_PREFIX
        + len(run_bytes).to_bytes(4, "big")
        + run_bytes
        + len(name_bytes).to_bytes(4, "big")
        + name_bytes
    )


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
    """Read an S3 StreamingBody up to ``max_bytes`` bytes until EOF, closing it afterwards.

    Reads in chunks until EOF so botocore's ``StreamingBody._verify_content_length()``
    executes and raises retryable ``IncompleteReadError`` on truncated HTTP responses.
    """
    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            remaining = (max_bytes + 1) - total
            chunk_size = min(_READ_CHUNK_BYTES, remaining)
            chunk = body.read(chunk_size)
            if not isinstance(chunk, bytes):
                raise ObjectIntegrityError("object storage returned non-bytes body")
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ObjectIntegrityError("stored object exceeds maximum allowed size")
            chunks.append(chunk)
    finally:
        close = getattr(body, "close", None)
        if callable(close):
            close()
    return b"".join(chunks)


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

    def _compute_end_time(self, deadline: float | None) -> float:
        limit = self._default_deadline if deadline is None else deadline
        if isinstance(limit, bool) or not math.isfinite(limit) or limit < 0:
            raise ValueError("deadline must be finite and non-negative")
        return asyncio.get_running_loop().time() + limit

    async def _wait_for_retry(
        self,
        *,
        resolved_end: float,
        delay: float,
        last_error: RunObjectError,
        waiting: WaitingCallback | None,
    ) -> float:
        loop = asyncio.get_running_loop()
        if resolved_end - loop.time() <= 0:
            raise last_error from None

        if waiting is not None:
            res = waiting()
            if inspect.isawaitable(res):
                await res

        remaining = resolved_end - loop.time()
        jittered = random.uniform(delay / 2, delay)
        if remaining <= jittered:
            raise last_error from None

        await asyncio.sleep(jittered)
        if resolved_end - loop.time() <= 0:
            raise last_error from None
        return min(self._max_backoff, delay * 2)

    async def _run_with_retry(
        self,
        fn: Callable[..., Any],
        /,
        *args: Any,
        deadline: float | None = None,
        end_time: float | None = None,
        waiting: WaitingCallback | None = None,
        **kwargs: Any,
    ) -> Any:
        resolved_end = (
            self._compute_end_time(deadline) if end_time is None else end_time
        )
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

            delay = await self._wait_for_retry(
                resolved_end=resolved_end,
                delay=delay,
                last_error=last_error,
                waiting=waiting,
            )

    def _prepare_put(
        self, valid_run_id: str, valid_name: str, data: bytes
    ) -> tuple[str, str, bytes]:
        mac = self._keys.mac(data)
        key_mac = self._keys.mac_parts(
            _key_suffix_prefix(valid_run_id, valid_name), data
        )
        digest = key_mac.split(":", 1)[1]
        key = f"runs/{valid_run_id}/{valid_name}-{digest}"
        sealed = self._keys.seal(data, aad=_object_aad(key))
        return key, mac, sealed

    def _open_and_verify(self, sealed: bytes, ref: ObjectRef) -> bytes:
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

    async def put(
        self,
        run_id: str,
        name: str,
        data: bytes,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> ObjectRef:
        """Seal ``data`` and store it at ``runs/<run_id>/<name>-<scoped_digest>``."""
        valid_run_id = _validate_run_id(run_id)
        valid_name = _validate_object_name(name)
        if not isinstance(data, bytes):
            raise TypeError("data must be bytes")
        if len(data) > self._max_bytes:
            raise OutputTooLarge("run object exceeds maximum allowed size")

        if len(data) >= _OFFLOAD_THRESHOLD_BYTES:
            key, mac, sealed = await asyncio.to_thread(
                self._prepare_put, valid_run_id, valid_name, data
            )
        else:
            key, mac, sealed = self._prepare_put(valid_run_id, valid_name, data)

        ref = ObjectRef(key=key, mac=mac, size=len(data))
        await self._run_with_retry(
            self._client.put_object,
            Bucket=self._bucket,
            Key=key,
            Body=sealed,
            deadline=deadline,
            waiting=waiting,
        )
        return ref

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
        if len(sealed) >= _OFFLOAD_THRESHOLD_BYTES:
            return await asyncio.to_thread(self._open_and_verify, sealed, ref)
        return self._open_and_verify(sealed, ref)

    async def _iter_list_pages(
        self,
        prefix: str,
        *,
        delimiter: str | None = None,
        start_after: str | None = None,
        end_time: float,
        waiting: WaitingCallback | None = None,
    ) -> AsyncIterator[Mapping[str, Any]]:
        loop = asyncio.get_running_loop()
        token: str | None = None
        seen_tokens: set[str] = set()
        first_page = True
        while True:
            if not first_page and loop.time() >= end_time:
                raise RunObjectError("object storage listing exceeded deadline")
            first_page = False
            list_kwargs: dict[str, Any] = {"Bucket": self._bucket, "Prefix": prefix}
            if delimiter is not None:
                list_kwargs["Delimiter"] = delimiter
            if token is not None:
                list_kwargs["ContinuationToken"] = token
            elif start_after is not None:
                list_kwargs["StartAfter"] = start_after
            page = await self._run_with_retry(
                self._client.list_objects_v2,
                end_time=end_time,
                waiting=waiting,
                **list_kwargs,
            )
            yield page
            if not page.get("IsTruncated"):
                break
            next_token = page.get("NextContinuationToken")
            if (
                not isinstance(next_token, str)
                or not next_token
                or next_token in seen_tokens
            ):
                raise RunObjectError(
                    "object storage truncated listing without a new continuation token"
                )
            seen_tokens.add(next_token)
            token = next_token

    async def _iter_objects(
        self,
        prefix: str,
        *,
        start_after: str | None = None,
        end_time: float,
        waiting: WaitingCallback | None = None,
    ) -> AsyncIterator[Mapping[str, Any]]:
        async for page in self._iter_list_pages(
            prefix, start_after=start_after, end_time=end_time, waiting=waiting
        ):
            for item in page.get("Contents") or []:
                yield item

    async def _list_common_prefixes(
        self,
        prefix: str,
        *,
        end_time: float,
        waiting: WaitingCallback | None = None,
    ) -> list[str]:
        prefixes: list[str] = []
        async for page in self._iter_list_pages(
            prefix, delimiter="/", end_time=end_time, waiting=waiting
        ):
            for entry in page.get("CommonPrefixes") or []:
                cp = entry.get("Prefix")
                if isinstance(cp, str) and cp.startswith(prefix):
                    prefixes.append(cp)
        return prefixes

    async def _delete_prefix(
        self,
        prefix: str,
        *,
        end_time: float,
        waiting: WaitingCallback | None = None,
    ) -> int:
        loop = asyncio.get_running_loop()
        deleted = 0
        pending_keys: list[str] = []

        async def _flush(batch: list[str]) -> int:
            remaining_batch = list(batch)
            delay = self._initial_backoff
            while True:
                if loop.time() >= end_time:
                    raise RunObjectError("object storage delete exceeded deadline")
                payload = {
                    "Objects": [{"Key": k} for k in remaining_batch],
                    "Quiet": True,
                }
                resp = await self._run_with_retry(
                    self._client.delete_objects,
                    Bucket=self._bucket,
                    Delete=payload,
                    end_time=end_time,
                    waiting=waiting,
                )
                errors = resp.get("Errors") or []
                if not errors:
                    return len(batch)
                remaining_set = set(remaining_batch)
                retry_keys: list[str] = []
                seen_retry: set[str] = set()
                for err in errors:
                    code = str(err.get("Code", ""))
                    if code in _ACCESS_DENIED_CODES:
                        raise ObjectAccessDenied("object storage delete denied")
                    err_key = err.get("Key")
                    if (
                        code not in _RETRYABLE_S3_CODES
                        or not isinstance(err_key, str)
                        or err_key not in remaining_set
                    ):
                        raise RunObjectError(
                            "object storage delete failed for one or more keys"
                        )
                    if err_key not in seen_retry:
                        seen_retry.add(err_key)
                        retry_keys.append(err_key)
                remaining_batch = retry_keys
                delay = await self._wait_for_retry(
                    resolved_end=end_time,
                    delay=delay,
                    last_error=RunObjectError("object storage temporarily unavailable"),
                    waiting=waiting,
                )

        async for item in self._iter_objects(
            prefix, end_time=end_time, waiting=waiting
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
        """Delete objects for ``run_id`` under ``runs/<run_id>/`` and workflow-scoped Temporal prefixes.

        When ``namespace`` (or ``self._temporal_namespace``) is set:
        - If ``workflow_type`` is provided, deletes ``v0/ns/<ns>/wt/<wt>/wi/<run_id>/`` and
          ``v0/ns/<ns>/wt/null/wi/<run_id>/`` (Temporal's ``S3StorageDriver`` writes
          client-originated signals/queries/updates under ``wt/null``).
        - If ``workflow_type`` is omitted, discovers all ``v0/ns/<ns>/wt/*/`` prefixes via
          ``Delimiter="/"`` and deletes ``<wt_prefix>wi/<run_id>/`` for every discovered type
          (plus ``wt/null``).

        Activity heartbeats (>= external storage threshold, under ``at/``) and >1,024-byte
        fallback keys (under ``v0/ns/<ns>/d/sha256/``) do not carry ``run_id`` in S3 keys
        and are left to bucket lifecycle rules / maintenance sweeps.
        """
        valid_run_id = _validate_run_id(run_id)
        ns = self._temporal_namespace if namespace is None else namespace
        wt = self._temporal_workflow_type if workflow_type is None else workflow_type
        if wt and not ns:
            raise ValueError("workflow_type requires namespace for delete_run")
        end_time = self._compute_end_time(deadline)
        loop = asyncio.get_running_loop()
        deleted = await self._delete_prefix(
            f"runs/{valid_run_id}/", end_time=end_time, waiting=waiting
        )
        if ns:
            enc_ns = _s3_percent_encode(ns)
            enc_run_id = _s3_percent_encode(valid_run_id)
            wt_root = f"v0/ns/{enc_ns}/wt/"
            null_prefix = f"{wt_root}null/"
            wt_prefixes: list[str] = []
            if wt:
                wt_prefixes.append(f"{wt_root}{_s3_percent_encode(wt)}/")
            else:
                if loop.time() >= end_time:
                    raise RunObjectError("object storage delete exceeded deadline")
                wt_prefixes.extend(
                    await self._list_common_prefixes(
                        wt_root, end_time=end_time, waiting=waiting
                    )
                )
            if null_prefix not in wt_prefixes:
                wt_prefixes.append(null_prefix)
            for wt_prefix in wt_prefixes:
                if loop.time() >= end_time:
                    raise RunObjectError("object storage delete exceeded deadline")
                temporal_prefix = f"{wt_prefix}wi/{enc_run_id}/"
                deleted += await self._delete_prefix(
                    temporal_prefix, end_time=end_time, waiting=waiting
                )
        return deleted

    async def list_runs(
        self,
        after: str | None = None,
        *,
        deadline: float | None = None,
        waiting: WaitingCallback | None = None,
    ) -> list[RunObjectSummary]:
        """Scan all S3 listing pages under ``runs/`` and return matching runs sorted by ``run_id``.

        Each summary carries the run's newest ``LastModified`` timestamp. When ``after`` is
        provided, uses S3 ``StartAfter`` (without a trailing slash so IDs sharing a prefix
        with ``-`` or ``.`` are not skipped) and filters out ``run_id <= after`` during scan.
        """
        if after is not None:
            _validate_run_id(after)
        end_time = self._compute_end_time(deadline)
        newest: dict[str, datetime.datetime] = {}

        async for item in self._iter_objects(
            "runs/",
            start_after=f"runs/{after}" if after is not None else None,
            end_time=end_time,
            waiting=waiting,
        ):
            key = item.get("Key")
            modified = item.get("LastModified")
            if not isinstance(key, str) or not isinstance(modified, datetime.datetime):
                continue
            parts = key.split("/", 2)
            if len(parts) < 3 or parts[0] != "runs" or not parts[1]:
                continue
            rid = parts[1]
            if after is not None and rid <= after:
                continue
            prev = newest.get(rid)
            if prev is None or modified > prev:
                newest[rid] = modified

        return [
            RunObjectSummary(run_id=rid, newest_modified=newest[rid])
            for rid in sorted(newest)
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
