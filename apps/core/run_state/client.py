"""Temporal DataConverter and Client factory for encrypted run state."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Sequence
from datetime import timedelta
from typing import Any, Final

from temporalio.api.common.v1 import Payload
from temporalio.api.enums.v1 import ApplicationErrorCategory
from temporalio.api.failure.v1 import Failure
from temporalio.client import Client
from temporalio.contrib.aws.s3driver import S3StorageDriver
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.converter import (
    DataConverter,
    DefaultFailureConverter,
    ExternalStorage,
    FailureConverter,
    PayloadConverter,
)
from temporalio.exceptions import ApplicationError, FailureError
from temporalio.service import TLSConfig

from run_state.crypto import KeyRing, RunStateCodec
from run_state.objects import RunObjects

EXTERNAL_STORAGE_THRESHOLD_BYTES: Final = 32 * 1024
_WITHHELD_FAILURE_MESSAGE: Final = "Failure text withheld by the worker"
_SAFE_ERROR_TYPE_RE: Final = re.compile(r"[\w.:-]{1,200}")
_MAX_FAILURE_CAUSES: Final = 10
_PAYLOAD_PROTO_TYPES: Final = frozenset(
    {"temporal.api.common.v1.Payload", "temporal.api.common.v1.Payloads"}
)


class _NoPayloadsConverter(PayloadConverter):
    """Drop failure detail payloads instead of encoding them into Temporal failures."""

    def to_payloads(self, values: Sequence[Any]) -> list[Payload]:
        del values
        return []

    def from_payloads(
        self, payloads: Sequence[Payload], type_hints: list[type] | None = None
    ) -> list[Any]:
        del payloads, type_hints
        return []


def _safe_error_type(name: object) -> str:
    if isinstance(name, str) and _SAFE_ERROR_TYPE_RE.fullmatch(name):
        return name
    return "ApplicationError"


def _scrub_failure_tree(failure: Failure) -> None:
    """Remove all free text, stack traces, and payload details from ``failure`` and its causes."""
    current: Failure | None = failure
    for depth in range(_MAX_FAILURE_CAUSES):
        if current is None:
            return
        current.message = _WITHHELD_FAILURE_MESSAGE
        current.stack_trace = ""
        current.ClearField("encoded_attributes")
        current.ClearField("source")
        kind = current.WhichOneof("failure_info")
        if kind is not None:
            info = getattr(current, kind)
            for field, _ in info.ListFields():
                if (
                    field.message_type is not None
                    and field.message_type.full_name in _PAYLOAD_PROTO_TYPES
                ):
                    info.ClearField(field.name)
            if kind == "application_failure_info" and info.type:
                info.type = _safe_error_type(info.type)
        if depth == _MAX_FAILURE_CAUSES - 1:
            current.ClearField("cause")
            return
        current = current.cause if current.HasField("cause") else None


class RedactedFailureConverter(DefaultFailureConverter):
    """Fail-closed default failure converter that withholds raw failure text and details.

    Preserves Temporal control-flow failure kinds (such as ``CancelledError`` and
    ``TimeoutError``) and ``ApplicationError`` retry metadata while stripping all free
    text, stack traces, and payload details. Keeps ``run_state`` independent of
    ``orchestrator``; workers needing sanitized call-site places can pass
    ``orchestrator.failures.WithheldFailureConverter`` via ``failure_converter_class``.
    """

    def to_failure(  # pyrefly: ignore[missing-override-decorator]
        self,
        exception: BaseException,
        payload_converter: PayloadConverter,
        failure: Failure,
    ) -> None:
        del payload_converter
        failure.Clear()
        if isinstance(exception, FailureError) and not isinstance(
            exception, ApplicationError
        ):
            super().to_failure(exception, _NoPayloadsConverter(), failure)
            _scrub_failure_tree(failure)
            return
        failure.message = _WITHHELD_FAILURE_MESSAGE
        info = failure.application_failure_info
        info.SetInParent()
        if isinstance(exception, ApplicationError):
            if exception.type:
                info.type = _safe_error_type(exception.type)
            info.non_retryable = exception.non_retryable
            info.category = ApplicationErrorCategory.ValueType(exception.category or 0)
            if exception.next_retry_delay:
                info.next_retry_delay.FromTimedelta(exception.next_retry_delay)
        else:
            info.type = _safe_error_type(type(exception).__name__)


def data_converter(
    keys: KeyRing,
    objects: RunObjects | None = None,
    *,
    failure_converter_class: type[FailureConverter] = RedactedFailureConverter,
    external_storage_threshold: int = EXTERNAL_STORAGE_THRESHOLD_BYTES,
) -> DataConverter:
    """Build the Temporal DataConverter for run-state encryption and optional S3 offload.

    Uses ``PydanticPayloadConverter`` with ``RunStateCodec`` and, by default,
    ``RedactedFailureConverter`` so raw failure text never leaves the process. Pass
    ``objects=None`` for callers (such as the web API) that do not offload large payloads.
    """
    external_storage: ExternalStorage | None = None
    if objects is not None:
        external_storage = ExternalStorage(
            drivers=[S3StorageDriver(objects, bucket=objects.bucket)],
            payload_size_threshold=external_storage_threshold,
        )
    return dataclasses.replace(
        pydantic_data_converter,
        payload_codec=RunStateCodec(keys),
        failure_converter_class=failure_converter_class,
        external_storage=external_storage,
    )


async def connect(
    url: str,
    namespace: str,
    converter: DataConverter,
    *,
    tls: bool | TLSConfig | None = None,
    connect_timeout: timedelta | None = None,
    api_key: str | None = None,
) -> Client:
    """Connect to Temporal with ``converter``, optional TLS, timeout, and bearer token.

    Requires bare ``host:port`` without a URL scheme (so Temporal's legacy scheme handling
    cannot silently disable TLS). Fails closed if ``api_key`` is supplied without TLS
    enabled or if ``api_key`` is blank. Error messages never include ``api_key`` or TLS
    key material.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("Temporal URL must be a non-empty string")
    if "://" in url:
        raise ValueError("Temporal URL must be host:port without a scheme")
    if not isinstance(namespace, str) or not namespace.strip():
        raise ValueError("Temporal namespace must be a non-empty string")
    if tls is not None and not isinstance(tls, (bool, TLSConfig)):
        raise ValueError("Temporal TLS setting must be a bool, TLSConfig, or None")
    if api_key is not None:
        if not isinstance(api_key, str) or not api_key.strip():
            raise ValueError("Temporal API key must be a non-empty string")
        if not tls:
            raise ValueError("Temporal API key requires TLS")

    return await Client.connect(
        url,
        namespace=namespace,
        data_converter=converter,
        tls=False if tls is None else tls,
        connect_timeout=connect_timeout,
        api_key=api_key,
    )
