"""Temporal DataConverter and Client factory for encrypted run state."""

from __future__ import annotations

import dataclasses
import re
from datetime import timedelta
from typing import Final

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
from temporalio.exceptions import ApplicationError
from temporalio.service import TLSConfig

from run_state.crypto import KeyRing, RunStateCodec
from run_state.objects import RunObjects

EXTERNAL_STORAGE_THRESHOLD_BYTES: Final = 32 * 1024
_WITHHELD_FAILURE_MESSAGE: Final = "Failure text withheld by the worker"
_SAFE_ERROR_TYPE_RE: Final = re.compile(r"[\w.:-]{1,200}")


class RedactedFailureConverter(DefaultFailureConverter):
    """Fail-closed default failure converter that withholds raw failure text and details.

    Keeps ``run_state`` independent of ``orchestrator``. Workers that also need sanitized
    call-site places and full SDK failure metadata can pass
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
        failure.message = _WITHHELD_FAILURE_MESSAGE
        info = failure.application_failure_info
        info.SetInParent()
        raw_type = (
            exception.type
            if isinstance(exception, ApplicationError) and exception.type
            else type(exception).__name__
        )
        info.type = (
            raw_type
            if isinstance(raw_type, str) and _SAFE_ERROR_TYPE_RE.fullmatch(raw_type)
            else "ApplicationError"
        )
        if isinstance(exception, ApplicationError):
            info.non_retryable = exception.non_retryable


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
