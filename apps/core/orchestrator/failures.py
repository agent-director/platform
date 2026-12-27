"""Keeps the text of failures out of Temporal and out of the worker's log.

The message, the details and the source lines of an exception can quote a password or a
token. Only its type and its place in the code leave the worker.

Temporal is covered by the failure converter and not by an interceptor, because the SDK
also reports failures that no interceptor sees: an argument, a result or a heartbeat that
cannot be converted, and an error in workflow code that Temporal repeats.
"""

import dataclasses
import logging
import re
from collections.abc import Iterator, Mapping
from types import TracebackType
from typing import Any

from temporalio.api.failure.v1 import Failure
from temporalio.converter import (
    DataConverter,
    DefaultFailureConverter,
    PayloadConverter,
)
from temporalio.exceptions import ApplicationError

WITHHELD = "Failure text withheld. The worker log has the error type and its place."

_TYPE_NAME = re.compile(r"[\w.:-]{1,200}")
_PAYLOAD_TYPES = {
    "temporal.api.common.v1.Payload",
    "temporal.api.common.v1.Payloads",
}

# Messages in which the SDK and asyncio quote an exception themselves.
_QUOTING_LOGGERS = ("temporalio", "asyncio")
_QUOTED_ERROR = re.compile(
    r"(?: with error of type |, original error: |\n\w+: ).*", re.DOTALL
)
_MAX_EXCEPTIONS = 10
_MAX_FRAMES = 20


def _checked_type(name: str) -> str:
    # The type of an ApplicationError is free text.
    return name if _TYPE_NAME.fullmatch(name) else "ApplicationError"


def _type_name(error: BaseException) -> str:
    if isinstance(error, ApplicationError) and error.type:
        return _checked_type(error.type)
    return type(error).__name__


def _withhold_text(failure: Failure) -> None:
    current = failure
    while True:
        current.message = WITHHELD
        current.stack_trace = ""
        current.ClearField("encoded_attributes")
        kind = current.WhichOneof("failure_info")
        if kind is not None:
            info = getattr(current, kind)
            for field, _ in info.ListFields():
                if (
                    field.message_type is not None
                    and field.message_type.full_name in _PAYLOAD_TYPES
                ):
                    info.ClearField(field.name)
        if kind == "application_failure_info" and current.application_failure_info.type:
            current.application_failure_info.type = _checked_type(
                current.application_failure_info.type
            )
        if not current.HasField("cause"):
            return
        current = current.cause


class WithheldFailureConverter(DefaultFailureConverter):
    """Reports a failure with its type and its causes, but without any free text.

    What decides about retries stays: the type name, ``non_retryable`` and the delay.
    """

    def to_failure(  # pyrefly: ignore[missing-override-decorator]
        self,
        exception: BaseException,
        payload_converter: PayloadConverter,
        failure: Failure,
    ) -> None:
        try:
            super().to_failure(exception, payload_converter, failure)
        except Exception:  # noqa: BLE001 -- the SDK would send the text of this second error
            failure.Clear()
            failure.application_failure_info.type = _type_name(exception)
            failure.application_failure_info.non_retryable = (
                isinstance(exception, ApplicationError) and exception.non_retryable
            )
        _withhold_text(failure)


WITHHOLDING_DATA_CONVERTER = dataclasses.replace(
    DataConverter.default, failure_converter_class=WithheldFailureConverter
)


def _related(error: BaseException) -> Iterator[BaseException]:
    """Yield ``error``, its causes and the members of exception groups, each once."""
    waiting = [error]
    seen: set[int] = set()
    while waiting and len(seen) < _MAX_EXCEPTIONS:
        current = waiting.pop(0)
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        if isinstance(current, BaseExceptionGroup):
            waiting.extend(current.exceptions)
        cause = current.__cause__ or current.__context__
        if cause is not None:
            waiting.append(cause)


def _places(traceback: TracebackType | None) -> list[str]:
    places: list[str] = []
    while traceback is not None:
        code = traceback.tb_frame.f_code
        places.append(
            f'  File "{code.co_filename}", line {traceback.tb_lineno}, in {code.co_name}'
        )
        traceback = traceback.tb_next
    return places[-_MAX_FRAMES:]


def describe(error: BaseException) -> str:
    """Return the types and places of ``error`` and what led to it, without their text."""
    lines: list[str] = []
    for related in _related(error):
        lines.append(f"{'Related' if lines else 'Error'}: {_type_name(related)}")
        lines.extend(_places(related.__traceback__))
    return "\n".join(lines)


def _without_text(value: object) -> object:
    return _type_name(value) if isinstance(value, BaseException) else value


def _withholding_record(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = logging.LogRecord(*args, **kwargs)
    record.msg = _without_text(record.msg)
    if isinstance(record.args, Mapping):
        record.args = {key: _without_text(arg) for key, arg in record.args.items()}
    elif record.args:
        record.args = tuple(_without_text(arg) for arg in record.args)
    if isinstance(record.msg, str) and record.name.startswith(_QUOTING_LOGGERS):
        record.msg = _QUOTED_ERROR.sub("", record.msg)
    if record.exc_info:
        error = record.exc_info[1]
        record.exc_info = None
        # Formatters print this text in place of the traceback.
        record.exc_text = None if error is None else describe(error)
    return record


def withhold_failures_from_log() -> None:
    """Replace the text of every logged exception in this process, for all loggers."""
    logging.setLogRecordFactory(_withholding_record)
