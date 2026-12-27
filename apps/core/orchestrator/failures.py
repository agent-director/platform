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
import sys
import threading
from collections.abc import Iterator, MutableMapping, Sequence
from types import TracebackType
from typing import Any

from temporalio import activity, workflow
from temporalio.api.common.v1 import Payload
from temporalio.api.failure.v1 import Failure
from temporalio.converter import (
    DataConverter,
    DefaultFailureConverter,
    PayloadConverter,
)
from temporalio.exceptions import ApplicationError, FailureError

logger = logging.getLogger(__name__)

WITHHELD = "Failure text withheld by the worker"

_TYPE_NAME = re.compile(r"[\w.:-]{1,200}")
_PAYLOAD_TYPES = {
    "temporal.api.common.v1.Payload",
    "temporal.api.common.v1.Payloads",
}
_MAX_EXCEPTIONS = 10
_MAX_FRAMES = 20

# Messages in which the SDK and asyncio quote an exception or a task themselves.
_SDK_QUOTE = re.compile(
    r"Completing as failure during heartbeat"
    r"|Exception handling failed"
    r"|Failed building Nexus failure"
)
_ACTIVITY_INFO = " ({'activity_id': "
_LOOP_QUOTES = {
    "asyncio": re.compile(r"[\n<(].*", re.DOTALL),
    "temporalio.worker._workflow_instance": re.compile(
        r"(?:\n\w+: |<Task ).*", re.DOTALL
    ),
}


def _checked_type(name: object) -> str:
    # The type of an ApplicationError is free text, or anything else in broken code.
    if isinstance(name, str) and _TYPE_NAME.fullmatch(name):
        return name
    return "ApplicationError"


def _type_name(error: BaseException) -> str:
    if isinstance(error, ApplicationError) and error.type:
        return _checked_type(error.type)
    return type(error).__name__


def _places(traceback: TracebackType | None) -> list[str]:
    """List the calls that led to an error, without their source lines."""
    places: list[str] = []
    while traceback is not None:
        code = traceback.tb_frame.f_code
        places.append(
            f'  File "{code.co_filename}", line {traceback.tb_lineno}, in {code.co_name}'
        )
        traceback = traceback.tb_next
    return places[-_MAX_FRAMES:]


class _NoPayloads(PayloadConverter):
    """Stands in for the real converter, so details are not converted at all."""

    def to_payloads(self, values: Sequence[Any]) -> list[Payload]:
        return []

    def from_payloads(
        self, payloads: Sequence[Payload], type_hints: list[type] | None = None
    ) -> list[Any]:
        return []


def _withhold(failure: Failure, stack_trace: str = "") -> None:
    failure.message = WITHHELD
    failure.stack_trace = stack_trace
    failure.ClearField("encoded_attributes")
    kind = failure.WhichOneof("failure_info")
    if kind is None:
        return
    info = getattr(failure, kind)
    for field, _ in info.ListFields():
        if (
            field.message_type is not None
            and field.message_type.full_name in _PAYLOAD_TYPES
        ):
            info.ClearField(field.name)
    if kind == "application_failure_info" and info.type:
        info.type = _checked_type(info.type)


class WithheldFailureConverter(DefaultFailureConverter):
    """Reports the type, the place and the causes of a failure, but no free text.

    What decides about retries stays: the type name, ``non_retryable`` and the delay.
    """

    def to_failure(  # pyrefly: ignore[missing-override-decorator]
        self,
        exception: BaseException,
        payload_converter: PayloadConverter,
        failure: Failure,
    ) -> None:
        try:
            # Comes back here for each cause.
            super().to_failure(exception, _NoPayloads(), failure)
        except Exception:  # noqa: BLE001 -- the SDK would send the text of this second error
            failure.Clear()
            failure.application_failure_info.type = _type_name(exception)
            failure.application_failure_info.non_retryable = (
                isinstance(exception, ApplicationError)
                and exception.non_retryable is True
            )
        if (isinstance(exception, FailureError) and exception.failure) or getattr(
            exception, "original_failure", None
        ):
            # Received from Temporal and copied with its causes and foreign source lines.
            _withhold(failure)
            cause = failure
            while cause.HasField("cause"):
                cause = cause.cause
                _withhold(cause)
        else:
            _withhold(failure, "\n".join(_places(exception.__traceback__)))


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


def describe(error: BaseException) -> str:
    """Return the types and places of ``error`` and what led to it, without their text."""
    lines: list[str] = []
    for related in _related(error):
        lines.append(f"{'Related' if lines else 'Error'}: {_type_name(related)}")
        lines.extend(_places(related.__traceback__))
    return "\n".join(lines)


def _without_text(value: Any) -> Any:
    """Replace exceptions by their type names, also inside lists, tuples and dicts."""
    if isinstance(value, BaseException):
        return _type_name(value)
    if type(value) in (list, tuple):
        return type(value)(_without_text(item) for item in value)
    if type(value) is dict:
        return {key: _without_text(item) for key, item in value.items()}
    return value


def _without_quote(name: str | None, message: str) -> str:
    if name in _LOOP_QUOTES:
        return _LOOP_QUOTES[name].sub("", message)
    if name is not None and name.startswith("temporalio"):
        fixed = _SDK_QUOTE.match(message)
        if fixed is not None:
            info = message.rfind(_ACTIVITY_INFO)
            return fixed[0] + (message[info:] if info >= 0 else "")
    return message


def _withhold_from_record(record: logging.LogRecord) -> None:
    record.stack_info = None
    record.msg = _without_text(record.msg)
    if record.args:
        record.args = _without_text(record.args)
    elif isinstance(record.msg, str):
        record.msg = _without_quote(record.name, record.msg)
    if record.exc_info:
        error = record.exc_info[1]
        record.exc_info = None
        # Formatters print this text in place of the traceback.
        record.exc_text = None if error is None else describe(error)


def _withholding_record(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = logging.LogRecord(*args, **kwargs)
    try:
        _withhold_from_record(record)
    except Exception:  # noqa: BLE001 -- the SDK never completes a task whose log call raises
        record.msg = "Log message withheld: it could not be checked"
        record.args = None
        record.exc_info = record.exc_text = record.stack_info = None
    return record


def _withhold_before_details(adapter: logging.LoggerAdapter[logging.Logger]) -> None:
    # The SDK's loggers turn an exception given as the message into text themselves.
    process = type(adapter).process

    def process_without_text(
        msg: Any, kwargs: MutableMapping[str, Any]
    ) -> tuple[Any, MutableMapping[str, Any]]:
        return process(adapter, _without_text(msg), kwargs)

    vars(adapter)["process"] = process_without_text


def _log_thread_failure(args: threading.ExceptHookArgs) -> None:
    if not issubclass(args.exc_type, SystemExit):
        logger.error("Uncaught exception in a thread", exc_info=args.exc_value)


def _log_unraisable(args: Any) -> None:
    logger.error("Exception ignored by Python", exc_info=args.exc_value)


def withhold_failures_from_log() -> None:
    """Replace the text of every logged exception in this process, for all loggers.

    Exceptions that Python itself prints, from threads and finalizers, are logged instead.
    """
    logging.setLogRecordFactory(_withholding_record)
    _withhold_before_details(activity.logger)
    _withhold_before_details(workflow.logger)
    threading.excepthook = _log_thread_failure
    sys.unraisablehook = _log_unraisable
