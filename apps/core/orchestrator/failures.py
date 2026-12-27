"""Keeps the text of failures out of Temporal and out of the worker's log.

The message, the details and the source lines of an exception can quote a password or a
token. Only its type and its place in the code leave the worker.

Temporal is covered by the failure converter and not by an interceptor, because the SDK
also reports failures that no interceptor sees: an argument, a result or a heartbeat that
cannot be converted, and an error in workflow code that Temporal repeats.
"""

import asyncio
import dataclasses
import logging
import re
import sys
import threading
from collections.abc import Iterator, MutableMapping, Sequence
from types import TracebackType
from typing import Any

from temporalio import activity, nexus, workflow
from temporalio.api.common.v1 import Payload
from temporalio.api.enums.v1 import ApplicationErrorCategory
from temporalio.api.failure.v1 import Failure
from temporalio.converter import (
    DataConverter,
    DefaultFailureConverter,
    PayloadConverter,
)
from temporalio.exceptions import ApplicationError, FailureError

logger = logging.getLogger(__name__)

SDK_LOGGERS = (activity.logger, workflow.logger, nexus.logger)

WITHHELD = "Failure text withheld by the worker"

_TYPE_NAME = re.compile(r"[\w.:-]{1,200}")
_PAYLOAD_TYPES = {
    "temporal.api.common.v1.Payload",
    "temporal.api.common.v1.Payloads",
}
_MAX_EXCEPTIONS = 10
_MAX_FRAMES = 20
_MAX_DEPTH = 5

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
        r"(?:\n\w+: |<Task |(?<=^Exception in callback )).*", re.DOTALL
    ),
}


def _checked_type(name: object) -> str:
    # The type of an ApplicationError is free text, or anything else in broken code.
    if isinstance(name, str) and _TYPE_NAME.fullmatch(name):
        return name
    return "ApplicationError"


def _type_name(error: BaseException) -> str:
    if isinstance(error, ApplicationError):
        error_type = getattr(error, "type", None)
        if error_type:
            return _checked_type(error_type)
    return type(error).__name__


def _causes(error: BaseException) -> Iterator[BaseException]:
    """Yield ``error`` and what led to it, each once and not too many."""
    seen: set[int] = set()
    current: BaseException | None = error
    while (
        current is not None and id(current) not in seen and len(seen) < _MAX_EXCEPTIONS
    ):
        seen.add(id(current))
        yield current
        if current.__cause__ is not None or current.__suppress_context__:
            current = current.__cause__
        else:
            current = current.__context__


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


class _FirstErrorConverter(DefaultFailureConverter):
    """Converts one error and skips its causes, for which the SDK calls it again."""

    def __init__(self) -> None:
        super().__init__()
        self._called = False

    def to_failure(  # pyrefly: ignore[missing-override-decorator]
        self,
        exception: BaseException,
        payload_converter: PayloadConverter,
        failure: Failure,
    ) -> None:
        if not self._called:
            self._called = True
            super().to_failure(exception, payload_converter, failure)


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


def _withhold_received(failure: Failure) -> None:
    """Clean a failure that came from Temporal with its causes and foreign places."""
    _withhold(failure)
    for _ in range(_MAX_EXCEPTIONS):
        if not failure.HasField("cause"):
            return
        failure = failure.cause
        _withhold(failure)
    failure.ClearField("cause")


def _describe_application_error(error: BaseException, failure: Failure) -> None:
    info = failure.application_failure_info
    info.type = _type_name(error)
    if isinstance(error, ApplicationError):
        # An error of a subclass that skips the constructor has none of these.
        info.non_retryable = getattr(error, "non_retryable", False) is True
        info.category = ApplicationErrorCategory.ValueType(
            getattr(error, "category", 0)
        )
        delay = getattr(error, "next_retry_delay", None)
        if delay:
            info.next_retry_delay.FromTimedelta(delay)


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
        # Temporal refuses a deeply nested failure, and the task would never complete.
        for depth, error in enumerate(_causes(exception)):
            if depth:
                failure = failure.cause
            try:
                received = getattr(error, "failure", None) or getattr(
                    error, "original_failure", None
                )
                # Only the handler error of Nexus has the second attribute.
                known = isinstance(error, FailureError) or hasattr(
                    error, "retryable_override"
                )
                if known and (received or not isinstance(error, ApplicationError)):
                    _FirstErrorConverter().to_failure(error, _NoPayloads(), failure)
                    if received:
                        _withhold_received(failure)
                        return
                else:
                    _describe_application_error(error, failure)
            except Exception:  # noqa: BLE001 -- the SDK would send the text of this second error
                failure.Clear()
                failure.application_failure_info.type = _type_name(error)
            _withhold(failure, "\n".join(_places(error.__traceback__)))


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


def _without_text(value: Any, depth: int = 0) -> Any:
    """Replace exceptions by their type names, also inside plain containers."""
    if isinstance(value, BaseException):
        return _type_name(value)
    if isinstance(value, asyncio.Future):
        # Its text quotes the exception that it ended with.
        return f"<{type(value).__name__}>"
    if type(value) in (list, tuple, set, frozenset, dict):
        if depth == _MAX_DEPTH:
            return "..."
        if type(value) is dict:
            return {key: _without_text(item, depth + 1) for key, item in value.items()}
        return type(value)(_without_text(item, depth + 1) for item in value)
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
        try:
            record.getMessage()
        except Exception:  # noqa: BLE001 -- logging would print the exception being handled
            record.msg = (
                f"{record.msg} [arguments withheld: they do not fit the message]"
            )
            record.args = None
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
        logger.error(
            "Uncaught %s in a thread", args.exc_type.__name__, exc_info=args.exc_value
        )


def _log_unraisable(args: Any) -> None:
    logger.error(
        "%s ignored by Python", args.exc_type.__name__, exc_info=args.exc_value
    )


def withhold_failures_from_log() -> None:
    """Replace the text of every logged exception in this process, for all loggers.

    Exceptions that Python itself prints, from threads and finalizers, are logged instead.
    """
    logging.setLogRecordFactory(_withholding_record)
    # A handler that fails would print its error with the exception being handled.
    logging.raiseExceptions = False
    for adapter in SDK_LOGGERS:
        _withhold_before_details(adapter)
    threading.excepthook = _log_thread_failure
    sys.unraisablehook = _log_unraisable
