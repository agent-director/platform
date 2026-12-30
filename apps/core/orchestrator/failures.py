"""Keeps the text of failures out of Temporal and out of the worker's log.

The message, the details and the source lines of an exception can quote a password or a
token. Its type and its place in the code leave the worker, and what Temporal needs to
decide about retries.

Temporal is covered by the failure converter and not by an interceptor. No interceptor
sees the error of an argument, a result or a heartbeat that cannot be converted. It also
could not replace a bug in workflow code by an ``ApplicationError`` without failing the
whole workflow, while Temporal otherwise repeats the task until the bug is fixed.
"""

import asyncio
import contextlib
import dataclasses
import errno
import logging
import re
import socket
import ssl
import sys
import threading
from collections import UserList, deque
from collections.abc import (
    ItemsView,
    Iterator,
    KeysView,
    Mapping,
    MutableMapping,
    Sequence,
    ValuesView,
)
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
UNCHECKED = "Log message withheld: it could not be checked"

_TYPE_NAME = re.compile(r"[\w.:-]{1,200}")
_PAYLOAD_TYPES = {
    "temporal.api.common.v1.Payload",
    "temporal.api.common.v1.Payloads",
}
_MAX_EXCEPTIONS = 10
_OUTER_CALLS = 10
_INNER_CALLS = 20
_MAX_DEPTH = 5
_CONTAINERS = (
    list,
    tuple,
    set,
    frozenset,
    deque,
    UserList,
    KeysView,
    ValuesView,
    ItemsView,
)

# Messages in which the SDK quotes an exception itself. The end that starts like
# _ACTIVITY_INFO is kept:
#   Exception handling failed, original error: <text> ({'activity_id': '5', ...})
_SDK_QUOTE = re.compile(
    r"Completing as failure during heartbeat"
    r"|Exception handling failed"
    r"|Failed building Nexus failure"
    r"|Failed to create event links for workflow"
    r"|Failed to create Nexus link from Temporal link"
    r"|Failed to parse event reference from Nexus link URL query parameters"
    r"|Invalid Nexus link"
)
_ACTIVITY_INFO = " ({'activity_id': "

# Messages of the event loops:
#   Task exception was never retrieved
#   future: <Task finished ... exception=ValueError('<text>')>
# and, on the first line, "Task <Task ...> has errored" or
# "Exception in callback run('<text>')". The logger of the workflow loop also writes other
# messages, whose workflow ids can hold brackets, so its pattern is narrower.
_LOOP_QUOTES = {
    # Keeps "socket.accept() out of system resource" and the end of
    # "Executing <Task ...> took 0.154 seconds".
    "asyncio": re.compile(
        r"(?:[\n<]|\((?!\))).*?(?= took [\d.]+ seconds\Z|\Z)", re.DOTALL
    ),
    "temporalio.worker._workflow_instance": re.compile(
        r"(?:\n\w+: |<Task |(?<=^Exception in callback )).*", re.DOTALL
    ),
}


# Only the first object of a message, because an error's text could look like a task.
_COROUTINE = re.compile(r"[^<(]*<Task \w+ name='[^']*' coro=<([\w.<>]+)\(\)")
_NAMED_OBJECT = re.compile(
    r"<(?:function|(?:coroutine|generator|async_generator) object) ([\w.<>]+) at 0x"
)


def _checked_type(name: object) -> str:
    # The type of an ApplicationError is free text, or anything else in broken code.
    if isinstance(name, str) and _TYPE_NAME.fullmatch(name):
        return name
    return "ApplicationError"


def _type_name(error: BaseException) -> str:
    if isinstance(error, ApplicationError):
        try:
            error_type = error.type
        except Exception:  # noqa: BLE001 -- a subclass can break it, and nothing here may raise
            error_type = None
        if error_type:
            return _checked_type(error_type)
    return type(error).__name__


def _led_to(error: BaseException) -> BaseException | None:
    """Return the cause of ``error``, or else its context unless that is suppressed."""
    if error.__cause__ is not None or error.__suppress_context__:
        return error.__cause__
    return error.__context__


def _causes(error: BaseException) -> Iterator[BaseException]:
    """Yield ``error`` and what led to it, each once and not too many."""
    seen: set[int] = set()
    current: BaseException | None = error
    while (
        current is not None and id(current) not in seen and len(seen) < _MAX_EXCEPTIONS
    ):
        seen.add(id(current))
        yield current
        current = _led_to(current)


def _places(traceback: TracebackType | None) -> list[str]:
    """List the calls that led to an error, without their source lines.

    Of a long list both ends stay, because the SDK gives a deadlocked workflow a traceback
    that starts with the innermost call.
    """
    places: list[str] = []
    while traceback is not None:
        code = traceback.tb_frame.f_code
        place = f'  File "{code.co_filename}", line {traceback.tb_lineno}, in {code.co_name}'
        # A path that is not UTF-8 could not be sent.
        places.append(place.encode(errors="backslashreplace").decode())
        traceback = traceback.tb_next
    if len(places) > _OUTER_CALLS + _INNER_CALLS:
        places[_OUTER_CALLS:-_INNER_CALLS] = ["  ..."]
    return places


class _NoPayloads(PayloadConverter):
    """Stands in for the real converter, so details are not converted at all."""

    def to_payloads(self, values: Sequence[Any]) -> list[Payload]:
        return []

    def from_payloads(
        self, payloads: Sequence[Payload], type_hints: list[type] | None = None
    ) -> list[Any]:
        return []


class _FirstErrorConverter(DefaultFailureConverter):
    """Converts one error and skips its causes, for which the SDK calls it again.

    Without this, causes beyond the limit would be converted with their text.
    """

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
    failure.ClearField("source")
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


def _withhold_received(failure: Failure, limit: int) -> None:
    """Clean a failure that came from Temporal with its causes and foreign places."""
    _withhold(failure)
    for _ in range(limit - 1):
        if not failure.HasField("cause"):
            return
        failure = failure.cause
        _withhold(failure)
    failure.ClearField("cause")


def _describe_application_error(error: BaseException, failure: Failure) -> None:
    info = failure.application_failure_info
    info.SetInParent()
    if not isinstance(error, ApplicationError):
        info.type = _type_name(error)
    else:
        # An error of a subclass that skips the constructor has none of these. Without a
        # type of its own it gets none here either, because retry policies match it.
        if getattr(error, "type", None):
            info.type = _type_name(error)
        info.non_retryable = bool(getattr(error, "non_retryable", False))
        info.category = ApplicationErrorCategory.ValueType(
            getattr(error, "category", None) or 0
        )
        delay = getattr(error, "next_retry_delay", None)
        if delay:
            info.next_retry_delay.FromTimedelta(delay)


def _convert_one(error: BaseException, failure: Failure, limit: int) -> bool:
    """Convert ``error`` without its causes, unless it came from Temporal with them.

    Returns whether the causes are included, of which ``limit`` minus one may stay.
    """
    from_temporal = bool(
        getattr(error, "failure", None) or getattr(error, "original_failure", None)
    )
    # An error that a Nexus handler raises has no base class of the SDK, but this field.
    has_own_kind = isinstance(error, FailureError) or hasattr(
        error, "retryable_override"
    )
    if has_own_kind and (from_temporal or not isinstance(error, ApplicationError)):
        _FirstErrorConverter().to_failure(error, _NoPayloads(), failure)
        if from_temporal:
            _withhold_received(failure, limit)
            return True
        if failure.WhichOneof("failure_info") is None:
            # Some errors of the SDK, such as WorkflowAlreadyStartedError, only have a
            # message there.
            failure.application_failure_info.type = _type_name(error)
    else:
        _describe_application_error(error, failure)
    return False


class WithheldFailureConverter(DefaultFailureConverter):
    """Reports the type, the place and the causes of a failure, but no free text.

    What decides about retries stays: a plain type name, ``non_retryable`` and the delay.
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
                if _convert_one(error, failure, _MAX_EXCEPTIONS - depth):
                    return
            except Exception:  # noqa: BLE001 -- the SDK would send the text of this second error
                # Only the type is left, so Temporal retries the error by its default rules.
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
        cause = _led_to(current)
        if cause is not None:
            waiting.append(cause)


def describe_without_text(error: BaseException) -> str:
    """Return the types and places of ``error`` and what led to it, without their text."""
    lines: list[str] = []
    for related in _related(error):
        # The name of a system error, such as EMFILE, is a fixed text.
        name = _type_name(related)
        # The errors of TLS and of name lookups have numbers of their own there.
        if (
            isinstance(related, OSError)
            and not isinstance(related, (ssl.SSLError, socket.gaierror, socket.herror))
            and isinstance(related.errno, int)
        ):
            name += f" ({errno.errorcode.get(related.errno, 'unknown')})"
        lines.append(f"{'Related' if lines else 'Error'}: {name}")
        lines.extend(_places(related.__traceback__))
    return "\n".join(lines)


def _without_text(value: Any, depth: int = 0) -> Any:
    """Replace exceptions by their type names, also inside containers.

    A container without one is returned as it is, unless it is nested too deeply. Others
    become a list, a tuple or a dictionary, because the result is only printed.
    """
    if isinstance(value, BaseException):
        return _type_name(value)
    if isinstance(value, asyncio.Future):
        # Its text quotes the exception that it ended with.
        return f"<{type(value).__name__}>"
    if not isinstance(value, (Mapping, *_CONTAINERS)):
        return value
    if depth == _MAX_DEPTH:
        return "..."
    if isinstance(value, Mapping):
        old_keys, old_values = list(value), list(value.values())
        keys = _without_text(old_keys, depth)
        values = _without_text(old_values, depth)
        if keys is old_keys and values is old_values:
            return value
        # Cleaned keys can be equal or impossible to hash, so they stay a list of pairs.
        pairs = zip(keys, values, strict=True)
        return dict(pairs) if keys is old_keys else list(pairs)
    items = list(value)
    cleaned = [_without_text(item, depth + 1) for item in items]
    if all(new is old for new, old in zip(cleaned, items, strict=True)):
        return value
    return tuple(cleaned) if isinstance(value, tuple) else cleaned


def _without_quote(logger_name: str, message: str) -> str:
    if logger_name in _LOOP_QUOTES:
        coroutine = _COROUTINE.match(message)
        origin = f" (coroutine {coroutine[1]})" if coroutine else ""
        return _LOOP_QUOTES[logger_name].sub("", message) + origin
    if logger_name.startswith("temporalio"):
        fixed = _SDK_QUOTE.match(message)
        if fixed is not None:
            info = message.rfind(_ACTIVITY_INFO)
            return fixed[0] + (message[info:] if info >= 0 else "")
    return message


def _withhold_from_record(record: logging.LogRecord) -> None:
    record.stack_info = None
    if record.exc_info:
        error = record.exc_info[1]
        record.exc_info = None
        # Formatters print this text in place of the traceback.
        record.exc_text = None if error is None else describe_without_text(error)
    record.msg = _without_text(record.msg)
    if record.args:
        record.args = _without_text(record.args)
        try:
            message = record.getMessage()
            record.msg = _without_quote(record.name or "", message)
        except Exception:  # noqa: BLE001 -- logging would print the exception being handled
            record.msg = (
                f"{record.msg} [arguments withheld: they do not fit the message]"
            )
        record.args = None
    elif isinstance(record.msg, str):
        # A record that is rebuilt from a dictionary has no name yet.
        record.msg = _without_quote(record.name or "", record.msg)


def _withholding_record(*args: Any, **kwargs: Any) -> logging.LogRecord:
    record = logging.LogRecord(*args, **kwargs)
    try:
        _withhold_from_record(record)
    except Exception:  # noqa: BLE001 -- the SDK never completes a task whose log call raises
        record.msg = UNCHECKED
        record.args = record.exc_info = None
    return record


def _strip_exceptions_from_messages(
    adapter: logging.LoggerAdapter[logging.Logger],
) -> None:
    """Replace an exception given as the message before the adapter makes it text."""
    process = type(adapter).process

    def process_without_text(
        msg: Any, kwargs: MutableMapping[str, Any]
    ) -> tuple[Any, MutableMapping[str, Any]]:
        try:
            msg = _without_text(msg)
        except Exception:  # noqa: BLE001 -- a log call must not raise
            msg = UNCHECKED
        return process(adapter, msg, kwargs)

    # Set on the instance only, so removing it restores the method of the class.
    vars(adapter)["process"] = process_without_text


def _log_thread_failure(args: threading.ExceptHookArgs) -> None:
    if not issubclass(args.exc_type, SystemExit):
        logger.error(
            "Uncaught %s in thread %s",
            args.exc_type.__name__,
            args.thread.name if args.thread else "unknown",
            exc_info=args.exc_value,
        )


def _log_unraisable(args: Any) -> None:
    # Python 3.14 names the function in the message instead of giving the object.
    named = _NAMED_OBJECT.search(args.err_msg or "")
    origin = named[1] if named else "unknown"
    with contextlib.suppress(Exception):
        origin = args.object.__qualname__
    logger.error(
        "%s ignored by Python in %s",
        args.exc_type.__name__,
        origin,
        exc_info=args.exc_value,
    )


def withhold_failures_from_log() -> None:
    """Replace the text of every logged exception in this process, for all loggers.

    Exceptions that Python itself prints, from threads and finalizers, are logged instead.
    """
    logging.setLogRecordFactory(_withholding_record)
    # A handler that fails would print its error with the exception being handled.
    logging.raiseExceptions = False
    for adapter in SDK_LOGGERS:
        _strip_exceptions_from_messages(adapter)
    threading.excepthook = _log_thread_failure
    sys.unraisablehook = _log_unraisable
