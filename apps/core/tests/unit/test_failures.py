"""No text of a failure reaches Temporal or the log of a worker started by ``main``."""

import ast
import asyncio
import errno
import gc
import logging
import re
import signal
import socket
import ssl
import sys
import threading
from collections import OrderedDict, UserList, defaultdict, deque
from collections.abc import AsyncGenerator, Callable, Iterator, Sequence
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any, NamedTuple, NoReturn
from unittest.mock import Mock, patch

import nexusrpc
import pytest
import temporalio
from temporalio import activity, nexus, workflow
from temporalio.api.enums.v1 import EventType
from temporalio.api.failure.v1 import Failure
from temporalio.client import (
    Client,
    WorkflowExecutionStatus,
    WorkflowFailureError,
    WorkflowHandle,
    WorkflowQueryFailedError,
    WorkflowUpdateFailedError,
)
from temporalio.common import RetryPolicy
from temporalio.converter import DataConverter, PayloadConverter
from temporalio.exceptions import (
    ApplicationError,
    ApplicationErrorCategory,
    CancelledError,
    TimeoutError,
    WorkflowAlreadyStartedError,
)
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker
from typing_extensions import override

from orchestrator.failures import (
    WITHHELD,
    WithheldFailureConverter,
    describe_without_text,
    withhold_failures_from_log,
)
from orchestrator.temporal_worker import WorkerSettings, main

PLANTED = "hunter2-planted"
QUEUE = "failure-tests"


class Unsendable:
    """A value whose conversion for Temporal fails with an error that quotes it."""

    def __iter__(self) -> Iterator[str]:
        raise ValueError(PLANTED)


class Pair(NamedTuple):
    first: Any


class FailingFinalizer:
    def __del__(self) -> None:
        raise KeyError(PLANTED)


class UnfinishedError(ApplicationError):
    def __init__(self, text: str) -> None:
        self.text = text


class BrokenTypeError(ApplicationError):
    @property
    def type(self) -> str:  # pyrefly: ignore[missing-override-decorator]
        raise RuntimeError(PLANTED)


class FailingHandler(logging.Handler):
    @override
    def emit(self, record: logging.LogRecord) -> None:
        try:
            raise ValueError(PLANTED)
        except ValueError:
            self.handleError(record)


class StubbornError(Exception):
    """Named in the retry policy of ``RunActivity``."""


@activity.defn
async def fail_with_cause() -> None:
    try:
        raise KeyError(PLANTED)
    except KeyError as error:
        raise RuntimeError(PLANTED) from error


@activity.defn
async def fail_with_context() -> None:
    try:
        raise KeyError(PLANTED)
    except KeyError:
        raise RuntimeError(PLANTED)


@activity.defn
async def fail_with_details() -> None:
    raise ApplicationError(PLANTED, {"token": PLANTED}, type="Rejected")


@activity.defn
async def fail_with_unsendable_details() -> None:
    raise ApplicationError(PLANTED, Unsendable(), type="Rejected")


@activity.defn
async def fail_with_cancelled_error() -> None:
    raise CancelledError(PLANTED, PLANTED)


@activity.defn
async def return_unsendable() -> Unsendable:
    return Unsendable()


@activity.defn
async def heartbeat_unsendable() -> None:
    activity.heartbeat(Unsendable())
    await asyncio.Event().wait()


@activity.defn
async def abandon_failing_task() -> None:
    async def fail() -> NoReturn:
        raise RuntimeError(PLANTED)

    task = asyncio.create_task(fail())
    await asyncio.wait([task])
    del task
    gc.collect()


@activity.defn
async def fail_with_broken_type() -> None:
    raise ApplicationError(PLANTED, type=ValueError)  # pyrefly: ignore[bad-argument-type]


@activity.defn
async def fail_with_circular_cause() -> None:
    error = RuntimeError(PLANTED)
    raise error from error


@activity.defn
async def log_failures() -> None:
    error = RuntimeError(PLANTED)
    activity.logger.error(error)
    activity.logger.error("results: %s", [error])
    try:
        raise error
    except RuntimeError as handled:
        activity.logger.error("placeholder forgotten", handled)
    activity.logger.error("Result:\nstatus: %s after %d", "ok", 3)

    def fail() -> NoReturn:
        raise error

    thread = threading.Thread(target=fail, name="failing")
    thread.start()
    await asyncio.to_thread(thread.join)
    unraisable = FailingFinalizer()
    del unraisable


@activity.defn
async def fail_stubbornly() -> None:
    raise StubbornError(PLANTED)


@activity.defn
async def wait_for_cancel() -> None:
    while True:
        activity.heartbeat()
        await asyncio.sleep(0.05)


def stuck_call() -> NoReturn:
    while True:
        pass


@workflow.defn
class RunActivity:
    @workflow.run
    async def run(self, name: str, retry_seconds: float) -> None:
        await workflow.execute_activity(
            name,
            start_to_close_timeout=timedelta(minutes=5),
            heartbeat_timeout=timedelta(seconds=3),
            cancellation_type=workflow.ActivityCancellationType.WAIT_CANCELLATION_COMPLETED,
            retry_policy=RetryPolicy(
                initial_interval=timedelta(seconds=retry_seconds),
                maximum_attempts=2,
                non_retryable_error_types=["StubbornError"],
            ),
        )


@workflow.defn
class FailingWorkflow:
    def __init__(self) -> None:
        self.stopped = False

    @workflow.run
    async def run(self, how: str) -> None:
        if how == "application error":
            raise ApplicationError(PLANTED, PLANTED, type="Rejected") from KeyError(
                PLANTED
            )
        if how == "bug":
            raise RuntimeError(PLANTED)
        if how == "blocked":
            stuck_call()
        if how == "abandoned task":

            async def fail() -> NoReturn:
                raise RuntimeError(PLANTED)

            task = asyncio.create_task(fail())
            await workflow.wait([task])
            del task
            gc.collect()
            return
        workflow.logger.error(ValueError(PLANTED))
        await workflow.wait_condition(lambda: self.stopped)

    @workflow.signal
    def stop(self, number: int) -> None:
        self.stopped = True

    @workflow.query
    def ask(self) -> str:
        raise RuntimeError(PLANTED)

    @workflow.update
    async def change(self) -> None:
        raise ApplicationError(PLANTED, PLANTED, type="Rejected")

    @workflow.update
    async def refuse(self) -> None:
        return None

    @refuse.validator
    def refuse_all(self) -> None:
        raise RuntimeError(PLANTED)


ACTIVITIES = [
    fail_with_cause,
    fail_with_context,
    fail_with_details,
    fail_with_unsendable_details,
    fail_with_cancelled_error,
    return_unsendable,
    heartbeat_unsendable,
    abandon_failing_task,
    fail_with_broken_type,
    fail_with_circular_cause,
    log_failures,
    fail_stubbornly,
    wait_for_cancel,
]


@asynccontextmanager
async def worker_from_main() -> AsyncGenerator[Client]:
    """Run ``main`` with these workflows and activities, and its own options otherwise."""
    loop = asyncio.get_running_loop()
    handlers: dict[int, Callable[[], None]] = {}
    started = asyncio.Event()
    real_start_server = asyncio.start_server

    def build_worker(client: Client, **options: Any) -> Worker:
        started.set()
        return Worker(
            client,
            **options
            | {"workflows": [RunActivity, FailingWorkflow], "activities": ACTIVITIES},
        )

    async def bind_health(
        handler: Callable[..., Any], **options: Any
    ) -> asyncio.AbstractServer:
        return await real_start_server(handler, "127.0.0.1", 0)

    async with await WorkflowEnvironment.start_time_skipping() as env:
        settings = WorkerSettings(
            temporal_url=env.client.service_client.config.target_host,
            namespace=env.client.namespace,
            task_queue=QUEUE,
        )
        with (
            patch("orchestrator.temporal_worker.Worker", side_effect=build_worker),
            patch("orchestrator.temporal_worker.asyncio.start_server", bind_health),
            patch.object(loop, "add_signal_handler", side_effect=handlers.__setitem__),
            patch.object(loop, "remove_signal_handler"),
        ):
            running = asyncio.create_task(main(settings))
            waiting = asyncio.create_task(started.wait())
            try:
                await asyncio.wait(
                    (running, waiting), return_when=asyncio.FIRST_COMPLETED
                )
                assert started.is_set(), "main ended before it built a worker"
                yield env.client
            finally:
                waiting.cancel()
                if stop := handlers.get(signal.SIGTERM):
                    stop()
                await asyncio.wait_for(running, 30)


async def start(
    client: Client, run: Any, args: Sequence[Any]
) -> WorkflowHandle[Any, Any]:
    return await client.start_workflow(run, args=args, id="failing", task_queue=QUEUE)


async def everything_stored(handle: WorkflowHandle[Any, Any]) -> str:
    history = [str(event) async for event in handle.fetch_history_events()]
    description = await handle.describe()
    return "\n".join([*history, str(description.raw_description)])


class Output:
    """All that the worker wrote: log records, and what the SDK's core prints itself."""

    def __init__(
        self, caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
    ) -> None:
        caplog.set_level(logging.DEBUG)
        self._caplog = caplog
        self._capfd = capfd

    def read(self) -> str:
        records = [str(vars(record)) for record in self._caplog.records]
        return "\n".join([self._caplog.text, *records, *self._capfd.readouterr()])


@pytest.fixture
def output(
    caplog: pytest.LogCaptureFixture, capfd: pytest.CaptureFixture[str]
) -> Output:
    return Output(caplog, capfd)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "error_type", "logged"),
    [
        ("fail_with_cause", "RuntimeError", ["RuntimeError", "KeyError"]),
        ("fail_with_context", "RuntimeError", ["RuntimeError", "KeyError"]),
        ("fail_with_details", "Rejected", ["Rejected"]),
        ("fail_with_unsendable_details", "Rejected", ["Rejected"]),
        ("return_unsendable", "ValueError", ["ValueError"]),
        ("heartbeat_unsendable", "ValueError", ["ValueError"]),
        ("fail_with_broken_type", "ApplicationError", ["ApplicationError"]),
        ("fail_with_circular_cause", "RuntimeError", ["RuntimeError"]),
    ],
)
async def test_activity_failure_shows_its_type_and_place_only(
    output: Output, name: str, error_type: str, logged: list[str]
) -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, [name, 1.0])
        with pytest.raises(WorkflowFailureError):
            await handle.result()
        stored = await everything_stored(handle)
    log = output.read()
    assert PLANTED not in stored
    assert PLANTED not in log
    assert WITHHELD in stored
    assert "raise " not in stored
    assert f'type: "{error_type}"' in stored
    assert __file__ in stored
    for error in logged:
        assert f": {error}\n" in log
    assert f'{__file__}", line ' in log


@pytest.mark.asyncio
async def test_cancelled_error_without_a_cancellation_shows_no_text(
    output: Output,
) -> None:
    """Temporal refuses this failure, with the SDK's own converter too."""
    async with worker_from_main() as client:
        handle = await start(
            client, RunActivity.run, ["fail_with_cancelled_error", 1.0]
        )
        with pytest.raises(WorkflowFailureError):
            await handle.result()
        stored = await everything_stored(handle)
    log = output.read()
    assert "TIMEOUT_TYPE_HEARTBEAT" in stored
    assert "Error: CancelledError\n" in log
    assert PLANTED not in stored
    assert PLANTED not in log


@pytest.mark.asyncio
async def test_pending_retry_shows_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, ["fail_with_cause", 3600.0])
        async with asyncio.timeout(20):
            while True:
                description = await handle.describe()
                pending = description.raw_description.pending_activities
                if pending and pending[0].HasField("last_failure"):
                    break
                await asyncio.sleep(0.05)
        await handle.terminate()
    assert pending[0].last_failure.message == WITHHELD
    assert PLANTED not in str(description.raw_description)
    assert PLANTED not in output.read()


@pytest.mark.asyncio
async def test_logged_exceptions_of_an_activity_show_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, ["log_failures", 1.0])
        await handle.result()
    log = output.read()
    assert "RuntimeError ({'activity_id': " in log
    assert "results: ['RuntimeError']" in log
    assert "placeholder forgotten ({'activity_id': " in log
    assert "Result:\nstatus: ok after 3" in log
    assert "Uncaught RuntimeError in thread failing\nError: RuntimeError\n" in log
    assert (
        "KeyError ignored by Python in FailingFinalizer.__del__\nError: KeyError\n"
        in log
    )
    assert PLANTED not in log


@pytest.mark.asyncio
async def test_abandoned_task_of_an_activity_shows_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, ["abandon_failing_task", 1.0])
        await handle.result()
    log = output.read()
    assert "Task exception was never retrieved" in log
    assert "Error: RuntimeError" in log
    assert PLANTED not in log


@pytest.mark.asyncio
async def test_failed_workflow_shows_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, FailingWorkflow.run, ["application error"])
        with pytest.raises(WorkflowFailureError) as error:
            await handle.result()
        stored = await everything_stored(handle)
    assert isinstance(error.value.cause, ApplicationError)
    assert error.value.cause.type == "Rejected"
    assert f'{__file__}\\", line ' in stored
    assert PLANTED not in stored
    assert PLANTED not in output.read()


@pytest.mark.asyncio
async def test_bug_in_a_workflow_is_repeated_and_shows_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, FailingWorkflow.run, ["bug"])
        async with asyncio.timeout(20):
            while "EVENT_TYPE_WORKFLOW_TASK_FAILED" not in (
                stored := await everything_stored(handle)
            ):
                await asyncio.sleep(0.05)
        description = await handle.describe()
        await handle.terminate()
    assert description.status is WorkflowExecutionStatus.RUNNING
    assert 'type: "RuntimeError"' in stored
    assert PLANTED not in stored
    log = output.read()
    assert "Error: RuntimeError" in log
    assert PLANTED not in log


@pytest.mark.asyncio
async def test_blocked_workflow_shows_the_stuck_call_first(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, FailingWorkflow.run, ["blocked"])
        async with asyncio.timeout(30):
            while "_DeadlockError" not in (stored := await everything_stored(handle)):
                await asyncio.sleep(0.1)
        await handle.terminate()
    first_place = output.read().split("Error: _DeadlockError\n")[1].splitlines()[0]
    assert first_place.endswith(", in stuck_call")
    assert "in stuck_call" in stored


@pytest.mark.asyncio
async def test_abandoned_task_of_a_workflow_shows_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, FailingWorkflow.run, ["abandoned task"])
        await handle.result()
    log = output.read()
    assert "Task exception was never retrieved" in log
    assert PLANTED not in log


@pytest.mark.asyncio
async def test_handlers_of_a_workflow_show_no_text(output: Output) -> None:
    async with worker_from_main() as client:
        handle = await start(client, FailingWorkflow.run, ["wait"])
        with pytest.raises(WorkflowQueryFailedError) as query:
            await handle.query(FailingWorkflow.ask)
        with pytest.raises(WorkflowUpdateFailedError) as update:
            await handle.execute_update("change")
        with pytest.raises(WorkflowUpdateFailedError) as refusal:
            await handle.execute_update("refuse")
        stored = await everything_stored(handle)
        # An argument of the wrong type is dropped with a log line.
        await handle.signal("stop", PLANTED)
        await handle.signal("stop", 1)
        await handle.result()
    assert str(query.value) == WITHHELD
    for error, error_type in ((update, "Rejected"), (refusal, "RuntimeError")):
        assert isinstance(error.value.cause, ApplicationError)
        assert error.value.cause.type == error_type
        assert error.value.cause.message == WITHHELD
        assert not error.value.cause.details
        assert error.value.cause.failure is not None
        assert __file__ in error.value.cause.failure.stack_trace
    assert PLANTED not in stored
    log = output.read()
    assert "Failed deserializing signal input" in log
    assert "ValueError ({'attempt': " in log
    assert PLANTED not in log


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("name", "attempts"), [("fail_stubbornly", 1), ("fail_with_cause", 2)]
)
async def test_retry_policy_still_sees_the_error_type(name: str, attempts: int) -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, [name, 1.0])
        with pytest.raises(WorkflowFailureError):
            await handle.result()
        history = [event async for event in handle.fetch_history_events()]
    (started,) = (
        event.activity_task_started_event_attributes
        for event in history
        if event.event_type == EventType.EVENT_TYPE_ACTIVITY_TASK_STARTED
    )
    assert started.attempt == attempts


@pytest.mark.asyncio
async def test_cancelled_activity_is_reported_as_cancelled() -> None:
    async with worker_from_main() as client:
        handle = await start(client, RunActivity.run, ["wait_for_cancel", 1.0])
        async with asyncio.timeout(20):
            while not (await handle.describe()).raw_description.pending_activities:
                await asyncio.sleep(0.05)
        await handle.cancel()
        with pytest.raises(WorkflowFailureError) as error:
            await handle.result()
        history = [event async for event in handle.fetch_history_events()]
    assert isinstance(error.value.cause, CancelledError)
    assert EventType.EVENT_TYPE_ACTIVITY_TASK_CANCELED in {
        event.event_type for event in history
    }


def convert(error: BaseException) -> Failure:
    failure = Failure()
    WithheldFailureConverter().to_failure(error, PayloadConverter.default, failure)
    return failure


def test_converter_keeps_what_decides_about_retries() -> None:
    info = convert(
        ApplicationError(
            PLANTED,
            PLANTED,
            type="Rejected",
            non_retryable=True,
            next_retry_delay=timedelta(seconds=7),
            category=ApplicationErrorCategory.BENIGN,
        )
    ).application_failure_info
    assert info.type == "Rejected"
    assert info.non_retryable
    assert info.next_retry_delay.ToTimedelta() == timedelta(seconds=7)
    assert info.category == ApplicationErrorCategory.BENIGN
    unsendable = convert(
        ApplicationError(
            PLANTED,
            Unsendable(),
            type="Rejected",
            non_retryable=True,
            next_retry_delay=timedelta(seconds=7),
        )
    )
    assert unsendable.message == WITHHELD
    delay = unsendable.application_failure_info.next_retry_delay
    assert delay.ToTimedelta() == timedelta(seconds=7)
    assert unsendable.application_failure_info.type == "Rejected"
    assert unsendable.application_failure_info.non_retryable


def test_converter_treats_unusual_errors_like_the_sdk() -> None:
    truthy = ApplicationError("", non_retryable=1)  # pyrefly: ignore[bad-argument-type]
    no_category = ApplicationError("", non_retryable=True, category=None)  # pyrefly: ignore[bad-argument-type]
    for error in (ApplicationError(""), truthy, no_category):
        expected = Failure()
        DataConverter.default.failure_converter.to_failure(
            error, PayloadConverter.default, expected
        )
        assert convert(error).application_failure_info == (
            expected.application_failure_info
        )


def test_path_that_is_not_utf8_can_be_sent() -> None:
    def fail() -> NoReturn:
        raise ValueError

    fail.__code__ = fail.__code__.replace(co_filename="bad \udcff.py")
    with pytest.raises(ValueError) as raised:
        fail()
    assert '"bad \\udcff.py"' in convert(raised.value).stack_trace


def test_converter_withholds_text_received_from_another_worker() -> None:
    received = Failure()
    DataConverter.default.failure_converter.to_failure(
        ApplicationError(PLANTED, PLANTED, type=f"refused {PLANTED}"),
        PayloadConverter.default,
        received.cause,
    )
    received.source = PLANTED
    received.message = received.stack_trace = PLANTED
    quoting = PayloadConverter.default.to_payloads([PLANTED])
    received.encoded_attributes.CopyFrom(quoting[0])
    received.timeout_failure_info.last_heartbeat_details.payloads.extend(quoting)
    error = DataConverter.default.failure_converter.from_failure(
        received, PayloadConverter.default
    )
    assert isinstance(error, TimeoutError)
    failure = convert(error)
    assert PLANTED not in str(failure)
    assert failure.HasField("timeout_failure_info")
    assert failure.cause.application_failure_info.type == "ApplicationError"


def test_nexus_handler_error_keeps_its_kind() -> None:
    error = nexusrpc.HandlerError(PLANTED, type=nexusrpc.HandlerErrorType.NOT_FOUND)
    failure = convert(error)
    assert failure.nexus_handler_failure_info.type == "NOT_FOUND"
    assert PLANTED not in str(failure)


def test_free_text_in_the_type_of_an_application_error_is_replaced() -> None:
    error = ApplicationError("text", type=f"refused {PLANTED}")
    assert convert(error).application_failure_info.type == "ApplicationError"
    assert PLANTED not in describe_without_text(error)


def test_describe_handles_groups_and_loops() -> None:
    first, second = ValueError(PLANTED), KeyError(PLANTED)
    first.__cause__, second.__cause__ = second, first
    assert describe_without_text(ExceptionGroup(PLANTED, [first])).splitlines() == [
        "Error: ExceptionGroup",
        "Related: ValueError",
        "Related: KeyError",
    ]
    failure = convert(first)
    assert failure.cause.application_failure_info.type == "KeyError"
    assert not failure.cause.HasField("cause")


def test_a_long_chain_of_causes_is_cut_so_that_temporal_accepts_it() -> None:
    error = ValueError(PLANTED)
    received = Failure(message=PLANTED)
    for _ in range(500):
        following = ValueError(PLANTED)
        following.__cause__ = error
        error = following
    # Protobuf itself accepts at most 100 levels.
    for _ in range(50):
        received = Failure(message=PLANTED, cause=received)
    foreign = CancelledError(PLANTED)
    foreign._failure = received
    cancelled = CancelledError(PLANTED)
    cancelled.__cause__ = error
    assert convert(cancelled).HasField("canceled_failure_info")
    wrapped = ValueError(PLANTED)
    wrapped.__cause__ = foreign
    for failure in map(convert, (error, foreign, cancelled, wrapped)):
        assert str(failure).count(WITHHELD) == 10
        assert PLANTED not in str(failure)
        assert Failure.FromString(failure.SerializeToString()) == failure


def test_converter_reports_the_type_when_an_error_cannot_be_converted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    error = ValueError(PLANTED)
    error.__cause__ = KeyError(PLANTED)
    broken = Mock(side_effect=RuntimeError(PLANTED))
    monkeypatch.setattr("orchestrator.failures._convert_one", broken)
    failure = convert(error)
    assert failure.message == failure.cause.message == WITHHELD
    assert failure.application_failure_info.type == "ValueError"
    assert failure.cause.application_failure_info.type == "KeyError"
    assert PLANTED not in str(failure)


def test_error_with_a_broken_type_is_converted_and_logged() -> None:
    failure = convert(BrokenTypeError(PLANTED))
    assert failure.application_failure_info.type == "BrokenTypeError"
    assert PLANTED not in str(failure)
    assert describe_without_text(BrokenTypeError(PLANTED)) == "Error: BrokenTypeError"


def test_sdk_error_without_a_kind_of_its_own_shows_its_type() -> None:
    error = WorkflowAlreadyStartedError(PLANTED, "Child")
    failure = convert(error)
    assert failure.application_failure_info.type == "WorkflowAlreadyStartedError"
    assert not failure.application_failure_info.non_retryable
    assert PLANTED not in str(failure)


def test_text_that_cannot_be_encoded_changes_nothing_else() -> None:
    failure = convert(
        ApplicationError(
            "bad \udcff", type="Rejected", next_retry_delay=timedelta(seconds=7)
        )
    )
    info = failure.application_failure_info
    assert info.type == "Rejected"
    assert info.next_retry_delay.ToTimedelta() == timedelta(seconds=7)


def test_error_that_skipped_its_constructor_is_converted_and_logged(
    output: Output,
) -> None:
    withhold_failures_from_log()
    error = UnfinishedError(PLANTED)
    assert convert(error).HasField("application_failure_info")
    activity.logger.error(error)
    log = output.read()
    assert " UnfinishedError\n" in log
    assert PLANTED not in log


# The logger for workflows works inside a workflow only, where another test uses it.
@pytest.mark.parametrize("adapter", [activity.logger, nexus.logger])
def test_sdk_logger_withholds_an_exception_given_as_message(
    output: Output, adapter: logging.LoggerAdapter[logging.Logger]
) -> None:
    withhold_failures_from_log()
    adapter.error(ValueError(PLANTED))
    log = output.read()
    assert " ValueError\n" in log
    assert PLANTED not in log


def test_suppressed_context_is_not_reported() -> None:
    try:
        try:
            raise KeyError(PLANTED)
        except KeyError:
            raise RuntimeError(PLANTED) from None
    except RuntimeError as error:
        assert error.__context__ is not None
        assert not convert(error).HasField("cause")
        assert "KeyError" not in describe_without_text(error)


def test_both_ends_of_a_long_list_of_calls_are_reported() -> None:
    def fail(depth: int) -> NoReturn:
        if depth:
            fail(depth - 1)
        raise RuntimeError(PLANTED)

    with pytest.raises(RuntimeError) as raised:
        fail(60)
    for places in (
        convert(raised.value).stack_trace,
        describe_without_text(raised.value),
    ):
        assert places.count("  File ") == 30
        assert places.count("\n  ...\n") == 1
        assert places.split("\n  ...\n")[1].count(", in fail") == 20
        assert "in test_both_ends" in places
        assert places.endswith(f"line {fail.__code__.co_firstlineno + 3}, in fail")


def test_generator_that_python_closes_is_named(output: Output) -> None:
    def stubborn() -> Iterator[None]:
        try:
            yield
        except GeneratorExit:
            yield

    withhold_failures_from_log()
    generator = stubborn()
    next(generator)
    del generator
    gc.collect()
    log = output.read()
    assert "RuntimeError ignored by Python in test_generator_" in log
    assert "stubborn\nError: RuntimeError\n" in log


def test_thread_that_exits_on_purpose_is_not_logged(output: Output) -> None:
    withhold_failures_from_log()
    thread = threading.Thread(target=sys.exit)
    thread.start()
    thread.join()
    assert "in thread" not in output.read()


def test_log_withholds_exceptions_given_as_message_or_argument(output: Output) -> None:
    withhold_failures_from_log()
    logger = logging.getLogger("some.library")
    error = ValueError(PLANTED)
    logger.error(error)
    logger.error("step %s: %s", 7, error)
    logger.error("step %(error)s", {"error": error})
    logger.error("with stack", stack_info=True)
    logging.getLogger("temporalio.activity").error(
        f"Exception handling failed, original error: {error} ({{'activity_id': '5'}})"
    )
    logger.error("tasks %s", {error: 1, ValueError(PLANTED): 2})
    logging.getLogger("asyncio").error(f"Task <Task exception={error!r}> has errored")
    logging.getLogger("asyncio").warning(
        "Executing %s took %.3f seconds", f"<Task exception={error!r}>", 0.154
    )
    logging.getLogger("asyncio").error(
        "Task was destroyed but it is pending!\n"
        f"task: <Task pending name='Task-1' coro=<Worker.poll() running at {PLANTED}>>"
    )
    logging.getLogger("temporalio.nexus").warning(f"Invalid Nexus link: a. {error}")
    log = output.read()
    assert "step 7: ValueError" in log
    assert "Exception handling failed ({'activity_id': '5'})" in log
    assert "logger.error(" not in log
    assert "tasks [('ValueError', 1), ('ValueError', 2)]" in log
    assert "Executing  took 0.154 seconds" in log
    assert "but it is pending! (coroutine Worker.poll)" in log
    assert PLANTED not in log


def test_log_cleans_every_usual_container(output: Output) -> None:
    withhold_failures_from_log()
    logger = logging.getLogger("some.library")
    error = ValueError(PLANTED)
    for value in (
        OrderedDict(k=error),
        defaultdict(list, k=[error]),
        deque([error]),
        Pair(error),
        {"k": error}.values(),
        {error: 1}.keys(),
        {"k": error}.items(),
        {error},
        UserList([error]),
        {Pair(error)},
        {Pair(error): 1},
    ):
        logger.error("value %s", value)
        logger.error("two %s %s", value, 1)
        activity.logger.error(value)
    logger.error("%(k)s", defaultdict(list, k=[error]))
    logger.error("unchanged %s", OrderedDict(k=1))
    log = output.read()
    assert log.count("ValueError") >= 3 * 11 + 1
    assert "could not be checked" not in log
    assert f"unchanged {OrderedDict(k=1)}\n" in log
    assert PLANTED not in log


def test_text_that_looks_like_a_task_is_not_logged(output: Output) -> None:
    withhold_failures_from_log()
    error = ValueError(f"<Task pending name='x' coro=<{PLANTED.replace('-', '_')}()")
    logging.getLogger("asyncio").error(
        f"Future exception was never retrieved\nfuture: <Future exception={error!r}>"
    )
    assert "hunter2" not in output.read()


def test_failing_log_handler_prints_nothing(output: Output) -> None:
    withhold_failures_from_log()
    logger = logging.getLogger("some.library")
    handler = FailingHandler()
    logger.addHandler(handler)
    try:
        logger.error("a message")
    finally:
        logger.removeHandler(handler)
    log = output.read()
    assert "a message" in log
    assert PLANTED not in log


def test_log_names_a_system_error(output: Output) -> None:
    withhold_failures_from_log()
    error = OSError(errno.EMFILE, PLANTED)
    logging.getLogger("asyncio").error(
        f"socket.accept() out of system resource\nsocket: <{PLANTED}>", exc_info=error
    )
    logging.getLogger("asyncio").error("no number", exc_info=OSError(PLANTED))
    for other in (
        ssl.SSLCertVerificationError(1, PLANTED),
        socket.gaierror(8, PLANTED),
        socket.herror(1, PLANTED),
    ):
        logging.getLogger("asyncio").error("other numbers", exc_info=other)
    log = output.read()
    assert "socket.accept() out of system resource\nError: OSError (EMFILE)\n" in log
    assert "no number\nError: OSError\n" in log
    for name in ("SSLCertVerificationError", "gaierror", "herror"):
        assert f"other numbers\nError: {name}\n" in log
    assert PLANTED not in log


def quoting_log_calls() -> Iterator[tuple[str, str]]:
    """Find the log calls of the SDK that put an exception into their message."""
    package = Path(temporalio.__file__).parent
    for path in sorted(package.rglob("*.py")):
        module = path.relative_to(package.parent).with_suffix("")
        if module.parts[1] == "contrib":
            continue
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Attribute)
                and "logger" in ast.unparse(call.func.value)
                and call.args
                and isinstance(call.args[0], ast.JoinedStr)
            ):
                continue
            quoted = "".join(
                PLANTED
                if re.search(r"\b(?:e|\w*err|\w*error|exc|ex)\b", ast.unparse(part))
                and isinstance(part, ast.FormattedValue)
                else str(part.value)
                if isinstance(part, ast.Constant)
                else "x"
                for part in call.args[0].values
            )
            if PLANTED in quoted:
                logger = ast.unparse(call.func.value)
                yield (
                    "temporalio.activity"
                    if logger.endswith("activity.logger")
                    else ".".join(module.parts),
                    quoted,
                )


def test_every_log_call_of_the_sdk_that_quotes_an_error_is_known(
    output: Output,
) -> None:
    withhold_failures_from_log()
    calls = list(quoting_log_calls())
    assert len(calls) >= 7
    for name, message in calls:
        logging.getLogger(name).error(message)
    assert PLANTED not in output.read()


def test_log_call_never_raises(output: Output, monkeypatch: pytest.MonkeyPatch) -> None:
    withhold_failures_from_log()
    loop: list[Any] = []
    loop.append(loop)
    failed: asyncio.Future[None] = asyncio.Future(loop=Mock())
    failed.set_exception(ValueError(PLANTED))
    failed.exception()
    logger = logging.getLogger("some.library")
    logger.error("nested %s %s", loop, ValueError(PLANTED))
    logger.error("finished %s", failed)
    activity.logger.error(loop)
    logging.getLogger("temporalio.worker._workflow_instance").error(
        f"Exception in callback run({ValueError(PLANTED)!r})"
    )
    with monkeypatch.context() as broken:
        broken.setattr(
            "orchestrator.failures._without_text", Mock(side_effect=KeyError)
        )
        logger.error("%s", ValueError(PLANTED), exc_info=KeyError(PLANTED))
        activity.logger.error("a message")
    record = logging.makeLogRecord({"msg": "copied"})
    assert record.getMessage() == "copied"
    log = output.read()
    assert "nested [[" in log
    assert "finished <Future>" in log
    assert log.count("could not be checked\nError: KeyError\n") == 1
    assert PLANTED not in log
