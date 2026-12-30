import asyncio
import base64
import json
import logging
import re
import signal
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

import pytest
from pydantic import ValidationError
from temporalio import workflow
from temporalio.client import Client, TLSConfig, WorkflowFailureError, WorkflowHistory
from temporalio.common import RetryPolicy
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Replayer, Worker
from typing_extensions import override

from agent_director_db.engine import create_async
from orchestrator import temporal_worker
from orchestrator.failures import WITHHOLDING_DATA_CONVERTER
from orchestrator.temporal_worker import (
    DB_POOL_SIZE,
    AgentWorkflow,
    CIPipelineWorkflow,
    JobInput,
    PMStandupWorkflow,
    SchemaGate,
    WorkerSettings,
    connect_with_retry,
    execute_block,
    health_response,
    main,
    run_worker,
    serve_health,
    wait_for_schema,
)

# Only ends a wait that would never end. What is awaited takes milliseconds, but on a busy
# machine this process can stand still for seconds.
HANG_LIMIT_S = 60


@pytest.mark.asyncio
async def test_agent_and_placeholder_workflows() -> None:
    async with await WorkflowEnvironment.start_time_skipping() as env:
        worker = Worker(
            env.client,
            task_queue="test-task-queue",
            workflows=[AgentWorkflow, CIPipelineWorkflow, PMStandupWorkflow],
            activities=[execute_block],
        )

        async with worker:
            job_input = JobInput(job_id="test-job-1", workflow_type="ci_pipeline")
            result = await env.client.execute_workflow(
                AgentWorkflow.run,
                job_input,
                id="test-workflow-1",
                task_queue="test-task-queue",
            )
            assert result == "quality_analyzed"

            job_input2 = JobInput(job_id="test-job-2", workflow_type="pm_standup")
            result2 = await env.client.execute_workflow(
                AgentWorkflow.run,
                job_input2,
                id="test-workflow-2",
                task_queue="test-task-queue",
            )
            assert result2 == "blockers_identified"

            ci_state = await env.client.execute_workflow(
                CIPipelineWorkflow.run,
                "placeholder-ci-job",
                id="placeholder-ci",
                task_queue="test-task-queue",
            )
            assert ci_state == {
                "job_id": "placeholder-ci-job",
                "status": "quality_analyzed",
                "code_quality": 100,
                "tests_passed": True,
            }
            standup_state = await env.client.execute_workflow(
                PMStandupWorkflow.run,
                "placeholder-standup-job",
                id="placeholder-standup",
                task_queue="test-task-queue",
            )
            assert standup_state == {
                "job_id": "placeholder-standup-job",
                "status": "blockers_identified",
                "blockers": ["database migration"],
            }

            job_input3 = JobInput(job_id="test-job-3", workflow_type="invalid_type")
            with pytest.raises(WorkflowFailureError) as exc_info:
                await env.client.execute_workflow(
                    AgentWorkflow.run,
                    job_input3,
                    id="test-workflow-3",
                    task_queue="test-task-queue",
                )
            cause = exc_info.value.cause
            assert cause is not None
            assert str(cause.__cause__) == "ValueError: Unknown workflow type"


def test_worker_settings_require_explicit_temporal_endpoint() -> None:
    with pytest.raises(ValueError, match="TEMPORAL_URL is required"):
        WorkerSettings.from_environment({})


@pytest.mark.parametrize(
    "endpoint",
    [
        "localhost",
        "http://localhost:7233",
        "localhost:0",
        "localhost:70000",
        "localhost:7233/path",
        "user:pass@localhost:7233",
        "localhost:7233?",
        "localhost:7233#",
        "user:hunter2",
        "user:hunter2/x@localhost:7233",
        "user:hunter2@localhost:7233",
        "[hunter2]:7233",
        "hunter2℀:7233",
    ],
)
def test_worker_settings_reject_invalid_temporal_endpoint(endpoint: str) -> None:
    with pytest.raises(ValidationError) as error:
        WorkerSettings(temporal_url=endpoint)
    assert "must be a host:port address" in str(error.value)
    assert endpoint not in str(error.value)
    assert "hunter2" not in str(error.value)


def test_worker_settings_do_not_repeat_a_refused_port() -> None:
    with pytest.raises(ValidationError) as error:
        WorkerSettings.from_environment(
            {"TEMPORAL_URL": "localhost:7233", "WORKER_HEALTH_PORT": "hunter2"}
        )
    assert "health_port" in str(error.value)
    assert "hunter2" not in str(error.value)


def test_worker_settings_custom_environment() -> None:
    settings = WorkerSettings.from_environment(
        {
            "TEMPORAL_URL": "custom-temporal.example:8233",
            "TEMPORAL_NAMESPACE": "tenant-test",
            "TEMPORAL_TASK_QUEUE": "custom-queue",
            "WORKER_HEALTH_PORT": "8089",
        }
    )
    assert settings.temporal_url == "custom-temporal.example:8233"
    assert settings.namespace == "tenant-test"
    assert settings.task_queue == "custom-queue"
    assert settings.health_port == 8089


@pytest.mark.asyncio
async def test_worker_health_signals_running_and_temporal_availability() -> None:
    checks = 0

    async def healthy() -> bool:
        nonlocal checks
        checks += 1
        return True

    async def unhealthy() -> bool:
        return False

    async def unavailable() -> bool:
        raise ConnectionError("Temporal unavailable")

    assert await health_response("/ready", False, healthy) == (
        503,
        b"worker not running\n",
    )
    assert checks == 0
    assert await health_response("/health", True, unhealthy) == (200, b"ok\n")
    assert await health_response("/ready", True, healthy) == (200, b"ok\n")
    assert checks == 1
    assert await health_response("/ready", True, unhealthy) == (
        503,
        b"Temporal unavailable\n",
    )
    assert await health_response("/ready", True, unavailable) == (
        503,
        b"Temporal unavailable\n",
    )
    assert await health_response("/missing", True, healthy) == (404, b"not found\n")


class FakeWorker:
    def __init__(
        self, *, startup_error: bool = False, startup_gate: asyncio.Event | None = None
    ) -> None:
        self.startup_error = startup_error
        self.startup_gate = startup_gate
        self.started = asyncio.Event()
        self.stopped = asyncio.Event()
        self.validation_started = asyncio.Event()
        self.running = False
        self.shutdown_calls = 0

    @property
    def is_running(self) -> bool:
        return self.running

    async def run(self) -> None:
        self.validation_started.set()
        if self.startup_gate is not None:
            await self.startup_gate.wait()
        if self.startup_error:
            raise ValueError("namespace validation failed")
        self.running = True
        self.started.set()
        await self.stopped.wait()
        self.running = False

    async def shutdown(self) -> None:
        self.shutdown_calls += 1
        self.stopped.set()


async def empty_health_connection(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    writer.close()
    await writer.wait_closed()


async def open_health_server() -> asyncio.Server:
    return await asyncio.start_server(empty_health_connection, "127.0.0.1", 0)


@pytest.mark.asyncio
async def test_worker_startup_failure_propagates_without_shutdown_deadlock() -> None:
    worker = FakeWorker(startup_error=True)
    with pytest.raises(ValueError, match="namespace validation failed"):
        await asyncio.wait_for(
            run_worker(worker, asyncio.Event(), open_health_server()), HANG_LIMIT_S
        )
    assert worker.shutdown_calls == 0
    assert not worker.is_running


@pytest.mark.asyncio
async def test_worker_stop_during_validation_does_not_wait_for_shutdown() -> None:
    worker = FakeWorker(startup_gate=asyncio.Event())
    stop = asyncio.Event()
    task = asyncio.create_task(run_worker(worker, stop, open_health_server()))
    await worker.validation_started.wait()
    stop.set()
    await asyncio.wait_for(task, HANG_LIMIT_S)
    assert worker.shutdown_calls == 0
    assert not worker.is_running


@pytest.mark.asyncio
async def test_worker_prestart_cleanup_preserves_supervisor_cancellation() -> None:
    class CancelRaceWorker(FakeWorker):
        @override
        async def run(self) -> None:
            try:
                await super().run()
            finally:
                asyncio.get_running_loop().call_soon(task.cancel)
                await asyncio.sleep(0)

    worker = CancelRaceWorker(startup_gate=asyncio.Event())
    stop = asyncio.Event()
    task = asyncio.create_task(run_worker(worker, stop, open_health_server()))
    await worker.validation_started.wait()
    stop.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, HANG_LIMIT_S)
    assert task.cancelled()
    assert worker.shutdown_calls == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("cancel", [False, True])
async def test_running_worker_shuts_down_on_stop_or_cancellation(cancel: bool) -> None:
    worker = FakeWorker()
    stop = asyncio.Event()
    task = asyncio.create_task(run_worker(worker, stop, open_health_server()))
    await worker.started.wait()
    if cancel:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, HANG_LIMIT_S)
    else:
        stop.set()
        await asyncio.wait_for(task, HANG_LIMIT_S)
    assert worker.shutdown_calls == 1
    assert not worker.is_running


@pytest.mark.asyncio
async def test_worker_ready_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("orchestrator.temporal_worker.HEALTH_TIMEOUT_SECONDS", 0.01)

    async def unavailable() -> bool:
        await asyncio.Event().wait()
        return True

    assert await health_response("/ready", True, unavailable) == (
        503,
        b"Temporal unavailable\n",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "request_line,status,body",
    [
        (b"GET /health HTTP/1.1", 200, b"ok\n"),
        (b"GET /ready HTTP/1.1", 200, b"ok\n"),
        (b"GET /missing HTTP/1.1", 404, b"not found\n"),
        (b"POST /health HTTP/1.1", 400, b"bad request\n"),
    ],
)
async def test_worker_health_http_responses(
    request_line: bytes, status: int, body: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "orchestrator.temporal_worker.HEALTH_TIMEOUT_SECONDS", HANG_LIMIT_S
    )
    worker = FakeWorker()
    worker.running = True

    async def healthy() -> bool:
        return True

    async def respond(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await serve_health(reader, writer, worker, healthy)

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        assert server.sockets is not None
        port = server.sockets[0].getsockname()[1]
        assert isinstance(port, int)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request_line + b"\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), HANG_LIMIT_S)
        writer.close()
        await writer.wait_closed()
    assert response.startswith(f"HTTP/1.1 {status} ".encode())
    assert response.endswith(b"\r\n\r\n" + body)
    assert f"Content-Length: {len(body)}".encode() in response


@pytest.mark.asyncio
@pytest.mark.parametrize("binding_fails", [False, True])
async def test_worker_main_injects_settings_and_cleans_signal_handlers(
    binding_fails: bool,
) -> None:
    settings = WorkerSettings(
        temporal_url="custom-temporal.test:8233",
        namespace="custom-namespace",
        task_queue="custom-queue",
        health_port=8089,
    )
    worker = FakeWorker()
    loop = asyncio.get_running_loop()
    real_start_server = asyncio.start_server

    handlers: dict[int, Callable[[], None]] = {}

    async def bind_health(*args: object, **kwargs: object) -> asyncio.Server:
        if binding_fails:
            raise OSError("health bind failed")
        handlers[signal.SIGTERM]()
        return await real_start_server(empty_health_connection, "127.0.0.1", 0)

    with (
        patch(
            "orchestrator.temporal_worker.Client.connect", new_callable=AsyncMock
        ) as connect,
        patch(
            "orchestrator.temporal_worker.Worker", return_value=worker
        ) as create_worker,
        patch(
            "orchestrator.temporal_worker.asyncio.start_server", new_callable=AsyncMock
        ) as bind,
        patch.object(loop, "add_signal_handler", side_effect=handlers.__setitem__),
        patch.object(loop, "remove_signal_handler") as remove_signal,
    ):
        connect.return_value = Mock()
        bind.side_effect = bind_health
        if binding_fails:
            with pytest.raises(OSError, match="health bind failed"):
                await main(settings)
        else:
            await main(settings)
        connect.assert_awaited_once_with(
            "custom-temporal.test:8233",
            namespace="custom-namespace",
            tls=False,
            connect_timeout=timedelta(seconds=5),
            data_converter=WITHHOLDING_DATA_CONVERTER,
        )
        assert create_worker.call_args.kwargs["task_queue"] == "custom-queue"
        assert bind.call_args.kwargs["port"] == 8089
        assert bind.call_args.kwargs["host"] == "0.0.0.0"
        assert {call.args[0] for call in remove_signal.call_args_list} == {
            signal.SIGINT,
            signal.SIGTERM,
        }
    assert not worker.is_running


async def schema_ok() -> bool:
    return True


async def schema_stale() -> bool:
    return False


async def schema_broken() -> bool:
    raise ConnectionError("database unavailable")


@pytest.mark.asyncio
@pytest.mark.parametrize("check", [schema_stale, schema_broken])
async def test_ready_is_503_when_schema_check_fails_or_raises(
    check: Callable[[], Awaitable[bool]],
) -> None:
    assert await health_response("/ready", True, schema_ok, check_schema=check) == (
        503,
        b"schema not at head\n",
    )
    assert await health_response("/ready", True, schema_ok, check_schema=schema_ok) == (
        200,
        b"ok\n",
    )
    assert await health_response("/health", True, schema_ok, check_schema=check) == (
        200,
        b"ok\n",
    )


@pytest.mark.asyncio
async def test_ready_checks_temporal_before_schema() -> None:
    schema_calls = 0

    async def counting() -> bool:
        nonlocal schema_calls
        schema_calls += 1
        return True

    assert await health_response(
        "/ready", True, schema_stale, check_schema=counting
    ) == (503, b"Temporal unavailable\n")
    assert schema_calls == 0


@pytest.mark.asyncio
async def test_ready_times_out_on_slow_schema_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("orchestrator.temporal_worker.HEALTH_TIMEOUT_SECONDS", 0.01)

    async def hang() -> bool:
        await asyncio.Event().wait()
        return True

    assert await health_response("/ready", True, schema_ok, check_schema=hang) == (
        503,
        b"schema not at head\n",
    )


@pytest.mark.asyncio
async def test_gated_health_is_live_but_not_ready() -> None:
    async def forbidden() -> bool:
        raise AssertionError("must not be consulted while gated")

    assert await health_response(
        "/health", False, forbidden, gated=True, check_schema=forbidden
    ) == (200, b"ok\n")
    assert await health_response(
        "/ready", False, forbidden, gated=True, check_schema=forbidden
    ) == (503, b"schema not at head\n")
    assert await health_response("/missing", False, forbidden, gated=True) == (
        404,
        b"not found\n",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "request_line,status,body",
    [
        (b"GET /health HTTP/1.1", 200, b"ok\n"),
        (b"GET /ready HTTP/1.1", 503, b"schema not at head\n"),
    ],
)
async def test_serve_health_reports_gated_state(
    request_line: bytes, status: int, body: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "orchestrator.temporal_worker.HEALTH_TIMEOUT_SECONDS", HANG_LIMIT_S
    )
    worker = FakeWorker()

    async def respond(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await serve_health(
            reader,
            writer,
            worker,
            schema_ok,
            gated=lambda: True,
            check_schema=schema_ok,
        )

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        assert server.sockets is not None
        port = server.sockets[0].getsockname()[1]
        assert isinstance(port, int)
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(request_line + b"\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), HANG_LIMIT_S)
        writer.close()
        await writer.wait_closed()
    assert response.startswith(f"HTTP/1.1 {status} ".encode())
    assert response.endswith(b"\r\n\r\n" + body)


@pytest.mark.asyncio
async def test_gate_blocks_worker_run_until_schema_is_at_head() -> None:
    worker = FakeWorker()
    stop = asyncio.Event()
    release = asyncio.Event()
    entered = asyncio.Event()

    async def gate() -> bool:
        entered.set()
        await release.wait()
        return True

    task = asyncio.create_task(run_worker(worker, stop, open_health_server(), gate))
    await asyncio.wait_for(entered.wait(), HANG_LIMIT_S)
    assert not worker.validation_started.is_set()
    release.set()
    await asyncio.wait_for(worker.started.wait(), HANG_LIMIT_S)
    stop.set()
    await asyncio.wait_for(task, HANG_LIMIT_S)
    assert worker.shutdown_calls == 1


@pytest.mark.asyncio
async def test_stop_during_gate_exits_cleanly_without_starting_worker() -> None:
    worker = FakeWorker()
    stop = asyncio.Event()
    entered = asyncio.Event()

    async def gate() -> bool:
        entered.set()
        await asyncio.Event().wait()
        return True

    task = asyncio.create_task(run_worker(worker, stop, open_health_server(), gate))
    await asyncio.wait_for(entered.wait(), HANG_LIMIT_S)
    stop.set()
    await asyncio.wait_for(task, HANG_LIMIT_S)
    assert worker.shutdown_calls == 0
    assert not worker.validation_started.is_set()


@pytest.mark.asyncio
async def test_cancellation_during_gate_cancels_gate_and_never_starts_worker() -> None:
    worker = FakeWorker()
    gate_cancelled = asyncio.Event()
    entered = asyncio.Event()

    async def gate() -> bool:
        try:
            entered.set()
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            gate_cancelled.set()
            raise
        return True

    task = asyncio.create_task(
        run_worker(worker, asyncio.Event(), open_health_server(), gate)
    )
    await asyncio.wait_for(entered.wait(), HANG_LIMIT_S)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, HANG_LIMIT_S)
    assert gate_cancelled.is_set()
    assert not worker.validation_started.is_set()
    assert worker.shutdown_calls == 0


@pytest.mark.asyncio
async def test_gate_returning_false_does_not_start_worker() -> None:
    worker = FakeWorker()

    async def gate() -> bool:
        return False

    await asyncio.wait_for(
        run_worker(worker, asyncio.Event(), open_health_server(), gate),
        HANG_LIMIT_S,
    )
    assert not worker.validation_started.is_set()
    assert worker.shutdown_calls == 0


@pytest.mark.asyncio
async def test_wait_for_schema_backs_off_with_jitter_until_check_passes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pauses: list[float] = []

    def record_pause(low: float, high: float) -> float:
        assert low == high / 2
        pauses.append(high)
        return 0.0

    monkeypatch.setattr("orchestrator.temporal_worker.random.uniform", record_pause)
    results = iter([False, ConnectionError("down"), False, False, False, True])

    async def check() -> bool:
        result = next(results)
        if isinstance(result, BaseException):
            raise result
        return result

    assert await wait_for_schema(check, asyncio.Event(), initial=1.0, cap=8.0)
    assert pauses == [1.0, 2.0, 4.0, 8.0, 8.0]


@pytest.mark.asyncio
async def test_wait_for_schema_retries_on_real_timers_until_the_check_passes() -> None:
    stop = asyncio.Event()
    calls = 0

    async def check() -> bool:
        nonlocal calls
        calls += 1
        return calls >= 3

    assert await asyncio.wait_for(
        wait_for_schema(check, stop, initial=0.02, cap=0.04), HANG_LIMIT_S
    )
    assert calls == 3


@pytest.mark.asyncio
async def test_wait_for_schema_returns_false_when_stopped() -> None:
    stop = asyncio.Event()

    async def check() -> bool:
        stop.set()
        return False

    # Only the stop can end a pause this long within the limit.
    assert not await asyncio.wait_for(
        wait_for_schema(
            check, stop, initial=100 * HANG_LIMIT_S, cap=100 * HANG_LIMIT_S
        ),
        HANG_LIMIT_S,
    )
    assert not await wait_for_schema(check, stop)


CLIENT_TLS = TLSConfig(server_root_ca_cert=b"ca")


class FakeTime:
    """Replaces the clock, the pause and the time limit that the retry loop uses."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.now = 0.0
        self.pauses: list[float] = []
        self.limits: list[float] = []
        loop = asyncio.get_running_loop()
        monkeypatch.setattr(loop, "time", lambda: self.now)
        monkeypatch.setattr("orchestrator.temporal_worker.asyncio.sleep", self.sleep)
        monkeypatch.setattr(
            "orchestrator.temporal_worker.asyncio.wait_for", self.wait_for
        )

    async def sleep(self, pause: float) -> None:
        self.pauses.append(pause)
        self.now += pause

    async def wait_for(self, attempt: Awaitable[Client], timeout: float) -> Client:
        self.limits.append(timeout)
        return await attempt


@pytest.mark.asyncio
async def test_connect_with_retry_returns_after_failures(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    client = Mock(spec=Client)
    connect = AsyncMock(
        side_effect=[RuntimeError("detail-1"), OSError("detail-2"), client]
    )
    time = FakeTime(monkeypatch)
    assert await connect_with_retry(connect, "temporal.test:7233") is client
    assert connect.await_count == 3
    assert 1 <= time.pauses[0] <= 2 <= time.pauses[1] <= 4
    assert [record.getMessage() for record in caplog.records] == [
        "connection to Temporal at temporal.test:7233 failed: RuntimeError",
        "connection to Temporal at temporal.test:7233 failed: OSError",
    ]


@pytest.mark.asyncio
async def test_connect_with_retry_stops_at_the_total_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Always the longest pause.
    monkeypatch.setattr("orchestrator.temporal_worker.random.uniform", max)
    time = FakeTime(monkeypatch)
    calls = 0

    async def connect() -> Client:
        nonlocal calls
        calls += 1
        time.now += min(7.0, time.limits[-1])
        raise RuntimeError(f"attempt {calls}")

    with pytest.raises(RuntimeError) as error:
        await connect_with_retry(connect, "temporal.test:7233")
    assert str(error.value) == f"attempt {calls}"
    assert time.pauses == [2, 4, 8, 10, 10, 10]
    # The last attempt starts after 86 of the 90 seconds.
    assert time.limits == [10, 10, 10, 10, 10, 10, 4]
    assert time.now == 90


@pytest.mark.asyncio
async def test_connect_with_retry_prefers_a_cause_over_a_later_timeout() -> None:
    attempts = iter([RuntimeError("wrong host name"), TimeoutError()])

    async def connect() -> Client:
        raise next(attempts)

    with (
        patch("orchestrator.temporal_worker.random.uniform", side_effect=[0.0, 60.0]),
        pytest.raises(RuntimeError, match="wrong host name"),
    ):
        await connect_with_retry(connect, "temporal.test:7233", limit=30)


@pytest.mark.asyncio
async def test_connect_with_retry_cuts_off_an_attempt_that_never_returns(
    caplog: pytest.LogCaptureFixture,
) -> None:
    cancelled = 0

    async def connect() -> Client:
        nonlocal cancelled
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled += 1
            raise
        raise AssertionError("unreachable")

    # Only the limit of an attempt can end it, and there is no time left for a second one.
    long = 100 * HANG_LIMIT_S
    with (
        patch("orchestrator.temporal_worker.random.uniform", return_value=long),
        pytest.raises(TimeoutError),
    ):
        await asyncio.wait_for(
            connect_with_retry(
                connect, "temporal.test:7233", limit=long, attempt_limit=0.05
            ),
            HANG_LIMIT_S,
        )
    assert cancelled == 1
    # The outer limit of this test would end the attempt without a log line.
    assert [record.getMessage() for record in caplog.records] == [
        "connection to Temporal at temporal.test:7233 failed: TimeoutError"
    ]


@pytest.mark.asyncio
async def test_connect_with_retry_does_not_repeat_a_mistake() -> None:
    connect = AsyncMock(side_effect=ValueError("invalid target URL"))
    with pytest.raises(ValueError, match="invalid target URL"):
        await connect_with_retry(connect, "temporal.test:7233")
    connect.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["attempt", "pause"])
async def test_sigterm_ends_the_wait_for_temporal(phase: str) -> None:
    settings = WorkerSettings(temporal_url="temporal.test:7233")
    loop = asyncio.get_running_loop()
    handlers: dict[int, Callable[[], None]] = {}

    async def connect(*args: object, **kwargs: object) -> Client:
        loop.call_later(0.05, handlers[signal.SIGTERM])
        if phase == "attempt":
            await asyncio.Event().wait()
        raise RuntimeError("Failed client connect")

    with (
        patch("orchestrator.temporal_worker.Client.connect", side_effect=connect),
        # An attempt and a pause are both too long for the limit below, and short enough for
        # the 90 s in which the worker must connect, after which it gives up.
        patch.dict(connect_with_retry.__kwdefaults__, attempt_limit=70.0),
        patch("orchestrator.temporal_worker.random.uniform", return_value=70.0),
        patch("orchestrator.temporal_worker.Worker") as create_worker,
        patch.object(loop, "add_signal_handler", side_effect=handlers.__setitem__),
        patch.object(loop, "remove_signal_handler") as remove_signal,
    ):
        await asyncio.wait_for(main(settings), HANG_LIMIT_S)
    create_worker.assert_not_called()
    assert remove_signal.call_count == 2


@pytest.mark.asyncio
async def test_main_does_not_retry_an_unusable_certificate(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    for name in ("CA", "CERT", "KEY"):
        monkeypatch.setenv(f"TEMPORAL_TLS_{name}_FILE", str(tmp_path / "missing"))
    with (
        patch(
            "orchestrator.temporal_worker.Client.connect", new_callable=AsyncMock
        ) as connect,
        pytest.raises(ValueError, match="TEMPORAL_TLS_CA_FILE"),
    ):
        await main(WorkerSettings(temporal_url="temporal.test:7233"))
    connect.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("tls", "argument", "level", "kind"),
    [
        (None, False, logging.WARNING, "without encryption"),
        (CLIENT_TLS, CLIENT_TLS, logging.INFO, "with a client certificate"),
    ],
)
async def test_main_uses_and_logs_the_kind_of_connection(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tls: TLSConfig | None,
    argument: TLSConfig | bool,
    level: int,
    kind: str,
) -> None:
    caplog.set_level(logging.INFO, logger="orchestrator.temporal_worker")
    monkeypatch.setattr(
        "orchestrator.temporal_worker.tls_from_environment", Mock(return_value=tls)
    )
    # A ValueError ends main after one attempt.
    with (
        patch(
            "orchestrator.temporal_worker.Client.connect",
            new=AsyncMock(side_effect=ValueError("stop here")),
        ) as connect,
        pytest.raises(ValueError, match="stop here"),
    ):
        await main(WorkerSettings(temporal_url="temporal.test:7233"))
    assert connect.await_args is not None
    assert connect.await_args.kwargs["tls"] is argument
    (record,) = caplog.records
    assert record.levelno == level
    assert f"temporal.test:7233 {kind}" in record.getMessage()


@pytest.mark.asyncio
async def test_unset_head_file_skips_the_gate() -> None:
    settings = WorkerSettings.from_environment({"TEMPORAL_URL": "temporal.test:7233"})
    assert settings.schema_head_file is None
    worker = FakeWorker()
    stop = asyncio.Event()
    task = asyncio.create_task(run_worker(worker, stop, open_health_server()))
    await asyncio.wait_for(worker.started.wait(), HANG_LIMIT_S)
    stop.set()
    await asyncio.wait_for(task, HANG_LIMIT_S)
    assert worker.shutdown_calls == 1


def test_worker_settings_read_schema_head_file() -> None:
    settings = WorkerSettings.from_environment(
        {"TEMPORAL_URL": "temporal.test:7233", "DB_SCHEMA_HEAD_FILE": "/app/head"}
    )
    assert settings.schema_head_file == Path("/app/head")
    blank = WorkerSettings.from_environment(
        {"TEMPORAL_URL": "temporal.test:7233", "DB_SCHEMA_HEAD_FILE": ""}
    )
    assert blank.schema_head_file is None


@pytest.mark.asyncio
@pytest.mark.parametrize("schema_ready", [True, False])
async def test_main_gates_worker_on_schema_head_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, schema_ready: bool
) -> None:
    head_file = tmp_path / "db_schema_head"
    head_file.write_text("0001_initial\n", encoding="ascii")
    monkeypatch.setenv("PGHOST", "db.platform.svc")
    monkeypatch.setenv("PGUSER", "platform_worker")
    monkeypatch.setenv("PGDATABASE", "platform")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    settings = WorkerSettings(
        temporal_url="temporal.test:7233", health_port=8089, schema_head_file=head_file
    )
    worker = FakeWorker()
    loop = asyncio.get_running_loop()
    real_start_server = asyncio.start_server
    # Set when the worker runs, and when the gate waits for its next check.
    reached = worker.started
    stopping: list[asyncio.Task[None]] = []
    disposed_engines: list[Any] = []

    def pause(_low: float, _high: float) -> float:
        reached.set()
        return 100 * HANG_LIMIT_S

    def register(stop_signal: int, callback: Callable[[], None]) -> None:
        if stop_signal == signal.SIGTERM:

            async def stop_once_reached() -> None:
                await reached.wait()
                callback()

            stopping.append(asyncio.create_task(stop_once_reached()))

    async def bind_health(*args: object, **kwargs: object) -> asyncio.Server:
        return await real_start_server(empty_health_connection, "127.0.0.1", 0)

    created_engines: list[Any] = []
    real_create_async = create_async

    def tracked_create_async(environ: Any, *, pool_size: int = DB_POOL_SIZE) -> Any:
        assert pool_size == 5
        engine = real_create_async(environ, pool_size=pool_size)

        async def record_dispose(close: bool = True) -> None:
            disposed_engines.append(proxy)
            await engine.dispose(close=close)

        proxy = Mock(dispose=AsyncMock(side_effect=record_dispose))
        created_engines.append(proxy)
        return proxy

    with (
        patch(
            "orchestrator.temporal_worker.create_async",
            side_effect=tracked_create_async,
        ),
        patch(
            "orchestrator.temporal_worker.Client.connect", new_callable=AsyncMock
        ) as connect,
        patch("orchestrator.temporal_worker.Worker", return_value=worker),
        patch(
            "orchestrator.temporal_worker.asyncio.start_server", new_callable=AsyncMock
        ) as bind,
        patch(
            "orchestrator.temporal_worker.schema_versions",
            new=AsyncMock(return_value=["0001_initial"] if schema_ready else []),
        ) as check,
        patch("orchestrator.temporal_worker.random.uniform", side_effect=pause),
        patch.object(loop, "add_signal_handler", side_effect=register),
        patch.object(loop, "remove_signal_handler"),
    ):
        connect.return_value = Mock()
        bind.side_effect = bind_health
        await asyncio.wait_for(main(settings), HANG_LIMIT_S)
        for task in stopping:
            await task
    assert len(created_engines) == 1
    assert disposed_engines == created_engines
    assert check.await_count >= 1
    assert check.await_args is not None
    assert check.await_args.args == (created_engines[0],)
    assert worker.validation_started.is_set() is schema_ready
    assert worker.shutdown_calls == (1 if schema_ready else 0)


@pytest.mark.asyncio
async def test_main_rejects_missing_pg_config_before_connecting_to_temporal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    head_file = tmp_path / "db_schema_head"
    head_file.write_text("0001_initial\n", encoding="ascii")
    for var in ("PGHOST", "PGUSER", "PGDATABASE", "DATABASE_URL"):
        monkeypatch.delenv(var, raising=False)
    with (
        patch(
            "orchestrator.temporal_worker.Client.connect", new_callable=AsyncMock
        ) as connect,
        pytest.raises(ValueError, match="PGHOST"),
    ):
        await main(
            WorkerSettings(
                temporal_url="temporal.test:7233", schema_head_file=head_file
            )
        )
    connect.assert_not_called()


@pytest.mark.asyncio
async def test_schema_gate_caches_true_only_and_logs_mismatch_once_per_change(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    head_file = tmp_path / "db_schema_head"
    head_file.write_text("0001_initial\n", encoding="ascii")
    now = [100.0]
    monkeypatch.setattr(temporal_worker.time, "monotonic", lambda: now[0])
    caplog.set_level(logging.WARNING, logger="orchestrator.temporal_worker")
    engine = Mock()
    gate = SchemaGate(engine, head_file)

    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(return_value=["0000_old"]),
    ) as check:
        assert await gate.check() is False
        assert await gate.check() is False
        assert check.await_count == 2
        assert len(caplog.records) == 1
        assert "0000_old" in caplog.records[0].getMessage()
        assert "0001_initial" in caplog.records[0].getMessage()

    # A different stored mismatch (including multiple rows) logs again.
    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(return_value=[]),
    ):
        assert await gate.check() is False
        assert len(caplog.records) == 2
        assert "none" in caplog.records[1].getMessage()
        assert "0001_initial" in caplog.records[1].getMessage()

    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(return_value=["0001_initial", "0000_old"]),
    ):
        assert await gate.check() is False
        assert len(caplog.records) == 3
        assert "0000_old, 0001_initial" in caplog.records[2].getMessage()

    caplog.clear()
    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(return_value=["0001_initial"]),
    ) as check:
        assert await gate.check() is True
        now[0] += temporal_worker.SCHEMA_TRUE_CACHE_SECONDS - 1
        assert await gate.check() is True
        assert check.await_count == 1
        now[0] += 2
        assert await gate.check() is True
        assert check.await_count == 2
        assert caplog.records == []

    # After a match expires, the same mismatch logs again.
    now[0] += temporal_worker.SCHEMA_TRUE_CACHE_SECONDS + 1
    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(return_value=[]),
    ):
        assert await gate.check() is False
        assert len(caplog.records) == 1
        assert "none" in caplog.records[0].getMessage()


@pytest.mark.asyncio
async def test_schema_gate_fails_closed_on_error_timeout_and_bad_head_file(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    head_file = tmp_path / "db_schema_head"
    head_file.write_text("0001_initial\n", encoding="ascii")
    caplog.set_level(logging.WARNING, logger="orchestrator.temporal_worker")
    engine = Mock()

    # Error message with host and secret must not leak into logs.
    gate = SchemaGate(engine, head_file)
    with patch(
        "orchestrator.temporal_worker.schema_versions",
        new=AsyncMock(side_effect=RuntimeError("db.platform.svc SENTINEL")),
    ):
        assert await gate.check() is False
    assert "RuntimeError" in caplog.text
    assert "SENTINEL" not in caplog.text
    assert "db.platform.svc" not in caplog.text

    # Timeout fails closed.
    async def hang(*_args: object, **_kwargs: object) -> list[str]:
        await asyncio.Event().wait()
        raise AssertionError

    caplog.clear()
    timed_gate = SchemaGate(engine, head_file, timeout_seconds=0.01)
    with patch("orchestrator.temporal_worker.schema_versions", side_effect=hang):
        assert await timed_gate.check() is False
    assert "TimeoutError" in caplog.text

    # Missing or empty head file fails closed without querying the engine.
    with patch(
        "orchestrator.temporal_worker.schema_versions", new=AsyncMock()
    ) as check:
        assert await SchemaGate(engine, tmp_path / "absent").check() is False
        empty = tmp_path / "empty"
        empty.write_text("\n", encoding="ascii")
        assert await SchemaGate(engine, empty).check() is False
        check.assert_not_called()


@pytest.mark.asyncio
async def test_schema_gate_reads_head_from_migrated_db_as_worker(
    migrated_db: Any, tmp_path: Path
) -> None:
    shipped = (
        (Path(__file__).resolve().parents[4] / "libs/db/agent_director_db/SCHEMA_HEAD")
        .read_text(encoding="ascii")
        .strip()
    )
    head_file = tmp_path / "db_schema_head"
    head_file.write_text(f"{shipped}\n", encoding="ascii")

    engine = create_async(migrated_db.worker, pool_size=DB_POOL_SIZE)
    try:
        gate = SchemaGate(engine, head_file)
        assert await gate.check() is True

        wrong_file = tmp_path / "wrong_head"
        wrong_file.write_text("0000_wrong\n", encoding="ascii")
        assert await SchemaGate(engine, wrong_file).check() is False
    finally:
        await engine.dispose()


@workflow.defn(name="AgentWorkflow", sandboxed=True)
class AlteredAgentWorkflow:
    @workflow.run
    async def run(self, input_data: JobInput) -> str:
        await workflow.sleep(1)
        return await workflow.execute_activity(
            execute_block,
            input_data,
            start_to_close_timeout=timedelta(minutes=10),
            retry_policy=RetryPolicy(non_retryable_error_types=["ValueError"]),
        )


@workflow.defn(name="AgentWorkflow", sandboxed=True)
class AlteredSignalAgentWorkflow:
    def __init__(self) -> None:
        self.status = "started"

    @workflow.run
    async def run(self, job_input: JobInput) -> str:
        result = await workflow.execute_activity(
            execute_block,
            job_input,
            start_to_close_timeout=timedelta(minutes=10),
            retry_policy=RetryPolicy(non_retryable_error_types=["ValueError"]),
        )
        if self.status in ["started", "processing"]:
            self.status = result
        return self.status

    @workflow.signal
    async def update_status(self, new_status: str) -> None:
        await workflow.sleep(1)
        self.status = new_status


EXPECTED_HISTORY_FIXTURES = {
    "agent_workflow_ci_history.json",
    "agent_workflow_pm_history.json",
    "agent_workflow_signal_history.json",
    "ci_pipeline_workflow_history.json",
    "pm_standup_workflow_history.json",
}


def _load_history_fixture(name: str) -> tuple[str, str]:
    path = Path(__file__).parent / "fixtures" / name
    return path.stem, path.read_text(encoding="utf-8")


@pytest.mark.parametrize("fixture", sorted(EXPECTED_HISTORY_FIXTURES))
def test_history_fixtures_are_normalized(fixture: str) -> None:
    """Fixtures carry no per-run or per-machine values (see regenerate_replay_fixtures)."""
    _, text = _load_history_fixture(fixture)
    assert not re.search(r"\d+@\S+", text), "worker pid@hostname identity"
    assert set(re.findall(r'"identity": "([^"]*)"', text)) == {"replay-fixture"}
    run_ids = set(
        re.findall(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", text
        )
    )
    assert run_ids
    assert all(run_id.startswith("00000000-0000-4000-8000-") for run_id in run_ids)
    base = datetime(2026, 1, 1, tzinfo=UTC)
    for event in json.loads(text)["events"]:
        expected = base + timedelta(seconds=int(event["eventId"]))
        assert event["eventTime"] == expected.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_all_workflows_are_sandboxed() -> None:
    for cls in (AgentWorkflow, CIPipelineWorkflow, PMStandupWorkflow):
        assert workflow._Definition.must_from_class(cls).sandboxed is True


@pytest.mark.asyncio
async def test_replayer_validates_committed_workflow_histories() -> None:
    fixtures_dir = Path(__file__).parent / "fixtures"
    fixture_files = sorted(fixtures_dir.glob("*_history.json"))
    assert {path.name for path in fixture_files} == EXPECTED_HISTORY_FIXTURES
    replayer = Replayer(
        workflows=[AgentWorkflow, CIPipelineWorkflow, PMStandupWorkflow]
    )
    for fixture_path in fixture_files:
        history = WorkflowHistory.from_json(
            fixture_path.stem, fixture_path.read_text(encoding="utf-8")
        )
        assert len(history.events) > 0
        await replayer.replay_workflow(history, raise_on_replay_failure=True)


@pytest.mark.asyncio
async def test_replayer_detects_incompatible_workflow_modification() -> None:
    history = WorkflowHistory.from_json(
        *_load_history_fixture("agent_workflow_ci_history.json")
    )
    replayer = Replayer(workflows=[AlteredAgentWorkflow])
    with pytest.raises(workflow.NondeterminismError):
        await replayer.replay_workflow(history, raise_on_replay_failure=True)


@pytest.mark.parametrize(
    "new_status,expected",
    [
        ("started", "started"),
        ("processing", "processing"),
        ("paused", "paused"),
        ("waiting_on_human", "waiting_on_human"),
        ("bogus", "started"),
        ("", "started"),
    ],
)
def test_update_status_signal_accepts_only_known_statuses(
    new_status: str, expected: str
) -> None:
    instance = AgentWorkflow()
    instance.update_status(new_status)
    assert instance.status == expected


def test_signal_history_fixture_exercises_update_status_handler() -> None:
    _, text = _load_history_fixture("agent_workflow_signal_history.json")
    events = json.loads(text)["events"]
    signals = [
        event["workflowExecutionSignaledEventAttributes"]["signalName"]
        for event in events
        if event["eventType"] == "EVENT_TYPE_WORKFLOW_EXECUTION_SIGNALED"
    ]
    assert signals == ["update_status"]
    result = events[-1]["workflowExecutionCompletedEventAttributes"]["result"]
    assert base64.b64decode(result["payloads"][0]["data"]) == b'"paused"'


@pytest.mark.asyncio
async def test_replayer_detects_incompatible_signal_handler_modification() -> None:
    workflow_id, text = _load_history_fixture("agent_workflow_signal_history.json")
    replayer = Replayer(workflows=[AlteredSignalAgentWorkflow])
    with pytest.raises(workflow.NondeterminismError):
        await replayer.replay_workflow(
            WorkflowHistory.from_json(workflow_id, text),
            raise_on_replay_failure=True,
        )


def test_regenerate_replay_fixtures_normalize_is_deterministic_and_idempotent() -> None:
    import importlib.util

    script_path = Path(__file__).parents[1] / "regenerate_replay_fixtures.py"
    spec = importlib.util.spec_from_file_location(
        "regenerate_replay_fixtures", script_path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    uid_a = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
    uid_b = "11111111-2222-4333-8444-555555555555"
    raw = json.dumps(
        {
            "events": [
                {
                    "eventId": "1",
                    "eventTime": "2026-12-19T12:34:56Z",
                    "workflowExecutionStartedEventAttributes": {
                        "originalExecutionRunId": uid_a,
                        "firstExecutionRunId": uid_a,
                    },
                },
                {
                    "eventId": "2",
                    "eventTime": "2026-12-19T12:34:59Z",
                    "workflowTaskCompletedEventAttributes": {
                        "identity": "4291@dev-laptop.local",
                        "binaryChecksum": "abc123deadbeef",
                        "historySizeBytes": "9876",
                        "meteringMetadata": {
                            "nonfirstLocalActivityExecutionAttempts": 1
                        },
                        "sdkMetadata": {
                            "coreUsedFlags": [3, 1, 2],
                            "langUsedFlags": [5, 2],
                            "sdkVersion": "1.38.0",
                        },
                        "runId": uid_b,
                    },
                },
            ]
        }
    )

    normalized = module.normalize(raw)
    assert module.normalize(normalized) == normalized
    parsed = json.loads(normalized)
    ev1, ev2 = parsed["events"]
    assert ev1["eventTime"] == "2026-01-01T00:00:01Z"
    assert ev2["eventTime"] == "2026-01-01T00:00:02Z"
    attrs1 = ev1["workflowExecutionStartedEventAttributes"]
    assert attrs1["originalExecutionRunId"] == "00000000-0000-4000-8000-000000000001"
    assert attrs1["firstExecutionRunId"] == "00000000-0000-4000-8000-000000000001"
    attrs2 = ev2["workflowTaskCompletedEventAttributes"]
    assert attrs2["identity"] == "replay-fixture"
    assert attrs2["binaryChecksum"] == "0" * 32
    assert attrs2["historySizeBytes"] == "0"
    assert attrs2["sdkMetadata"]["coreUsedFlags"] == [1, 2, 3]
    assert attrs2["sdkMetadata"]["langUsedFlags"] == [2, 5]
    assert attrs2["runId"] == "00000000-0000-4000-8000-000000000002"
