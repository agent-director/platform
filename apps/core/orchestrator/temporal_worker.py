import logging
from collections.abc import Awaitable, Callable, Coroutine, Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Protocol

from temporalio import activity, workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ApplicationError

from orchestrator.workflows.ci_pipeline import CIPipelineWorkflow
from orchestrator.workflows.pm_standup import PMStandupWorkflow

with workflow.unsafe.imports_passed_through():
    import asyncio
    import os
    import random
    import signal
    import time
    from pathlib import Path
    from urllib.parse import urlsplit

    from pydantic import BaseModel, ConfigDict, Field, field_validator
    from temporalio.client import Client
    from temporalio.worker import Worker

    from agent_director_db.engine import AsyncEngine, at_head, create_async
    from orchestrator.failures import (
        WITHHOLDING_DATA_CONVERTER,
        withhold_failures_from_log,
    )
    from temporal_access import tls_from_environment

logger = logging.getLogger(__name__)

HEALTH_TIMEOUT_SECONDS = 3.0
HEALTH_HEADER_LIMIT_BYTES = 4096
# The startup probe allows 120 seconds, and the health server starts after the connection.
CONNECT_LIMIT_SECONDS = 90.0
CONNECT_ATTEMPT_SECONDS = 10.0
CONNECT_TCP_TIMEOUT = timedelta(seconds=5)
SCHEMA_CHECK_TIMEOUT_SECONDS = 3.0
SCHEMA_TRUE_CACHE_SECONDS = 10.0
DB_POOL_SIZE = 5


@dataclass
class JobInput:
    job_id: str
    workflow_type: str


@activity.defn
async def execute_block(job_input: JobInput) -> str:
    """
    Emulates AWS Strands dispatch pattern.
    """
    if job_input.workflow_type == "ci_pipeline":
        return "quality_analyzed"
    elif job_input.workflow_type == "pm_standup":
        return "blockers_identified"
    else:
        raise ApplicationError(
            "Unknown workflow type", type="ValueError", non_retryable=True
        )


@workflow.defn
class AgentWorkflow:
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
    def update_status(self, new_status: str) -> None:
        if new_status in ["started", "processing", "paused", "waiting_on_human"]:
            self.status = new_status


class WorkerSettings(BaseModel):
    # A refused address can hold a password, and the error ends up in the log.
    model_config = ConfigDict(frozen=True, hide_input_in_errors=True)

    temporal_url: str
    namespace: str = Field(default="default", min_length=1)
    task_queue: str = Field(default="agent-task-queue", min_length=1)
    health_port: int = Field(default=8081, ge=1, le=65535)
    schema_head_file: Path | None = None

    @field_validator("temporal_url")
    @classmethod
    def validate_temporal_url(cls, value: str) -> str:
        try:
            parsed = urlsplit(f"//{value}")
            valid = bool(
                not any(char.isspace() for char in value)
                and parsed.hostname
                and parsed.port
                and not parsed.path
                and "?" not in value
                and "#" not in value
                and parsed.username is None
                and parsed.password is None
            )
        except ValueError:
            # Its message quotes a part of the address.
            valid = False
        if not valid:
            raise ValueError(
                "TEMPORAL_URL must be a host:port address without a scheme"
            )
        return value

    @classmethod
    def from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> "WorkerSettings":
        env = os.environ if environ is None else environ
        endpoint = env.get("TEMPORAL_URL")
        head_file = env.get("DB_SCHEMA_HEAD_FILE")
        if not endpoint:
            raise ValueError("TEMPORAL_URL is required")
        return cls(
            temporal_url=endpoint,
            namespace=env.get("TEMPORAL_NAMESPACE", "default"),
            task_queue=env.get("TEMPORAL_TASK_QUEUE", "agent-task-queue"),
            # Converted by the model, whose errors do not repeat the value.
            health_port=env.get("WORKER_HEALTH_PORT", "8081"),
            schema_head_file=Path(head_file) if head_file else None,
        )


async def _schema_ready() -> bool:
    return True


def _never_gated() -> bool:
    return False


async def health_response(
    path: str,
    is_running: bool,
    check_temporal: Callable[[], Awaitable[bool]],
    *,
    gated: bool = False,
    check_schema: Callable[[], Awaitable[bool]] = _schema_ready,
) -> tuple[int, bytes]:
    """Liveness tracks worker startup; readiness also checks Temporal and the schema.

    While ``gated`` the worker is waiting for the schema head: liveness stays 200 so
    the kubelet does not kill it, and readiness is 503.
    """
    if path not in {"/health", "/ready"}:
        return 404, b"not found\n"
    if gated:
        if path == "/ready":
            return 503, b"schema not at head\n"
        return 200, b"ok\n"
    if not is_running:
        return 503, b"worker not running\n"
    if path == "/ready":
        try:
            healthy = await asyncio.wait_for(
                check_temporal(), timeout=HEALTH_TIMEOUT_SECONDS
            )
        except Exception:  # noqa: BLE001 -- readiness must fail closed for any SDK callback failure
            healthy = False
        if not healthy:
            return 503, b"Temporal unavailable\n"
        try:
            at_head = await asyncio.wait_for(
                check_schema(), timeout=HEALTH_TIMEOUT_SECONDS
            )
        except Exception:  # noqa: BLE001 -- readiness must fail closed for any schema check failure
            at_head = False
        if not at_head:
            return 503, b"schema not at head\n"
    return 200, b"ok\n"


async def serve_health(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    worker: "RunnableWorker",
    check_temporal: Callable[[], Awaitable[bool]],
    *,
    gated: Callable[[], bool] = _never_gated,
    check_schema: Callable[[], Awaitable[bool]] = _schema_ready,
) -> None:
    try:
        request_line = await asyncio.wait_for(
            reader.readline(), timeout=HEALTH_TIMEOUT_SECONDS
        )
        parts = request_line.decode("ascii", errors="replace").strip().split()
        if len(parts) != 3 or parts[0] != "GET":
            status, body = 400, b"bad request\n"
        else:
            status, body = await health_response(
                parts[1],
                worker.is_running,
                check_temporal,
                gated=gated(),
                check_schema=check_schema,
            )
        reason = {
            200: "OK",
            400: "Bad Request",
            404: "Not Found",
            503: "Service Unavailable",
        }[status]
        writer.write(
            f"HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
    except (OSError, TimeoutError, ValueError):
        pass
    finally:
        writer.close()
        await writer.wait_closed()


class RunnableWorker(Protocol):
    @property
    def is_running(self) -> bool: ...

    async def run(self) -> None: ...

    async def shutdown(self) -> None: ...


async def wait_for_schema(
    check: Callable[[], Awaitable[bool]],
    stop: asyncio.Event,
    *,
    initial: float = 1.0,
    cap: float = 15.0,
) -> bool:
    """Poll ``check`` with exponential backoff and jitter until it passes.

    Returns False if ``stop`` is set first. A failing or raising check counts as not
    yet at head.
    """
    delay = initial
    while not stop.is_set():
        try:
            if await check():
                return True
        except Exception as exc:  # noqa: BLE001 -- a broken check keeps the worker gated
            logger.warning("schema gate check raised: %s", type(exc).__name__)
        pause = random.uniform(delay / 2, delay)
        try:
            await asyncio.wait_for(stop.wait(), timeout=pause)
        except TimeoutError:
            pass
        delay = min(cap, delay * 2)
    return False


async def connect_with_retry(
    connect: Callable[[], Awaitable[Client]],
    address: str,
    *,
    limit: float = CONNECT_LIMIT_SECONDS,
    attempt_limit: float = CONNECT_ATTEMPT_SECONDS,
) -> Client:
    """Call ``connect`` until it succeeds, for at most ``limit`` seconds in total.

    The SDK reports a failed connection as RuntimeError. Any other error than that or an
    OSError (which includes a timeout) is a mistake that a new attempt cannot repair.
    A refused certificate is retried as well: when the server's and the worker's
    certificates are replaced together, the worker can start before the new server.

    At the limit the last error that is not a timeout is raised, if there is one: the
    limit often cuts off the last attempt, and a timeout does not tell what is wrong.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + limit
    longest_pause = 2.0
    reason: Exception | None = None
    while True:
        try:
            return await asyncio.wait_for(
                connect(), timeout=min(attempt_limit, deadline - loop.time())
            )
        except (OSError, RuntimeError) as exc:
            if reason is None or not isinstance(exc, TimeoutError):
                reason = exc
            logger.warning(
                "connection to Temporal at %s failed: %s", address, type(exc).__name__
            )
            pause = random.uniform(longest_pause / 2, longest_pause)
            if loop.time() + pause >= deadline:
                raise reason
        await asyncio.sleep(pause)
        longest_pause = min(10.0, longest_pause * 2)


async def unless_stopped(
    work: Coroutine[Any, Any, Client], stop: asyncio.Event
) -> Client | None:
    """Return the result of ``work``, or cancel it and return None once ``stop`` is set."""
    work_task = asyncio.create_task(work)
    stop_task = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait((work_task, stop_task), return_when=asyncio.FIRST_COMPLETED)
        return None if stop.is_set() else await work_task
    finally:
        work_task.cancel()
        stop_task.cancel()
        await asyncio.gather(work_task, stop_task, return_exceptions=True)


async def run_worker(
    worker: RunnableWorker,
    stop: asyncio.Event,
    health_server: Awaitable[asyncio.AbstractServer],
    gate: Callable[[], Coroutine[Any, Any, bool]] | None = None,
) -> None:
    """Propagate startup failures without waiting on an unreachable SDK shutdown event.

    Starts the health server, then waits for ``gate`` (racing ``stop``), and only then
    starts ``worker.run()``, so a gated worker never polls Temporal.
    """
    stop_task = asyncio.create_task(stop.wait())
    gate_task: asyncio.Task[bool] | None = None
    worker_task: asyncio.Task[None] | None = None
    try:
        async with await health_server:
            opened = True
            if gate is not None:
                gate_task = asyncio.create_task(gate())
                await asyncio.wait(
                    (gate_task, stop_task), return_when=asyncio.FIRST_COMPLETED
                )
                opened = gate_task.done() and await gate_task and not stop.is_set()
            if opened:
                worker_task = asyncio.create_task(worker.run())
                done, _ = await asyncio.wait(
                    (worker_task, stop_task), return_when=asyncio.FIRST_COMPLETED
                )
                if worker_task in done:
                    await worker_task
    finally:
        stop_task.cancel()
        await asyncio.gather(stop_task, return_exceptions=True)
        if gate_task is not None:
            gate_task.cancel()
            await asyncio.gather(gate_task, return_exceptions=True)
        if worker_task is not None:
            if not worker_task.done() and not worker.is_running:
                # SDK namespace validation occurs before it can signal shutdown completion.
                worker_task.cancel()
                result = (await asyncio.gather(worker_task, return_exceptions=True))[0]
                if isinstance(result, BaseException) and not isinstance(
                    result, asyncio.CancelledError
                ):
                    raise result
            else:
                if not worker_task.done():
                    await worker.shutdown()
                await worker_task


class SchemaGate:
    """Fail-closed, cached check that ``alembic_version`` matches a head file.

    Caches a ``True`` result for ``true_cache_seconds`` so readiness probes do not
    query the database on every call. Logs one warning per mismatch until the
    database matches or the expected revision changes, and never logs connection
    details.
    """

    def __init__(
        self,
        engine: AsyncEngine,
        head_file: Path,
        *,
        timeout_seconds: float = SCHEMA_CHECK_TIMEOUT_SECONDS,
        true_cache_seconds: float = SCHEMA_TRUE_CACHE_SECONDS,
    ) -> None:
        self._engine = engine
        self._head_file = head_file
        self._timeout_seconds = timeout_seconds
        self._true_cache_seconds = true_cache_seconds
        self._true_until = 0.0
        self._reported_mismatch: str | None = None

    def clear_cache(self) -> None:
        self._true_until = 0.0
        self._reported_mismatch = None

    async def check(self) -> bool:
        if time.monotonic() < self._true_until:
            return True
        try:
            expected = self._head_file.read_text(encoding="ascii").strip()
            if not expected:
                return False
            async with asyncio.timeout(self._timeout_seconds):
                matched = await at_head(self._engine, expected)
        except Exception as exc:  # noqa: BLE001 -- the gate must fail closed on any error
            logger.warning("schema head check failed: %s", type(exc).__name__)
            return False
        if not matched:
            if expected != self._reported_mismatch:
                logger.warning(
                    "schema revision mismatch: the database is not at expected %s",
                    expected,
                )
                self._reported_mismatch = expected
            return False
        self._reported_mismatch = None
        self._true_until = time.monotonic() + self._true_cache_seconds
        return True


async def serve(
    client: Client,
    settings: WorkerSettings,
    stop: asyncio.Event,
    *,
    db_engine: AsyncEngine | None = None,
) -> None:
    """Run the worker and its health server on ``client`` until ``stop`` is set."""
    worker = Worker(
        client,
        task_queue=settings.task_queue,
        workflows=[AgentWorkflow, CIPipelineWorkflow, PMStandupWorkflow],
        activities=[execute_block],
    )
    head_file = settings.schema_head_file
    schema_open = head_file is None
    owned_engine: AsyncEngine | None = None
    if head_file is not None and db_engine is None:
        owned_engine = create_async(os.environ, pool_size=DB_POOL_SIZE)
        db_engine = owned_engine

    schema_gate = (
        SchemaGate(db_engine, head_file)
        if head_file is not None and db_engine is not None
        else None
    )

    async def check_schema() -> bool:
        return schema_gate is None or await schema_gate.check()

    async def gate() -> bool:
        nonlocal schema_open
        schema_open = await wait_for_schema(check_schema, stop)
        return schema_open

    async def handle_health(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await serve_health(
            reader,
            writer,
            worker,
            client.service_client.check_health,
            gated=lambda: not schema_open,
            check_schema=check_schema,
        )

    try:
        await run_worker(
            worker,
            stop,
            asyncio.start_server(
                handle_health,
                host="0.0.0.0",
                port=settings.health_port,
                limit=HEALTH_HEADER_LIMIT_BYTES,
            ),
            None if head_file is None else gate,
        )
    finally:
        if owned_engine is not None:
            await owned_engine.dispose()


async def main(settings: WorkerSettings | None = None) -> None:
    withhold_failures_from_log()
    settings = settings or WorkerSettings.from_environment()
    tls = tls_from_environment(os.environ)
    if tls is None:
        logger.warning(
            "connecting to Temporal at %s without encryption: "
            "no client certificate is configured",
            settings.temporal_url,
        )
    else:
        logger.info(
            "connecting to Temporal at %s with a client certificate",
            settings.temporal_url,
        )
    db_engine = (
        create_async(os.environ, pool_size=DB_POOL_SIZE)
        if settings.schema_head_file is not None
        else None
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for stop_signal in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(stop_signal, stop.set)
    try:
        client = await unless_stopped(
            connect_with_retry(
                lambda: Client.connect(
                    settings.temporal_url,
                    namespace=settings.namespace,
                    tls=tls or False,
                    connect_timeout=CONNECT_TCP_TIMEOUT,
                    data_converter=WITHHOLDING_DATA_CONVERTER,
                ),
                settings.temporal_url,
            ),
            stop,
        )
        if client is not None:
            await serve(client, settings, stop, db_engine=db_engine)
    finally:
        for stop_signal in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(stop_signal)
        if db_engine is not None:
            await db_engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())
