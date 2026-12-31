# Orchestrator

The `orchestrator` package (`apps/core/orchestrator/` in the `agent-director-core` workspace package) runs a Temporal worker with `AgentWorkflow`, `CIPipelineWorkflow`, `PMStandupWorkflow` and the `execute_block` activity. These workflows currently return representative placeholder results; they do not execute real CI pipelines, standups or LLM calls. `make dev-temporal` starts a host-local Temporal CLI dev server (`127.0.0.1:7233`, UI `8233`) for local interactive workflow development; LangGraph-backed state remains future work.

`orchestrator.engine` holds the graph outline (`outline`), the planner that decides which steps of a graph run next (`planner`), and the step executor interface and registry (`executors`). No workflow uses them yet. `outline` and `planner` do no I/O and can be imported inside the Temporal sandbox.

## Runtime configuration

Run `mise exec -- uv run --locked -m orchestrator.temporal_worker` after setting the required `TEMPORAL_URL=host:port` (for example `TEMPORAL_URL=127.0.0.1:7233` against `make dev-temporal`, which listens on `127.0.0.1:7233` with UI on `8233`). Unit tests live in `test_orchestrator.py`, `test_failures.py`, `test_outline.py`, `test_planner.py`, `test_executors.py` and `test_engine_in_temporal.py` in `apps/core/tests/unit/` and run via `make pytest-unit` or `mise exec -- uv run --locked pytest apps/core/tests/unit`. The typed `WorkerSettings` boundary rejects missing or malformed addresses; Helm supplies the Service endpoint for the selected kind-CLI or full-server profile.

- `TEMPORAL_NAMESPACE`: defaults to `default`.
- `TEMPORAL_TASK_QUEUE`: defaults to `agent-task-queue`; clients must use the same queue.
- `WORKER_HEALTH_PORT`: defaults to `8081`; `/health` reports a running worker and `/ready` also checks Temporal's service health and (when `DB_SCHEMA_HEAD_FILE` is set) the database schema head with a bounded timeout.
- `DB_SCHEMA_HEAD_FILE` and `PG*` (`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`): when `DB_SCHEMA_HEAD_FILE` is set, the worker builds one async SQLAlchemy engine (`agent_director_db.engine.create_async`, pool of 5) from the `PG*` variables using the narrowed worker role (`platform_worker` in the chart) and refuses `DATABASE_URL`. `SchemaGate` reads `agent_director_db.engine.schema_versions` with a 3-second timeout, fails closed without logging connection parameters, logs one warning per mismatch, and caches `True` for 10 seconds. The worker does not poll Temporal until the schema matches the head file.
- `TEMPORAL_TLS_CA_FILE`, `TEMPORAL_TLS_CERT_FILE`, `TEMPORAL_TLS_KEY_FILE`: PEM files with the CA that signed Temporal's certificate, the worker's client certificate, and its unencrypted private key. Set all three to connect with mutual TLS, or none for a plaintext connection. The server's certificate must contain the host name in `TEMPORAL_URL`. The worker reads the files once at start and refuses to start if only some variables are set or a file cannot be used. The chart does not set these variables. A plaintext connection is logged as a warning at start, so misspelled variable names show up there.

At start the worker waits for Temporal: it repeats a failed connection for up to 90 seconds and then exits with the last error, preferring one that names a cause over a timeout. Each failure is logged with its error type only. A refused certificate counts as a failed connection, because Temporal may be about to restart with a new one. SIGINT or SIGTERM ends the wait at once. The health endpoint opens after the connection, within the 120 seconds that the chart's startup probe allows.

The health endpoint is implemented in-process, requiring no shell or extra utilities in the distroless runtime. Readiness is not a guarantee that an individual workflow has completed. SIGINT/SIGTERM shut down a running worker through the SDK. Pre-start validation failures propagate directly rather than waiting on a shutdown event that the SDK cannot signal.

## What a failure shows

The message of an exception can quote a password or a token, so `failures.py` keeps it inside the worker. `main` turns this on for every worker it starts.

- **In Temporal,** a failed activity, workflow or update shows a fixed text, its type, the file, line and function of each call, and the same for at most nine causes. Of more than 30 calls only the first 10 and the last 20 stay. The innermost call comes last, except when a workflow blocks the worker for too long: there it comes first. When a workflow fails because of an activity, the place is in the activity's own event. There is no message, detail or source line. Retries work as before for an error with a plain type name: it still matches `non_retryable_error_types`, and `non_retryable` and the retry delay are kept. An `ApplicationError` whose `type` is not a plain name (letters, digits and `_.:-`, at most 200) appears as `ApplicationError`, and a retry policy that lists it no longer matches. One without a `type` appears without one. So give each a plain type.
- **In the worker's log,** a logged exception shows its type, the name of a system error such as `EMFILE`, and the same calls, without the message and the source lines. It names at most ten errors that led to each other or belong to an exception group; Temporal shows the group only. This holds for every logger in the process, and for exceptions that end a thread or that Python ignores. The SDK logs failed activities, unless their category is `BENIGN`, and repeated workflow errors. At the default log level it does not log a failed workflow or update; look at those in Temporal. Look there too for an activity that fails before its code starts, such as one that is not registered: the log shows the failure but names neither the activity nor the workflow. An update that its validator refused is reported to its caller only. A failed query is recorded nowhere, and its caller gets only the fixed text, so a query that can fail should log the error itself.

Three rules for code in the worker:

- Of the error classes in `temporalio.exceptions`, an activity raises only `ApplicationError`, and `CancelledError` when it was cancelled. Temporal refuses most of the others, and the activity then ends with a timeout. Wrap them: `raise ApplicationError("...", type="...") from error`.
- A log call cannot print a stack (`stack_info`) or deeply nested containers: from the fifth or sixth level on it prints `...`.
- A log handler that fails does so silently, because Python would print the exception with its text.

This does not cover:

- text that code builds or prints itself, such as `logger.warning(f"... {error}")`. Pass the exception as an argument instead (`logger.warning("... %s", error)`), then only its type is logged;
- an exception inside an object that is given to a logger and is not a list, dictionary or similar container, or in the `extra` of a log call, which the default log format does not print;
- inputs, results and heartbeats;
- Temporal's built-in stack trace queries, which show source code to whoever may query the workflow;
- the error that ends the whole worker process, such as an unreachable Temporal, which is printed in full.

## Adding a step executor

Every workflow step runs through a `StepExecutor` (`orchestrator.engine.executors`), chosen by `BlockKind`. The default registry (`default_registry()`) is empty so untrusted block commands and scripts cannot execute without a dedicated executor.

To add an executor:

1. Implement the `StepExecutor` protocol (`kinds`, `timeout(block, parameters) -> timedelta`, `async execute(request: StepRequest) -> StepResult`, and `async release(run_id: str) -> None`).
   - Return `StepResult(status="failed", error=RunError(...), detail=...)` for normal step failures, building `RunError` directly without decoding untrusted output into event fields; put outside text only in `detail`.
   - Raise an exception only when the executor itself failed and may be retried.
   - Return `StepResult(status="unknown", error=RunError(code=RunErrorCode.outcome_unknown), detail=...)` when the executor cannot tell whether an outside action happened; the engine never retries it.
   - Make `release(run_id)` safe to call more than once.
   - Deduplicate outside actions atomically with `request.idempotency_key` (`<run_id>:<node_path>`) or `request.action_id` (`<task_id|run_id>/<workflow_slug>/<node_path>`, plus `child_action_id(action_id, n)` for multiple actions).
2. Register the executor in `default_registry()` in `apps/core/orchestrator/engine/executors/__init__.py`.
3. Add a unit test in `apps/core/tests/unit/` that awaits `executor_conformance.check_idempotent(executor, request, observe, ...)` covering repeat-after-finish, cancel-and-repeat (including post-effect cancellation via `post_effect_gate`), and overlapping concurrent attempts (with `reset` and `EffectGate` for stateful executors; `test_executors.py` enforces this for every executor in `default_registry()`).

For tests and local kind verification only, `orchestrator.engine.executors.standin.registry_from_environment()` registers `StandinExecutor` when `WORKER_STANDIN_EXECUTOR=true` and logs a warning. The stand-in accepts every `BlockKind`, follows `parameters["standin"]` (`{status, output, seconds, error}`), and never reads or runs `block.command` or `block.inline_script`.

## Workflow determinism

Network/LLM operations belong in Temporal activities, not workflow code. All workflows (`AgentWorkflow`, `CIPipelineWorkflow`, `PMStandupWorkflow`) execute inside the Temporal deterministic sandbox (`sandboxed=True`) and are verified against committed JSON history fixtures in `apps/core/tests/unit/fixtures/` via `temporalio.worker.Replayer`. After an intentional workflow change, refresh the histories with `make replay-fixtures` (generator: `apps/core/tests/regenerate_replay_fixtures.py`) and review the JSON diff; the fixtures include an `update_status` signal-path history so the command sequence around signal handling is replay-checked. Replay proves command compatibility only; the handler's status validation is covered by direct unit tests. Integration verification should execute an actual SDK workflow against the deployed worker rather than treating an API placeholder response as proof of Temporal execution.
