"""Stand-in ``StepExecutor`` for engine tests and local kind verification.

Accepts every ``BlockKind`` and follows ``parameters["standin"]``:
``{status, output, seconds, error}``. Never reads or executes
``block.command`` or ``block.inline_script``.
"""

import asyncio
import logging
import math
import os
from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from typing import Final, get_args

from contracts.definitions import BlockDefinition
from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from orchestrator.engine.executors import (
    FrozenJsonValue,
    Registry,
    StepRequest,
    StepResult,
    StepStatus,
    default_registry,
    validate_timeout,
)
from orchestrator.engine.outline import MAX_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)

STANDIN_ENV_VAR: Final = "WORKER_STANDIN_EXECUTOR"
"""Environment variable that enables the stand-in executor (must be ``'true'``)."""

DEFAULT_TIMEOUT_SECONDS: Final = 60.0
TIMEOUT_HEADROOM_SECONDS: Final = 30.0

SleepFn = Callable[[float], Awaitable[None]]


def _parse_seconds(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int) and not 0 <= value <= MAX_TIMEOUT_SECONDS:
        return None
    seconds = float(value)
    if not math.isfinite(seconds) or not 0 <= seconds <= MAX_TIMEOUT_SECONDS:
        return None
    return seconds


def _executor_error_pair(detail: str) -> tuple[RunError, str, bool]:
    return RunError(code=RunErrorCode.executor_error), detail, True


def _executor_error_result(detail: str) -> StepResult:
    return StepResult(
        status="failed",
        error=RunError(code=RunErrorCode.executor_error),
        detail=detail,
    )


_REFUSED_CODES: Final = {
    RunErrorCode.outcome_unknown: (
        "standin error code 'outcome_unknown' requires status 'unknown'"
    ),
    RunErrorCode.killed: "standin error code 'killed' is for a run, not for a step",
}


def _parse_error_code(raw_code: str) -> RunErrorCode | None:
    try:
        return RunErrorCode(raw_code)
    except ValueError:
        return None


def _build_failed_error(raw: object) -> tuple[RunError, str | None, bool]:
    """Return ``(error, detail, is_invalid_spec)`` for ``status='failed'``."""
    if raw is None:
        return RunError(code=RunErrorCode.step_failed), None, False
    if isinstance(raw, str):
        code = _parse_error_code(raw)
        if code is None:
            return RunError(code=RunErrorCode.step_failed), raw, False
        if code in _REFUSED_CODES:
            return _executor_error_pair(_REFUSED_CODES[code])
        return RunError(code=code), None, False
    if isinstance(raw, Mapping):
        raw_code = raw.get("code", RunErrorCode.step_failed.value)
        if not isinstance(raw_code, str):
            return _executor_error_pair("standin error.code must be a string")
        code = _parse_error_code(raw_code)
        if code is None:
            return _executor_error_pair(
                "standin error.code is not a known RunErrorCode"
            )
        if code in _REFUSED_CODES:
            return _executor_error_pair(_REFUSED_CODES[code])
        raw_exit = raw.get("exit_code")
        exit_code: int | None = None
        if raw_exit is not None:
            if type(raw_exit) is not int or not -(2**31) <= raw_exit < 2**32:
                return _executor_error_pair(
                    "standin error.exit_code must be a 32-bit integer"
                )
            exit_code = raw_exit
        raw_detail = raw.get("detail")
        if raw_detail is not None and not isinstance(raw_detail, str):
            return _executor_error_pair("standin error.detail must be a string")
        return RunError(code=code, exit_code=exit_code), raw_detail, False
    return _executor_error_pair("standin error must be a string or an object")


def _extract_unknown_detail(raw: object) -> str | None:
    if isinstance(raw, str):
        return raw
    if isinstance(raw, Mapping):
        detail = raw.get("detail")
        if isinstance(detail, str):
            return detail
    return None


class StandinExecutor:
    """In-process stand-in executor controlled solely by ``parameters['standin']``."""

    kinds: frozenset[BlockKind] = frozenset(BlockKind)

    def __init__(self, *, sleep: SleepFn = asyncio.sleep) -> None:
        self._sleep = sleep

    def timeout(
        self, block: BlockDefinition, parameters: Mapping[str, FrozenJsonValue]
    ) -> timedelta:
        del block  # Never inspect command or inline_script.
        spec = parameters.get("standin")
        seconds = DEFAULT_TIMEOUT_SECONDS
        if isinstance(spec, Mapping) and "seconds" in spec:
            parsed = _parse_seconds(spec["seconds"])
            if parsed is not None:
                seconds = min(
                    max(DEFAULT_TIMEOUT_SECONDS, parsed + TIMEOUT_HEADROOM_SECONDS),
                    float(MAX_TIMEOUT_SECONDS),
                )
        return validate_timeout(timedelta(seconds=seconds))

    async def execute(self, request: StepRequest) -> StepResult:
        # Never inspect request.block.command or request.block.inline_script.
        spec = request.parameters.get("standin")
        if spec is None:
            return StepResult(status="succeeded", output={})
        if not isinstance(spec, Mapping):
            return _executor_error_result("standin parameter must be an object")

        raw_seconds = spec.get("seconds", 0)
        seconds = _parse_seconds(raw_seconds)
        if seconds is None:
            return _executor_error_result(
                "standin seconds must be a non-negative finite number"
            )

        status = spec.get("status", "succeeded")
        if status not in get_args(StepStatus):
            return _executor_error_result(
                "standin status must be 'succeeded', 'failed', or 'unknown'"
            )

        raw_output = spec.get("output", {})
        if not isinstance(raw_output, Mapping):
            return _executor_error_result("standin output must be a JSON object")

        if status == "unknown" and raw_output:
            return _executor_error_result(
                "standin status 'unknown' must not include output"
            )

        failed_error: RunError | None = None
        failed_detail: str | None = None
        if status == "failed":
            failed_error, failed_detail, invalid_spec = _build_failed_error(
                spec.get("error")
            )
            if invalid_spec:
                return StepResult(
                    status="failed",
                    error=failed_error,
                    detail=failed_detail,
                )

        if seconds > 0:
            await self._sleep(seconds)

        if status == "succeeded":
            return StepResult(status="succeeded", output=raw_output)
        if status == "failed":
            return StepResult(
                status="failed",
                output=raw_output,
                error=failed_error,
                detail=failed_detail,
            )
        return StepResult(
            status="unknown",
            error=RunError(code=RunErrorCode.outcome_unknown),
            detail=_extract_unknown_detail(spec.get("error")),
        )

    async def release(self, run_id: str) -> None:
        del run_id


def registry_from_environment(
    environ: Mapping[str, str] | None = None,
) -> Registry:
    """Build the worker's registry, enabling the stand-in only when opted in."""
    env = os.environ if environ is None else environ
    registry = default_registry()
    raw = env.get(STANDIN_ENV_VAR)
    if raw in (None, "", "false"):
        return registry
    if raw == "true":
        registry.register(StandinExecutor(), replace=False)
        logger.warning(
            "Stand-in step executor is enabled via %s; do not use in production",
            STANDIN_ENV_VAR,
        )
        return registry
    raise ValueError(f"{STANDIN_ENV_VAR} must be 'true' or 'false'")
