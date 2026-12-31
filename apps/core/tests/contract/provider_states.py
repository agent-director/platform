"""Test-only Pact provider-state handlers for ``unified-api``."""

import threading
from collections.abc import Callable, Mapping
from typing import Any, Literal

from .identity_wrapper import IdentityHeaderWrapper

StateHandler = Callable[[dict[str, Any] | None], Mapping[str, str]]


def _get_health_200(_parameters: dict[str, Any] | None) -> Mapping[str, str]:
    """Public health check requires no seeded state or caller identity."""
    return {}


PROVIDER_STATES: dict[str, StateHandler] = {
    "getHealth:200": _get_health_200,
}


class ProviderStateDispatcher:
    """Thread-safe dispatcher passed to ``pact.Verifier.state_handler``."""

    def __init__(
        self,
        wrapper: IdentityHeaderWrapper,
        handlers: Mapping[str, StateHandler] = PROVIDER_STATES,
    ) -> None:
        self._wrapper = wrapper
        self._handlers = dict(handlers)
        self._lock = threading.Lock()

    def __call__(
        self,
        state: str,
        action: Literal["setup", "teardown"] = "setup",
        parameters: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            if action == "teardown":
                self._wrapper.clear()
                return
            if state not in self._handlers:
                raise KeyError(f"No provider state handler registered for {state!r}")
            headers = self._handlers[state](parameters)
            self._wrapper.set_headers(headers)
