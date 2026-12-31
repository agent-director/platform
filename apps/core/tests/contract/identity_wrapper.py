"""Test-only ASGI wrapper that injects per-state identity headers for Pact verification."""

import threading
from collections.abc import Mapping

from starlette.types import ASGIApp, Receive, Scope, Send


class IdentityHeaderWrapper:
    """Injects identity headers configured by the active Pact provider state.

    ``pact-python`` supports only static custom headers across a verification run.
    Wrapping the ASGI app in tests lets each provider state choose its caller
    identity without putting identity headers into the committed pact file.
    """

    def __init__(self, app: ASGIApp) -> None:
        self._app = app
        self._lock = threading.Lock()
        self._headers: tuple[tuple[bytes, bytes], ...] = ()

    def set_headers(self, headers: Mapping[str, str]) -> None:
        encoded = tuple(
            (name.lower().encode("latin-1"), value.encode("latin-1"))
            for name, value in headers.items()
        )
        with self._lock:
            self._headers = encoded

    def clear(self) -> None:
        with self._lock:
            self._headers = ()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        with self._lock:
            injected = self._headers

        if not injected:
            await self._app(scope, receive, send)
            return

        injected_names = {name for name, _ in injected}
        existing = [
            (name, value)
            for name, value in scope.get("headers", ())
            if name.lower() not in injected_names
        ]
        wrapped_scope = dict(scope)
        wrapped_scope["headers"] = [*existing, *injected]
        await self._app(wrapped_scope, receive, send)
