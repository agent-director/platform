"""Pact provider verification tests for ``unified-api``."""

import json
import socket
import threading
import time
from collections.abc import Generator, Sequence
from contextlib import contextmanager
from pathlib import Path

import pytest
import uvicorn
from apps.core.tests.unit.conftest import make_test_app, make_test_settings
from fastapi import FastAPI
from fastapi.routing import APIRoute, iter_route_contexts
from pact import Verifier
from pact.error import PactVerificationError
from starlette.routing import BaseRoute, Mount
from starlette.types import ASGIApp

from contracts.conventions import CSRF_HEADER, CSRF_VALUE

from .identity_wrapper import IdentityHeaderWrapper
from .provider_states import ProviderStateDispatcher

pytestmark = pytest.mark.contract

REPO_ROOT = Path(__file__).resolve().parents[4]
PACT_FILE = REPO_ROOT / "apps/ui/pacts/platform-ui-unified-api.json"


@contextmanager
def _run_uvicorn(app: ASGIApp) -> Generator[int, None, None]:
    """Run ``app`` on an ephemeral loopback port in a background thread."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(
        target=server.run,
        kwargs={"sockets": [sock]},
        daemon=True,
    )
    thread.start()
    deadline = time.monotonic() + 10.0
    while not server.started:
        if not thread.is_alive():
            sock.close()
            raise RuntimeError("Uvicorn test server exited before starting")
        if time.monotonic() > deadline:
            server.should_exit = True
            thread.join(timeout=5.0)
            sock.close()
            raise TimeoutError("Timed out waiting for Uvicorn test server to start")
        time.sleep(0.02)
    try:
        yield port
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
        sock.close()


def test_no_pact_routes_in_app() -> None:
    app = make_test_app("pact")
    paths: list[str] = []

    def _walk(routes: Sequence[BaseRoute], prefix: str = "") -> None:
        for ctx in iter_route_contexts(routes):
            route = ctx.route
            full_path = f"{prefix}{ctx.path}" if ctx.path is not None else prefix
            if isinstance(route, Mount) and route.routes:
                _walk(route.routes, prefix=full_path)
            elif isinstance(route, APIRoute) and ctx.path is not None:
                paths.append(full_path)

    _walk(app.routes)
    assert paths, "Route traversal returned no APIRoute instances"
    for path in paths:
        assert not path.startswith("/_pact"), f"Pact route leaked into app: {path}"
        assert "provider-state" not in path, (
            f"Provider-state route leaked into app: {path}"
        )


def test_ui_pact_verifies() -> None:
    pact_doc = json.loads(PACT_FILE.read_text(encoding="utf-8"))
    expected_interactions = pact_doc["interactions"]
    assert expected_interactions, f"Committed pact has no interactions: {PACT_FILE}"

    settings = make_test_settings("pact")
    assert settings.public_origin is not None

    wrapper = IdentityHeaderWrapper(make_test_app("pact"))
    dispatcher = ProviderStateDispatcher(wrapper)

    with _run_uvicorn(wrapper) as port:
        verifier = (
            Verifier("unified-api", host="127.0.0.1")
            .add_transport(url=f"http://127.0.0.1:{port}")
            .add_source(PACT_FILE)
            .state_handler(dispatcher, teardown=True)
            .add_custom_header("Origin", settings.public_origin)
            .add_custom_header(CSRF_HEADER, CSRF_VALUE)
        )
        verifier.verify()

    results = verifier.results
    interaction_results = results.get("interactionResults", [])
    assert len(interaction_results) == len(expected_interactions), (
        f"Verified {len(interaction_results)} interactions, "
        f"expected {len(expected_interactions)}"
    )


def test_verifier_rejects_non_conforming_health_response() -> None:
    broken_app = FastAPI()

    @broken_app.get("/health")
    async def _broken_health() -> dict[str, str]:
        return {"status": "up"}

    wrapper = IdentityHeaderWrapper(broken_app)
    dispatcher = ProviderStateDispatcher(wrapper)

    with _run_uvicorn(wrapper) as port:
        verifier = (
            Verifier("unified-api", host="127.0.0.1")
            .add_transport(url=f"http://127.0.0.1:{port}")
            .add_source(PACT_FILE)
            .state_handler(dispatcher, teardown=True)
        )
        with pytest.raises((PactVerificationError, RuntimeError)):
            verifier.verify()
