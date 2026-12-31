import logging
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Literal

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from orchestrator.failures import SDK_LOGGERS
from temporal_access import CA_FILE, CERT_FILE, KEY_FILE
from unified_api.main import app, create_app, get_admin_allowlist, get_cached_yaml
from unified_api.settings import Settings


@pytest.fixture(autouse=True)
def _reset_global_caches() -> Iterator[None]:
    """Reset the global cache states before and after each unit test."""
    get_cached_yaml.cache_clear()
    yield
    get_cached_yaml.cache_clear()


@pytest.fixture(autouse=True)
def _no_temporal_certificate(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's own Temporal certificate out of the tests."""
    for name in (CA_FILE, CERT_FILE, KEY_FILE):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _restore_failure_output(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Undo what the worker's ``main`` changes for the whole process."""
    factory = logging.getLogRecordFactory()
    monkeypatch.setattr(logging, "raiseExceptions", logging.raiseExceptions)
    monkeypatch.setattr(threading, "excepthook", threading.excepthook)
    monkeypatch.setattr(sys, "unraisablehook", sys.unraisablehook)
    yield
    logging.setLogRecordFactory(factory)
    for adapter in SDK_LOGGERS:
        vars(adapter).pop("process", None)


TEST_PUBLIC_ORIGIN = "https://platform.test.ts.net"
TestProfile = Literal["unit", "pact"]


def make_test_settings(profile: TestProfile = "unit") -> Settings:
    """Build deterministic Unified API settings for unit or Pact tests."""
    if profile not in ("unit", "pact"):
        raise ValueError(f"Unknown test settings profile: {profile!r}")
    return Settings(
        litellm_url="http://litellm.test:4141",
        public_origin=TEST_PUBLIC_ORIGIN,
    )


def make_test_app(profile: TestProfile = "unit") -> FastAPI:
    """Build the human-facing FastAPI app for conformance and Pact tests."""
    return create_app(make_test_settings(profile=profile))


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    for name in (
        "ENV",
        "INTERNAL_SERVICE_USER",
        "INTERNAL_TOKEN",
        "CHECKPOINT_AUTH_TOKEN",
        "GITHUB_TOKEN",
        "GITHUB_REPO",
        "GITHUB_CONFIG_PATH",
        "ALLOWED_ORIGINS",
        "PUBLIC_ORIGIN",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LITELLM_URL", "http://litellm.test:4141")
    monkeypatch.setenv("PUBLIC_ORIGIN", TEST_PUBLIC_ORIGIN)
    monkeypatch.setenv("LITELLM_CONFIG_PATH", str(tmp_path / "models.yaml"))
    monkeypatch.setenv("ADMIN_ALLOWLIST_PATH", str(tmp_path / "admins.yaml"))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def mock_admin_allowlist() -> Iterator[None]:
    app.dependency_overrides[get_admin_allowlist] = lambda: {
        "admins": ["admin@example.com"]
    }
    yield
    app.dependency_overrides.clear()
