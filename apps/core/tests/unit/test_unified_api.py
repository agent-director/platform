import asyncio
import gzip
import os
import socket
import subprocess
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import yaml
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.routing import iter_route_contexts
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.types import Message, Scope
from typing_extensions import override

from contracts.conventions import ErrorResponse
from unified_api.main import (
    app,
    chat_proxy,
    create_app,
    get_cached_yaml,
    get_settings,
    parse_config_yaml,
)
from unified_api.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[4]
TEST_ORIGIN = "https://platform.test.ts.net"
USER_HEADERS = {
    "X-Platform-CSRF": "1",
    "Origin": TEST_ORIGIN,
    "Tailscale-User-Login": "user@example.com",
}
ADMIN_HEADERS = {**USER_HEADERS, "Tailscale-User-Login": "admin@example.com"}
CONFIG_PAYLOAD = {"config_yaml": "model_list: []\nrouter_settings: {}"}
STATE_PATH = "/api/workflows/wf_123/state"
INTERNAL_LOGIN = {"Tailscale-User-Login": "orchestrator@internal"}


class EventStream(httpx.AsyncByteStream):
    @override
    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield b"data: test\n\n"


def event_response() -> httpx.Response:
    return httpx.Response(200, stream=EventStream())


def test_health(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_csrf_middleware_missing_header(client: TestClient) -> None:
    response = client.post(
        "/api/workflows",
        json={"name": "test", "args": {}},
        headers={"Tailscale-User-Login": "user@example.com"},
    )
    assert response.status_code == 403
    assert response.json()["code"] == "csrf_failed"
    assert "CSRF verification failed" in response.json()["detail"]


def test_csrf_middleware_present_header_returns_placeholder(client: TestClient) -> None:
    response = client.post(
        "/api/workflows", json={"name": "test", "args": {}}, headers=USER_HEADERS
    )
    assert response.status_code == 200
    assert response.json()["id"] == "wf_12345"


def test_auth_missing_header(client: TestClient) -> None:
    response = client.get("/api/workflows/wf_123/state")
    assert response.status_code == 401
    assert "Missing Tailscale-User-Login header" in response.json()["detail"]


@pytest.mark.parametrize(
    "path,body",
    [
        ("/api/workflows", {"name": "test", "args": {}}),
        ("/api/workflows/wf_123/signal", {"action": "resume"}),
    ],
    ids=["create", "signal"],
)
def test_workflow_posts_require_a_user(
    client: TestClient, path: str, body: dict[str, object]
) -> None:
    assert client.post(path, json=body, headers=USER_HEADERS).status_code == 200
    response = client.post(
        path, json=body, headers={"X-Platform-CSRF": "1", "Origin": TEST_ORIGIN}
    )
    assert response.status_code == 401
    assert response.json() == {
        "detail": "Missing Tailscale-User-Login header",
        "code": "unauthenticated",
    }


def test_auth_with_dev_env(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENV", "dev")
    response = client.get("/api/workflows/wf_123/state")
    assert response.status_code == 200
    assert response.json()["state"] == "running"


def test_internal_service_requires_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = {"Tailscale-User-Login": "orchestrator@internal"}
    assert (
        client.get(
            "/api/workflows/wf_123/state",
            headers={**headers, "Authorization": "Bearer unit-test-token"},
        ).status_code
        == 401
    )

    monkeypatch.setenv("INTERNAL_TOKEN", "   ")
    assert (
        client.get(
            "/api/workflows/wf_123/state",
            headers={**headers, "Authorization": "Bearer    "},
        ).status_code
        == 401
    )

    monkeypatch.setenv("INTERNAL_TOKEN", "unit-test-token")
    assert client.get("/api/workflows/wf_123/state", headers=headers).status_code == 401
    assert (
        client.get(
            "/api/workflows/wf_123/state",
            headers={**headers, "Authorization": "Bearer wrong-token"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/workflows/wf_123/state",
            headers=[
                (b"tailscale-user-login", b"orchestrator@internal"),
                (b"authorization", b"Bearer \xe9"),
            ],
        ).status_code
        == 401
    )
    headers["Authorization"] = "Bearer unit-test-token"
    assert client.get("/api/workflows/wf_123/state", headers=headers).status_code == 200


@pytest.mark.parametrize(
    "environment", ["staging", "test", "production", "canary", "prod"]
)
def test_every_environment_except_dev_requires_authentication(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, environment: str
) -> None:
    monkeypatch.setenv("ENV", environment)
    monkeypatch.setenv("INTERNAL_TOKEN", "unit-test-token")
    missing_login = client.get(STATE_PATH)
    assert missing_login.status_code == 401
    assert missing_login.json()["detail"] == "Missing Tailscale-User-Login header"

    for headers in (
        INTERNAL_LOGIN,
        {**INTERNAL_LOGIN, "Authorization": "Bearer wrong-token"},
    ):
        rejected = client.get(STATE_PATH, headers=headers)
        assert rejected.status_code == 401
        assert rejected.json()["detail"] == "Invalid internal service token"

    accepted = client.get(
        STATE_PATH,
        headers={**INTERNAL_LOGIN, "Authorization": "Bearer unit-test-token"},
    )
    assert accepted.status_code == 200


@pytest.mark.parametrize(
    "authorization",
    ["unit-test-token", "Bearer xunit-test-tokenx", "Bearer unit-test-tokenx"],
    ids=["no-scheme", "surrounded", "suffixed"],
)
def test_internal_token_must_match_exactly(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, authorization: str
) -> None:
    monkeypatch.setenv("INTERNAL_TOKEN", "unit-test-token")
    response = client.get(
        STATE_PATH, headers={**INTERNAL_LOGIN, "Authorization": authorization}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid internal service token"


def test_checkpoint_auth_token_is_the_internal_token_fallback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The client fixture removes INTERNAL_TOKEN.
    monkeypatch.setenv("CHECKPOINT_AUTH_TOKEN", "checkpoint-token")
    assert Settings.from_environment().internal_token == "checkpoint-token"
    for token, status in (("checkpoint-token", 200), ("wrong-token", 401)):
        response = client.get(
            STATE_PATH,
            headers={**INTERNAL_LOGIN, "Authorization": f"Bearer {token}"},
        )
        assert response.status_code == status, token


def test_verify_admin_success(
    client: TestClient, mock_admin_allowlist: None, tmp_path: Path
) -> None:
    (tmp_path / "models.yaml").write_text("model_list: []\n")
    response = client.get("/api/config", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json() == {"model_list": []}


@pytest.mark.parametrize("source", ["", "# no settings\n", "{}"])
def test_get_config_accepts_an_empty_file(
    client: TestClient, mock_admin_allowlist: None, tmp_path: Path, source: str
) -> None:
    (tmp_path / "models.yaml").write_text(source)
    response = client.get("/api/config", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json() == {}


@pytest.mark.parametrize(
    "source,detail",
    [
        (None, "LiteLLM configuration not found"),
        (b"secret-value: [unclosed", "Malformed LiteLLM configuration"),
        (b"secret-value: 2026-01-01", "Malformed LiteLLM configuration"),
        (b"secret-value: &a [*a]", "Malformed LiteLLM configuration"),
        (b"secret-value: \xff", "Malformed LiteLLM configuration"),
    ],
    ids=["missing", "syntax", "non-json", "recursive", "encoding"],
)
def test_get_config_reports_a_missing_or_malformed_file(
    client: TestClient,
    mock_admin_allowlist: None,
    tmp_path: Path,
    source: bytes | None,
    detail: str,
) -> None:
    if source is not None:
        (tmp_path / "models.yaml").write_bytes(source)
    response = client.get("/api/config", headers=ADMIN_HEADERS)
    assert response.status_code == 503
    assert response.json() == {"detail": detail, "code": "unavailable"}


def test_get_config_invalidates_warm_cache_when_file_breaks_or_vanishes(
    client: TestClient, mock_admin_allowlist: None, tmp_path: Path
) -> None:
    config_file = tmp_path / "models.yaml"
    config_file.write_text("model_list: []\n")
    warm = client.get("/api/config", headers=ADMIN_HEADERS)
    assert warm.status_code == 200
    assert warm.json() == {"model_list": []}

    config_file.write_bytes(b"secret-value: [unclosed")
    corrupt = client.get("/api/config", headers=ADMIN_HEADERS)
    assert corrupt.status_code == 503
    assert corrupt.json() == {
        "detail": "Malformed LiteLLM configuration",
        "code": "unavailable",
    }

    config_file.unlink()
    missing = client.get("/api/config", headers=ADMIN_HEADERS)
    assert missing.status_code == 503
    assert missing.json() == {
        "detail": "LiteLLM configuration not found",
        "code": "unavailable",
    }

    config_file.write_text("model_list:\n  - model_name: restored\n")
    recovered = client.get("/api/config", headers=ADMIN_HEADERS)
    assert recovered.status_code == 200
    assert recovered.json() == {"model_list": [{"model_name": "restored"}]}


def test_configmap_symlink_swap_invalidates_allowlist_and_config_cache(
    client: TestClient, tmp_path: Path
) -> None:
    v1 = tmp_path / "..2026_12_30_v1"
    v2 = tmp_path / "..2026_12_30_v2"
    v1.mkdir()
    v2.mkdir()
    (v1 / "admins.yaml").write_text("admins:\n  - admin@example.com\n")
    (v1 / "models.yaml").write_text("model_list:\n  - model_name: v1\n")
    (v2 / "admins.yaml").write_text("admins: []\n")
    (v2 / "models.yaml").write_text("model_list:\n  - model_name: v2\n")

    data_link = tmp_path / "..data"
    data_link.symlink_to(v1.name)
    (tmp_path / "admins.yaml").symlink_to("..data/admins.yaml")
    (tmp_path / "models.yaml").symlink_to("..data/models.yaml")

    first = client.get("/api/config", headers=ADMIN_HEADERS)
    assert first.status_code == 200
    assert first.json() == {"model_list": [{"model_name": "v1"}]}

    data_tmp = tmp_path / "..data_tmp"
    data_tmp.symlink_to(v2.name)
    os.replace(data_tmp, data_link)

    revoked = client.get("/api/config", headers=ADMIN_HEADERS)
    assert revoked.status_code == 403
    assert get_cached_yaml(str(tmp_path / "models.yaml")) == {
        "model_list": [{"model_name": "v2"}]
    }


def test_verify_admin_forbidden(client: TestClient, mock_admin_allowlist: None) -> None:
    response = client.get("/api/config", headers=USER_HEADERS)
    assert response.status_code == 403
    assert "Admin privileges required" in response.json()["detail"]


def test_update_config_forbidden_for_non_admin(
    client: TestClient, mock_admin_allowlist: None
) -> None:
    response = client.post("/api/config", json=CONFIG_PAYLOAD, headers=USER_HEADERS)
    assert response.status_code == 403
    assert "Admin privileges required" in response.json()["detail"]


def test_chat_proxy_uses_injected_endpoint_and_closes_stream(
    client: TestClient,
) -> None:
    settings = Settings(litellm_url="https://custom-release.example:4141/v1/")
    app.dependency_overrides[get_settings] = lambda: settings
    upstream = event_response()
    try:
        with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
            mock_send.return_value = upstream
            response = client.post(
                "/v1/chat/completions",
                json={"model": "test", "messages": []},
                headers=USER_HEADERS,
            )
        assert response.status_code == 200
        assert response.text == "data: test\n\n"
        request = mock_send.call_args.args[0]
        assert (
            str(request.url)
            == "https://custom-release.example:4141/v1/chat/completions"
        )
        assert request.headers["x-litellm-user"] == "user@example.com"
        assert upstream.is_closed
    finally:
        app.dependency_overrides.pop(get_settings)


def proxied_request(
    client: TestClient, headers: list[tuple[str, str]] | dict[str, str]
) -> httpx.Request:
    """Send a chat with these headers and return what LiteLLM would receive."""
    with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        mock_send.return_value = event_response()
        response = client.post("/v1/chat/completions", content=b"{}", headers=headers)
    assert response.status_code == 200
    request = mock_send.call_args.args[0]
    assert isinstance(request, httpx.Request)
    return request


def test_chat_proxy_forwards_only_listed_headers(client: TestClient) -> None:
    request = proxied_request(
        client,
        {
            **USER_HEADERS,
            "Accept": "text/event-stream",
            "Accept-Encoding": "br",
            "Authorization": "Bearer sk-caller-key",
            "Content-Type": "application/json",
            "Cookie": "session=private",
            "Tailscale-Tailnet": "example.ts.net",
            "Tailscale-User-Name": "User",
            "X-Forwarded-For": "100.64.0.1",
            "X-LiteLLM-API-Key": "sk-caller-key",
            "X-LiteLLM-Customer-Id": "someone-else",
            "X-LiteLLM-User": "admin@example.com",
        },
    )
    # The HTTP client sets these itself.
    transport = {"connection", "host", "transfer-encoding", "user-agent"}
    assert {
        name: value for name, value in request.headers.items() if name not in transport
    } == {
        "accept": "text/event-stream",
        "accept-encoding": "br",
        "authorization": "Bearer sk-caller-key",
        "content-type": "application/json",
        "x-litellm-api-key": "sk-caller-key",
        "x-litellm-user": "user@example.com",
    }
    assert request.headers["host"] == "litellm.test:4141"
    assert request.headers["user-agent"].startswith("python-httpx/")


@pytest.mark.parametrize(
    "login", ["orchestrator@internal", "user@example.com"], ids=["service", "tailnet"]
)
def test_chat_proxy_never_forwards_the_internal_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, login: str
) -> None:
    monkeypatch.setenv("INTERNAL_TOKEN", " unit-test-token ")
    request = proxied_request(
        client,
        [
            ("X-Platform-CSRF", "1"),
            ("Origin", TEST_ORIGIN),
            ("Tailscale-User-Login", login),
            ("Authorization", "Bearer unit-test-token"),
            ("Authorization", "Bearer second-value"),
            ("X-LiteLLM-API-Key", "unit-test-token"),
        ],
    )
    assert "authorization" not in request.headers
    assert "x-litellm-api-key" not in request.headers
    assert request.headers["x-litellm-user"] == login


def test_chat_proxy_lets_the_internal_service_bring_a_litellm_key(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("INTERNAL_TOKEN", "unit-test-token")
    request = proxied_request(
        client,
        {
            "X-Platform-CSRF": "1",
            "Origin": TEST_ORIGIN,
            "Tailscale-User-Login": "orchestrator@internal",
            "Authorization": "Bearer unit-test-token",
            "X-LiteLLM-API-Key": "sk-service-key",
        },
    )
    assert "authorization" not in request.headers
    assert request.headers["x-litellm-api-key"] == "sk-service-key"


def test_chat_proxy_withholds_the_internal_service_bearer_without_a_configured_token(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ENV", "dev")
    request = proxied_request(
        client,
        {
            "X-Platform-CSRF": "1",
            "Origin": TEST_ORIGIN,
            "Tailscale-User-Login": "orchestrator@internal",
            "Authorization": "Bearer unknown-token",
        },
    )
    assert "authorization" not in request.headers


def test_chat_proxy_asks_for_an_unencoded_response_by_default(
    client: TestClient,
) -> None:
    client.headers.pop("accept-encoding")
    request = proxied_request(client, USER_HEADERS)
    assert request.headers["accept-encoding"] == "identity"


def test_chat_proxy_relays_compressed_responses_readably(client: TestClient) -> None:
    body = b'{"choices": []}'
    upstream = httpx.Response(
        200,
        headers={"content-encoding": "gzip", "content-type": "application/json"},
        stream=httpx.ByteStream(gzip.compress(body)),
    )
    with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        mock_send.return_value = upstream
        response = client.post(
            "/v1/chat/completions", content=b"{}", headers=USER_HEADERS
        )
    assert response.headers["content-encoding"] == "gzip"
    assert response.content == body


@pytest.mark.parametrize(
    "upstream_status,status,code",
    [
        (400, 400, "bad_request"),
        (401, 401, "unauthenticated"),
        (408, 422, "validation_failed"),
        (429, 429, "rate_limited"),
        (500, 503, "unavailable"),
        (503, 503, "unavailable"),
        (529, 503, "unavailable"),
    ],
)
def test_chat_proxy_returns_upstream_errors_as_envelopes(
    client: TestClient, upstream_status: int, status: int, code: str
) -> None:
    upstream = httpx.Response(
        upstream_status,
        headers={
            "content-encoding": "gzip",
            "content-type": "text/event-stream",
            "retry-after": "7",
            "x-upstream-detail": "secret-upstream-value",
        },
        stream=httpx.ByteStream(gzip.compress(b"secret-upstream-value")),
    )
    with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        mock_send.return_value = upstream
        response = client.post(
            "/v1/chat/completions", content=b"{}", headers=USER_HEADERS
        )
    assert response.status_code == status
    assert response.headers["content-type"] == "application/json"
    assert response.headers["retry-after"] == "7"
    assert "content-encoding" not in response.headers
    assert "x-upstream-detail" not in response.headers
    body = ErrorResponse.model_validate(response.json())
    assert body.code == code
    assert "secret-upstream-value" not in response.text
    assert upstream.is_closed


@pytest.mark.parametrize("upstream_headers", [{}, {"retry-after": ""}])
def test_chat_proxy_omits_retry_after_when_absent_or_empty(
    client: TestClient, upstream_headers: dict[str, str]
) -> None:
    upstream = httpx.Response(
        429,
        headers=upstream_headers,
        stream=httpx.ByteStream(b"secret-upstream-value"),
    )
    with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        mock_send.return_value = upstream
        response = client.post(
            "/v1/chat/completions", content=b"{}", headers=USER_HEADERS
        )
    assert response.status_code == 429
    assert "retry-after" not in response.headers
    body = ErrorResponse.model_validate(response.json())
    assert body.code == "rate_limited"
    assert "secret-upstream-value" not in response.text
    assert upstream.is_closed


def test_chat_proxy_closes_upstream_when_stream_breaks_mid_body(
    client: TestClient,
) -> None:
    class FailingStream(httpx.AsyncByteStream):
        @override
        async def __aiter__(self) -> AsyncIterator[bytes]:
            yield b"data: partial\n\n"
            raise httpx.ReadError("secret-stream-failure")

    upstream = httpx.Response(200, stream=FailingStream())
    with (
        patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send,
        pytest.raises(httpx.ReadError),
    ):
        mock_send.return_value = upstream
        client.post("/v1/chat/completions", content=b"{}", headers=USER_HEADERS)
    assert upstream.is_closed


def test_chat_proxy_waits_longer_than_every_litellm_attempt(client: TestClient) -> None:
    config = yaml.safe_load(
        (REPO_ROOT / "charts/platform/files/litellm_config.yaml").read_text(
            encoding="utf-8"
        )
    )["litellm_settings"]
    longest_chain = 1 + max(
        len(models) for entry in config["fallbacks"] for models in entry.values()
    )
    attempts = longest_chain * (1 + config["num_retries"])
    # LiteLLM sleeps after every attempt, and obeys a Retry-After of up to 60 s plus jitter.
    longest_sleep = 60.75
    timeout = proxied_request(client, USER_HEADERS).extensions["timeout"]
    assert timeout["read"] > attempts * (config["request_timeout"] + longest_sleep)
    assert timeout["connect"] == timeout["write"] == timeout["pool"] == 30.0


@pytest.mark.asyncio
async def test_chat_client_probes_idle_connections() -> None:
    async def answer(
        reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await reader.readuntil(b"\r\n\r\n")
        writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
        await writer.drain()
        writer.close()

    application = create_app(Settings(litellm_url="http://models.test:4321"))
    async with (
        await asyncio.start_server(answer, "127.0.0.1", 0) as server,
        application.router.lifespan_context(application),
        application.state.http_client.stream(
            "GET", f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        ) as response,
    ):
        connection = response.extensions["network_stream"].get_extra_info("socket")
        assert connection.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) != 0
        assert connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL) == 10


def test_chat_proxy_never_replays_an_upstream_cookie(client: TestClient) -> None:
    with patch(
        "httpx.AsyncHTTPTransport.handle_async_request", new_callable=AsyncMock
    ) as transport:
        transport.side_effect = [
            httpx.Response(
                200,
                headers={"set-cookie": "affinity=first-caller"},
                stream=EventStream(),
            )
            for _ in range(2)
        ]
        for _ in range(2):
            response = client.post(
                "/v1/chat/completions", content=b"{}", headers=USER_HEADERS
            )
            assert response.status_code == 200
            client.cookies.clear()
    assert transport.call_count == 2
    for call in transport.call_args_list:
        assert "cookie" not in call.args[0].headers


@pytest.mark.asyncio
async def test_chat_proxy_stops_waiting_when_the_caller_leaves() -> None:
    messages = iter([{"type": "http.request", "body": b"{}", "more_body": False}])
    released = False

    async def receive() -> Message:
        return next(messages, {"type": "http.disconnect"})

    async def upstream(request: httpx.Request) -> httpx.Response:
        nonlocal released
        await request.aread()
        try:
            await asyncio.Event().wait()
        finally:
            released = True
        return event_response()

    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [],
    }
    settings = Settings(litellm_url="http://models.test:4321")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        with pytest.raises(HTTPException) as error:
            await asyncio.wait_for(
                chat_proxy(
                    Request(scope, receive), "user@example.com", settings, client
                ),
                timeout=60,
            )
    assert error.value.status_code == 499
    assert released


def test_chat_proxy_payload_too_large(client: TestClient) -> None:
    headers = {**USER_HEADERS, "Content-Length": str((10 * 1024 * 1024) + 1)}
    response = client.post("/v1/chat/completions", content=b"payload", headers=headers)
    assert response.status_code == 413
    assert response.json()["detail"] == "Payload too large"


def test_chat_proxy_invalid_content_length(client: TestClient) -> None:
    response = client.post(
        "/v1/chat/completions",
        content=b"payload",
        headers={**USER_HEADERS, "Content-Length": "invalid"},
    )
    assert response.status_code == 400


def test_chat_proxy_malicious_content_rejected(client: TestClient) -> None:
    def stream_malicious_payload() -> Iterator[bytes]:
        yield b'{"mess'
        yield b'ages": [{"role": "user", '
        yield b'"content": "sys'
        yield b'tem(foo)"}]}'

    async def consume_request(
        request: httpx.Request, *, stream: bool
    ) -> httpx.Response:
        await request.aread()
        return event_response()

    with patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send:
        mock_send.side_effect = consume_request
        response = client.post(
            "/v1/chat/completions",
            content=stream_malicious_payload(),
            headers=USER_HEADERS,
        )
    assert response.status_code == 400
    assert response.json()["detail"] == "Malicious input detected."


def github_get(url: str, **kwargs: object) -> httpx.Response:
    if "pulls?state=open" in url:
        return httpx.Response(200, json=[])
    if "git/refs/heads" in url:
        return httpx.Response(200, json={"object": {"sha": "123"}})
    if "contents" in url:
        return httpx.Response(200, json={"sha": "abc456"})
    return httpx.Response(200, json={"default_branch": "main"})


def test_update_config_valid_yaml(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    monkeypatch.setenv("GITHUB_CONFIG_PATH", "configuration/models.yaml")
    with (
        patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get,
        patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post,
        patch("httpx.AsyncClient.put", new_callable=AsyncMock) as mock_put,
    ):
        mock_get.side_effect = github_get
        mock_post.return_value = httpx.Response(
            201, json={"html_url": "https://test.example/pr/1"}
        )
        mock_put.return_value = httpx.Response(200)
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
        assert response.status_code == 200
        assert response.json()["status"] == "pr_created"
        assert (
            "contents/configuration/models.yaml?ref=config-update-"
            in mock_put.call_args.args[0]
        )


def test_update_config_conflict(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = httpx.Response(
            200, json=[{"head": {"ref": "config-update-abc12345"}}]
        )
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
    assert response.status_code == 409
    assert "A configuration PR is already open" in response.json()["detail"]


def test_update_config_conflict_on_the_second_page_of_open_prs(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    pages = {
        "1": [{"head": {"ref": f"feature-{number}"}} for number in range(100)],
        "2": [{"head": {"ref": "config-update-abc12345"}}],
    }
    requested: list[str] = []

    def paged_get(url: str, **kwargs: object) -> httpx.Response:
        parsed = httpx.URL(url)
        assert parsed.path.endswith("/pulls"), f"went past the open-PR check: {url}"
        page = parsed.params["page"]
        requested.append(page)
        return httpx.Response(200, json=pages[page])

    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = paged_get
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
    assert response.status_code == 409
    assert "A configuration PR is already open" in response.json()["detail"]
    assert requested == ["1", "2"]


def test_update_config_github_upstream_failure(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_repo_get(url: str, **kwargs: object) -> httpx.Response:
        if "pulls?state=open" in url:
            return httpx.Response(200, json=[])
        return httpx.Response(500, json={})

    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    with patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = failing_repo_get
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
    assert response.status_code == 503
    assert "Failed to fetch repo info" in response.json()["detail"]


def test_update_config_pr_creation_failure(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    with (
        patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get,
        patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post,
        patch("httpx.AsyncClient.put", new_callable=AsyncMock) as mock_put,
    ):
        mock_get.side_effect = github_get
        mock_post.side_effect = [httpx.Response(201), httpx.Response(500)]
        mock_put.return_value = httpx.Response(200)
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
    assert response.status_code == 503
    assert "Failed to create Pull Request" in response.json()["detail"]


def test_update_config_branch_creation_failure(
    client: TestClient, mock_admin_allowlist: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "mock")
    with (
        patch("httpx.AsyncClient.get", new_callable=AsyncMock) as mock_get,
        patch("httpx.AsyncClient.post", new_callable=AsyncMock) as mock_post,
    ):
        mock_get.side_effect = github_get
        mock_post.return_value = httpx.Response(500)
        response = client.post(
            "/api/config", json=CONFIG_PAYLOAD, headers=ADMIN_HEADERS
        )
    assert response.status_code == 503
    assert "Failed to create configuration branch" in response.json()["detail"]


@pytest.mark.parametrize(
    "config_yaml,detail",
    [
        ("some_other_key: []", "Configuration must contain a valid 'model_list'"),
        ("- list_item", "YAML must be a dictionary"),
        ("foo: [unclosed list", "Invalid YAML"),
    ],
)
def test_update_config_invalid_yaml(
    client: TestClient, mock_admin_allowlist: None, config_yaml: str, detail: str
) -> None:
    response = client.post(
        "/api/config", json={"config_yaml": config_yaml}, headers=ADMIN_HEADERS
    )
    assert response.status_code == 400
    assert detail in response.json()["detail"]


@pytest.mark.parametrize(
    "endpoint",
    [
        "litellm:4000",
        "ftp://models.example:4000",
        "http://models.example:70000",
        "http://models.example:0",
        "http://models.example/other",
        "http://models.example/?token=value",
        "http://user:pass@models.example:4000",
        "http://models.example?",
        "http://models.example#",
        "http://models.example/v1?",
        "http://models.example/v1#",
        "http://[v1.models]:4000",
        "http://models" + chr(0x200B) + ".example:4000",
        "http://models\x7f.example:4000",
    ],
)
def test_settings_reject_invalid_litellm_endpoints(endpoint: str) -> None:
    with pytest.raises(ValidationError):
        Settings(litellm_url=endpoint)


def test_settings_require_explicit_litellm_endpoint() -> None:
    with pytest.raises(ValueError, match="LITELLM_URL is required"):
        Settings.from_environment({})


def test_settings_read_nondefault_paths(tmp_path: Path) -> None:
    settings = Settings.from_environment(
        {
            "LITELLM_URL": "http://custom-backend.example:4911",
            "LITELLM_CONFIG_PATH": str(tmp_path / "models.yaml"),
            "ADMIN_ALLOWLIST_PATH": str(tmp_path / "admins.yaml"),
            "ALLOWED_ORIGINS": "https://ui.example:4443",
        }
    )
    assert settings.litellm_config_path == tmp_path / "models.yaml"
    assert settings.admin_allowlist_path == tmp_path / "admins.yaml"
    assert settings.allowed_origins == ("https://ui.example:4443",)
    assert settings.github_config_path == "charts/platform/files/litellm_config.yaml"
    assert (
        Settings(litellm_url="http://custom-backend.example:4911").github_config_path
        == "charts/platform/files/litellm_config.yaml"
    )
    assert (Path(__file__).parents[4] / settings.github_config_path).is_file()


def test_create_app_settings_dependency_injection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("LITELLM_URL", raising=False)
    settings = Settings(litellm_url="http://custom.test:4321", environment="dev")
    with TestClient(create_app(settings)) as client:
        response = client.get("/api/workflows/wf_123/state")
        assert response.status_code == 200


@pytest.mark.parametrize(
    "endpoint",
    [
        None,
        "invalid-endpoint",
        "http://[v1.models]:4000",
        "http://models" + chr(0x200B) + ".example:4000",
        "http://models\x7f.example:4000",
    ],
)
def test_default_app_startup_rejects_missing_or_invalid_endpoint(
    monkeypatch: pytest.MonkeyPatch, endpoint: str | None
) -> None:
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://ui.example")
    if endpoint is None:
        monkeypatch.delenv("LITELLM_URL", raising=False)
    else:
        monkeypatch.setenv("LITELLM_URL", endpoint)
    with pytest.raises(ValueError), TestClient(create_app()):
        pass


def test_import_and_explicit_settings_ignore_invalid_environment_origins() -> None:
    program = (
        "from unified_api.main import create_app\n"
        "from unified_api.settings import Settings\n"
        "from fastapi.testclient import TestClient\n"
        "settings = Settings(litellm_url='http://models.test:4321')\n"
        "with TestClient(create_app(settings)) as client:\n"
        "    assert client.get('/health').status_code == 200\n"
    )
    result = subprocess.run(
        ["uv", "run", "--locked", "--no-sync", "python", "-c", program],
        cwd=Path(__file__).parents[4],
        env={**os.environ, "ALLOWED_ORIGINS": "*", "LITELLM_URL": "invalid-endpoint"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_environment_app_rejects_invalid_origins_at_startup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LITELLM_URL", "http://models.test:4321")
    monkeypatch.setenv("ALLOWED_ORIGINS", "*")
    application = create_app()
    with (
        pytest.raises(ValueError, match="ALLOWED_ORIGINS"),
        TestClient(application),
    ):
        pass


@pytest.mark.parametrize("injected", [True, False])
def test_cors_uses_canonical_validated_origin(
    monkeypatch: pytest.MonkeyPatch, injected: bool
) -> None:
    if injected:
        settings = Settings(
            litellm_url="http://models.test:4321",
            allowed_origins=("https://UI.example:443/",),
        )
        application = create_app(settings)
    else:
        monkeypatch.setenv("LITELLM_URL", "http://models.test:4321")
        monkeypatch.setenv("ALLOWED_ORIGINS", "https://UI.example:443/")
        application = create_app()
    with TestClient(application) as client:
        response = client.options(
            "/api/config",
            headers={
                "Origin": "https://ui.example",
                "Access-Control-Request-Method": "GET",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "https://ui.example"


@pytest.mark.parametrize(
    "configured,browser",
    [
        (
            "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:443",
            "https://[2001:db8::1]",
        ),
        ("http://[::ffff:127.0.0.1]:3000", "http://[::ffff:7f00:1]:3000"),
    ],
)
def test_cors_canonicalizes_ipv6_origins(configured: str, browser: str) -> None:
    settings = Settings(
        litellm_url="http://models.test:4321", allowed_origins=(configured,)
    )
    assert settings.allowed_origins == (browser,)
    with TestClient(create_app(settings)) as client:
        response = client.get("/health", headers={"Origin": browser})
    assert response.headers.get_list("access-control-allow-origin") == [browser]
    assert "origin" in response.headers.get("vary", "").lower()


@pytest.mark.parametrize(
    "configured,expected",
    [
        ("http://[2001:0DB8:0:0:0:0:0:1]:4000/v1/", "http://[2001:db8::1]:4000"),
        ("http://[::ffff:127.0.0.1]:4000", "http://[::ffff:7f00:1]:4000"),
        ("http://[2001:0DB8::1]:80", "http://[2001:db8::1]"),
    ],
)
def test_settings_canonicalize_ipv6_litellm_url(configured: str, expected: str) -> None:
    settings = Settings(litellm_url=configured)
    assert settings.litellm_url == expected


def alias_document(levels: int) -> str:
    lines = ["a0: &a0 [x]"]
    lines.extend(
        f"a{level}: &a{level} [*a{level - 1}, *a{level - 1}]"
        for level in range(1, levels + 1)
    )
    lines.append(f"model_list: *a{levels}")
    return "\n".join(lines)


def merge_alias_document(levels: int) -> str:
    lines = ["a0: &a0 {model: sample}"]
    lines.extend(
        f"a{level}: &a{level} {{<<: [*a{level - 1}, *a{level - 1}]}}"
        for level in range(1, levels + 1)
    )
    lines.append(f"model_list: [*a{levels}]")
    return "\n".join(lines)


def test_config_yaml_rejects_merge_expansion_before_construction() -> None:
    with patch("yaml.SafeLoader.construct_document") as construct:
        with pytest.raises(ValueError, match="expanded-node limit"):
            parse_config_yaml(merge_alias_document(16))
        construct.assert_not_called()


def test_config_yaml_accepts_small_merge_aliases() -> None:
    parsed = parse_config_yaml(
        "defaults: &defaults {model: sample}\nmodel_list: [{<<: *defaults}]"
    )
    assert parsed == {
        "defaults": {"model": "sample"},
        "model_list": [{"model": "sample"}],
    }


def test_config_yaml_accepts_small_alias_graph() -> None:
    parsed = parse_config_yaml("models: &models []\nmodel_list: *models")
    assert parsed == {"models": [], "model_list": []}


@pytest.mark.parametrize(
    "source,detail",
    [
        (alias_document(16), "expanded-node limit"),
        ("model_list: &recursive [*recursive]", "Recursive YAML aliases"),
        ("model_list: " + "[" * 80 + "x" + "]" * 80, "nesting limit"),
    ],
)
def test_config_yaml_rejects_unbounded_graphs(
    tmp_path: Path, source: str, detail: str
) -> None:
    with pytest.raises(ValueError, match=detail):
        parse_config_yaml(source)
    path = tmp_path / "models.yaml"
    path.write_text(source)
    with pytest.raises(ValueError, match=detail):
        get_cached_yaml(str(path))


def test_config_update_rejects_alias_expansion_before_github(
    client: TestClient, mock_admin_allowlist: None
) -> None:
    response = client.post(
        "/api/config", json={"config_yaml": alias_document(16)}, headers=ADMIN_HEADERS
    )
    assert response.status_code == 400
    assert "expanded-node limit" in response.json()["detail"]


@pytest.mark.asyncio
async def test_chat_proxy_preserves_chunk_validation() -> None:
    chunks = [b'{"content":"sys', b'tem(foo)"}']
    messages = iter(chunks)
    deliveries = 0

    async def receive() -> Message:
        nonlocal deliveries
        try:
            chunk = next(messages)
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}
        deliveries += 1
        return {"type": "http.request", "body": chunk, "more_body": True}

    async def upstream(request: httpx.Request) -> httpx.Response:
        await request.aread()
        return event_response()

    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/v1/chat/completions",
        "headers": [],
    }
    request = Request(scope, receive)
    settings = Settings(litellm_url="http://models.test:4321")
    async with httpx.AsyncClient(transport=httpx.MockTransport(upstream)) as client:
        with pytest.raises(HTTPException) as error:
            await chat_proxy(request, "user@example.com", settings, client)
    assert error.value.status_code == 400
    assert deliveries == 2


@pytest.mark.parametrize(
    "bad_origin",
    [
        "*",
        "ftp://example.com",
        "https://example.com/path",
        "https://example.com?q=1",
        "https://example.com#frag",
        "https://example.com:0",
        "https://user@example.com",
        "https://ex\nample.com",
        "https://example.com\x00",
    ],
)
def test_public_origin_rejects_invalid_values(bad_origin: str) -> None:
    with pytest.raises(ValidationError):
        Settings(litellm_url="http://models.test:4321", public_origin=bad_origin)
    with pytest.raises(ValueError):
        Settings.public_origin_from_environment({"PUBLIC_ORIGIN": bad_origin})


def test_public_origin_canonicalization_and_blank_value() -> None:
    assert Settings.public_origin_from_environment({"PUBLIC_ORIGIN": "   "}) is None
    assert (
        Settings.public_origin_from_environment(
            {"PUBLIC_ORIGIN": "https://h.t.ts.net/"}
        )
        == "https://h.t.ts.net"
    )


def i16_client(**overrides: str) -> TestClient:
    """A client over explicit settings, so no ambient ENV can change the outcome."""
    settings = Settings(litellm_url="http://models.test:4321", **overrides)
    return TestClient(create_app(settings))


def test_i16_default_settings_are_production() -> None:
    assert Settings(litellm_url="http://models.test:4321").environment == "production"
    assert (
        Settings.from_environment(
            {"LITELLM_URL": "http://models.test:4321"}
        ).environment
        == "production"
    )


def test_i16_missing_login_is_rejected_under_default_settings() -> None:
    with i16_client() as client:
        response = client.get(STATE_PATH)
    assert response.status_code == 401
    assert response.json() == {
        "detail": "Missing Tailscale-User-Login header",
        "code": "unauthenticated",
    }


@pytest.mark.parametrize(
    "extra_headers",
    [
        {},
        {"Authorization": "Bearer wrong-token"},
        {"Authorization": "Bearer "},
    ],
)
def test_i16_internal_login_without_the_token_is_rejected_under_default_settings(
    extra_headers: dict[str, str],
) -> None:
    with i16_client() as client:
        response = client.get(STATE_PATH, headers={**INTERNAL_LOGIN, **extra_headers})
    assert response.status_code == 401
    assert response.json() == {
        "detail": "Invalid internal service token",
        "code": "unauthenticated",
    }


def test_i16_internal_login_is_rejected_when_a_token_is_configured_but_not_sent() -> (
    None
):
    with i16_client(internal_token="configured-token") as client:
        response = client.get(STATE_PATH, headers=INTERNAL_LOGIN)
    assert response.status_code == 401
    assert response.json() == {
        "detail": "Invalid internal service token",
        "code": "unauthenticated",
    }


def test_i16_dev_environment_control_reaches_both_fallbacks() -> None:
    """Without this control the rejections above would also pass if the requests were malformed."""
    with i16_client(environment="dev") as client:
        assert client.get(STATE_PATH).status_code == 200
        assert client.get(STATE_PATH, headers=INTERNAL_LOGIN).status_code == 200


def schema_paths(application: FastAPI) -> list[str]:
    return list(application.openapi()["paths"])


def export_surface_violations(application: FastAPI) -> list[str]:
    violations = [
        f"schema path {path}"
        for path in schema_paths(application)
        if "/export" in path or "/import" in path
    ]
    # FastAPI documents its own docs routes with include_in_schema=False; any other
    # hidden route would escape the schema check above.
    # iter_route_contexts is the function FastAPI's own schema generator uses: its
    # include_in_schema merges the route flag with the include-time flag, and its
    # path carries the include prefix.
    violations += [
        f"hidden route {context.path}"
        for context in iter_route_contexts(application.routes)
        if context.include_in_schema is False and context.path not in FASTAPI_DOCS_PATHS
    ]
    return violations


FASTAPI_DOCS_PATHS = {"/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}


def planted_app(
    path: str,
    *,
    include_in_schema: bool = True,
    prefix: str = "",
    hide_on_include: bool = False,
) -> FastAPI:
    def endpoint() -> dict[str, str]:
        return {}

    application = create_app(Settings(litellm_url="http://models.test:4321"))
    planted = APIRouter()
    planted.add_api_route(
        path, endpoint, methods=["POST"], include_in_schema=include_in_schema
    )
    if hide_on_include:
        application.include_router(planted, prefix=prefix, include_in_schema=False)
    else:
        application.include_router(planted, prefix=prefix)
    return application


def test_i16_unified_api_exposes_no_export_or_import_route() -> None:
    assert (
        export_surface_violations(
            create_app(Settings(litellm_url="http://models.test:4321"))
        )
        == []
    )


def test_i16_guard_control_finds_a_known_route() -> None:
    application = create_app(Settings(litellm_url="http://models.test:4321"))
    assert "/v1/chat/completions" in schema_paths(application)
    assert "/v1/chat/completions" in {
        context.path for context in iter_route_contexts(application.routes)
    }


def test_i16_guard_control_fails_for_a_planted_export_router() -> None:
    application = planted_app("/api/export", include_in_schema=True)
    assert export_surface_violations(application) == ["schema path /api/export"]


def test_i16_guard_control_fails_for_a_planted_hidden_router() -> None:
    application = planted_app("/api/backup", include_in_schema=False)
    assert export_surface_violations(application) == ["hidden route /api/backup"]


def test_i16_guard_control_fails_for_a_router_hidden_at_include_time() -> None:
    application = planted_app("/export", prefix="/api", hide_on_include=True)
    assert export_surface_violations(application) == ["hidden route /api/export"]


def test_i16_guard_control_reports_the_prefix_of_a_hidden_route() -> None:
    application = planted_app("/backup", prefix="/api", include_in_schema=False)
    assert export_surface_violations(application) == ["hidden route /api/backup"]
