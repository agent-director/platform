"""Contract error envelope, status normalization, and non-leakage tests."""

import json
from collections.abc import Iterator

import httpx
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from contracts.conventions import (
    CSRF_HEADER,
    CSRF_VALUE,
    DETAIL_MAX_LENGTH,
    ERROR_STATUS,
    ErrorCode,
    ErrorResponse,
)
from unified_api.errors import BodySizeLimitMiddleware, api_error
from unified_api.main import create_app, get_admin_allowlist
from unified_api.settings import Settings

PUBLIC_ORIGIN = "https://h.t.ts.net"
VALID_HEADERS = {
    CSRF_HEADER: CSRF_VALUE,
    "Origin": PUBLIC_ORIGIN,
    "Tailscale-User-Login": "user@example.com",
}


def _make_app() -> tuple[TestClient, object]:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)
    return TestClient(app, raise_server_exceptions=False), app


def test_unknown_route_returns_404_envelope_without_leaking_path() -> None:
    sentinel = "secret-unknown-route-sentinel"
    client, _ = _make_app()
    with client:
        res = client.get(f"/api/{sentinel}")
    assert res.status_code == 404
    body = ErrorResponse.model_validate(res.json())
    assert body.code == ErrorCode.not_found
    assert sentinel not in res.text


def test_wrong_method_normalizes_to_422_validation_failed() -> None:
    client, _ = _make_app()
    with client:
        res = client.delete("/health", headers=VALID_HEADERS)
    assert res.status_code == 422
    assert "allow" not in res.headers
    body = ErrorResponse.model_validate(res.json())
    assert body.code == ErrorCode.validation_failed


def test_api_error_uses_contract_status() -> None:
    exc = api_error(ErrorCode.conflict, "x")
    assert exc.status_code == 409
    assert exc.code == ErrorCode.conflict
    assert exc.detail == "x"


@pytest.mark.parametrize(
    "raised_status,expected_status,expected_code",
    [
        (400, 400, ErrorCode.bad_request),
        (401, 401, ErrorCode.unauthenticated),
        (403, 403, ErrorCode.forbidden),
        (404, 404, ErrorCode.not_found),
        (405, 422, ErrorCode.validation_failed),
        (406, 422, ErrorCode.validation_failed),
        (409, 409, ErrorCode.conflict),
        (410, 410, ErrorCode.gone),
        (413, 413, ErrorCode.payload_too_large),
        (415, 415, ErrorCode.unsupported_media_type),
        (418, 422, ErrorCode.validation_failed),
        (422, 422, ErrorCode.validation_failed),
        (429, 429, ErrorCode.rate_limited),
        (500, 503, ErrorCode.unavailable),
        (501, 501, ErrorCode.not_implemented),
        (502, 503, ErrorCode.unavailable),
        (503, 503, ErrorCode.unavailable),
        (504, 503, ErrorCode.unavailable),
    ],
)
def test_every_raised_status_matches_error_status_mapping(
    raised_status: int, expected_status: int, expected_code: ErrorCode
) -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    @app.get("/_test/raise")
    def _raise() -> None:
        raise HTTPException(status_code=raised_status, detail="boom")

    with TestClient(app) as client:
        res = client.get("/_test/raise")
    assert res.status_code == expected_status
    body = ErrorResponse.model_validate(res.json())
    assert body.code == expected_code
    assert ERROR_STATUS[body.code] == res.status_code


def test_every_api_error_code_matches_error_status_mapping() -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    @app.get("/_test/code/{code_name}")
    def _raise_code(code_name: str) -> None:
        raise api_error(ErrorCode(code_name), f"error {code_name}")

    with TestClient(app) as client:
        for code in ErrorCode:
            res = client.get(f"/_test/code/{code.value}")
            body = ErrorResponse.model_validate(res.json())
            assert body.code == code
            assert ERROR_STATUS[body.code] == res.status_code


def test_validation_error_uses_envelope_and_never_leaks_submitted_value() -> None:
    sentinel = "SUBMITTED-SECRET-SENTINEL-VALUE"
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    class ManyFields(BaseModel):
        f1: int
        f2: int
        f3: int
        f4: int
        f5: int
        f6: int

    @app.post("/_test/many")
    def _many(payload: ManyFields) -> dict[str, int]:
        return {"f1": payload.f1}

    with TestClient(app) as client:
        # Type error with sentinel value
        res = client.post(
            "/api/workflows",
            json={"name": 12345, "args": sentinel},
            headers=VALID_HEADERS,
        )
        assert res.status_code == 422
        body = ErrorResponse.model_validate(res.json())
        assert body.code == ErrorCode.validation_failed
        assert sentinel not in res.text

        # Invalid JSON syntax with sentinel value
        res_json = client.post(
            "/api/workflows",
            content=f'{{"name": "{sentinel}"'.encode(),
            headers={**VALID_HEADERS, "Content-Type": "application/json"},
        )
        assert res_json.status_code == 422
        assert (
            ErrorResponse.model_validate(res_json.json()).code
            == ErrorCode.validation_failed
        )
        assert sentinel not in res_json.text

        # At most 5 errors and bounded length
        res_many = client.post(
            "/_test/many",
            json={f"f{i}": f"{sentinel}-{i}" for i in range(1, 7)},
            headers=VALID_HEADERS,
        )
        assert res_many.status_code == 422
        many_body = ErrorResponse.model_validate(res_many.json())
        assert many_body.code == ErrorCode.validation_failed
        assert len(many_body.detail) <= DETAIL_MAX_LENGTH
        assert many_body.detail.count("; ") <= 4
        assert sentinel not in res_many.text


def test_undecodable_latin1_body_maps_fastapi_400_to_bad_request_envelope() -> None:
    client, _ = _make_app()
    with client:
        res = client.post(
            "/api/workflows",
            content=b"\xff\xfe\xfd",
            headers={**VALID_HEADERS, "Content-Type": "application/json"},
        )
    assert res.status_code == 400
    body = ErrorResponse.model_validate(res.json())
    assert body.code == ErrorCode.bad_request


def test_body_size_limit_rejects_oversized_content_length_and_streamed_bodies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("unified_api.main.MAX_BODY_SIZE", 64)
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    with TestClient(app) as client:
        # CSRF is evaluated before BodySizeLimitMiddleware in production stack order.
        res_csrf_first = client.post(
            "/api/workflows",
            content=b"x" * 100,
            headers={"Origin": PUBLIC_ORIGIN, "Content-Type": "application/json"},
        )
        assert res_csrf_first.status_code == 403
        assert (
            ErrorResponse.model_validate(res_csrf_first.json()).code
            == ErrorCode.csrf_failed
        )

        # Content-Length exceeding limit
        res_cl = client.post(
            "/api/workflows",
            content=b"x" * 100,
            headers={**VALID_HEADERS, "Content-Type": "application/json"},
        )
        assert res_cl.status_code == 413
        assert (
            ErrorResponse.model_validate(res_cl.json()).code
            == ErrorCode.payload_too_large
        )

        # Chunked/streamed body without Content-Length exceeding limit
        def chunks() -> Iterator[bytes]:
            yield b'{"name": "'
            yield b"a" * 100
            yield b'", "args": {}}'

        res_stream = client.post(
            "/api/workflows",
            content=chunks(),
            headers={**VALID_HEADERS, "Content-Type": "application/json"},
        )
        assert res_stream.status_code == 413
        assert (
            ErrorResponse.model_validate(res_stream.json()).code
            == ErrorCode.payload_too_large
        )

        # Chunked/streamed oversize on /v1/chat/completions
        async def reading_upstream(request: httpx.Request) -> httpx.Response:
            await request.aread()
            return httpx.Response(200, text="ok")

        app.state.http_client = httpx.AsyncClient(
            transport=httpx.MockTransport(reading_upstream)
        )
        res_chat = client.post(
            "/v1/chat/completions",
            content=chunks(),
            headers={**VALID_HEADERS, "Content-Type": "application/json"},
        )
        assert res_chat.status_code == 413
        assert (
            ErrorResponse.model_validate(res_chat.json()).code
            == ErrorCode.payload_too_large
        )

        # Invalid and conflicting Content-Length headers
        res_bad_cl = client.post(
            "/api/workflows",
            content=b"{}",
            headers={**VALID_HEADERS, "Content-Length": "-5"},
        )
        assert res_bad_cl.status_code == 400
        assert (
            ErrorResponse.model_validate(res_bad_cl.json()).code
            == ErrorCode.bad_request
        )

        res_dup_cl = client.post(
            "/api/workflows",
            content=b"{}",
            headers=[
                (CSRF_HEADER, CSRF_VALUE),
                ("Origin", PUBLIC_ORIGIN),
                ("Tailscale-User-Login", "user@example.com"),
                ("Content-Length", "2"),
                ("Content-Length", "10"),
            ],
        )
        assert res_dup_cl.status_code == 400
        assert (
            ErrorResponse.model_validate(res_dup_cl.json()).code
            == ErrorCode.bad_request
        )


@pytest.mark.asyncio
async def test_body_size_limit_does_not_restart_response_after_headers_sent() -> None:
    sent: list[Message] = []

    async def inner_app(_scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await receive()

    middleware = BodySizeLimitMiddleware(inner_app, max_bytes=4)
    scope: Scope = {"type": "http", "method": "POST", "path": "/x", "headers": []}

    async def receive() -> Message:
        return {"type": "http.request", "body": b"0123456789", "more_body": False}

    async def send(message: Message) -> None:
        sent.append(message)

    await middleware(scope, receive, send)
    starts = [m for m in sent if m["type"] == "http.response.start"]
    assert len(starts) == 1


def test_bounded_detail_handles_non_string_empty_and_overlong_details() -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    @app.get("/_test/detail/{kind}")
    def _detail(kind: str) -> None:
        if kind == "non_string":
            raise HTTPException(status_code=400, detail={"raw": "secret"})
        if kind == "empty":
            raise HTTPException(status_code=400, detail="   ")
        raise api_error(ErrorCode.bad_request, "x" * (DETAIL_MAX_LENGTH + 50))

    with TestClient(app) as client:
        r_non_str = client.get("/_test/detail/non_string")
        assert r_non_str.status_code == 400
        assert r_non_str.json() == {"detail": "Bad request", "code": "bad_request"}

        r_empty = client.get("/_test/detail/empty")
        assert r_empty.status_code == 400
        assert r_empty.json() == {"detail": "Bad request", "code": "bad_request"}

        r_long = client.get("/_test/detail/long")
        assert r_long.status_code == 400
        body = ErrorResponse.model_validate(r_long.json())
        assert len(body.detail) == DETAIL_MAX_LENGTH
        assert body.detail.endswith("...")


def test_unhandled_exception_in_middleware_returns_503_without_leaking() -> None:
    allowed = "http://localhost:3000"
    settings = Settings(
        litellm_url="http://localhost:4000",
        public_origin=PUBLIC_ORIGIN,
        allowed_origins=(allowed,),
    )
    app = create_app(settings)

    class CrashingMiddleware:
        def __init__(self, inner: ASGIApp) -> None:
            self.inner = inner

        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            if scope["type"] == "http" and scope["path"] == "/_test/mw-crash":
                raise RuntimeError("SECRET_MIDDLEWARE_INTERNAL_STATE")
            await self.inner(scope, receive, send)

    app.add_middleware(CrashingMiddleware)
    with TestClient(app, raise_server_exceptions=False) as client:
        res = client.get("/_test/mw-crash", headers={"Origin": allowed})
        foreign = client.get(
            "/_test/mw-crash", headers={"Origin": "https://evil.example"}
        )
    assert res.headers.get_list("access-control-allow-origin") == [allowed]
    assert "origin" in res.headers.get("vary", "").lower()
    assert "access-control-allow-origin" not in foreign.headers
    assert "origin" in foreign.headers.get("vary", "").lower()
    for response in (res, foreign):
        assert response.status_code == 503
        body = ErrorResponse.model_validate(response.json())
        assert body.code == ErrorCode.unavailable
        assert "SECRET_MIDDLEWARE_INTERNAL_STATE" not in response.text
        assert "Traceback" not in response.text


def test_unhandled_exception_returns_503_and_never_leaks_internals() -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    @app.get("/_test/crash")
    def _crash() -> None:
        raise RuntimeError("SELECT password FROM users WHERE path='/etc/secret/db.sql'")

    with TestClient(app, raise_server_exceptions=False) as client:
        res = client.get("/_test/crash")
    assert res.status_code == 503
    body = ErrorResponse.model_validate(res.json())
    assert body.code == ErrorCode.unavailable
    for leak in ("Traceback", "RuntimeError", "SELECT", "/etc/secret", "password"):
        assert leak not in res.text


def test_unhandled_exception_keeps_cors_headers_and_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    allowed = "http://localhost:3000"
    app = create_app(
        Settings(litellm_url="http://localhost:4000", allowed_origins=(allowed,))
    )

    @app.get("/_test/crash")
    def _crash() -> None:
        raise RuntimeError("SECRET_INTERNAL_STATE")

    with TestClient(app, raise_server_exceptions=False) as client:
        res = client.get("/_test/crash", headers={"Origin": allowed})
        foreign = client.get("/_test/crash", headers={"Origin": "https://evil.example"})
    assert res.headers.get_list("access-control-allow-origin") == [allowed]
    assert "origin" in res.headers.get("vary", "").lower()
    assert "access-control-allow-origin" not in foreign.headers
    assert "origin" in foreign.headers.get("vary", "").lower()
    for response in (res, foreign):
        assert response.status_code == 503
        body = ErrorResponse.model_validate(response.json())
        assert body.code == ErrorCode.unavailable
        assert "SECRET_INTERNAL_STATE" not in response.text
    logged = [r for r in caplog.records if r.name == "unified_api.errors"]
    assert len(logged) == 2  # One for each request.


def test_invalid_yaml_syntax_and_non_json_types_do_not_echo_input_or_internals() -> (
    None
):
    sentinel = "YAML-SECRET-SENTINEL-TOKEN"
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)
    app.dependency_overrides[get_admin_allowlist] = lambda: {
        "admins": ["admin@example.com"]
    }
    headers = {
        CSRF_HEADER: CSRF_VALUE,
        "Origin": PUBLIC_ORIGIN,
        "Tailscale-User-Login": "admin@example.com",
    }
    with TestClient(app) as client:
        for payload in (
            f"{sentinel}: [unclosed",
            "model_list:\n  - date: 2026-01-01\n",
            "model_list:\n  - !!binary c2VjcmV0\n",
            f"model_list:\n  - {{123: {sentinel}}}\n",
            f"a: !!int {sentinel}\n",
            f"a: !!float {sentinel}\n",
            "a: !!timestamp 2020-99-99\n",
            f"a: {'9' * 5000}\n",
        ):
            res = client.post(
                "/api/config",
                json={"config_yaml": payload},
                headers=headers,
            )
            assert res.status_code == 400, payload
            body = ErrorResponse.model_validate(res.json())
            assert body.code == ErrorCode.bad_request
            for leak in (
                sentinel,
                sentinel.lower().replace("-", ""),
                "pydantic",
                "input_value",
                "input_type",
                "datetime.date",
                "b'secret'",
                "set_int_max_str_digits",
                "month must be",
            ):
                assert leak not in res.text, (payload, leak)


@pytest.mark.asyncio
async def test_body_size_limit_handles_non_ascii_and_huge_content_length() -> None:
    async def inner_app(_scope: Scope, _receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = BodySizeLimitMiddleware(inner_app, max_bytes=64)

    async def run_with_headers(
        raw_headers: list[tuple[bytes, bytes]],
    ) -> tuple[int, dict[str, object]]:
        sent: list[Message] = []
        scope: Scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/workflows",
            "headers": raw_headers,
        }

        async def receive() -> Message:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: Message) -> None:
            sent.append(message)

        await middleware(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        body = b"".join(
            m.get("body", b"") for m in sent if m["type"] == "http.response.body"
        )
        return int(start["status"]), json.loads(body)

    # Latin-1 superscript digit passes str.isdigit() but must return 400 bad_request.
    status_sup, body_sup = await run_with_headers([(b"content-length", b"\xb2")])
    assert status_sup == 400
    assert body_sup["code"] == ErrorCode.bad_request

    # Over-4300-digit ASCII Content-Length must return 413 without triggering int() limit.
    status_big, body_big = await run_with_headers([(b"content-length", b"9" * 5000)])
    assert status_big == 413
    assert body_big["code"] == ErrorCode.payload_too_large

    # Conflicting oversized Content-Length headers must return 400 bad_request.
    status_dup, body_dup = await run_with_headers(
        [(b"content-length", b"9" * 5000), (b"content-length", b"8" * 5000)]
    )
    assert status_dup == 400
    assert body_dup["code"] == ErrorCode.bad_request
