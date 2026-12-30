"""Contract error envelope, status normalization, and non-leakage tests."""

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import BaseModel

from contracts.conventions import (
    CSRF_HEADER,
    CSRF_VALUE,
    DETAIL_MAX_LENGTH,
    ERROR_STATUS,
    ErrorCode,
    ErrorResponse,
)
from unified_api.errors import BodySizeLimitMiddleware, api_error
from unified_api.main import create_app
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


def test_body_size_limit_rejects_oversized_content_length_and_streamed_bodies() -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)
    # Add a small-limit instance on a dedicated test app to verify streamed rejection quickly.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=64)

    with TestClient(app) as client:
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
        def chunks():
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


def test_invalid_yaml_syntax_does_not_echo_submitted_input() -> None:
    sentinel = "YAML-SECRET-SENTINEL-TOKEN"
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)
    from unified_api.main import get_admin_allowlist

    app.dependency_overrides[get_admin_allowlist] = lambda: {
        "admins": ["admin@example.com"]
    }
    with TestClient(app) as client:
        res = client.post(
            "/api/config",
            json={"config_yaml": f"{sentinel}: [unclosed"},
            headers={
                CSRF_HEADER: CSRF_VALUE,
                "Origin": PUBLIC_ORIGIN,
                "Tailscale-User-Login": "admin@example.com",
            },
        )
    assert res.status_code == 400
    body = ErrorResponse.model_validate(res.json())
    assert body.code == ErrorCode.bad_request
    assert sentinel not in res.text
