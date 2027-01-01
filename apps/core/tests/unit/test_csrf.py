"""CSRF, Origin/Referer, CORS, streaming/WebSocket, and GET allowlist tests."""

from collections.abc import Sequence
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import APIRouter, WebSocket
from fastapi.routing import APIRoute, iter_route_contexts
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse
from starlette.routing import BaseRoute, Mount, Route
from starlette.types import Message, Scope
from starlette.websockets import WebSocketDisconnect

from contracts.conventions import CSRF_HEADER, CSRF_VALUE, ErrorCode
from unified_api.csrf import CsrfOriginMiddleware
from unified_api.main import create_app
from unified_api.settings import Settings

PUBLIC_ORIGIN = "https://h.t.ts.net"
AUTH = {"Tailscale-User-Login": "user@example.com"}
CSRF_OK = {CSRF_HEADER: CSRF_VALUE}
WORKFLOW_BODY: dict[str, object] = {"name": "test", "args": {}}
CSRF_ERROR_BODY = {"detail": "CSRF verification failed", "code": ErrorCode.csrf_failed}


def _app_client(
    *,
    public_origin: str | None = PUBLIC_ORIGIN,
    allowed_origins: tuple[str, ...] = (),
) -> TestClient:
    settings = Settings(
        litellm_url="http://localhost:4000",
        public_origin=public_origin,
        allowed_origins=allowed_origins,
    )
    return TestClient(create_app(settings))


def test_missing_wrong_and_doubled_csrf_header_are_rejected() -> None:
    with _app_client() as client:
        # Missing CSRF header
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, "Origin": PUBLIC_ORIGIN},
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY

        # Wrong CSRF header values
        for bad_value in ("", "0", "2", "true", " 1", "1 ", "1, 1", "XMLHttpRequest"):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers={**AUTH, "Origin": PUBLIC_ORIGIN, CSRF_HEADER: bad_value},
            )
            assert res.status_code == 403, bad_value
            assert res.json() == CSRF_ERROR_BODY

        # Doubled CSRF header (both valid, and valid + invalid)
        for pair in ((CSRF_VALUE, CSRF_VALUE), (CSRF_VALUE, "2"), ("0", CSRF_VALUE)):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers=[
                    ("Tailscale-User-Login", "user@example.com"),
                    ("Origin", PUBLIC_ORIGIN),
                    (CSRF_HEADER, pair[0]),
                    (CSRF_HEADER, pair[1]),
                ],
            )
            assert res.status_code == 403, pair
            assert res.json() == CSRF_ERROR_BODY


def test_legacy_x_requested_with_alone_is_rejected() -> None:
    with _app_client() as client:
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={
                **AUTH,
                "Origin": PUBLIC_ORIGIN,
                "X-Requested-With": "XMLHttpRequest",
            },
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY


@pytest.mark.parametrize(
    "bad_origin",
    [
        "null",
        "",
        "https://evil.example",
        "http://h.t.ts.net",  # another scheme
        "http://h.t.ts.net:443",  # another scheme on the same port
        "ftp://h.t.ts.net",  # unsupported scheme
        "https://h.t.ts.net:8443",  # another port
        "https://h.t.ts.net.evil.example",  # lookalike suffix
        "https://evilh.t.ts.net",  # lookalike prefix
        "https://sub.h.t.ts.net",  # subdomain
        "https://h.t.ts.net@evil.example",  # userinfo lookalike
        "https://user@h.t.ts.net",  # userinfo
        "https://h.t.ts.net/",  # trailing slash on Origin
        "https://h.t.ts.net/path",  # path on Origin
        "https://h.t.ts.net?next=1",  # query on Origin
        "https://h.t.ts.net#frag",  # fragment on Origin
        "https://h.t.ts.net:0",  # zero port
        "https://h.t.ts.net:99999",  # invalid port
        "https://[::1",  # malformed IPv6 bracket
        "https://::1]",  # mismatched IPv6 bracket
        "not-a-url",
        f" {PUBLIC_ORIGIN}",
    ],
)
def test_origin_refusals(bad_origin: str) -> None:
    with _app_client() as client:
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, **CSRF_OK, "Origin": bad_origin},
        )
        assert res.status_code == 403, bad_origin
        assert res.json() == CSRF_ERROR_BODY

        # Foreign or malformed Origin must not fall back to a valid Referer.
        res_with_ref = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={
                **AUTH,
                **CSRF_OK,
                "Origin": bad_origin,
                "Referer": f"{PUBLIC_ORIGIN}/dashboard",
            },
        )
        assert res_with_ref.status_code == 403, bad_origin
        assert res_with_ref.json() == CSRF_ERROR_BODY


def test_origin_missing_and_referer_rules() -> None:
    with _app_client() as client:
        # Both Origin and Referer absent → 403
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, **CSRF_OK},
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY

        # No Origin, matching Referer (with path and query) → passes
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, **CSRF_OK, "Referer": f"{PUBLIC_ORIGIN}/projects?tab=1"},
        )
        assert res.status_code == 200

        # Referer with userinfo or wrong origin → 403
        for bad_referer in (
            "https://" + "user" + "@h.t.ts.net/app",
            "https://" + ":x" + "@h.t.ts.net/app",
            "https://" + "@h.t.ts.net/app",
            "http://h.t.ts.net/app",
            "https://h.t.ts.net:8443/app",
            "https://evil.example/?next=https://h.t.ts.net",
            "null",
            "",
        ):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers={**AUTH, **CSRF_OK, "Referer": bad_referer},
            )
            assert res.status_code == 403, bad_referer
            assert res.json() == CSRF_ERROR_BODY


def test_origin_case_and_default_port_normalization() -> None:
    with _app_client(
        public_origin="HTTPS://H.T.TS.NET:443",
        allowed_origins=("http://LOCALHOST:80",),
    ) as client:
        for origin in (
            "https://h.t.ts.net",
            "HTTPS://H.T.TS.NET",
            "https://H.T.TS.NET:443",
            "http://localhost",
            "HTTP://LOCALHOST:80",
        ):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers={**AUTH, **CSRF_OK, "Origin": origin},
            )
            assert res.status_code == 200, origin


@pytest.mark.parametrize(
    "configured", ["https://[2001:db8::1]", "https://[2001:0DB8:0:0:0:0:0:1]:443"]
)
def test_ipv6_origin_spellings_are_equal(configured: str) -> None:
    with _app_client(public_origin=configured) as client:
        for host, status in (
            ("[2001:db8::1]", 200),
            ("[2001:0db8:0000:0000:0000:0000:0000:0001]:443", 200),
            ("[2001:DB8:0::1]", 200),
            ("[2001:db8::2]", 403),
            ("[2001:db8::1]:8443", 403),
            ("[v1.a:b]", 403),
        ):
            for headers in (
                {"Origin": f"https://{host}"},
                {"Referer": f"https://{host}/dashboard"},
            ):
                res = client.post(
                    "/api/workflows",
                    json=WORKFLOW_BODY,
                    headers={**AUTH, **CSRF_OK, **headers},
                )
                assert res.status_code == status, headers


def test_ipv4_mapped_and_scoped_ipv6_origins_in_csrf() -> None:
    with _app_client(public_origin="http://[::ffff:127.0.0.1]:3000") as client:
        for origin, status in (
            ("http://[::ffff:127.0.0.1]:3000", 200),
            ("http://[::ffff:7f00:1]:3000", 200),
            ("http://[0:0:0:0:0:FFFF:7F00:0001]:3000", 200),
            ("http://127.0.0.1:3000", 403),
            ("http://[::ffff:127.0.0.1]:3001", 403),
            ("http://[::ffff:127.0.0.1%eth0]:3000", 403),
        ):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers={**AUTH, **CSRF_OK, "Origin": origin},
            )
            assert res.status_code == status, origin

    with _app_client(public_origin="https://[fe80::1%eth0]") as client:
        for origin, status in (
            ("https://[fe80::1%eth0]", 200),
            ("https://[FE80:0::1%ETH0]", 200),
            ("https://[fe80::1%eth1]", 403),
            ("https://[fe80::1]", 403),
        ):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers={**AUTH, **CSRF_OK, "Origin": origin},
            )
            assert res.status_code == status, origin


def test_csrf_fails_closed_when_no_origin_configured(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with (
        caplog.at_level("WARNING"),
        _app_client(public_origin=None, allowed_origins=()) as client,
    ):
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, **CSRF_OK, "Origin": PUBLIC_ORIGIN},
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY
    assert any("PUBLIC_ORIGIN" in rec.message for rec in caplog.records)


def test_csrf_env_mode_fails_closed_on_invalid_origin_and_picks_up_env_changes(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("LITELLM_URL", "http://localhost:4000")
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("PUBLIC_ORIGIN", PUBLIC_ORIGIN)
    app = create_app()
    with TestClient(app) as client:
        ok = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={**AUTH, **CSRF_OK, "Origin": PUBLIC_ORIGIN},
        )
        assert ok.status_code == 200

        for env_var in ("PUBLIC_ORIGIN", "ALLOWED_ORIGINS"):
            monkeypatch.setenv("PUBLIC_ORIGIN", PUBLIC_ORIGIN)
            monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
            monkeypatch.setenv(env_var, "*")
            with caplog.at_level("WARNING"):
                bad = client.post(
                    "/api/workflows",
                    json=WORKFLOW_BODY,
                    headers={**AUTH, **CSRF_OK, "Origin": PUBLIC_ORIGIN},
                )
            assert bad.status_code == 403, env_var
            assert bad.json() == CSRF_ERROR_BODY
    assert any("Invalid PUBLIC_ORIGIN" in rec.message for rec in caplog.records)


def test_safe_methods_pass_without_csrf_and_all_unsafe_methods_enforced() -> None:
    with _app_client() as client:
        assert client.get("/health").status_code == 200
        assert client.head("/health").status_code == 200
        options_res = client.options("/health")
        assert options_res.status_code == 422
        assert "allow" not in options_res.headers
        assert options_res.json()["code"] == ErrorCode.validation_failed
        assert client.get("/api/workflows/wf_1/state", headers=AUTH).status_code == 200

        # Method-override headers on GET do not mutate or trigger unsafe routing.
        override_res = client.get(
            "/api/workflows/wf_1/state",
            headers={
                **AUTH,
                "X-HTTP-Method-Override": "DELETE",
                "X-Method-Override": "POST",
            },
        )
        assert override_res.status_code == 200

        for method in ("POST", "PUT", "PATCH", "DELETE"):
            res = client.request(
                method,
                "/api/workflows",
                headers={**AUTH, "Origin": PUBLIC_ORIGIN},
            )
            assert res.status_code == 403, method
            assert res.json() == CSRF_ERROR_BODY


@pytest.mark.parametrize(
    "content_type,body",
    [
        ("application/x-www-form-urlencoded", b"name=test"),
        ("text/plain", b'{"name":"test","args":{}}'),
        (
            "multipart/form-data; boundary=---b",
            b'-----b\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n-----b--\r\n',
        ),
    ],
)
def test_browser_simple_cross_site_requests_without_preflight_are_rejected(
    content_type: str, body: bytes
) -> None:
    """Requests a browser may send without preflight cannot carry X-Platform-CSRF."""
    with _app_client() as client:
        for origin in ("https://evil.example", "null", PUBLIC_ORIGIN):
            res = client.post(
                "/api/workflows",
                content=body,
                headers={**AUTH, "Content-Type": content_type, "Origin": origin},
            )
            assert res.status_code == 403, (content_type, origin)
            assert res.json() == CSRF_ERROR_BODY


def test_proxy_added_or_doubled_headers_cannot_bypass_csrf() -> None:
    with _app_client() as client:
        # Spoofed Host / X-Forwarded-* headers matching attacker origin must be ignored.
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={
                **AUTH,
                **CSRF_OK,
                "Origin": "https://evil.example",
                "Host": "evil.example",
                "X-Forwarded-Host": "evil.example",
                "X-Forwarded-Proto": "https",
                "Forwarded": "proto=https;host=evil.example",
            },
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY

        # Doubled Origin headers (e.g. added by a proxy) are rejected even if both match.
        for pair in (
            (PUBLIC_ORIGIN, PUBLIC_ORIGIN),
            (PUBLIC_ORIGIN, "https://evil.example"),
            ("https://evil.example", PUBLIC_ORIGIN),
        ):
            res = client.post(
                "/api/workflows",
                json=WORKFLOW_BODY,
                headers=[
                    ("Tailscale-User-Login", "user@example.com"),
                    (CSRF_HEADER, CSRF_VALUE),
                    ("Origin", pair[0]),
                    ("Origin", pair[1]),
                ],
            )
            assert res.status_code == 403, pair
            assert res.json() == CSRF_ERROR_BODY

        # Doubled Referer headers are rejected even if both match.
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers=[
                ("Tailscale-User-Login", "user@example.com"),
                (CSRF_HEADER, CSRF_VALUE),
                ("Referer", f"{PUBLIC_ORIGIN}/a"),
                ("Referer", f"{PUBLIC_ORIGIN}/b"),
            ],
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY


def test_csrf_error_never_echoes_header_values() -> None:
    sentinel = "SENTINEL-SECRET-HEADER-VALUE-999"
    with _app_client() as client:
        res = client.post(
            "/api/workflows",
            json=WORKFLOW_BODY,
            headers={
                **AUTH,
                CSRF_HEADER: sentinel,
                "Origin": f"https://{sentinel.lower()}.example",
                "Referer": f"https://{sentinel.lower()}.example/path",
            },
        )
        assert res.status_code == 403
        assert sentinel not in res.text
        assert sentinel.lower() not in res.text
        assert res.json() == CSRF_ERROR_BODY


def test_streaming_chat_route_enforces_csrf_before_upstream_call() -> None:
    with (
        _app_client() as client,
        patch("httpx.AsyncClient.send", new_callable=AsyncMock) as mock_send,
    ):
        res = client.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "hi"}], "stream": True},
            headers={**AUTH, "Origin": PUBLIC_ORIGIN},
        )
        assert res.status_code == 403
        assert res.json() == CSRF_ERROR_BODY
        mock_send.assert_not_called()


def test_websocket_origin_enforcement() -> None:
    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    app = create_app(settings)

    @app.websocket("/ws/test")
    async def ws_echo(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.send_text("ok")
        await websocket.close()

    bad_ws_headers: tuple[dict[str, str], ...] = (
        {},
        {"Origin": "null"},
        {"Origin": "https://evil.example"},
        {"Origin": "https://[::1"},
        {"Origin": f"{PUBLIC_ORIGIN}, https://evil.example"},
        {"Referer": f"{PUBLIC_ORIGIN}/dashboard"},
    )
    with TestClient(app) as client:
        for bad_headers in bad_ws_headers:
            with (
                pytest.raises(WebSocketDisconnect) as exc_info,
                client.websocket_connect("/ws/test", headers=bad_headers),
            ):
                pass
            assert exc_info.value.code == 1008

        with client.websocket_connect(
            "/ws/test", headers={"Origin": PUBLIC_ORIGIN}
        ) as ws:
            assert ws.receive_text() == "ok"

    # WebSocket upgrades fail closed when no origin is configured.
    no_origin_app = create_app(
        Settings(litellm_url="http://localhost:4000", public_origin=None)
    )

    @no_origin_app.websocket("/ws/test")
    async def ws_echo_closed(websocket: WebSocket) -> None:
        await websocket.accept()
        await websocket.close()

    with (
        TestClient(no_origin_app) as closed_client,
        pytest.raises(WebSocketDisconnect) as closed_exc,
        closed_client.websocket_connect("/ws/test", headers={"Origin": PUBLIC_ORIGIN}),
    ):
        pass
    assert closed_exc.value.code == 1008


@pytest.mark.asyncio
async def test_websocket_doubled_origin_headers_are_rejected() -> None:
    called = False

    async def inner_app(_scope: Scope, _receive: object, _send: object) -> None:
        nonlocal called
        called = True

    settings = Settings(
        litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN
    )
    middleware = CsrfOriginMiddleware(inner_app, settings=settings)

    sent: list[Message] = []

    async def receive() -> Message:
        return {"type": "websocket.connect"}

    async def send(message: Message) -> None:
        sent.append(message)

    for pair in (
        (PUBLIC_ORIGIN.encode(), PUBLIC_ORIGIN.encode()),
        (PUBLIC_ORIGIN.encode(), b"https://evil.example"),
    ):
        sent.clear()
        scope: Scope = {
            "type": "websocket",
            "path": "/ws/test",
            "headers": [(b"origin", pair[0]), (b"origin", pair[1])],
        }
        await middleware(scope, receive, send)
        assert not called
        assert sent == [{"type": "websocket.close", "code": 1008}]


def test_cors_preflight_default_empty_and_explicit_allowlist() -> None:
    with _app_client() as client:
        res = client.options(
            "/api/workflows",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": CSRF_HEADER,
            },
        )
        assert "access-control-allow-origin" not in res.headers
        assert "access-control-allow-credentials" not in res.headers

    with _app_client(allowed_origins=("http://localhost:3000",)) as client:
        allowed = client.options(
            "/api/workflows",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": CSRF_HEADER,
            },
        )
        assert allowed.status_code == 200
        assert allowed.headers["access-control-allow-origin"] == "http://localhost:3000"
        assert "access-control-allow-credentials" not in allowed.headers

        credentials = client.options(
            "/v1/chat/completions",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": (
                    "authorization, content-type, x-litellm-api-key, x-platform-csrf"
                ),
            },
        )
        assert credentials.status_code == 200
        assert credentials.headers.get_list("access-control-allow-origin") == [
            "http://localhost:3000"
        ]
        assert "access-control-allow-credentials" not in credentials.headers
        assert "origin" in credentials.headers.get("vary", "").lower()
        allowed_headers = {
            h.strip().lower()
            for h in credentials.headers.get("access-control-allow-headers", "").split(
                ","
            )
            if h.strip()
        }
        assert {
            "authorization",
            "content-type",
            "x-litellm-api-key",
            "x-platform-csrf",
        }.issubset(allowed_headers)

        disallowed_header = client.options(
            "/api/workflows",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "X-Other",
            },
        )
        assert disallowed_header.status_code == 400

        disallowed_method = client.options(
            "/api/workflows",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "TRACE",
            },
        )
        assert disallowed_method.status_code == 400


READ_ONLY_GET_ROUTES = frozenset(
    {
        "/health",
        "/api/config",
        "/api/workflows/{workflow_id}/state",
        "/openapi.json",
        "/docs",
        "/docs/oauth2-redirect",
        "/redoc",
    }
)


def _collect_get_paths(routes: Sequence[BaseRoute], prefix: str = "") -> set[str]:
    paths: set[str] = set()
    for ctx in iter_route_contexts(routes):
        route = ctx.route
        full_path = f"{prefix}{ctx.path}" if ctx.path is not None else prefix
        if isinstance(route, Mount):
            if route.routes:
                paths.update(_collect_get_paths(route.routes, prefix=full_path))
            else:
                paths.add(full_path)
            continue
        if isinstance(route, (APIRoute, Route)):
            methods = route.methods
            if (methods is None or "GET" in methods) and ctx.path is not None:
                paths.add(full_path)
    return paths


def test_get_routes_have_no_side_effects() -> None:
    """Every GET route must be explicitly reviewed and allowlisted as read-only."""
    app = create_app(
        Settings(litellm_url="http://localhost:4000", public_origin=PUBLIC_ORIGIN)
    )
    get_paths = _collect_get_paths(app.routes)
    assert get_paths, "Route traversal returned no GET routes"
    assert get_paths == READ_ONLY_GET_ROUTES, (
        f"GET route mismatch: unexpected={sorted(get_paths - READ_ONLY_GET_ROUTES)}, "
        f"missing={sorted(READ_ONLY_GET_ROUTES - get_paths)}"
    )

    # Negative controls: unreviewed GET routes via router, add_route, methods=None,
    # or Mount must all be caught.
    extra_router = APIRouter()

    @extra_router.get("/api/unreviewed-action")
    async def _unreviewed() -> dict[str, bool]:
        return {"ok": True}

    async def _raw_asgi(_scope: Scope, _receive: object, _send: object) -> None:
        return None

    app.include_router(extra_router)
    app.add_route(
        "/raw-unreviewed",
        lambda _request: JSONResponse({"ok": True}),
        methods=["GET"],
    )
    app.routes.append(Route("/asgi-any-method", _raw_asgi, methods=None))
    app.mount("/mounted-sub", _raw_asgi)
    updated = _collect_get_paths(app.routes)
    unexpected = updated - READ_ONLY_GET_ROUTES
    assert "/api/unreviewed-action" in unexpected
    assert "/raw-unreviewed" in unexpected
    assert "/asgi-any-method" in unexpected
    assert "/mounted-sub" in unexpected
