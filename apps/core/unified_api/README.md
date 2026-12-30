# Unified API

The `unified_api` package (`apps/core/unified_api/` in the `agent-director-core` workspace package) is the platform's FastAPI backend-for-frontend. Its ASGI entrypoint is `unified_api.main:app`.

## Current behavior

- `/v1/chat/completions` streams requests to the configured LiteLLM service and closes upstream responses after streaming. An upstream `4xx` or `5xx` becomes the [error envelope](#error-envelope) with a fixed message; only its `Retry-After` header is kept. Of the caller's headers, LiteLLM receives only `Accept`, `Accept-Encoding`, `Content-Type`, `Authorization` and `X-LiteLLM-API-Key`; the API adds `X-LiteLLM-User` with the authenticated identity. The chart does not deploy LiteLLM by default, and the route returns a 503 without it.
- Callers bring their own LiteLLM key in `Authorization` or `X-LiteLLM-API-Key`. The API never forwards its internal service token, so the internal service must use `X-LiteLLM-API-Key`.
- The API waits up to 33 minutes for LiteLLM to send data, longer than all retries, waits between them and fallbacks in the shipped `litellm_config.yaml` can take. Raise `CHAT_TIMEOUT` with those settings. It stops the upstream request when the caller disconnects.
- `/api/config` reads the mounted LiteLLM configuration for allowlisted administrators, and returns `503 unavailable` when the file is missing or malformed. Configuration updates propose a GitHub pull request using `GITHUB_TOKEN`, `GITHUB_REPO` and `GITHUB_CONFIG_PATH`; a downstream GitOps integration must consume that file.
- `/api/workflows`, workflow state and signal endpoints return placeholder responses. They do not submit or query Temporal workflows.
- `/health` reports API process health, not backing-service readiness.

## Configuration

`unified_api.settings.Settings` validates configuration; `create_app(settings)` and the `get_settings` dependency support explicit injection in tests and embedding applications. Without injection, startup requires `LITELLM_URL`. There is no built-in cluster hostname.

| Variable | Contract |
|---|---|
| `LITELLM_URL` | Required HTTP(S) service URL; optional `/v1` suffix is normalized |
| `UVICORN_PORT` | Listener port consumed by Uvicorn; Helm injects the matching Service port |
| `LITELLM_CONFIG_PATH` | Mounted configuration path, default `/app/unified_api/litellm_config.yaml` |
| `ADMIN_ALLOWLIST_PATH` | Default `/etc/unified-api/allowlist.yaml`; YAML `admins` list |
| `PUBLIC_ORIGIN` | Explicit HTTP(S) origin of the public ingress (e.g. `https://<host>.<tailnet>`); required for browser CSRF origin checks |
| `ALLOWED_ORIGINS` | Comma-separated explicit HTTP(S) origins for cross-origin dev/test CORS and CSRF; empty by default |
| `INTERNAL_SERVICE_USER`, `INTERNAL_TOKEN` | Internal identity and its required bearer token outside `ENV=dev` |
| `GITHUB_TOKEN`, `GITHUB_REPO`, `GITHUB_CONFIG_PATH` | Config-update credentials/destination; default repo-relative path `charts/platform/files/litellm_config.yaml` |

Helm owns in-cluster names, namespace and ports and injects endpoints. Local execution uses the host endpoints from `.env.example`, for example `mise exec -- uv run --locked uvicorn unified_api.main:app --host 127.0.0.1` after setting `LITELLM_URL`. Unit tests live in `apps/core/tests/unit/test_unified_api.py`, `test_csrf.py`, and `test_errors.py` and run via `make pytest-unit` or `mise exec -- uv run --locked pytest apps/core/tests/unit/`.

## CSRF, Origin, and CORS

- **Unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`):** `CsrfOriginMiddleware` requires a single `X-Platform-CSRF: 1` header and a single matching `Origin` header (or, if `Origin` is absent, a single `Referer` header without userinfo) whose normalized `(scheme, host, port)` triple equals `PUBLIC_ORIGIN` or a member of `ALLOWED_ORIGINS`. All spellings of an IPv6 address are equal. When neither is configured, unsafe requests fail closed. `Host` and `X-Forwarded-*` headers are never used to establish the expected origin. Failures return `403` with `{"detail": "CSRF verification failed", "code": "csrf_failed"}` without echoing request headers.
- **Safe HTTP methods (`GET`, `HEAD`, `OPTIONS`):** pass through without CSRF headers; `test_get_routes_have_no_side_effects` guards the `GET` route allowlist.
- **CORS:** `CORSMiddleware` defaults to an empty origin allowlist (`ALLOWED_ORIGINS=""`), `allow_credentials=False`, explicit methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`), and explicit headers (`Authorization`, `Content-Type`, `X-LiteLLM-API-Key`, `X-Platform-CSRF`). Disallowed CORS preflight requests are rejected directly by Starlette's `CORSMiddleware` (`400 text/plain`).

## Error envelope

Every non-2xx response uses the contract `ErrorResponse` body (`{"detail": "...", "code": "..."}`) defined in `contracts.conventions`, with HTTP status codes fixed by `ERROR_STATUS[code]`:

- `ApiError` / `api_error(code, detail)` sets the status directly from `ERROR_STATUS[code]`.
- `StarletteHTTPException` (including framework 404/405 and legacy `HTTPException` raises) maps via `STATUS_FALLBACK_CODE`; unmapped `4xx` statuses (such as `405`) normalize to `422 validation_failed`, and unmapped `5xx` statuses (such as `500`) normalize to `503 unavailable`.
- `RequestValidationError` formats at most 5 errors via `contracts.conventions.format_validation_detail` (`422 validation_failed`) without echoing submitted values; undecodable bodies map to `400 bad_request`.
- `BodySizeLimitMiddleware` rejects bodies exceeding `MAX_BODY_SIZE` (`10 MiB`) with `413 payload_too_large` (and malformed `Content-Length` with `400 bad_request`) before routing or validation.
- Unhandled exceptions are logged server-side and return `503 unavailable` with a fixed message, never leaking tracebacks, SQL, file paths, or input values. The response carries the CORS headers of an allowed origin.

## Security boundary

The ingress must overwrite `Tailscale-User-Login` with the authenticated identity. Direct public access would allow identity spoofing; the API assumes that trusted ingress boundary. Administrator routes additionally check the configured allowlist. YAML is parsed safely and validated as JSON-compatible configuration, with a 10,000-expanded-node budget and a nesting limit of 64. Small alias and merge graphs are supported; recursive or over-budget graphs are rejected before YAML merge construction and JSON conversion. The existing input blocklist is not a complete prompt-injection defense or a claim of tenant-isolated workflow state.
