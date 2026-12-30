"""Contract error envelope, exception handlers, and request body-size guard."""

import logging
from collections.abc import Mapping

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from contracts.conventions import (
    DETAIL_MAX_LENGTH,
    ERROR_STATUS,
    STATUS_FALLBACK_CODE,
    ErrorCode,
    ErrorResponse,
    format_validation_detail,
)

logger = logging.getLogger(__name__)

DEFAULT_DETAILS: Mapping[ErrorCode, str] = {
    ErrorCode.bad_request: "Bad request",
    ErrorCode.unauthenticated: "Authentication required",
    ErrorCode.identity_not_registered: "Identity is not registered",
    ErrorCode.forbidden: "Forbidden",
    ErrorCode.csrf_failed: "CSRF verification failed",
    ErrorCode.not_found: "Not found",
    ErrorCode.conflict: "Conflict",
    ErrorCode.gone: "Resource is no longer available",
    ErrorCode.payload_too_large: "Payload too large",
    ErrorCode.unsupported_media_type: "Unsupported media type",
    ErrorCode.validation_failed: "Validation failed",
    ErrorCode.login_reserved: "Login is reserved",
    ErrorCode.rate_limited: "Rate limit exceeded",
    ErrorCode.not_implemented: "Not implemented",
    ErrorCode.unavailable: "Service temporarily unavailable",
}


class ApiError(HTTPException):
    """Typed HTTP error carrying a contract ErrorCode."""

    def __init__(
        self,
        code: ErrorCode,
        detail: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.code = code
        super().__init__(
            status_code=ERROR_STATUS[code],
            detail=_bounded_detail(detail, code),
            headers=headers,
        )


def api_error(
    code: ErrorCode,
    detail: str,
    *,
    headers: Mapping[str, str] | None = None,
) -> ApiError:
    """Create a typed HTTP error whose status is fixed by ``ERROR_STATUS[code]``."""
    return ApiError(
        code=code,
        detail=detail,
        headers=dict(headers) if headers is not None else None,
    )


def _bounded_detail(detail: object, code: ErrorCode) -> str:
    if not isinstance(detail, str):
        return DEFAULT_DETAILS[code]
    text = detail.strip()
    if not text:
        return DEFAULT_DETAILS[code]
    if len(text) > DETAIL_MAX_LENGTH:
        return text[: DETAIL_MAX_LENGTH - 3] + "..."
    return text


def _fallback_code(status_code: int) -> ErrorCode:
    if status_code in STATUS_FALLBACK_CODE:
        return STATUS_FALLBACK_CODE[status_code]
    if 400 <= status_code < 500:
        return ErrorCode.validation_failed
    return ErrorCode.unavailable


def error_json_response(
    code: ErrorCode,
    detail: str | None = None,
    *,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Build a JSONResponse with the contract ErrorResponse body and status."""
    resolved = (
        DEFAULT_DETAILS[code] if detail is None else _bounded_detail(detail, code)
    )
    body = ErrorResponse(detail=resolved, code=code)
    return JSONResponse(
        status_code=ERROR_STATUS[code],
        content=body.model_dump(mode="json"),
        headers=dict(headers) if headers is not None else None,
    )


class _PayloadTooLargeError(Exception):
    """Internal signal raised when a streamed request body exceeds the limit."""


class BodySizeLimitMiddleware:
    """Enforce a hard byte limit on HTTP request bodies before routing or validation."""

    def __init__(self, app: ASGIApp, *, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    def _validate_content_length(
        self, headers: Headers
    ) -> tuple[ErrorCode, str | None] | None:
        content_lengths = headers.getlist("content-length")
        if not content_lengths:
            return None
        max_digits = len(str(self.max_bytes))
        normalized: set[str] = set()
        for raw_length in content_lengths:
            stripped = raw_length.strip()
            if not stripped.isascii() or not stripped.isdigit():
                return (ErrorCode.bad_request, "Invalid Content-Length header")
            normalized.add(stripped.lstrip("0") or "0")
        if len(normalized) != 1:
            return (ErrorCode.bad_request, "Invalid Content-Length header")
        value = next(iter(normalized))
        if len(value) > max_digits or int(value) > self.max_bytes:
            return (ErrorCode.payload_too_large, None)
        return None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        header_error = self._validate_content_length(Headers(scope=scope))
        if header_error is not None:
            response = error_json_response(*header_error)
            await response(scope, receive, send)
            return

        total_bytes = 0
        limit_exceeded = False
        response_started = False

        async def guarded_receive() -> Message:
            nonlocal total_bytes, limit_exceeded
            message = await receive()
            if message["type"] == "http.request":
                total_bytes += len(message.get("body", b""))
                if total_bytes > self.max_bytes:
                    limit_exceeded = True
                    raise _PayloadTooLargeError
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if limit_exceeded:
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except _PayloadTooLargeError:
            pass
        if limit_exceeded and not response_started:
            response = error_json_response(ErrorCode.payload_too_large)
            await response(scope, receive, send)


async def _http_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    if not isinstance(exc, StarletteHTTPException):
        raise exc
    code = exc.code if isinstance(exc, ApiError) else _fallback_code(exc.status_code)
    headers = exc.headers
    if headers and exc.status_code == 405 and ERROR_STATUS[code] != 405:
        headers = {k: v for k, v in headers.items() if k.lower() != "allow"}
    return error_json_response(
        code,
        _bounded_detail(exc.detail, code),
        headers=headers,
    )


async def _validation_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    if not isinstance(exc, RequestValidationError):
        raise exc
    detail = format_validation_detail(exc.errors())
    return error_json_response(
        ErrorCode.validation_failed,
        detail or DEFAULT_DETAILS[ErrorCode.validation_failed],
    )


async def _unhandled_exception_handler(
    _request: Request, exc: Exception
) -> JSONResponse:
    logger.exception("Unhandled exception in Unified API", exc_info=exc)
    return error_json_response(
        ErrorCode.unavailable,
        DEFAULT_DETAILS[ErrorCode.unavailable],
    )


def register_error_handlers(application: FastAPI) -> None:
    """Attach the contract error-envelope handlers to a FastAPI application."""
    application.add_exception_handler(StarletteHTTPException, _http_exception_handler)
    application.add_exception_handler(
        RequestValidationError, _validation_exception_handler
    )
    application.add_exception_handler(Exception, _unhandled_exception_handler)
