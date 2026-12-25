"""Conventions shared by every API route: errors, paging, CSRF and health.

Every non-2xx response carries an `ErrorResponse`. The HTTP status of an error
follows from its `ErrorCode`, so a client can branch on either one.
"""

import re
from collections.abc import Mapping, Sequence
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "1.0.0"
"""The version of the API contract, published as the document's `info.version`."""

CSRF_HEADER = "X-Platform-CSRF"
CSRF_VALUE = "1"
"""A request with an unsafe method carries this header with this value."""

DETAIL_MAX_LENGTH = 500


class ErrorCode(StrEnum):
    """The reason an error response was returned.

    A client branches on the code to tell causes apart that share a status, such
    as a missing permission, an unregistered identity and a failed CSRF check.
    Each code always comes with the same HTTP status.
    """

    bad_request = "bad_request"
    unauthenticated = "unauthenticated"
    identity_not_registered = "identity_not_registered"
    forbidden = "forbidden"
    csrf_failed = "csrf_failed"
    not_found = "not_found"
    conflict = "conflict"
    gone = "gone"
    payload_too_large = "payload_too_large"
    unsupported_media_type = "unsupported_media_type"
    validation_failed = "validation_failed"
    login_reserved = "login_reserved"
    rate_limited = "rate_limited"
    not_implemented = "not_implemented"
    unavailable = "unavailable"


ERROR_STATUS: Mapping[ErrorCode, int] = MappingProxyType(
    {
        ErrorCode.bad_request: 400,
        ErrorCode.unauthenticated: 401,
        ErrorCode.identity_not_registered: 403,
        ErrorCode.forbidden: 403,
        ErrorCode.csrf_failed: 403,
        ErrorCode.not_found: 404,
        ErrorCode.conflict: 409,
        ErrorCode.gone: 410,
        ErrorCode.payload_too_large: 413,
        ErrorCode.unsupported_media_type: 415,
        ErrorCode.validation_failed: 422,
        ErrorCode.login_reserved: 422,
        ErrorCode.rate_limited: 429,
        ErrorCode.not_implemented: 501,
        ErrorCode.unavailable: 503,
    }
)
"""The HTTP status returned with each error code."""

STATUS_FALLBACK_CODE: Mapping[int, ErrorCode] = MappingProxyType(
    {
        400: ErrorCode.bad_request,
        401: ErrorCode.unauthenticated,
        403: ErrorCode.forbidden,
        404: ErrorCode.not_found,
        409: ErrorCode.conflict,
        410: ErrorCode.gone,
        413: ErrorCode.payload_too_large,
        415: ErrorCode.unsupported_media_type,
        422: ErrorCode.validation_failed,
        429: ErrorCode.rate_limited,
        501: ErrorCode.not_implemented,
        503: ErrorCode.unavailable,
    }
)
"""The code to use for an error that has only an HTTP status."""


class ErrorResponse(BaseModel):
    """The body of every non-2xx response."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    detail: str = Field(
        max_length=DETAIL_MAX_LENGTH,
        description=(
            "A short explanation for the person using the client. It never "
            "echoes request headers or upstream response bodies, and never holds "
            "a submitted field value. A mapping key from the request can appear "
            "in it, so it is not trusted text for logs."
        ),
    )
    code: ErrorCode = Field(
        description="The reason for the error. Clients branch on this value."
    )


class PageQuery(BaseModel):
    """Query parameters of a paged list.

    A list response holds `items` and `next_cursor`. Pass `next_cursor` back as
    `cursor` to read the next page; a `next_cursor` of null marks the last page.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    cursor: str | None = Field(
        default=None,
        description=(
            "The `next_cursor` of the previous page. Omit it for the first page. It is "
            "valid only with the same path and filters, and refused with 422 otherwise."
        ),
    )
    limit: int = Field(
        default=50,
        ge=1,
        le=200,
        description="The largest number of items to return.",
    )


class ApiHealthResponse(BaseModel):
    """The response of the health check."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    status: Literal["ok"]


# Validation messages

_TRANSPORT_PARTS = frozenset({"path", "query", "header", "body"})
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_MAX_ERRORS = 5

_FIXED_MESSAGES = {
    "uuid_parsing": "Input should be a valid UUID",
    "union_tag_invalid": "Input tag does not match any of the expected tags",
    "byte_size_unit": "Input should be a size with a valid unit",
    "import_error": "Input should be a valid Python path",
    # `model_type` names a Python class and `model_attributes_type` does not. FastAPI
    # reports one and a bare validator the other, so both get the same text.
    "model_type": "Input should be an object",
    "model_attributes_type": "Input should be an object",
}

# The guards in contracts.definitions end their messages with " at <location>",
# and the location can hold a mapping key that the caller chose.
_GUARD_MESSAGE = re.compile(
    r"(?:Value error|Assertion failed), "
    r"(?:forbidden secret-like key|URL userinfo is not allowed"
    r"|invalid character(?: in a key)?|secret-shaped value|non-finite number)"
    r"(?= at )"
)


def _text(error: Mapping[str, Any]) -> str:
    message: str = error["msg"][:DETAIL_MAX_LENGTH]
    fixed = _FIXED_MESSAGES.get(error["type"])
    if fixed is not None:
        return fixed
    guard = _GUARD_MESSAGE.match(message)
    return message[: guard.end()] if guard else message


def _location(error: Mapping[str, Any]) -> str:
    parts: list[int | str] = list(error["loc"])
    if (
        error["type"] == "json_invalid"
        and len(parts) == 2
        and parts[0] == "body"
        and isinstance(parts[1], int)
    ):
        # FastAPI locates a syntax error in the body by its character offset.
        return ""
    # FastAPI puts the part of the request first; a bare validator does not.
    if parts and parts[0] in _TRANSPORT_PARTS:
        del parts[0]
    names: list[str] = []
    for index, part in enumerate(parts):
        if part == "[key]":
            continue
        if parts[index + 1 : index + 2] == ["[key]"]:
            names.append("<key>")
        elif error["type"] == "extra_forbidden" and index == len(parts) - 1:
            names.append("<unknown field>")
        elif isinstance(part, int):
            names.append(str(part))
        elif _FIELD_NAME.fullmatch(part):
            names.append(part)
        else:
            names.append("<field>")
    return ".".join(names)


def _clean(text: str) -> str:
    printable = "".join(char if char.isprintable() else " " for char in text)
    return re.sub(" {2,}", " ", printable)


def format_validation_detail(errors: Sequence[Mapping[str, Any]]) -> str:
    """Return the `detail` of a validation error, from Pydantic's error dicts.

    The text holds at most 5 errors as ``<location>: <message>`` joined by
    ``"; "``, cut to 500 characters. A leading ``path``, ``query``, ``header`` or
    ``body`` in the location is dropped, so FastAPI's errors and those of a
    bare Pydantic validator read the same. Submitted values never appear: the
    messages that would echo one are replaced, and an unknown field name or a
    name that is not a plain identifier is shown as a placeholder. A mapping key
    that looks like an identifier can still appear in a location, so `detail`
    goes only to the caller who sent the request and is not trusted text for
    logs.
    """
    lines: list[str] = []
    for error in errors[:_MAX_ERRORS]:
        text = _text(error)
        location = _location(error)
        lines.append(_clean(f"{location}: {text}" if location else text))
    detail = "; ".join(lines)
    if len(detail) > DETAIL_MAX_LENGTH:
        return detail[: DETAIL_MAX_LENGTH - 3] + "..."
    return detail
