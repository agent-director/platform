"""CSRF header and Origin/Referer verification middleware for the human-facing API."""

import logging
import os

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from contracts.conventions import CSRF_HEADER, CSRF_VALUE, ErrorCode
from unified_api.errors import error_json_response
from unified_api.settings import OriginTriple, Settings, parse_origin_triple

logger = logging.getLogger(__name__)

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _triples_from_origins(
    public_origin: str | None, allowed_origins: tuple[str, ...]
) -> frozenset[OriginTriple]:
    triples: set[OriginTriple] = set()
    if public_origin is not None:
        triple = parse_origin_triple(public_origin, allow_path=False)
        if triple is not None:
            triples.add(triple)
    for origin in allowed_origins:
        triple = parse_origin_triple(origin, allow_path=False)
        if triple is not None:
            triples.add(triple)
    return frozenset(triples)


def _allowed_origin_triples(settings: Settings | None) -> frozenset[OriginTriple]:
    if settings is not None:
        return _triples_from_origins(settings.public_origin, settings.allowed_origins)
    try:
        public_origin = Settings.public_origin_from_environment()
        allowed_origins = Settings.origins_from_environment()
    except ValueError:
        logger.warning(
            "Invalid PUBLIC_ORIGIN or ALLOWED_ORIGINS configuration; "
            "failing closed on unsafe requests"
        )
        return frozenset()
    return _triples_from_origins(public_origin, allowed_origins)


def _origin_matches(headers: Headers, allowed: frozenset[OriginTriple]) -> bool:
    if not allowed:
        logger.warning(
            "CSRF origin check failed closed: neither PUBLIC_ORIGIN nor "
            "ALLOWED_ORIGINS is configured"
        )
        return False

    origins = headers.getlist("origin")
    if origins:
        if len(origins) != 1:
            return False
        triple = parse_origin_triple(origins[0], allow_path=False)
        return triple is not None and triple in allowed

    referers = headers.getlist("referer")
    if len(referers) != 1:
        return False
    triple = parse_origin_triple(referers[0], allow_path=True)
    return triple is not None and triple in allowed


def _csrf_header_valid(headers: Headers) -> bool:
    values = headers.getlist(CSRF_HEADER)
    return len(values) == 1 and values[0] == CSRF_VALUE


class CsrfOriginMiddleware:
    """Enforce ``X-Platform-CSRF`` and ``Origin``/``Referer`` on unsafe requests.

    Also enforces ``Origin`` on WebSocket upgrade requests when any WebSocket
    route is mounted. Never trusts ``Host`` or ``X-Forwarded-*`` headers.
    """

    def __init__(self, app: ASGIApp, *, settings: Settings | None = None) -> None:
        self.app = app
        self._static_allowed = (
            _allowed_origin_triples(settings) if settings is not None else None
        )
        self._env_cache_key: tuple[str | None, str | None] | None = None
        self._env_cached_allowed: frozenset[OriginTriple] = frozenset()

    def _allowed(self) -> frozenset[OriginTriple]:
        if self._static_allowed is not None:
            return self._static_allowed
        key = (os.environ.get("PUBLIC_ORIGIN"), os.environ.get("ALLOWED_ORIGINS"))
        if key != self._env_cache_key:
            self._env_cached_allowed = _allowed_origin_triples(None)
            self._env_cache_key = key
        return self._env_cached_allowed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope["type"]
        if scope_type == "http":
            method = str(scope.get("method", "")).upper()
            if method in SAFE_METHODS:
                await self.app(scope, receive, send)
                return

            headers = Headers(scope=scope)
            if not _csrf_header_valid(headers) or not _origin_matches(
                headers, self._allowed()
            ):
                response = error_json_response(ErrorCode.csrf_failed)
                await response(scope, receive, send)
                return

            await self.app(scope, receive, send)
            return

        if scope_type == "websocket":
            headers = Headers(scope=scope)
            origins = headers.getlist("origin")
            allowed = self._allowed()
            if not allowed:
                logger.warning(
                    "WebSocket origin check failed closed: neither PUBLIC_ORIGIN nor "
                    "ALLOWED_ORIGINS is configured"
                )
            triple = (
                parse_origin_triple(origins[0], allow_path=False)
                if len(origins) == 1
                else None
            )
            if not allowed or triple is None or triple not in allowed:
                await send({"type": "websocket.close", "code": 1008})
                return

        await self.app(scope, receive, send)
