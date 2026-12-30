"""CSRF header and Origin/Referer verification middleware for the human-facing API."""

from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send

from contracts.conventions import CSRF_HEADER, CSRF_VALUE, ErrorCode
from unified_api.errors import error_json_response
from unified_api.settings import Settings

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_FAILURE_DETAIL = "CSRF verification failed"
_DEFAULT_PORTS = {"http": 80, "https": 443}

OriginTriple = tuple[str, str, int]


def _has_forbidden_chars(value: str) -> bool:
    return any(
        char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in value
    )


def parse_origin_triple(value: str, *, allow_path: bool) -> OriginTriple | None:
    """Parse an Origin or Referer URL into a normalized ``(scheme, host, port)`` triple.

    Returns ``None`` on any malformed input, unsupported scheme, missing host,
    invalid/zero port, or embedded userinfo. When ``allow_path`` is ``False``
    (for ``Origin`` headers), any path, query, or fragment is also rejected.
    """
    if not value or _has_forbidden_chars(value):
        return None
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    ):
        return None
    hostname = parsed.hostname
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port == 0:
        return None
    if not allow_path and (
        parsed.path != ""
        or parsed.query != ""
        or parsed.fragment != ""
        or "?" in value
        or "#" in value
    ):
        return None
    return (scheme, hostname.lower(), _DEFAULT_PORTS[scheme] if port is None else port)


def _allowed_origin_triples(settings: Settings | None) -> frozenset[OriginTriple]:
    if settings is not None:
        public_origin = settings.public_origin
        allowed_origins = settings.allowed_origins
    else:
        try:
            public_origin = Settings.public_origin_from_environment()
            allowed_origins = Settings.origins_from_environment()
        except ValueError:
            return frozenset()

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


def _origin_matches(headers: Headers, allowed: frozenset[OriginTriple]) -> bool:
    if not allowed:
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
        self._settings = settings
        self._static_allowed = (
            _allowed_origin_triples(settings) if settings is not None else None
        )

    def _allowed(self) -> frozenset[OriginTriple]:
        if self._static_allowed is not None:
            return self._static_allowed
        return _allowed_origin_triples(None)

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
                response = error_json_response(
                    ErrorCode.csrf_failed, CSRF_FAILURE_DETAIL
                )
                await response(scope, receive, send)
                return

            await self.app(scope, receive, send)
            return

        if scope_type == "websocket":
            headers = Headers(scope=scope)
            origins = headers.getlist("origin")
            allowed = self._allowed()
            triple = (
                parse_origin_triple(origins[0], allow_path=False)
                if len(origins) == 1
                else None
            )
            if not allowed or triple is None or triple not in allowed:
                await send({"type": "websocket.close", "code": 1008})
                return

        await self.app(scope, receive, send)
