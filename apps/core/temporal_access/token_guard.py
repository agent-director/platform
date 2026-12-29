"""Sidecar guard for Temporal's Kubernetes token admission rule and JWKS keys.

The guard runs two periodic jobs against the Kubernetes API server over HTTPS (each on
a fresh connection, without following redirects):

1. **Rule check:** requests a TokenRequest for its own ServiceAccount with a probe
   audience that must be denied by the cluster's ``ValidatingAdmissionPolicy`` and
   ``ValidatingAdmissionPolicyBinding``.
2. **JWKS fetch:** downloads ``/openid/v1/jwks`` using its own ServiceAccount token and
   atomically replaces ``--keys-file`` only when the document contains at least one
   usable RSA or P-256 signing key with a ``kid``.

States and probes (served on ``--port``, default 8086):

- **Unstarted** (initial fail-closed state): ``/started`` → 503, ``/ready`` → 503.
  Becomes started and ready only once the rule has explicitly refused a probe request
  *and* a valid key file exists.
- **Ready** (``rule == "refused"`` and valid key file): ``/started`` → 200,
  ``/ready`` → 200. An unreachable API server or other ``UNKNOWN`` response never
  changes this state, so API outages do not take Temporal down.
- **Rule missing / warn-only** (HTTP 201; body dropped unread): ``/started`` → 503,
  ``/ready`` → 503. Logs an error naming ``Restoring the rule`` and records
  ``change_generation = true`` in the persisted state file beside ``--keys-file``.
  When the rule later refuses again, ``/ready`` returns to 200 while the guard
  continues logging ``change N`` at ERROR every 10 minutes until replaced.
- **Restart while API server is away:** loads the persisted state file beside
  ``--keys-file``. Only a valid state ``"refused"`` paired with a valid key file
  starts immediately as 200/200; state ``"issued"`` (201), missing state, or an
  unreadable state/key file fails closed (503/503).
- **Liveness (``/alive``):** 200 while the last completed round is less than 5 minutes
  old (regardless of API server reachability), 503 otherwise.
"""

from __future__ import annotations

import argparse
import http.client
import json
import logging
import os
import signal
import socket
import ssl
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, override
from urllib.parse import urlsplit

from temporal_access.rule_answer import RuleVerdict, classify_rule_answer

logger = logging.getLogger(__name__)

DEFAULT_PORT = 8086
DEFAULT_API_SERVER = "https://kubernetes.default.svc"
DEFAULT_TOKEN_FILE = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
DEFAULT_CA_FILE = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

NORMAL_INTERVAL_SECONDS = 60.0
FAST_INTERVAL_SECONDS = 5.0
REQUEST_TIMEOUT_SECONDS = 12.0
ALIVE_STALE_SECONDS = 300.0
ERROR_REPEAT_SECONDS = 600.0
ERROR_ESCALATE_SECONDS = 900.0

_MAX_TOKEN_BYTES = 65_536
_MAX_STATUS_BYTES = 65_536
_MAX_JWKS_BYTES = 1_048_576
_MAX_STATE_BYTES = 4_096
_READ_CHUNK_BYTES = 16_384
_MAX_PROBE_CONNECTIONS = 16
_PROBE_SOCKET_TIMEOUT_SECONDS = 5.0
_MAX_LABEL_LEN = 64


class _TokenFileError(Exception):
    """Raised when the guard's own ServiceAccount token cannot be read or validated."""


class _JWKSError(Exception):
    """Raised when a fetched JWKS payload is invalid or has no usable key."""


class _ResponseSizeError(Exception):
    """Raised when an HTTP response body exceeds its allowed size limit."""


def _safe_label(value: str) -> str:
    cleaned = "".join(ch for ch in value if 0x20 <= ord(ch) <= 0x7E)
    return cleaned[:_MAX_LABEL_LEN]


def _validate_path_segment(value: str, name: str) -> str:
    if (
        not value
        or value in (".", "..")
        or any(ch in value for ch in ("/", "\\", "?", "#", "%"))
        or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in value)
    ):
        raise ValueError(f"{name} must be a single non-empty ASCII path segment")
    return value


def _validate_non_empty_ascii(value: str, name: str) -> str:
    if not value or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in value):
        raise ValueError(f"{name} must be non-empty printable ASCII without whitespace")
    return value


def _parse_api_server(url: str) -> tuple[str, int]:
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
    ):
        raise ValueError(
            "api-server must be an https://host[:port] URL without path or credentials"
        )
    port = parsed.port if parsed.port is not None else 443
    return parsed.hostname, port


@dataclass(frozen=True)
class GuardConfig:
    """Validated runtime configuration for ``TokenGuard``."""

    audience: str
    policy: str
    binding: str
    namespace: str
    service_account: str
    keys_file: Path
    port: int = DEFAULT_PORT
    api_server: str = DEFAULT_API_SERVER
    token_file: Path = DEFAULT_TOKEN_FILE
    ca_file: Path = DEFAULT_CA_FILE
    bind_host: str = "0.0.0.0"
    request_timeout: float = REQUEST_TIMEOUT_SECONDS

    def __post_init__(self) -> None:
        _validate_non_empty_ascii(self.audience, "audience")
        _validate_non_empty_ascii(self.policy, "policy")
        _validate_non_empty_ascii(self.binding, "binding")
        _validate_path_segment(self.namespace, "namespace")
        _validate_path_segment(self.service_account, "service-account")
        _parse_api_server(self.api_server)
        if not (0 <= self.port <= 65535):
            raise ValueError("port must be between 0 and 65535")
        if self.request_timeout <= 0:
            raise ValueError("request_timeout must be positive")

    @property
    def state_file(self) -> Path:
        return self.keys_file.with_name(f"{self.keys_file.name}.state.json")

    @property
    def api_host_port(self) -> tuple[str, int]:
        return _parse_api_server(self.api_server)


class _ErrorLogTracker:
    """Logs a failure when its reason changes, every 10 min, and as ERROR after 15 min."""

    def __init__(self) -> None:
        self._first_at: float | None = None
        self._last_log_at: float | None = None
        self._last_reason: str | None = None
        self._logged_error: bool = False

    def record(self, reason: str, now: float) -> int | None:
        if self._first_at is None:
            self._first_at = now
        elapsed = now - self._first_at
        is_error = elapsed >= ERROR_ESCALATE_SECONDS
        should_log = (
            reason != self._last_reason
            or (is_error and not self._logged_error)
            or self._last_log_at is None
            or (now - self._last_log_at) >= ERROR_REPEAT_SECONDS
        )
        if not should_log:
            return None
        self._last_reason = reason
        self._last_log_at = now
        if is_error:
            self._logged_error = True
            return logging.ERROR
        return logging.WARNING

    def clear(self) -> bool:
        had_error = self._first_at is not None
        self._first_at = None
        self._last_log_at = None
        self._last_reason = None
        self._logged_error = False
        return had_error


def _read_token(path: Path) -> str:
    try:
        if not path.is_file():
            raise _TokenFileError("token file is missing or not a regular file")
        with path.open("rb") as handle:
            raw = handle.read(_MAX_TOKEN_BYTES + 1)
    except _TokenFileError:
        raise
    except OSError as exc:
        raise _TokenFileError(
            f"cannot read token file: {exc.strerror or type(exc).__name__}"
        ) from None

    if len(raw) > _MAX_TOKEN_BYTES:
        raise _TokenFileError("token file exceeds maximum size")
    try:
        token = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise _TokenFileError("token file contains non-ASCII bytes") from None

    if not token:
        raise _TokenFileError("token file is empty")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in token):
        raise _TokenFileError("token file contains invalid characters")
    return token


def _validate_jwks(raw: bytes) -> tuple[bytes, list[str]]:
    """Validate JWKS bytes; require at least one RSA or P-256 key with a ``kid``."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise _JWKSError("JWKS response is not valid JSON") from None

    if not isinstance(data, dict) or not isinstance(data.get("keys"), list):
        raise _JWKSError("JWKS response has no keys list")

    usable = 0
    unsupported: list[str] = []
    for entry in data["keys"]:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        use = entry.get("use")
        if use is not None and use != "sig":
            continue
        kty = entry.get("kty")
        alg = entry.get("alg")
        if kty == "RSA":
            n_val = entry.get("n")
            e_val = entry.get("e")
            if (
                isinstance(n_val, str)
                and n_val
                and isinstance(e_val, str)
                and e_val
                and (alg is None or alg == "RS256")
            ):
                usable += 1
            elif isinstance(alg, str) and alg != "RS256":
                unsupported.append(_safe_label(alg))
        elif kty == "EC":
            crv = entry.get("crv")
            x_val = entry.get("x")
            y_val = entry.get("y")
            if (
                crv == "P-256"
                and isinstance(x_val, str)
                and x_val
                and isinstance(y_val, str)
                and y_val
                and (alg is None or alg == "ES256")
            ):
                usable += 1
            elif crv == "P-256" and isinstance(alg, str) and alg != "ES256":
                unsupported.append(_safe_label(alg))
            elif isinstance(crv, str) and crv:
                unsupported.append(_safe_label(crv))
        elif isinstance(kty, str) and kty:
            unsupported.append(_safe_label(kty))

    unsupported = [label for label in unsupported if label]
    if usable == 0:
        if unsupported:
            curves = ", ".join(sorted(set(unsupported)))
            raise _JWKSError(
                f"JWKS has no usable RSA or P-256 key with kid (unsupported: {curves})"
            )
        raise _JWKSError("JWKS has no usable RSA or P-256 key with kid")

    return raw, sorted(set(unsupported))


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _describe_error(exc: Exception) -> str:
    """Format an exception without ever leaking request headers or tokens."""
    if isinstance(exc, (_TokenFileError, _JWKSError, _ResponseSizeError)):
        return str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"TLS certificate verification failed: {exc.verify_message}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS error: {exc.reason or type(exc).__name__}"
    if isinstance(exc, TimeoutError):
        return "request timed out (check networkPolicy.kubeApiServer.cidrs)"
    if isinstance(exc, socket.gaierror):
        detail = exc.strerror or type(exc).__name__
        return (
            f"DNS resolution failed: {detail} (check networkPolicy.kubeApiServer.cidrs)"
        )
    if isinstance(exc, OSError):
        detail = exc.strerror or type(exc).__name__
        return f"connection failed: {detail} (check networkPolicy.kubeApiServer.cidrs)"
    if isinstance(exc, http.client.IncompleteRead):
        return "truncated response body"
    if isinstance(exc, http.client.HTTPException):
        return f"HTTP protocol error: {type(exc).__name__}"
    return f"unexpected error: {type(exc).__name__}"


class TokenGuard:
    """Polls Kubernetes to verify the admission rule and keep JWKS keys fresh."""

    def __init__(
        self,
        config: GuardConfig,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self._clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()

        self._rule_state: str | None = None
        self._keys_ready: bool = False
        self._started: bool = False
        self._ready: bool = False
        self._change_generation: bool = False
        self._last_completed_round: float = clock()

        self._rule_errors = _ErrorLogTracker()
        self._keys_errors = _ErrorLogTracker()
        self._last_201_log: float | None = None
        self._last_change_n_log: float | None = None
        self._last_unsupported_curves: tuple[str, ...] = ()

        self._server: ThreadingHTTPServer | None = None
        self._server_thread: threading.Thread | None = None

        self._load_persisted_state()

    @property
    def is_started(self) -> bool:
        with self._lock:
            return self._started

    @property
    def is_ready(self) -> bool:
        with self._lock:
            return self._ready

    @property
    def is_alive(self) -> bool:
        with self._lock:
            return (self._clock() - self._last_completed_round) < ALIVE_STALE_SECONDS

    @property
    def server_port(self) -> int:
        if self._server is None:
            raise RuntimeError("HTTP probe server is not running")
        return self._server.server_address[1]

    def _load_persisted_state(self) -> None:
        """Restore fail-closed state from disk so restarts survive API outages."""
        keys_ok = False
        try:
            if self.config.keys_file.is_file():
                with self.config.keys_file.open("rb") as handle:
                    raw_keys = handle.read(_MAX_JWKS_BYTES + 1)
                if len(raw_keys) <= _MAX_JWKS_BYTES:
                    _validate_jwks(raw_keys)
                    keys_ok = True
        except (OSError, _JWKSError):
            keys_ok = False

        state_data: dict[str, Any] | None = None
        try:
            if self.config.state_file.is_file():
                with self.config.state_file.open("rb") as handle:
                    raw_state = handle.read(_MAX_STATE_BYTES + 1)
                if len(raw_state) <= _MAX_STATE_BYTES:
                    loaded = json.loads(raw_state.decode("utf-8"))
                    if (
                        isinstance(loaded, dict)
                        and loaded.get("rule") in ("refused", "issued")
                        and isinstance(loaded.get("change_generation"), bool)
                    ):
                        state_data = loaded
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            state_data = None

        with self._lock:
            self._keys_ready = keys_ok
            if state_data is None:
                return
            rule = str(state_data["rule"])
            change_gen = bool(state_data["change_generation"])
            self._rule_state = rule
            self._change_generation = change_gen or (rule == "issued")
            ready = rule == "refused" and keys_ok
            self._started = ready
            self._ready = ready

    def _persist_state(self, rule: str, change_generation: bool) -> None:
        payload = json.dumps(
            {"rule": rule, "change_generation": change_generation},
            sort_keys=True,
        ).encode("utf-8")
        try:
            _atomic_write(self.config.state_file, payload, mode=0o600)
        except OSError as exc:
            detail = exc.strerror or type(exc).__name__
            if rule == "issued":
                try:
                    self.config.state_file.unlink(missing_ok=True)
                except OSError:
                    pass
                logger.error(
                    "Could not persist issued guard state (removed stale state): %s",
                    detail,
                )
            else:
                logger.warning("Could not persist guard state: %s", detail)

    def _https_request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        content_type: str | None = None,
        max_bytes: int,
        drop_body_on_status: int | None = None,
    ) -> tuple[int, bytes]:
        token = _read_token(self.config.token_file)
        ctx = ssl.create_default_context(cafile=str(self.config.ca_file))
        host, port = self.config.api_host_port
        deadline = time.monotonic() + self.config.request_timeout

        headers: dict[str, str] = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Connection": "close",
        }
        if content_type is not None:
            headers["Content-Type"] = content_type

        conn = http.client.HTTPSConnection(
            host,
            port,
            timeout=self.config.request_timeout,
            context=ctx,
        )
        resp: http.client.HTTPResponse | None = None
        try:
            conn.request(method, path, body=body, headers=headers)
            sock = conn.sock
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("request timed out")
            if sock is not None:
                sock.settimeout(remaining)
            resp = conn.getresponse()

            if drop_body_on_status is not None and resp.status == drop_body_on_status:
                return resp.status, b""

            chunks: list[bytes] = []
            total = 0
            while not resp.isclosed():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("request timed out")
                if sock is not None and sock.fileno() != -1:
                    sock.settimeout(remaining)
                chunk = resp.read1(_READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise _ResponseSizeError("response exceeded maximum allowed size")
                chunks.append(chunk)

            if resp.length is not None and resp.length > 0:
                raise http.client.IncompleteRead(b"".join(chunks), resp.length)

            return resp.status, b"".join(chunks)
        finally:
            if resp is not None:
                resp.close()
            conn.close()

    def _check_rule(self) -> tuple[RuleVerdict, str]:
        path = (
            f"/api/v1/namespaces/{self.config.namespace}"
            f"/serviceaccounts/{self.config.service_account}/token"
        )
        req_body = json.dumps(
            {
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "TokenRequest",
                "spec": {
                    "audiences": [self.config.audience],
                    "expirationSeconds": 600,
                },
            }
        ).encode("utf-8")
        status, resp_body = self._https_request(
            "POST",
            path,
            body=req_body,
            content_type="application/json",
            max_bytes=_MAX_STATUS_BYTES,
            drop_body_on_status=201,
        )
        ans = classify_rule_answer(
            status,
            resp_body,
            policy=self.config.policy,
            binding=self.config.binding,
        )
        return ans.verdict, ans.reason

    def _fetch_keys(self) -> tuple[bytes, list[str]]:
        status, resp_body = self._https_request(
            "GET",
            "/openid/v1/jwks",
            max_bytes=_MAX_JWKS_BYTES,
        )
        if 300 <= status < 400:
            raise _JWKSError(f"HTTP {status}: unexpected redirect")
        if status != 200:
            raise _JWKSError(f"HTTP {status}")
        return _validate_jwks(resp_body)

    def run_once(self) -> float:
        """Execute one round of rule check and JWKS fetch; return next sleep seconds."""
        now = self._clock()
        rule_ok = False
        keys_ok = False

        # Job 1: verify admission rule
        try:
            verdict, reason = self._check_rule()
        except Exception as exc:  # noqa: BLE001 — unexpected errors must not crash the guard
            verdict = RuleVerdict.UNKNOWN
            reason = _describe_error(exc)

        if verdict is RuleVerdict.REFUSED:
            rule_ok = True
            if self._rule_errors.clear():
                logger.info("Token admission rule check recovered")
            self._last_201_log = None
            with self._lock:
                self._rule_state = "refused"
                if self._keys_ready:
                    self._started = True
                    self._ready = True
                change_gen = self._change_generation
            self._persist_state("refused", change_gen)
            if change_gen and (
                self._last_change_n_log is None
                or (now - self._last_change_n_log) >= ERROR_REPEAT_SECONDS
            ):
                self._last_change_n_log = now
                logger.error(
                    "The token admission rule was missing: change N in a second "
                    'deploy (see "Restoring the rule" in charts/platform/README.md)'
                )
        elif verdict is RuleVerdict.ISSUED:
            self._rule_errors.clear()
            self._last_change_n_log = None
            with self._lock:
                self._rule_state = "issued"
                self._started = False
                self._ready = False
                self._change_generation = True
            self._persist_state("issued", True)
            if (
                self._last_201_log is None
                or (now - self._last_201_log) >= ERROR_REPEAT_SECONDS
            ):
                self._last_201_log = now
                logger.error(
                    "Token admission rule is missing or warn-only (HTTP 201); "
                    'marking not ready. Follow "Restoring the rule" in '
                    "charts/platform/README.md and change N in a second deploy"
                )
        else:
            level = self._rule_errors.record(reason, now)
            if level is not None:
                logger.log(level, "Token admission rule status unknown: %s", reason)

        if self._stop.is_set():
            return FAST_INTERVAL_SECONDS

        # Job 2: fetch JWKS keys
        try:
            jwks_bytes, unsupported = self._fetch_keys()
            _atomic_write(self.config.keys_file, jwks_bytes, mode=0o644)
            keys_ok = True
            unsupported_tuple = tuple(unsupported)
            if unsupported_tuple and unsupported_tuple != self._last_unsupported_curves:
                logger.warning(
                    "JWKS contains key(s) Temporal does not accept: %s",
                    ", ".join(unsupported_tuple),
                )
            self._last_unsupported_curves = unsupported_tuple
            if self._keys_errors.clear():
                logger.info("JWKS key fetch recovered")
            with self._lock:
                self._keys_ready = True
                if self._rule_state == "refused":
                    self._started = True
                    self._ready = True
        except Exception as exc:  # noqa: BLE001 — unexpected errors must not crash the guard
            key_reason = _describe_error(exc)
            level = self._keys_errors.record(key_reason, now)
            if level is not None:
                logger.log(level, "JWKS key fetch failed: %s", key_reason)

        with self._lock:
            self._last_completed_round = self._clock()
            healthy = self._started and self._ready and rule_ok and keys_ok

        return NORMAL_INTERVAL_SECONDS if healthy else FAST_INTERVAL_SECONDS

    def start_http_server(self) -> None:
        guard = self

        class ProbeHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = _PROBE_SOCKET_TIMEOUT_SECONDS

            @override
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _respond(self, code: int, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/started":
                    ok = guard.is_started
                    self._respond(
                        200 if ok else 503, b"ok\n" if ok else b"not started\n"
                    )
                elif self.path == "/ready":
                    ok = guard.is_ready
                    self._respond(200 if ok else 503, b"ok\n" if ok else b"not ready\n")
                elif self.path == "/alive":
                    ok = guard.is_alive
                    self._respond(200 if ok else 503, b"ok\n" if ok else b"stale\n")
                else:
                    self._respond(404, b"not found\n")

            def do_HEAD(self) -> None:
                self.do_GET()

        class _Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True
            _slots = threading.BoundedSemaphore(_MAX_PROBE_CONNECTIONS)

            @override
            def process_request(self, request: Any, client_address: Any) -> None:
                if not self._slots.acquire(blocking=False):
                    self.shutdown_request(request)
                    return
                try:
                    super().process_request(request, client_address)
                except Exception:
                    self._slots.release()
                    raise

            @override
            def process_request_thread(self, request: Any, client_address: Any) -> None:
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    self._slots.release()

        self._server = _Server((self.config.bind_host, self.config.port), ProbeHandler)
        self._server_thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.2},
            daemon=True,
        )
        self._server_thread.start()

    def stop_http_server(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._server_thread is not None:
            self._server_thread.join(timeout=2.0)
            self._server_thread = None

    def request_stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        self.start_http_server()
        try:
            while not self._stop.is_set():
                try:
                    interval = self.run_once()
                except Exception as exc:  # noqa: BLE001 — loop must keep running
                    logger.error(
                        "Unexpected error in guard loop: %s",
                        type(exc).__name__,
                    )
                    interval = FAST_INTERVAL_SECONDS
                self._stop.wait(interval)
        finally:
            self.stop_http_server()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m temporal_access.token_guard",
        description=(
            "Guard sidecar for Temporal's Kubernetes token admission rule and JWKS keys."
        ),
    )
    parser.add_argument(
        "--audience",
        required=True,
        help="Forbidden probe audience to request (e.g. <frontend>.<ns>.svc/rule-check)",
    )
    parser.add_argument(
        "--policy",
        required=True,
        help="Expected ValidatingAdmissionPolicy name",
    )
    parser.add_argument(
        "--binding",
        required=True,
        help="Expected ValidatingAdmissionPolicyBinding name",
    )
    parser.add_argument(
        "--namespace",
        required=True,
        help="Namespace of the guard's ServiceAccount",
    )
    parser.add_argument(
        "--service-account",
        required=True,
        help="ServiceAccount name used for the probe TokenRequest",
    )
    parser.add_argument(
        "--keys-file",
        required=True,
        type=Path,
        help="Destination path for the fetched JWKS file",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"HTTP probe listen port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--api-server",
        default=DEFAULT_API_SERVER,
        help=f"Kubernetes API server HTTPS URL (default: {DEFAULT_API_SERVER})",
    )
    parser.add_argument(
        "--token-file",
        type=Path,
        default=DEFAULT_TOKEN_FILE,
        help=f"Path to the guard's ServiceAccount token (default: {DEFAULT_TOKEN_FILE})",
    )
    parser.add_argument(
        "--ca-file",
        type=Path,
        default=DEFAULT_CA_FILE,
        help=f"Path to the cluster CA bundle (default: {DEFAULT_CA_FILE})",
    )
    return parser


def parse_args(argv: Sequence[str] | None = None) -> GuardConfig:
    parser = build_parser()
    ns = parser.parse_args(argv)
    if not (1 <= ns.port <= 65535):
        parser.error("--port must be between 1 and 65535")
    try:
        return GuardConfig(
            audience=ns.audience,
            policy=ns.policy,
            binding=ns.binding,
            namespace=ns.namespace,
            service_account=ns.service_account,
            keys_file=ns.keys_file,
            port=ns.port,
            api_server=ns.api_server,
            token_file=ns.token_file,
            ca_file=ns.ca_file,
        )
    except ValueError as exc:
        parser.error(str(exc))


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    config = parse_args(argv)
    guard = TokenGuard(config)

    def _handle_signal(_signum: int, _frame: Any) -> None:
        guard.request_stop()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    guard.run_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
