"""Unit tests for temporal_access.rule_answer and temporal_access.token_guard."""

import base64
import http.client
import json
import logging
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, Self, cast, override

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from temporal_access import token_guard as token_guard_mod
from temporal_access.rule_answer import RuleVerdict, classify_rule_answer, safe_label
from temporal_access.token_guard import (
    _MAX_JWKS_BYTES,
    _MAX_PROBE_CONNECTIONS,
    _MAX_STATE_BYTES,
    _MAX_STATUS_BYTES,
    _MAX_TOKEN_BYTES,
    ALIVE_STALE_SECONDS,
    ERROR_ESCALATE_SECONDS,
    ERROR_REPEAT_SECONDS,
    FAST_INTERVAL_SECONDS,
    NORMAL_INTERVAL_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    GuardConfig,
    TokenGuard,
    _atomic_write,
    _CAFileError,
    _describe_error,
    _JWKSError,
    _validate_jwks,
    build_parser,
    parse_args,
)

POLICY = "platform-temporal-tokens-abcd1234"
BINDING = "platform-temporal-tokens-abcd1234"
AUDIENCE = "platform-temporal-frontend.platform.svc/rule-check"
NAMESPACE = "platform"
SERVICE_ACCOUNT = "platform-temporal-guard"


def _recorded_refusal(
    policy: str = POLICY,
    binding: str = BINDING,
    account: str = SERVICE_ACCOUNT,
    detail: str = 'this account may not have this permission in Temporal, or not for this requester; see charts/platform/README.md, "Tokens for Temporal"',
) -> bytes:
    """Exact Kubernetes Status JSON recorded from OpenShift 5.1 / K8s 1.37."""
    payload: dict[str, Any] = {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": (
            f'serviceaccounts "{account}" is forbidden: '
            f"ValidatingAdmissionPolicy '{policy}' with binding '{binding}' "
            f"denied request: {detail}"
        ),
        "reason": "Forbidden",
        "details": {"name": account, "kind": "serviceaccounts"},
        "code": 403,
    }
    return json.dumps(payload).encode("utf-8")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _rsa_jwk(kid: str = "rsa-1") -> dict[str, Any]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = key.public_key().public_numbers()
    n_bytes = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
    e_bytes = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
    return {
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": kid,
        "n": _b64url(n_bytes),
        "e": _b64url(e_bytes),
    }


def _ec_jwk(curve: ec.EllipticCurve, crv_name: str, kid: str) -> dict[str, Any]:
    key = ec.generate_private_key(curve)
    pub = key.public_key().public_numbers()
    size = (curve.key_size + 7) // 8
    return {
        "kty": "EC",
        "crv": crv_name,
        "use": "sig",
        "kid": kid,
        "x": _b64url(pub.x.to_bytes(size, "big")),
        "y": _b64url(pub.y.to_bytes(size, "big")),
    }


def _jwks_bytes(*keys: dict[str, Any]) -> bytes:
    return json.dumps({"keys": list(keys)}).encode("utf-8")


class _TestCA:
    """Self-signed CA issuing TLS server certificates for 127.0.0.1."""

    def __init__(self, cn: str) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = datetime.now(UTC)
        self.cert = (
            x509.CertificateBuilder()
            .subject_name(self.subject)
            .issuer_name(self.subject)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=True, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        self.ca_pem = self.cert.public_bytes(serialization.Encoding.PEM)

    def issue_server(self, directory: Path, prefix: str = "srv") -> tuple[Path, Path]:
        srv_key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.key.public_key()
                ),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        cert_path = directory / f"{prefix}.crt"
        key_path = directory / f"{prefix}.key"
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(
            srv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return cert_path, key_path


@dataclass
class _StubResponse:
    status: int
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    truncate: bool = False
    hang_event: threading.Event | None = None
    hang_body_event: threading.Event | None = None
    drip_delay: float = 0.0
    pre_body_delay: float = 0.0
    request_arrived: threading.Event | None = None


class _FakeAPIServer:
    """Local HTTPS server replaying Kubernetes TokenRequest and JWKS responses."""

    def __init__(self, ca: _TestCA, tmp_path: Path, name: str = "api") -> None:
        self.lock = threading.Lock()
        self.token_response: _StubResponse = _StubResponse(
            403, _recorded_refusal(), {"Content-Type": "application/json"}
        )
        self.jwks_response: _StubResponse = _StubResponse(
            200, _jwks_bytes(_rsa_jwk("key-1")), {"Content-Type": "application/json"}
        )
        self.requests: list[dict[str, Any]] = []
        self.cert_path, self.key_path = ca.issue_server(tmp_path, prefix=name)
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            @override
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req_body = self.rfile.read(length) if length > 0 else b""
                with parent.lock:
                    parent.requests.append(
                        {
                            "method": method,
                            "path": self.path,
                            "auth": self.headers.get("Authorization"),
                            "accept": self.headers.get("Accept"),
                            "body": req_body,
                        }
                    )
                    if method == "POST" and self.path.endswith("/token"):
                        resp = parent.token_response
                    elif method == "GET" and self.path == "/openid/v1/jwks":
                        resp = parent.jwks_response
                    else:
                        resp = _StubResponse(404, b"not found")

                if resp.request_arrived is not None:
                    resp.request_arrived.set()
                if resp.hang_event is not None:
                    resp.hang_event.wait(timeout=30.0)
                    return

                self.send_response(resp.status)
                for k, v in resp.headers.items():
                    self.send_header(k, v)
                if resp.truncate:
                    self.send_header("Content-Length", str(len(resp.body) + 100))
                else:
                    self.send_header("Content-Length", str(len(resp.body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if resp.pre_body_delay > 0.0:
                    if resp.hang_body_event is not None:
                        if resp.hang_body_event.wait(timeout=resp.pre_body_delay):
                            return
                    else:
                        time.sleep(resp.pre_body_delay)
                if resp.hang_body_event is not None and resp.drip_delay == 0.0:
                    resp.hang_body_event.wait(timeout=30.0)
                    return
                if resp.drip_delay > 0.0:
                    with suppress(OSError):
                        for idx in range(len(resp.body)):
                            if (
                                resp.hang_body_event is not None
                                and resp.hang_body_event.is_set()
                            ):
                                break
                            self.wfile.write(resp.body[idx : idx + 1])
                            self.wfile.flush()
                            if resp.hang_body_event is not None:
                                if resp.hang_body_event.wait(timeout=resp.drip_delay):
                                    break
                            else:
                                time.sleep(resp.drip_delay)
                    return
                if resp.body:
                    with suppress(OSError):
                        self.wfile.write(resp.body)
                        self.wfile.flush()

            def do_POST(self) -> None:
                self._handle("POST")

            def do_GET(self) -> None:
                self._handle("GET")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.cert_path), str(self.key_path))
        self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.url = f"https://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5.0)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


class _ManualClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(scope="module")
def test_ca() -> _TestCA:
    return _TestCA("test-cluster-ca")


@pytest.fixture(scope="module")
def other_ca() -> _TestCA:
    return _TestCA("untrusted-ca")


def _make_config(
    tmp_path: Path,
    ca: _TestCA,
    api_url: str,
    *,
    token_text: str = "guard-bearer-secret-token-xyz\n",
    port: int = 0,
    request_timeout: float = REQUEST_TIMEOUT_SECONDS,
) -> GuardConfig:
    tmp_path.mkdir(parents=True, exist_ok=True)
    ca_file = tmp_path / "ca.crt"
    ca_file.write_bytes(ca.ca_pem)
    token_file = tmp_path / "token"
    token_file.write_text(token_text, encoding="utf-8")
    keys_file = tmp_path / "keys" / "jwks.json"
    keys_file.parent.mkdir(parents=True, exist_ok=True)
    return GuardConfig(
        audience=AUDIENCE,
        policy=POLICY,
        binding=BINDING,
        namespace=NAMESPACE,
        service_account=SERVICE_ACCOUNT,
        keys_file=keys_file,
        port=port,
        api_server=api_url,
        token_file=token_file,
        ca_file=ca_file,
        request_timeout=request_timeout,
    )


def _probe(port: int, path: str) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. rule_answer.py pure function tests
# ---------------------------------------------------------------------------


def test_rule_answer_exact_recorded_refusal() -> None:
    ans = classify_rule_answer(403, _recorded_refusal(), policy=POLICY, binding=BINDING)
    assert ans.verdict is RuleVerdict.REFUSED
    assert ans.other_policy is None


def test_rule_answer_201_is_issued_and_never_echoes_body() -> None:
    # Assembled at runtime so secret scanning finds no literal JWT header in source.
    secret = ".".join(("ey" + "JhbGciOiJSUzI1NiJ9", "ISSUED_SECRET_TOKEN", "sig"))
    body = json.dumps({"status": {"token": secret}}).encode("utf-8")
    ans = classify_rule_answer(201, body, policy=POLICY, binding=BINDING)
    assert ans.verdict is RuleVerdict.ISSUED
    assert secret not in ans.reason


def test_rule_answer_prefix_matching_policy_or_binding_does_not_count() -> None:
    prefix_policy = f"{POLICY}-extra"
    ans1 = classify_rule_answer(
        403,
        _recorded_refusal(policy=prefix_policy, binding=BINDING),
        policy=POLICY,
        binding=BINDING,
    )
    assert ans1.verdict is RuleVerdict.UNKNOWN
    assert ans1.other_policy == prefix_policy
    assert prefix_policy in ans1.reason

    prefix_binding = f"{BINDING}-2"
    ans2 = classify_rule_answer(
        403,
        _recorded_refusal(policy=POLICY, binding=prefix_binding),
        policy=POLICY,
        binding=BINDING,
    )
    assert ans2.verdict is RuleVerdict.UNKNOWN
    assert prefix_binding in ans2.reason


def test_rule_answer_other_policy_smuggling_our_text_does_not_count() -> None:
    smuggled = f"ValidatingAdmissionPolicy '{POLICY}' with binding '{BINDING}' denied request: spoof"
    ans = classify_rule_answer(
        403,
        _recorded_refusal(
            policy="other-policy", binding="other-binding", detail=smuggled
        ),
        policy=POLICY,
        binding=BINDING,
    )
    assert ans.verdict is RuleVerdict.UNKNOWN
    assert ans.other_policy == "other-policy"
    assert "other-policy" in ans.reason


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (
            403,
            json.dumps(
                {
                    "kind": "Status",
                    "status": "Failure",
                    "reason": "Forbidden",
                    "code": 403,
                    "message": 'serviceaccounts "guard" is forbidden: User "x" cannot create resource "serviceaccounts/token"',
                }
            ).encode(),
        ),
        (403, b"not json"),
        (422, _recorded_refusal()),
        (429, b"too many requests"),
        (500, b"internal error"),
        (
            503,
            b"The apiserver hasn't been fully initialized yet, please try again later.",
        ),
        (302, b""),
        (200, b"{}"),
    ],
)
def test_rule_answer_other_statuses_are_unknown(status: int, body: bytes) -> None:
    ans = classify_rule_answer(status, body, policy=POLICY, binding=BINDING)
    assert ans.verdict is RuleVerdict.UNKNOWN


# ---------------------------------------------------------------------------
# 2. Startup, readiness, and state transitions
# ---------------------------------------------------------------------------


def test_startup_requires_both_refusal_and_key_file(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        # First: refusal works, keys return 500 -> neither started nor ready,
        # state persisted as "refused", keys file absent.
        api.jwks_response = _StubResponse(500, b"error")
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert not guard.is_started
        assert not guard.is_ready
        assert json.loads(cfg.state_file.read_text())["rule"] == "refused"
        assert not cfg.keys_file.exists()

        # Second: keys endpoint healthy, rule returns 503 -> still neither started
        # nor ready on fresh guard, and keys are NOT fetched/written before rule verifies.
        (tmp_path / "g2").mkdir(exist_ok=True)
        cfg2 = _make_config(tmp_path / "g2", test_ca, api.url)
        api.requests.clear()
        api.token_response = _StubResponse(503, b"starting")
        api.jwks_response = _StubResponse(200, _jwks_bytes(_rsa_jwk("k1")))
        guard2 = TokenGuard(cfg2)
        guard2.run_once()
        assert not guard2.is_started
        assert not guard2.is_ready
        assert not cfg2.state_file.exists()
        assert not cfg2.keys_file.exists()
        assert not any(r["path"] == "/openid/v1/jwks" for r in api.requests)

        # Third: both work -> started, ready, and keys written.
        api.token_response = _StubResponse(403, _recorded_refusal())
        guard2.run_once()
        assert guard2.is_started
        assert guard2.is_ready
        assert cfg2.keys_file.is_file()


def test_ready_to_201_to_not_ready_to_refusal_to_ready_and_logs_change_n(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _ManualClock()
    # Assembled at runtime so secret scanning finds no literal JWT header in source.
    issued_secret = ".".join(
        ("ey" + "JhbGciOiJSUzI1NiJ9", "ISSUED_TOKEN_SHOULD_NOT_LEAK", "sig")
    )
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg, clock=clock)

        with caplog.at_level(logging.INFO, logger="temporal_access.token_guard"):
            # Initial healthy round
            interval = guard.run_once()
            assert guard.is_started and guard.is_ready
            assert interval == NORMAL_INTERVAL_SECONDS

            # 201 -> not ready, logs "Restoring the rule", fast retry
            api.token_response = _StubResponse(
                201,
                json.dumps({"status": {"token": issued_secret}}).encode("utf-8"),
            )
            clock.advance(60.0)
            interval = guard.run_once()
            assert not guard.is_ready
            assert interval == FAST_INTERVAL_SECONDS
            assert any(
                r.levelno == logging.ERROR and "Restoring the rule" in r.message
                for r in caplog.records
            )

            # API server goes away while not ready -> stays not ready
            api.token_response = _StubResponse(503, b"starting")
            clock.advance(5.0)
            guard.run_once()
            assert not guard.is_ready

            # Rule returns -> ready again, logs "change N" as ERROR
            caplog.clear()
            api.token_response = _StubResponse(403, _recorded_refusal())
            clock.advance(5.0)
            interval = guard.run_once()
            assert guard.is_ready
            assert interval == NORMAL_INTERVAL_SECONDS
            assert any(
                r.levelno == logging.ERROR and "change N" in r.message
                for r in caplog.records
            )

            # Keeps logging "change N" every 10 minutes
            caplog.clear()
            clock.advance(60.0)
            guard.run_once()
            assert not any("change N" in r.message for r in caplog.records)

            clock.advance(ERROR_REPEAT_SECONDS)
            guard.run_once()
            assert any(
                r.levelno == logging.ERROR and "change N" in r.message
                for r in caplog.records
            )

            # API server goes away while ready -> stays ready
            api.token_response = _StubResponse(503, b"starting")
            clock.advance(60.0)
            guard.run_once()
            assert guard.is_ready

        assert issued_secret not in caplog.text
        assert "guard-bearer-secret-token-xyz" not in caplog.text


# ---------------------------------------------------------------------------
# 3. Restart while API server is away
# ---------------------------------------------------------------------------


def _dead_api_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"https://127.0.0.1:{port}"


def test_restart_while_api_away_restores_refused_state(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        first = TokenGuard(cfg)
        first.run_once()
        assert first.is_started and first.is_ready

    # Restart against an unreachable API server using the same keys/state dir
    cfg_down = replace(cfg, port=0, api_server=_dead_api_url())
    restarted = TokenGuard(cfg_down)
    assert restarted.is_started and restarted.is_ready
    restarted.run_once()
    assert restarted.is_started and restarted.is_ready


@pytest.mark.parametrize("case", ["state_201", "no_state", "corrupt_state", "no_keys"])
def test_restart_while_api_away_fails_closed(
    tmp_path: Path, test_ca: _TestCA, case: str
) -> None:
    cfg = _make_config(tmp_path, test_ca, _dead_api_url())
    state_file = cfg.state_file

    if case == "state_201":
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        state_file.write_text(
            json.dumps({"rule": "issued", "change_generation": True}), encoding="utf-8"
        )
    elif case == "no_state":
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
    elif case == "corrupt_state":
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        state_file.write_text("{not valid json", encoding="utf-8")
    elif case == "no_keys":
        state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": False}),
            encoding="utf-8",
        )

    guard = TokenGuard(cfg)
    assert not guard.is_started
    assert not guard.is_ready
    guard.run_once()
    assert not guard.is_started
    assert not guard.is_ready


# ---------------------------------------------------------------------------
# 4. Loop resilience and /alive probe
# ---------------------------------------------------------------------------


def test_unexpected_exception_does_not_end_loop_and_hides_message(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _ManualClock()
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg, clock=clock)
        leaked_msg = "SUPER_SECRET_HEADER_LEAK_12345"

        def boom() -> Any:
            raise RuntimeError(leaked_msg)

        monkeypatch.setattr(guard, "_check_rule", boom)
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            interval = guard.run_once()
        assert interval == FAST_INTERVAL_SECONDS
        assert "RuntimeError" in caplog.text
        assert leaked_msg not in caplog.text
        assert guard.is_alive


def test_alive_turns_503_after_5_minutes_without_round_and_stays_200_when_api_away(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    clock = _ManualClock(start=1000.0)
    cfg = _make_config(tmp_path, test_ca, _dead_api_url())
    guard = TokenGuard(cfg, clock=clock)
    guard.start_http_server()
    try:
        port = guard.server_port
        assert _probe(port, "/alive")[0] == 200
        assert _probe(port, "/started")[0] == 503
        assert _probe(port, "/ready")[0] == 503

        # API server is away, but rounds keep completing -> /alive stays 200
        clock.advance(200.0)
        guard.run_once()
        assert _probe(port, "/alive")[0] == 200

        clock.advance(200.0)
        guard.run_once()
        assert _probe(port, "/alive")[0] == 200

        # No round completes for 5 minutes -> /alive turns 503
        clock.advance(ALIVE_STALE_SECONDS)
        assert _probe(port, "/alive")[0] == 503
    finally:
        guard.stop_http_server()


# ---------------------------------------------------------------------------
# 5. Other policy, prefix policy, and error escalation (Jobs 1 and 2)
# ---------------------------------------------------------------------------


def test_other_policy_and_prefix_policy_logged_and_not_counted(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)

        api.token_response = _StubResponse(
            403, _recorded_refusal(policy=f"{POLICY}-other", binding=f"{BINDING}-other")
        )
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert f"{POLICY}-other" in caplog.text

        caplog.clear()
        api.token_response = _StubResponse(
            403,
            _recorded_refusal(policy="unrelated-policy", binding="unrelated-binding"),
        )
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert "unrelated-policy" in caplog.text


def test_connection_failure_names_kube_api_server_cidrs_and_escalates_at_15m(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _ManualClock(start=1000.0)
    cfg = _make_config(tmp_path, test_ca, _dead_api_url())
    guard = TokenGuard(cfg, clock=clock)

    with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
        guard.run_once()
        assert any(
            r.levelno == logging.WARNING
            and "networkPolicy.kubeApiServer.cidrs" in r.message
            for r in caplog.records
        )

        # Within 10 minutes, same reason is not spammed
        caplog.clear()
        clock.advance(60.0)
        guard.run_once()
        assert not caplog.records

        # At 10 minutes, logged again as WARNING
        clock.advance(ERROR_REPEAT_SECONDS)
        guard.run_once()
        assert any(r.levelno == logging.WARNING for r in caplog.records)

        # Past 15 minutes, escalates to ERROR
        caplog.clear()
        clock.advance(ERROR_ESCALATE_SECONDS)
        guard.run_once()
        assert any(
            r.levelno == logging.ERROR
            and "networkPolicy.kubeApiServer.cidrs" in r.message
            for r in caplog.records
        )


def test_keys_refused_for_longer_logs_error_and_keeps_old_file(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _ManualClock(start=1000.0)
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg, clock=clock)
        guard.run_once()
        original = cfg.keys_file.read_bytes()

        # Rule check stays fine, keys return 403 for > 15 minutes
        api.jwks_response = _StubResponse(403, b"forbidden")
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            clock.advance(60.0)
            guard.run_once()
            assert any(r.levelno == logging.WARNING for r in caplog.records)

            caplog.clear()
            clock.advance(ERROR_ESCALATE_SECONDS + 1.0)
            guard.run_once()
            assert any(r.levelno == logging.ERROR for r in caplog.records)

        assert cfg.keys_file.read_bytes() == original
        assert guard.is_ready


# ---------------------------------------------------------------------------
# 6. JWKS validation, curves, atomic replacement, and redirects
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("bad_response", "expect_log"),
    [
        (_StubResponse(500, b"<html>error</html>"), None),
        (_StubResponse(200, b'{"keys": []}'), None),
        (_StubResponse(200, _jwks_bytes({**_rsa_jwk("k"), "kid": ""})), None),
        (
            _StubResponse(200, _jwks_bytes(_ec_jwk(ec.SECP384R1(), "P-384", "ec-384"))),
            "P-384",
        ),
        (_StubResponse(200, _jwks_bytes(_rsa_jwk("cut")), truncate=True), None),
    ],
)
def test_bad_jwks_leaves_old_file_intact(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    bad_response: _StubResponse,
    expect_log: str | None,
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        old_bytes = cfg.keys_file.read_bytes()
        old_inode = cfg.keys_file.stat().st_ino

        api.jwks_response = bad_response
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()

        assert cfg.keys_file.read_bytes() == old_bytes
        assert cfg.keys_file.stat().st_ino == old_inode
        if expect_log is not None:
            assert expect_log in caplog.text


def test_new_valid_key_replaces_file_atomically(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        old_inode = cfg.keys_file.stat().st_ino
        assert json.loads(cfg.keys_file.read_text())["keys"][0]["kid"] == "key-1"

        p256 = _ec_jwk(ec.SECP256R1(), "P-256", "ec-p256-2")
        api.jwks_response = _StubResponse(200, _jwks_bytes(p256))
        guard.run_once()

        assert cfg.keys_file.stat().st_ino != old_inode
        assert json.loads(cfg.keys_file.read_text())["keys"][0]["kid"] == "ec-p256-2"
        # No leftover temporary files
        leftovers = [
            p.name for p in cfg.keys_file.parent.iterdir() if p.name.endswith(".tmp")
        ]
        assert leftovers == []


def test_redirect_leaves_old_key_file_and_second_host_gets_no_request(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with (
        _FakeAPIServer(test_ca, tmp_path, name="api") as api,
        _FakeAPIServer(test_ca, tmp_path, name="second") as second,
    ):
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        old_bytes = cfg.keys_file.read_bytes()

        api.jwks_response = _StubResponse(
            302, b"", {"Location": f"{second.url}/openid/v1/jwks"}
        )
        api.token_response = _StubResponse(
            307, b"", {"Location": f"{second.url}/steal-token"}
        )
        guard.run_once()

        assert cfg.keys_file.read_bytes() == old_bytes
        assert second.requests == []


# ---------------------------------------------------------------------------
# 7. TLS CA check, token reload, timeout, and token secrecy
# ---------------------------------------------------------------------------


def test_untrusted_ca_is_refused(
    tmp_path: Path,
    test_ca: _TestCA,
    other_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
) -> None:
    with _FakeAPIServer(other_ca, tmp_path, name="untrusted") as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert not guard.is_ready
        assert not cfg.keys_file.exists()
        assert api.requests == []
        assert "TLS certificate verification failed" in caplog.text


def test_token_file_is_reread_on_every_try(tmp_path: Path, test_ca: _TestCA) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url, token_text="token-one\n")
        guard = TokenGuard(cfg)
        guard.run_once()

        cfg.token_file.write_text("  token-two\n", encoding="utf-8")
        guard.run_once()

        auth_headers = [r["auth"] for r in api.requests]
        assert "Bearer token-one" in auth_headers
        assert "Bearer token-two" in auth_headers


@pytest.mark.parametrize(
    ("mode", "request_timeout"),
    [
        ("hang_headers", 0.3),
        ("slow_drip", 0.35),
        ("delay_then_stall", 0.8),
    ],
)
def test_request_timeout_enforced_across_hang_drip_and_stall(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    mode: str,
    request_timeout: float,
) -> None:
    """Proves total request_timeout is enforced on header hang, slow drip, and mid-body stall."""
    assert REQUEST_TIMEOUT_SECONDS == 12.0
    release = threading.Event()
    with _FakeAPIServer(test_ca, tmp_path) as api:
        try:
            if mode == "hang_headers":
                api.token_response = _StubResponse(200, b"", hang_event=release)
            elif mode == "slow_drip":
                api.jwks_response = _StubResponse(
                    200,
                    b"{" + b" " * 500 + b"}",
                    hang_body_event=release,
                    drip_delay=0.08,
                )
            else:
                api.jwks_response = _StubResponse(
                    200,
                    b"{" + b" " * 50,
                    hang_body_event=release,
                    pre_body_delay=0.5,
                    drip_delay=15.0,
                )
            cfg = _make_config(
                tmp_path, test_ca, api.url, request_timeout=request_timeout
            )
            guard = TokenGuard(cfg)
            t0 = time.monotonic()
            with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
                guard.run_once()
            elapsed = time.monotonic() - t0

            assert elapsed < 10.0
            assert not guard.is_started
            assert not cfg.keys_file.exists()
            assert "request timed out" in caplog.text
        finally:
            release.set()


def test_read_response_body_tightens_socket_timeout_per_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Proves _read_response_body updates sock.settimeout(remaining) on every read."""
    now = [100.0]
    monkeypatch.setattr(token_guard_mod.time, "monotonic", lambda: now[0])

    timeouts: list[float | None] = []

    class _FakeSock:
        def fileno(self) -> int:
            return 42

        def settimeout(self, value: float | None) -> None:
            timeouts.append(value)

    class _FakeResp:
        length: int | None = None

        def __init__(self, steps: list[tuple[float, bytes]]) -> None:
            self._steps = iter(steps)

        def isclosed(self) -> bool:
            return False

        def read1(self, _size: int) -> bytes:
            advance, chunk = next(self._steps, (0.0, b""))
            now[0] += advance
            return chunk

    body = token_guard_mod._read_response_body(
        cast("Any", _FakeResp([(0.5, b"{"), (0.6, b"}")])),
        cast("Any", _FakeSock()),
        deadline=102.0,
        max_bytes=1024,
    )
    assert body == b"{}"
    assert timeouts == [pytest.approx(2.0), pytest.approx(1.5), pytest.approx(0.9)]

    timeouts.clear()
    now[0] = 200.0
    with pytest.raises(TimeoutError, match="request timed out"):
        token_guard_mod._read_response_body(
            cast("Any", _FakeResp([(2.5, b"{")])),
            cast("Any", _FakeSock()),
            deadline=202.0,
            max_bytes=1024,
        )
    assert timeouts == [pytest.approx(2.0)]


@pytest.mark.parametrize(
    "bad_token",
    [
        "",
        "   \n  ",
        "secret-part-one\nsecret-part-two",
        "secret-part-one\r\nX-Injected: yes",
    ],
)
def test_guard_token_never_leaks_even_when_malformed_or_empty(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    bad_token: str,
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url, token_text=bad_token)
        guard = TokenGuard(cfg)
        with caplog.at_level(logging.DEBUG, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert "secret-part-one" not in caplog.text
        assert "secret-part-two" not in caplog.text
        assert "X-Injected" not in caplog.text
        assert api.requests == []


# ---------------------------------------------------------------------------
# 8. CLI arguments and SIGTERM handling
# ---------------------------------------------------------------------------


def test_cli_arguments_and_help() -> None:
    parser = build_parser()
    help_text = parser.format_help()
    for flag in (
        "--audience",
        "--policy",
        "--binding",
        "--namespace",
        "--service-account",
        "--keys-file",
        "--port",
        "--api-server",
        "--token-file",
        "--ca-file",
    ):
        assert flag in help_text

    cfg = parse_args(
        [
            "--audience",
            AUDIENCE,
            "--policy",
            POLICY,
            "--binding",
            BINDING,
            "--namespace",
            NAMESPACE,
            "--service-account",
            SERVICE_ACCOUNT,
            "--keys-file",
            "/run/temporal-token-keys/jwks.json",
            "--port",
            "8086",
            "--api-server",
            "https://kubernetes.default.svc",
            "--token-file",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "--ca-file",
            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        ]
    )
    assert cfg.port == 8086
    assert cfg.keys_file == Path("/run/temporal-token-keys/jwks.json")


def _spawn_guard(
    tmp_path: Path, ca: _TestCA, api_url: str, token_text: str
) -> tuple[subprocess.Popen[str], int]:
    ca_file = tmp_path / "ca.crt"
    ca_file.write_bytes(ca.ca_pem)
    token_file = tmp_path / "token"
    token_file.write_text(token_text, encoding="utf-8")
    keys_file = tmp_path / "keys" / "jwks.json"
    keys_file.parent.mkdir(parents=True, exist_ok=True)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        probe_port = s.getsockname()[1]

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "temporal_access.token_guard",
            "--audience",
            AUDIENCE,
            "--policy",
            POLICY,
            "--binding",
            BINDING,
            "--namespace",
            NAMESPACE,
            "--service-account",
            SERVICE_ACCOUNT,
            "--keys-file",
            str(keys_file),
            "--port",
            str(probe_port),
            "--api-server",
            api_url,
            "--token-file",
            str(token_file),
            "--ca-file",
            str(ca_file),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc, probe_port


def test_sigterm_ends_process_within_two_seconds(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        proc, probe_port = _spawn_guard(
            tmp_path, test_ca, api.url, "proc-secret-token-999\n"
        )
        try:
            # Wait until /ready responds 200
            deadline = time.monotonic() + 15.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    status, _ = _probe(probe_port, "/ready")
                    if status == 200:
                        ready = True
                        break
                except OSError:
                    pass
                time.sleep(0.05)
            assert ready, f"Guard never became ready (rc={proc.poll()})"

            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=2.0)
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0
            assert rc == 0
            out, err = proc.communicate(timeout=2.0)
            assert "proc-secret-token-999" not in out
            assert "proc-secret-token-999" not in err
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)


def test_request_payload_permissions_and_mixed_curves(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        # Encryption-only key is not usable for signing
        enc_only = {**_rsa_jwk("enc-1"), "use": "enc"}
        api.jwks_response = _StubResponse(200, _jwks_bytes(enc_only))
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert not guard.is_started
        assert not cfg.keys_file.exists()

        # Verify TokenRequest path and payload
        token_req = next(r for r in api.requests if r["method"] == "POST")
        assert (
            token_req["path"]
            == f"/api/v1/namespaces/{NAMESPACE}/serviceaccounts/{SERVICE_ACCOUNT}/token"
        )
        req_json = json.loads(token_req["body"].decode("utf-8"))
        assert req_json["spec"]["audiences"] == [AUDIENCE]
        assert req_json["spec"]["expirationSeconds"] == 600

        # Mixed RSA + P-384 writes keys, logs P-384 once, and sets file modes
        mixed = _jwks_bytes(
            _rsa_jwk("rsa-good"), _ec_jwk(ec.SECP384R1(), "P-384", "ec-384")
        )
        api.jwks_response = _StubResponse(200, mixed)
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
            assert guard.is_started and guard.is_ready
            assert (cfg.keys_file.stat().st_mode & 0o777) == 0o644
            assert (cfg.state_file.stat().st_mode & 0o777) == 0o600
            assert "P-384" in caplog.text

            # Second round with the same unsupported curve set does not re-log
            caplog.clear()
            guard.run_once()
            assert "P-384" not in caplog.text

            # Changing the unsupported curve set re-logs the new set
            caplog.clear()
            mixed_p521 = _jwks_bytes(
                _rsa_jwk("rsa-good"), _ec_jwk(ec.SECP521R1(), "P-521", "ec-521")
            )
            api.jwks_response = _StubResponse(200, mixed_p521)
            guard.run_once()
            assert "P-521" in caplog.text


def test_module_help_exits_zero() -> None:
    res = subprocess.run(
        [sys.executable, "-m", "temporal_access.token_guard", "--help"],
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert res.returncode == 0
    assert "--keys-file" in res.stdout
    assert "--token-file" in res.stdout
    assert "--ca-file" in res.stdout


def test_201_drops_body_unread_even_when_body_hangs(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    """Proves HTTP 201 never reads the response body (fails if drop_body_on_status is removed)."""
    release = threading.Event()
    with _FakeAPIServer(test_ca, tmp_path) as api:
        try:
            cfg = _make_config(tmp_path, test_ca, api.url, request_timeout=1.5)
            guard = TokenGuard(cfg)
            guard.run_once()
            assert guard.is_ready

            # 201 headers sent immediately, body hangs until release is set
            api.token_response = _StubResponse(
                201,
                b"x" * 100_000,
                hang_body_event=release,
            )
            t0 = time.monotonic()
            with caplog.at_level(logging.ERROR, logger="temporal_access.token_guard"):
                guard.run_once()
            elapsed = time.monotonic() - t0

            assert not guard.is_started
            assert not guard.is_ready
            assert elapsed < 0.8
            assert "Restoring the rule" in caplog.text
        finally:
            release.set()


def test_non_vap_webhook_spoofing_refusal_substring_is_unknown() -> None:
    spoof: dict[str, Any] = {
        "kind": "Status",
        "apiVersion": "v1",
        "metadata": {},
        "status": "Failure",
        "message": (
            'admission webhook "evil.example.com" denied the request: '
            f"x is forbidden: ValidatingAdmissionPolicy '{POLICY}' "
            f"with binding '{BINDING}' denied request: spoof"
        ),
        "reason": "Forbidden",
        "code": 403,
    }
    ans = classify_rule_answer(
        403, json.dumps(spoof).encode("utf-8"), policy=POLICY, binding=BINDING
    )
    assert ans.verdict is RuleVerdict.UNKNOWN


def test_restart_with_change_generation_true_keeps_logging_change_n(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": True}),
            encoding="utf-8",
        )
        restarted = TokenGuard(cfg)
        assert restarted.is_started and restarted.is_ready
        with caplog.at_level(logging.ERROR, logger="temporal_access.token_guard"):
            restarted.run_once()
        assert "change N" in caplog.text
        assert json.loads(cfg.state_file.read_text())["change_generation"] is True


@pytest.mark.parametrize(
    "case",
    [
        "corrupt_keys",
        "bad_schema",
        "oversized_keys",
        "oversized_state",
        "non_bool_change_generation",
    ],
)
def test_restart_with_corrupt_keys_or_bad_state_schema_fails_closed(
    tmp_path: Path, test_ca: _TestCA, case: str
) -> None:
    cfg = _make_config(tmp_path, test_ca, _dead_api_url())
    if case == "corrupt_keys":
        cfg.keys_file.write_bytes(b"not-json")
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": False}),
            encoding="utf-8",
        )
    elif case == "bad_schema":
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        cfg.state_file.write_text(
            json.dumps({"rule": "other", "change_generation": False}),
            encoding="utf-8",
        )
    elif case == "oversized_keys":
        cfg.keys_file.write_bytes(b" " * (_MAX_JWKS_BYTES + 1))
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": False}),
            encoding="utf-8",
        )
    elif case == "oversized_state":
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        cfg.state_file.write_bytes(b" " * (_MAX_STATE_BYTES + 1))
    else:
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": "true"}),
            encoding="utf-8",
        )
    guard = TokenGuard(cfg)
    assert not guard.is_started
    assert not guard.is_ready
    guard.run_once()
    assert not guard.is_started
    assert not guard.is_ready


def test_error_log_reason_change_escalation_and_recovery(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _ManualClock(start=1000.0)
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg, clock=clock)
        with caplog.at_level(logging.INFO, logger="temporal_access.token_guard"):
            api.token_response = _StubResponse(503, b"starting")
            guard.run_once()
            assert any(
                r.levelno == logging.WARNING and "HTTP 503" in r.message
                for r in caplog.records
            )

            # Reason change logs immediately even within 10 minutes
            caplog.clear()
            clock.advance(10.0)
            api.token_response = _StubResponse(429, b"slow down")
            guard.run_once()
            assert any(
                r.levelno == logging.WARNING and "HTTP 429" in r.message
                for r in caplog.records
            )

            # Repeat at 10 min logs WARNING
            caplog.clear()
            clock.advance(ERROR_REPEAT_SECONDS)  # t = +610s -> WARNING repeat
            guard.run_once()
            assert any(
                r.levelno == logging.WARNING and "HTTP 429" in r.message
                for r in caplog.records
            )

            # Escalation at 15 min logs ERROR even when < 10 min since last log
            caplog.clear()
            clock.advance(
                300.0
            )  # t = +910s (>= 900s, only 300s since last log) -> ERROR
            guard.run_once()
            assert any(
                r.levelno == logging.ERROR and "HTTP 429" in r.message
                for r in caplog.records
            )

            # Immediate next round after escalation does not spam ERROR
            caplog.clear()
            clock.advance(5.0)
            guard.run_once()
            assert not caplog.records

            # Recovery logs INFO
            caplog.clear()
            api.token_response = _StubResponse(403, _recorded_refusal())
            clock.advance(5.0)
            guard.run_once()
            assert any(
                r.levelno == logging.INFO and "recovered" in r.message
                for r in caplog.records
            )


def test_run_forever_survives_exception_and_probe_endpoints(
    tmp_path: Path, test_ca: _TestCA, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        real_run_once = guard.run_once
        calls = 0

        def flaky_run_once() -> float:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("transient-loop-crash")
            real_run_once()
            guard.request_stop()
            return 0.01

        monkeypatch.setattr(guard, "run_once", flaky_run_once)
        guard.start_http_server()
        try:
            port = guard.server_port
            assert _probe(port, "/unknown")[0] == 404
            # Exercise HEAD as well
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
            try:
                conn.request("HEAD", "/ready")
                resp = conn.getresponse()
                assert resp.status == 503
                assert resp.read() == b""
            finally:
                conn.close()
        finally:
            guard.stop_http_server()

        # Now run_forever: first iteration raises, second succeeds and stops
        t = threading.Thread(target=guard.run_forever, daemon=True)
        t.start()
        t.join(timeout=10.0)
        assert not t.is_alive()
        assert calls == 2
        assert guard.is_started and guard.is_ready


# ---------------------------------------------------------------------------
# 9. Security, resilience, validation, and edge-case regression tests
# ---------------------------------------------------------------------------


def test_keys_not_fetched_or_written_while_rule_is_missing_201(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Proves Job 2 never fetches or refreshes keys when the admission rule returned 201."""
    with _FakeAPIServer(test_ca, tmp_path) as api:
        # Startup with 201: keys must never be fetched or written
        api.token_response = _StubResponse(201, b'{"status":{"token":"secret"}}')
        cfg = _make_config(tmp_path / "fresh", test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert not guard.is_started
        assert not guard.is_ready
        assert not cfg.keys_file.exists()
        assert not any(r["path"] == "/openid/v1/jwks" for r in api.requests)

        # Running healthy -> rule disappears (201): keys must not be refreshed while missing
        api.token_response = _StubResponse(403, _recorded_refusal())
        cfg2 = _make_config(tmp_path / "running", test_ca, api.url)
        guard2 = TokenGuard(cfg2)
        guard2.run_once()
        assert guard2.is_ready
        old_bytes = cfg2.keys_file.read_bytes()

        api.requests.clear()
        api.token_response = _StubResponse(201, b'{"status":{"token":"secret"}}')
        api.jwks_response = _StubResponse(200, _jwks_bytes(_rsa_jwk("rotated-key")))
        guard2.run_once()
        assert not guard2.is_ready
        assert cfg2.keys_file.read_bytes() == old_bytes
        assert not any(r["path"] == "/openid/v1/jwks" for r in api.requests)


def test_sigterm_during_hanging_request_ends_process_within_two_seconds(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Proves SIGTERM aborts an in-flight hanging HTTPS request within 2s (not 12s)."""
    arrived = threading.Event()
    release = threading.Event()
    with _FakeAPIServer(test_ca, tmp_path) as api:
        api.token_response = _StubResponse(
            200, b"", hang_event=release, request_arrived=arrived
        )
        proc, _probe_port = _spawn_guard(
            tmp_path, test_ca, api.url, "proc-secret-token-inflight\n"
        )
        try:
            assert arrived.wait(timeout=10.0), "Guard never sent TokenRequest"
            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=2.0)
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0
            assert rc == 0
            out, err = proc.communicate(timeout=2.0)
            assert "proc-secret-token-inflight" not in out
            assert "proc-secret-token-inflight" not in err
        finally:
            release.set()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5.0)


def test_missing_ca_file_reports_ca_error_not_network_policy(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        cfg = replace(cfg, ca_file=tmp_path / "does-not-exist.crt")
        guard = TokenGuard(cfg)
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert "cannot read CA file" in caplog.text
        assert "networkPolicy.kubeApiServer.cidrs" not in caplog.text


def test_persist_state_oserror_unlinks_stale_state_on_201_and_warns_on_refused(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert cfg.state_file.is_file()

        def fail_write(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("disk full")

        monkeypatch.setattr("temporal_access.token_guard._atomic_write", fail_write)

        # HTTP 201 with write failure -> stale state file removed so restart fails closed
        api.token_response = _StubResponse(201, b'{"status":{"token":"secret"}}')
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not cfg.state_file.exists()
        assert any(
            r.levelno == logging.ERROR and "removed stale state" in r.message
            for r in caplog.records
        )
        restarted = TokenGuard(replace(cfg, api_server=_dead_api_url()))
        assert not restarted.is_started
        assert not restarted.is_ready

        # HTTP 201 when both write and unlink fail -> accurate error log
        caplog.clear()
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": False}),
            encoding="utf-8",
        )
        orig_unlink = Path.unlink

        def fail_unlink(self: Path, missing_ok: bool = False) -> None:
            if self == cfg.state_file:
                raise OSError("read-only fs")
            orig_unlink(self, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", fail_unlink)
        with caplog.at_level(logging.ERROR, logger="temporal_access.token_guard"):
            guard.run_once()
        assert any(
            r.levelno == logging.ERROR
            and "could not remove stale state file" in r.message
            for r in caplog.records
        )

        # Refused with write failure -> WARNING logged
        caplog.clear()
        api.token_response = _StubResponse(403, _recorded_refusal())
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert any(
            r.levelno == logging.WARNING
            and "Could not persist guard state" in r.message
            for r in caplog.records
        )


def test_unchanged_keys_and_state_skip_redundant_atomic_writes(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        keys_ino = cfg.keys_file.stat().st_ino
        state_ino = cfg.state_file.stat().st_ino

        # Second identical round must not rewrite keys_file or state_file
        guard.run_once()
        assert cfg.keys_file.stat().st_ino == keys_ino
        assert cfg.state_file.stat().st_ino == state_ino


@pytest.mark.parametrize(
    ("kwargs", "expected_msg"),
    [
        ({"audience": ""}, "audience"),
        ({"audience": "has space"}, "audience"),
        ({"policy": "bad\nname"}, "policy"),
        ({"binding": ""}, "binding"),
        ({"namespace": "ns/sub"}, "namespace"),
        ({"namespace": ".."}, "namespace"),
        ({"service_account": "sa?x=1"}, "service-account"),
        ({"api_server": "http://kubernetes.default.svc"}, "api-server"),
        ({"api_server": "https://user@kubernetes.default.svc"}, "api-server"),
        ({"api_server": "https://kubernetes.default.svc/extra"}, "api-server"),
        ({"api_server": "https://kubernetes.default.svc?q=1"}, "api-server"),
        ({"port": -1}, "port"),
        ({"port": 65536}, "port"),
        ({"request_timeout": 0.0}, "request_timeout"),
    ],
)
def test_guard_config_validation_rejects_invalid_inputs(
    tmp_path: Path, kwargs: dict[str, Any], expected_msg: str
) -> None:
    base: dict[str, Any] = {
        "audience": AUDIENCE,
        "policy": POLICY,
        "binding": BINDING,
        "namespace": NAMESPACE,
        "service_account": SERVICE_ACCOUNT,
        "keys_file": tmp_path / "jwks.json",
    }
    base.update(kwargs)
    with pytest.raises(ValueError, match=expected_msg):
        GuardConfig(**base)


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--port", "0"],
        ["--port", "65536"],
        ["--api-server", "http://insecure.local"],
    ],
)
def test_parse_args_rejects_invalid_cli_flags(extra_args: list[str]) -> None:
    base = [
        "--audience",
        AUDIENCE,
        "--policy",
        POLICY,
        "--binding",
        BINDING,
        "--namespace",
        NAMESPACE,
        "--service-account",
        SERVICE_ACCOUNT,
        "--keys-file",
        "/run/temporal-token-keys/jwks.json",
    ]
    with pytest.raises(SystemExit):
        parse_args(base + extra_args)


@pytest.mark.parametrize(
    ("raw", "expected_substr", "forbidden_substr"),
    [
        (b"\xff\xfe", "not valid JSON", None),
        (b"[]", "no keys list", None),
        (b'{"keys": "not-a-list"}', "no keys list", None),
        (b'{"keys": ["not-a-dict"]}', "no usable", None),
        (_jwks_bytes({**_rsa_jwk("r1"), "alg": "RS384"}), "RS384", None),
        (_jwks_bytes({"kty": "RSA", "kid": "r2", "n": "abc"}), "no usable", None),
        (
            _jwks_bytes({**_ec_jwk(ec.SECP256R1(), "P-256", "e1"), "alg": "ES384"}),
            "ES384",
            None,
        ),
        (
            _jwks_bytes({"kty": "EC", "crv": "P-256", "kid": "e2", "x": "abc"}),
            "no usable",
            "P-256",
        ),
        (_jwks_bytes({"kty": "OKP", "kid": "o1"}), "OKP", None),
    ],
)
def test_validate_jwks_rejects_malformed_and_unsupported_keys(
    raw: bytes, expected_substr: str, forbidden_substr: str | None
) -> None:
    with pytest.raises(_JWKSError, match=expected_substr) as exc_info:
        _validate_jwks(raw)
    if forbidden_substr is not None:
        assert f"unsupported: {forbidden_substr}" not in str(exc_info.value)


def test_validate_jwks_accepts_omitted_use_and_rsa_omitted_alg() -> None:
    key = _rsa_jwk("rsa-minimal")
    key.pop("use")
    key.pop("alg")
    raw = _jwks_bytes(key)
    validated, unsupported = _validate_jwks(raw)
    assert validated == raw
    assert unsupported == []


def test_oversized_responses_rejected_fail_closed(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        old_bytes = cfg.keys_file.read_bytes()

        # Oversized 403 body alone
        api.token_response = _StubResponse(403, b"x" * (_MAX_STATUS_BYTES + 100))
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert (
            "Token admission rule status unknown: response exceeded maximum allowed size"
            in caplog.text
        )

        # Oversized JWKS body alone
        caplog.clear()
        api.token_response = _StubResponse(403, _recorded_refusal())
        api.jwks_response = _StubResponse(200, b"x" * (_MAX_JWKS_BYTES + 100))
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert (
            "JWKS key fetch failed: response exceeded maximum allowed size"
            in caplog.text
        )
        assert cfg.keys_file.read_bytes() == old_bytes


@pytest.mark.parametrize("case", ["missing", "directory", "oversized", "non_ascii"])
def test_read_token_error_branches(
    tmp_path: Path,
    test_ca: _TestCA,
    caplog: pytest.LogCaptureFixture,
    case: str,
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        if case == "missing":
            cfg.token_file.unlink()
        elif case == "directory":
            cfg.token_file.unlink()
            cfg.token_file.mkdir()
        elif case == "oversized":
            cfg.token_file.write_bytes(b"a" * (_MAX_TOKEN_BYTES + 1))
        else:
            cfg.token_file.write_bytes(b"\xff\xfe\xfd")

        guard = TokenGuard(cfg)
        with caplog.at_level(logging.WARNING, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert api.requests == []
        assert "token file" in caplog.text


def test_restart_with_issued_and_change_generation_false_forces_change_n(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
        cfg.state_file.write_text(
            json.dumps({"rule": "issued", "change_generation": False}),
            encoding="utf-8",
        )
        guard = TokenGuard(cfg)
        assert not guard.is_started
        assert not guard.is_ready
        with caplog.at_level(logging.ERROR, logger="temporal_access.token_guard"):
            guard.run_once()
        assert guard.is_ready
        assert "change N" in caplog.text
        assert json.loads(cfg.state_file.read_text())["change_generation"] is True


@pytest.mark.parametrize(
    ("field_name", "bad_value"),
    [
        ("kind", "Other"),
        ("status", "Success"),
        ("reason", "Unauthorized"),
        ("code", 200),
        ("message", None),
    ],
)
def test_classify_rule_answer_rejects_each_invalid_status_field(
    field_name: str, bad_value: Any
) -> None:
    payload = json.loads(_recorded_refusal().decode("utf-8"))
    payload[field_name] = bad_value
    ans = classify_rule_answer(
        403, json.dumps(payload).encode("utf-8"), POLICY, BINDING
    )
    assert ans.verdict is RuleVerdict.UNKNOWN
    assert ans.reason == "HTTP 403: non-Status forbidden response"


def test_classify_rule_answer_edge_cases() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        classify_rule_answer(403, b"{}", policy="", binding=BINDING)
    with pytest.raises(ValueError, match="non-empty"):
        classify_rule_answer(403, b"{}", policy=POLICY, binding="")

    assert (
        classify_rule_answer(403, b"\xff\xfe", POLICY, BINDING).verdict
        is RuleVerdict.UNKNOWN
    )
    assert (
        classify_rule_answer(403, b"[]", POLICY, BINDING).verdict is RuleVerdict.UNKNOWN
    )

    # Denial without trailing colon (exact end of string)
    no_colon = json.dumps(
        {
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": "Forbidden",
            "code": 403,
            "message": (
                f'serviceaccounts "{SERVICE_ACCOUNT}" is forbidden: '
                f"ValidatingAdmissionPolicy '{POLICY}' with binding '{BINDING}' denied request"
            ),
        }
    ).encode("utf-8")
    assert (
        classify_rule_answer(403, no_colon, POLICY, BINDING).verdict
        is RuleVerdict.REFUSED
    )

    # Same policy, different binding reports other_policy == POLICY
    diff_binding = classify_rule_answer(
        403, _recorded_refusal(policy=POLICY, binding="other-binding"), POLICY, BINDING
    )
    assert diff_binding.verdict is RuleVerdict.UNKNOWN
    assert diff_binding.other_policy == POLICY

    # safe_label strips control chars and truncates
    assert safe_label("a\nb\x00c\x7fd", max_len=3) == "abc"


def test_probe_server_connection_limit_and_slot_release(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    cfg = _make_config(tmp_path, test_ca, _dead_api_url())
    guard = TokenGuard(cfg)
    guard.start_http_server()
    held: list[socket.socket] = []
    try:
        port = guard.server_port
        for _ in range(_MAX_PROBE_CONNECTIONS):
            s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
            held.append(s)
        # Allow server thread to accept and acquire all slots
        time.sleep(0.25)

        # 17th connection should be closed promptly without hanging
        extra = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            extra.settimeout(1.0)
            try:
                data = extra.recv(16)
                assert data == b""
            except ConnectionResetError:
                pass
        finally:
            extra.close()

        for s in held:
            s.close()
        held.clear()

        # After releasing held sockets, /alive responds 200 again
        deadline = time.monotonic() + 3.0
        ok = False
        while time.monotonic() < deadline:
            try:
                if _probe(port, "/alive")[0] == 200:
                    ok = True
                    break
            except OSError:
                time.sleep(0.05)
        assert ok
    finally:
        for s in held:
            s.close()
        guard.stop_http_server()


def test_atomic_write_cleans_up_temp_file_on_replace_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "jwks.json"
    target.write_bytes(b"original")

    def fail_replace(_src: Any, _dst: Any) -> None:
        raise OSError("replace failed")

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        _atomic_write(target, b"replacement")

    assert target.read_bytes() == b"original"
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")] == []


def test_describe_error_covers_network_tls_and_http_types() -> None:
    assert "DNS resolution failed" in _describe_error(socket.gaierror(-2, "not known"))
    assert "TLS error" in _describe_error(ssl.SSLError("WRONG_VERSION_NUMBER"))
    assert "HTTP protocol error" in _describe_error(http.client.BadStatusLine("bad"))
    assert "cannot read CA file" in _describe_error(
        _CAFileError("cannot read CA file: missing")
    )


def test_201_log_rate_limit_and_stop_before_job2(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    clock = _ManualClock(start=1000.0)
    with _FakeAPIServer(test_ca, tmp_path) as api:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg, clock=clock)
        api.token_response = _StubResponse(201, b'{"status":{"token":"secret"}}')

        with caplog.at_level(logging.ERROR, logger="temporal_access.token_guard"):
            guard.run_once()
            assert len(caplog.records) == 1

            caplog.clear()
            clock.advance(30.0)
            guard.run_once()
            assert not caplog.records

            clock.advance(ERROR_REPEAT_SECONDS)
            guard.run_once()
            assert len(caplog.records) == 1

        # Request stop before run_once: skips Job 2 cleanly
        api.requests.clear()
        api.token_response = _StubResponse(403, _recorded_refusal())
        guard.request_stop()
        assert guard.run_once() == FAST_INTERVAL_SECONDS
        assert not any(r["path"] == "/openid/v1/jwks" for r in api.requests)


def test_sigterm_during_hanging_tls_handshake_ends_process_within_two_seconds(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Proves SIGTERM aborts a stalled TLS handshake (before ServerHello) within 2s."""
    connected = threading.Event()
    release = threading.Event()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    port = listener.getsockname()[1]

    def _accept_and_hang() -> None:
        try:
            conn, _addr = listener.accept()
            connected.set()
            try:
                release.wait(timeout=15.0)
            finally:
                conn.close()
        except OSError:
            pass

    server_thread = threading.Thread(target=_accept_and_hang, daemon=True)
    server_thread.start()
    proc, _probe_port = _spawn_guard(
        tmp_path, test_ca, f"https://127.0.0.1:{port}", "proc-secret-tls-hang\n"
    )
    try:
        assert connected.wait(timeout=10.0), "Guard never initiated TLS handshake"
        time.sleep(0.05)
        t0 = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=2.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0
        assert rc == 0
        out, err = proc.communicate(timeout=2.0)
        assert "proc-secret-tls-hang" not in out
        assert "proc-secret-tls-hang" not in err
    finally:
        release.set()
        listener.close()
        server_thread.join(timeout=2.0)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5.0)


def test_restart_with_refused_state_and_missing_keys_does_not_become_ready_on_unknown_rule(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Persisted 'refused' without valid keys must re-verify the rule before fetching keys."""
    with _FakeAPIServer(test_ca, tmp_path) as api:
        api.token_response = _StubResponse(503, b"starting")
        api.jwks_response = _StubResponse(200, _jwks_bytes(_rsa_jwk("k1")))
        cfg = _make_config(tmp_path, test_ca, api.url)
        cfg.state_file.write_text(
            json.dumps({"rule": "refused", "change_generation": False}),
            encoding="utf-8",
        )

        guard = TokenGuard(cfg)
        assert not guard.is_started
        assert not guard.is_ready

        guard.run_once()
        assert not guard.is_started
        assert not guard.is_ready
        assert not cfg.keys_file.exists()
        assert not any(r["path"] == "/openid/v1/jwks" for r in api.requests)

        # Once a live refusal succeeds, keys are fetched and guard becomes ready
        api.token_response = _StubResponse(403, _recorded_refusal())
        guard.run_once()
        assert guard.is_started
        assert guard.is_ready
        assert cfg.keys_file.is_file()


def test_jwks_fetch_accepts_jwk_set_media_type(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Kubernetes /openid/v1/jwks serves application/jwk-set+json and returns 406 without it."""
    with _FakeAPIServer(test_ca, tmp_path) as api:
        api.token_response = _StubResponse(403, _recorded_refusal())
        api.jwks_response = _StubResponse(200, _jwks_bytes(_rsa_jwk("k1")))
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        jwks_requests = [r for r in api.requests if r["path"] == "/openid/v1/jwks"]
        assert len(jwks_requests) == 1
        assert "application/jwk-set+json" in (jwks_requests[0]["accept"] or "")
        token_requests = [r for r in api.requests if r["path"].endswith("/token")]
        assert len(token_requests) == 1
        assert token_requests[0]["accept"] == "application/json"


def test_probe_server_accepts_ipv6_connections_when_bound_dual_stack(
    tmp_path: Path,
) -> None:
    """Default 0.0.0.0 bind serves IPv6 loopback too so IPv6-only pods pass kubelet probes."""
    if not socket.has_ipv6:
        pytest.skip("IPv6 not supported in this Python build")
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            probe.bind(("::", 0))
    except OSError:
        pytest.skip("IPv6 dual-stack sockets are unavailable in this runtime")
    cfg = GuardConfig(
        audience="platform-temporal-frontend.platform.svc/rule-check",
        policy="platform-temporal-tokens-abcd",
        binding="platform-temporal-tokens-abcd",
        namespace="platform",
        service_account="platform-temporal-guard",
        keys_file=tmp_path / "jwks.json",
        port=0,
        api_server="https://127.0.0.1:1",
        token_file=tmp_path / "token",
        ca_file=tmp_path / "ca.crt",
        bind_host="0.0.0.0",
    )
    guard = TokenGuard(cfg)
    guard.start_http_server()
    try:
        for host in ("::1", "127.0.0.1"):
            conn = http.client.HTTPConnection(host, guard.server_port, timeout=5)
            try:
                conn.request("GET", "/alive")
                resp = conn.getresponse()
                assert resp.status == 200, host
            finally:
                conn.close()
    finally:
        guard.stop_http_server()
