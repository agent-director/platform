"""Unit tests for temporal_access.rule_answer and temporal_access.token_guard."""

from __future__ import annotations

import base64
import http.client
import json
import logging
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, override

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from temporal_access.rule_answer import RuleVerdict, classify_rule_answer
from temporal_access.token_guard import (
    ALIVE_STALE_SECONDS,
    ERROR_ESCALATE_SECONDS,
    ERROR_REPEAT_SECONDS,
    FAST_INTERVAL_SECONDS,
    NORMAL_INTERVAL_SECONDS,
    REQUEST_TIMEOUT_SECONDS,
    GuardConfig,
    TokenGuard,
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
                            "body": req_body,
                        }
                    )
                    if method == "POST" and self.path.endswith("/token"):
                        resp = parent.token_response
                    elif method == "GET" and self.path == "/openid/v1/jwks":
                        resp = parent.jwks_response
                    else:
                        resp = _StubResponse(404, b"not found")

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
                if resp.hang_body_event is not None and resp.drip_delay == 0.0:
                    resp.hang_body_event.wait(timeout=30.0)
                    return
                if resp.drip_delay > 0.0:
                    try:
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
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    return
                if resp.body:
                    try:
                        self.wfile.write(resp.body)
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass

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
    secret = "eyJhbGciOiJSUzI1NiJ9.ISSUED_SECRET_TOKEN.sig"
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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
        # First: refusal works, keys return 500 -> neither started nor ready.
        api.jwks_response = _StubResponse(500, b"error")
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert not guard.is_started
        assert not guard.is_ready

        # Second: keys work, rule returns 503 -> still neither started nor ready on fresh guard.
        (tmp_path / "g2").mkdir(exist_ok=True)
        cfg2 = _make_config(tmp_path / "g2", test_ca, api.url)
        api.token_response = _StubResponse(503, b"starting")
        api.jwks_response = _StubResponse(200, _jwks_bytes(_rsa_jwk("k1")))
        guard2 = TokenGuard(cfg2)
        guard2.run_once()
        assert not guard2.is_started
        assert not guard2.is_ready

        # Third: both work -> started and ready.
        api.token_response = _StubResponse(403, _recorded_refusal())
        guard2.run_once()
        assert guard2.is_started
        assert guard2.is_ready
    finally:
        api.close()


def test_ready_to_201_to_not_ready_to_refusal_to_ready_and_logs_change_n(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    clock = _ManualClock()
    issued_secret = "eyJhbGciOiJSUzI1NiJ9.ISSUED_TOKEN_SHOULD_NOT_LEAK.sig"
    try:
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
    finally:
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
        cfg = _make_config(tmp_path, test_ca, api.url)
        first = TokenGuard(cfg)
        first.run_once()
        assert first.is_started and first.is_ready
    finally:
        api.close()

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
    api = _FakeAPIServer(test_ca, tmp_path)
    clock = _ManualClock()
    try:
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
    finally:
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    clock = _ManualClock(start=1000.0)
    try:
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
    finally:
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()


def test_new_valid_key_replaces_file_atomically(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()


def test_redirect_leaves_old_key_file_and_second_host_gets_no_request(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path, name="api")
    second = _FakeAPIServer(test_ca, tmp_path, name="second")
    try:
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
    finally:
        api.close()
        second.close()


# ---------------------------------------------------------------------------
# 7. TLS CA check, token reload, timeout, and token secrecy
# ---------------------------------------------------------------------------


def test_untrusted_ca_is_refused(
    tmp_path: Path, test_ca: _TestCA, other_ca: _TestCA
) -> None:
    api = _FakeAPIServer(other_ca, tmp_path, name="untrusted")
    try:
        cfg = _make_config(tmp_path, test_ca, api.url)
        guard = TokenGuard(cfg)
        guard.run_once()
        assert not guard.is_started
        assert not cfg.keys_file.exists()
    finally:
        api.close()


def test_token_file_is_reread_on_every_try(tmp_path: Path, test_ca: _TestCA) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
        cfg = _make_config(tmp_path, test_ca, api.url, token_text="token-one\n")
        guard = TokenGuard(cfg)
        guard.run_once()

        cfg.token_file.write_text("  token-two\n", encoding="utf-8")
        guard.run_once()

        auth_headers = [r["auth"] for r in api.requests]
        assert "Bearer token-one" in auth_headers
        assert "Bearer token-two" in auth_headers
    finally:
        api.close()


def test_hanging_server_stops_at_timeout(tmp_path: Path, test_ca: _TestCA) -> None:
    assert REQUEST_TIMEOUT_SECONDS == 12.0
    api = _FakeAPIServer(test_ca, tmp_path)
    release = threading.Event()
    try:
        api.token_response = _StubResponse(200, b"", hang_event=release)
        api.jwks_response = _StubResponse(200, b"", hang_event=release)
        cfg = _make_config(tmp_path, test_ca, api.url, request_timeout=0.3)
        guard = TokenGuard(cfg)
        t0 = time.monotonic()
        guard.run_once()
        elapsed = time.monotonic() - t0
        assert elapsed < 3.0
        assert not guard.is_started
    finally:
        release.set()
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
        cfg = _make_config(tmp_path, test_ca, api.url, token_text=bad_token)
        guard = TokenGuard(cfg)
        with caplog.at_level(logging.DEBUG, logger="temporal_access.token_guard"):
            guard.run_once()
        assert not guard.is_started
        assert "secret-part-one" not in caplog.text
        assert "secret-part-two" not in caplog.text
        assert "X-Injected" not in caplog.text
        assert api.requests == []
    finally:
        api.close()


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


def test_sigterm_ends_process_within_two_seconds(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(test_ca.ca_pem)
        token_file = tmp_path / "token"
        token_file.write_text("proc-secret-token-999\n", encoding="utf-8")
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
                api.url,
                "--token-file",
                str(token_file),
                "--ca-file",
                str(ca_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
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
    finally:
        api.close()


def test_request_payload_permissions_and_mixed_curves(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    release = threading.Event()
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
        api.close()


def test_slow_drip_body_respects_total_request_timeout(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Proves read1() enforces the total request_timeout deadline on slow-drip responses."""
    api = _FakeAPIServer(test_ca, tmp_path)
    stop_drip = threading.Event()
    try:
        api.jwks_response = _StubResponse(
            200,
            b"{" + b" " * 500 + b"}",
            hang_body_event=stop_drip,
            drip_delay=0.08,
        )
        cfg = _make_config(tmp_path, test_ca, api.url, request_timeout=0.35)
        guard = TokenGuard(cfg)
        t0 = time.monotonic()
        guard.run_once()
        elapsed = time.monotonic() - t0

        assert elapsed < 1.5
        assert not guard.is_started
        assert not cfg.keys_file.exists()
    finally:
        stop_drip.set()
        api.close()


def test_one_byte_then_stall_respects_remaining_deadline(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    """Proves sock.settimeout(remaining) applies even with Connection: close."""
    api = _FakeAPIServer(test_ca, tmp_path)
    stop_stall = threading.Event()
    try:
        # Sends 1 byte immediately, then stalls for 10s (> 2x request_timeout=0.6s)
        api.jwks_response = _StubResponse(
            200,
            b"{" + b" " * 50,
            hang_body_event=stop_stall,
            drip_delay=10.0,
        )
        cfg = _make_config(tmp_path, test_ca, api.url, request_timeout=0.6)
        guard = TokenGuard(cfg)
        t0 = time.monotonic()
        guard.run_once()
        elapsed = time.monotonic() - t0

        # Must time out near 0.6s, not 1.2s+
        assert elapsed < 1.1
        assert not guard.is_started
    finally:
        stop_stall.set()
        api.close()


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
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()


def test_restart_with_corrupt_keys_or_bad_state_schema_fails_closed(
    tmp_path: Path, test_ca: _TestCA
) -> None:
    for case in ("corrupt_keys", "bad_schema"):
        sub = tmp_path / case
        sub.mkdir()
        cfg = _make_config(sub, test_ca, _dead_api_url())
        if case == "corrupt_keys":
            cfg.keys_file.write_bytes(b"not-json")
            cfg.state_file.write_text(
                json.dumps({"rule": "refused", "change_generation": False}),
                encoding="utf-8",
            )
        else:
            cfg.keys_file.write_bytes(_jwks_bytes(_rsa_jwk("k1")))
            cfg.state_file.write_text(
                json.dumps({"rule": "other", "change_generation": False}),
                encoding="utf-8",
            )
        guard = TokenGuard(cfg)
        assert not guard.is_started
        assert not guard.is_ready


def test_error_log_reason_change_escalation_and_recovery(
    tmp_path: Path, test_ca: _TestCA, caplog: pytest.LogCaptureFixture
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    clock = _ManualClock(start=1000.0)
    try:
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

            # Escalation at 15 min logs ERROR even when < 10 min since last log
            caplog.clear()
            clock.advance(ERROR_REPEAT_SECONDS)  # t = +610s -> WARNING repeat
            guard.run_once()
            caplog.clear()
            clock.advance(
                300.0
            )  # t = +910s (>= 900s, only 300s since last log) -> ERROR
            guard.run_once()
            assert any(
                r.levelno == logging.ERROR and "HTTP 429" in r.message
                for r in caplog.records
            )

            # Recovery logs INFO
            caplog.clear()
            api.token_response = _StubResponse(403, _recorded_refusal())
            clock.advance(5.0)
            guard.run_once()
            assert any(
                r.levelno == logging.INFO and "recovered" in r.message
                for r in caplog.records
            )
    finally:
        api.close()


def test_run_forever_survives_exception_and_probe_endpoints(
    tmp_path: Path, test_ca: _TestCA, monkeypatch: pytest.MonkeyPatch
) -> None:
    api = _FakeAPIServer(test_ca, tmp_path)
    try:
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
    finally:
        api.close()
