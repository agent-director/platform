"""Who gets a token for Temporal, asked of the real API server and the real kubelet."""

import base64
import json
import re
import secrets
import subprocess
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from tests.integration.conftest import (
    ClusterContract,
    IntegrationEnvironment,
    Resource,
    helm_upgrade,
    migrator_pod_spec,
    pod_ready,
    required_value,
    run_one_off_pod,
    run_tool,
    secret_data,
)

POLICY = "ValidatingAdmissionPolicy"
PREFIX = "agent-director.io/temporal-audience-prefix"
CHECK = "tools/scripts/check-token-rule.sh"
UNLISTED = "unlisted"
# The audiences that OpenShell's logins carry: a user's and an administrator's. The address is made up.
OPENSHELL = "openshell.example.svc/g1-0123456789abcdef0123456789abcdef"
OPENSHELL_USER = (OPENSHELL, f"{OPENSHELL}/user", "sandbox:read", "sandbox:write")
OPENSHELL_ADMIN = (OPENSHELL, f"{OPENSHELL}/admin", "workspace:read", "workspace:write")


@dataclass(frozen=True)
class Answer:
    """What the API server said to a token request. The token itself is dropped, so no failing assertion prints it."""

    issued: bool
    problem: str
    claims: dict[str, Any] = field(default_factory=dict)


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def token_claims(token: str) -> dict[str, Any]:
    return json.loads(_b64url_decode(token.split(".")[1]))


@dataclass(frozen=True)
class TokenRule:
    contract: ClusterContract
    name: str
    prefix: str
    temporal: str
    workers: str
    temporal_namespace: str
    stranger: str

    @property
    def operator(self) -> str:
        return f"{self.temporal}-operator"

    def audience(self, role: str) -> str:
        return f"{self.prefix}/{self.temporal_namespace}:{role}"

    def ask(
        self,
        account: str,
        *audiences: str,
        namespace: str = "",
        seconds: int = 3600,
        options: tuple[str, ...] = (),
    ) -> Answer:
        result = self.contract.kubectl(
            "create",
            "token",
            account,
            "--namespace",
            namespace or self.contract.namespace,
            *(f"--audience={audience}" for audience in audiences),
            f"--duration={seconds}s",
            *options,
            check=False,
        )
        if result.returncode != 0:
            return Answer(False, result.stderr)
        return Answer(True, "", token_claims(result.stdout.strip()))

    def refusal(self) -> str:
        """Only this text proves that the rule refused. A lack of rights looks similar."""
        return (
            f"is forbidden: {POLICY} '{self.name}' with binding '{self.name}' "
            "denied request: "
        )

    def generation(self) -> str:
        """The generation in the live policy, after a check that the stored one is the same."""
        policy = json.loads(
            self.contract.kubectl("get", POLICY.lower(), self.name, "-o", "json").stdout
        )
        generation = policy["metadata"]["annotations"][PREFIX].rpartition("/")[2]
        stored = secret_data(
            self.contract,
            self.contract.namespace,
            f"{self.temporal}-token-generation",
        )
        assert generation == f"g{stored['number']}-{stored['digits']}"
        return generation

    def check(self) -> subprocess.CompletedProcess[str]:
        contract = self.contract
        return run_tool(
            "bash",
            CHECK,
            contract.context,
            contract.release,
            contract.namespace,
            self.name,
            check=False,
        )


@pytest.fixture(scope="module")
def rule(integration_env: IntegrationEnvironment) -> Iterator[TokenRule]:
    contract = integration_env.contract
    if contract.profile != "full":
        pytest.skip("the kind profile runs Temporal's development server")
    (policy,) = (
        item
        for item in integration_env.platform_manifest
        if item["kind"] == POLICY and PREFIX in item["metadata"].get("annotations", {})
    )
    (workers,) = (
        item["metadata"]["name"]
        for item in integration_env.platform_manifest
        if item["kind"] == "Deployment"
        and item["spec"]["selector"]["matchLabels"].get("app") == "workers"
    )
    service = required_value(integration_env.lifecycle, "temporalService")
    stranger = f"service-tokens-{secrets.token_hex(3)}"
    contract.kubectl("create", "namespace", stranger)
    found = TokenRule(
        contract,
        policy["metadata"]["name"],
        policy["metadata"]["annotations"][PREFIX],
        service.removesuffix("-frontend"),
        workers,
        integration_env.temporal_namespace,
        stranger,
    )
    try:
        # The same name as the listed account, so that only the namespace differs, and one that no list names.
        for account in (found.operator, UNLISTED):
            contract.kubectl(
                "create", "serviceaccount", account, "--namespace", stranger
            )
        yield found
    finally:
        contract.kubectl("delete", "namespace", stranger, "--wait=false", check=False)


READ_TOKENS = """
import base64, json, pathlib
def part(token, index):
    text = token.split(".")[index]
    return json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
token = pathlib.Path("/run/tokens/token").read_text()
head, claims = part(token, 0), part(token, 1)
print(json.dumps({
    "alg": head["alg"],
    "has kid": bool(head.get("kid")),
    "aud": claims["aud"],
    "sub": claims["sub"],
    "lifetime": claims["exp"] - claims["iat"],
    "api token": pathlib.Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists(),
}))
"""


def token_pod(
    environment: IntegrationEnvironment, audience: str, **settings: object
) -> dict[str, Any]:
    """A pod in the migrator's image, which the image policy admits, that reads a token for this audience."""
    spec: Resource = migrator_pod_spec(
        environment,
        required_value(environment.lifecycle, "unifiedApiDeployment"),
        "db-migrate",
        command=["python", "-c", READ_TOKENS],
        environment=False,
    )
    source = {"audience": audience, "path": "token", "expirationSeconds": 3600}
    spec["volumes"].append(
        {"name": "tokens", "projected": {"sources": [{"serviceAccountToken": source}]}}
    )
    (container,) = spec["containers"]
    container["volumeMounts"].append(
        {"name": "tokens", "mountPath": "/run/tokens", "readOnly": True}
    )
    return {**spec, **settings}


@pytest.mark.timeout(300)
def test_a_pod_of_the_workers_gets_its_permission(
    integration_env: IntegrationEnvironment, rule: TokenRule, tmp_path: Path
) -> None:
    audience = rule.audience("write")
    spec = token_pod(integration_env, audience, serviceAccountName=rule.workers)
    output = run_one_off_pod(integration_env, tmp_path, "token-workers", spec, 180)
    read = json.loads(output)
    # The two signatures that Temporal accepts.
    assert read.pop("alg") in {"RS256", "ES256"}
    assert read == {
        "has kid": True,
        "aud": [audience],
        "sub": f"system:serviceaccount:{rule.contract.namespace}:{rule.workers}",
        "lifetime": 3600,
        "api token": False,
    }


@pytest.mark.timeout(300)
def test_an_unrelated_pod_starts_with_its_own_tokens(
    integration_env: IntegrationEnvironment, rule: TokenRule, tmp_path: Path
) -> None:
    """The rule sees the kubelet's requests for every pod in the cluster."""
    audience = "https://unrelated.example/api"
    spec = token_pod(integration_env, audience, automountServiceAccountToken=True)
    output = run_one_off_pod(integration_env, tmp_path, "token-unrelated", spec, 180)
    read = json.loads(output)
    assert read["aud"] == [audience]
    assert read["sub"] == f"system:serviceaccount:{rule.contract.namespace}:default"
    assert read["api token"] is True


def test_a_person_gets_the_token_of_the_operator(rule: TokenRule) -> None:
    answer = rule.ask(rule.operator, rule.audience("admin"))
    assert answer.problem == ""
    assert answer.claims["aud"] == [rule.audience("admin")]
    assert answer.claims["sub"] == (
        f"system:serviceaccount:{rule.contract.namespace}:{rule.operator}"
    )
    assert answer.claims["exp"] - answer.claims["iat"] == 3600


def test_the_rule_refuses_everything_that_is_not_on_its_lists(rule: TokenRule) -> None:
    """The operator's own request at the end is the control: the same rule grants it."""
    admin = rule.audience("admin")
    address = rule.prefix.rpartition("/")[0]
    other_generation = f"{address}/g1-{'0' * 32}/{rule.temporal_namespace}:admin"
    # With every right in the cluster, so that only the rule can refuse.
    masters = ("--as=someone", "--as-group=system:masters")
    account = f"system:serviceaccount:{rule.stranger}:{UNLISTED}"
    refused: dict[str, Answer] = {
        "a second audience": rule.ask(rule.operator, admin, "https://x.example"),
        "a second audience first": rule.ask(rule.operator, "https://x.example", admin),
        "a second longer": rule.ask(rule.operator, admin, seconds=3601),
        "another role": rule.ask(rule.operator, rule.audience("write")),
        "another account": rule.ask("default", admin),
        "another namespace": rule.ask(rule.operator, admin, namespace=rule.stranger),
        "another generation": rule.ask(rule.operator, other_generation),
        "a pod's permission for a person": rule.ask(
            rule.workers, rule.audience("write")
        ),
        "the namespace Job's permission for a person": rule.ask(
            f"{rule.temporal}-namespace", admin
        ),
        "a pod's permission for a false node": rule.ask(
            rule.workers,
            rule.audience("write"),
            options=(*masters, "--as-group=system:nodes"),
        ),
        "the operator's for the group of nodes": rule.ask(
            rule.operator, admin, options=(*masters, "--as-group=system:nodes")
        ),
        "the operator's for the group of programs": rule.ask(
            rule.operator,
            admin,
            options=(*masters, "--as-group=system:serviceaccounts"),
        ),
        "the operator's for a program by its name": rule.ask(
            rule.operator,
            admin,
            options=(f"--as={account}", "--as-group=system:masters"),
        ),
        **{
            audience: rule.ask(UNLISTED, audience, namespace=rule.stranger)
            for audience in (
                "temporal-system:admin",
                "never-configured:read",
                ":admin",
                "Other:WORKER",
                "temporal-system:adm\u0130n",
                "x:wr\u0130te",
                "sandbox:admin",
            )
        },
    }
    problems = {
        case: answer.problem or "issued"
        for case, answer in refused.items()
        if rule.refusal() not in answer.problem
    }
    assert problems == {}
    assert rule.ask(rule.operator, admin).issued
    assert rule.ask(rule.operator, admin, options=masters).issued


def test_a_node_without_a_pod_is_refused_before_the_rule(rule: TokenRule) -> None:
    """NodeRestriction runs before ValidatingAdmissionPolicy and rejects unbound node tokens first."""
    answer = rule.ask(
        rule.workers,
        rule.audience("write"),
        options=(
            "--as=system:node:fake",
            "--as-group=system:nodes",
            "--as-group=system:masters",
        ),
    )
    assert not answer.issued
    assert "is forbidden: node requested token not bound to a pod" in answer.problem, (
        answer.problem
    )


@pytest.mark.parametrize(
    "audiences",
    [
        pytest.param(OPENSHELL_USER, id="openshell-user"),
        pytest.param(OPENSHELL_ADMIN, id="openshell-admin"),
        pytest.param(("a:b:read",), id="two-colons"),
        pytest.param(("repo/x:read",), id="slash"),
        pytest.param(("x:reader",), id="another-word"),
    ],
)
def test_audiences_of_other_services_are_issued(
    rule: TokenRule, audiences: tuple[str, ...]
) -> None:
    answer = rule.ask(UNLISTED, *audiences, namespace=rule.stranger, seconds=7200)
    assert answer.problem == ""
    assert answer.claims["aud"] == list(audiences)


# A whole upgrade: the schema and namespace Jobs run again.
@pytest.mark.timeout(1200)
def test_a_second_deploy_keeps_the_generation_and_the_rule_is_whole(
    rule: TokenRule, chart_dir: str
) -> None:
    whole = re.compile(rf"same: {rule.name} is the rule of revision ([0-9]+) of .*\n")
    before = rule.check()
    first = whole.fullmatch(before.stdout)
    assert before.returncode == 0 and first, before.stdout + before.stderr
    generation = rule.generation()

    helm_upgrade(rule.contract, chart_dir)

    after = rule.check()
    second = whole.fullmatch(after.stdout)
    assert after.returncode == 0 and second, after.stdout + after.stderr
    assert int(second[1]) > int(first[1])
    assert rule.generation() == generation
    assert rule.prefix.endswith(f"/{generation}")


def test_the_check_cannot_compare_a_rule_that_the_release_does_not_hold(
    rule: TokenRule,
) -> None:
    result = replace(rule, name="no-such-rule").check()
    assert result.returncode == 11
    assert "holds no ValidatingAdmissionPolicy named no-such-rule" in result.stdout


def _verify_jwt_with_jwks(token: str, jwks: dict[str, Any]) -> None:
    header_b64, payload_b64, sig_b64 = token.split(".")
    header = json.loads(_b64url_decode(header_b64))
    alg = header["alg"]
    kid = header["kid"]
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    signature = _b64url_decode(sig_b64)
    (jwk,) = (key for key in jwks["keys"] if key.get("kid") == kid)
    if alg == "RS256":
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
        pub = rsa.RSAPublicNumbers(e, n).public_key()
        pub.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        x = int.from_bytes(_b64url_decode(jwk["x"]), "big")
        y = int.from_bytes(_b64url_decode(jwk["y"]), "big")
        pub_ec = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        half = len(signature) // 2
        r = int.from_bytes(signature[:half], "big")
        s = int.from_bytes(signature[half:], "big")
        pub_ec.verify(
            encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256())
        )
    else:
        raise AssertionError(f"Unsupported JWT algorithm: {alg}")


def _guard_image(integration_env: IntegrationEnvironment) -> str:
    frontend_name = required_value(integration_env.lifecycle, "temporalService")
    (deployment,) = (
        item
        for item in integration_env.platform_manifest
        if item["kind"] == "Deployment" and item["metadata"]["name"] == frontend_name
    )
    (guard,) = deployment["spec"]["template"]["spec"]["initContainers"]
    return str(guard["image"])


def _apply_obj(contract: ClusterContract, obj: dict[str, Any]) -> None:
    contract.kubectl("apply", "-f", "-", stdin=json.dumps(obj))


def _pod_json(contract: ClusterContract, namespace: str, name: str) -> dict[str, Any]:
    return json.loads(
        contract.kubectl("get", "pod", name, "-n", namespace, "-o", "json").stdout
    )


def _pod_logs(
    contract: ClusterContract, namespace: str, name: str, container: str = "token-guard"
) -> str:
    result = contract.kubectl(
        "logs", name, "-n", namespace, "-c", container, check=False
    )
    return result.stdout + result.stderr


def _guard_restart_count(pod: Resource) -> int:
    for st in (pod.get("status") or {}).get("initContainerStatuses") or []:
        if st.get("name") == "token-guard":
            return int(st.get("restartCount", 0))
    return 0


def _guard_restarted_and_ready(
    contract: ClusterContract,
    namespace: str,
    name: str,
    *,
    before_restarts: int,
) -> bool:
    pod = _pod_json(contract, namespace, name)
    restarted = any(
        st["name"] == "token-guard"
        and st.get("restartCount", 0) > before_restarts
        and st.get("ready") is True
        for st in (pod.get("status") or {}).get("initContainerStatuses") or []
    )
    return restarted and pod_ready(pod)


def _service_has_ready_endpoints(
    contract: ClusterContract, namespace: str, service: str
) -> bool:
    slices = json.loads(
        contract.kubectl(
            "get",
            "endpointslice",
            "-n",
            namespace,
            "-l",
            f"kubernetes.io/service-name={service}",
            "-o",
            "json",
        ).stdout
    )
    return any(
        (ep.get("conditions") or {}).get("ready") is True
        for item in slices.get("items") or []
        for ep in item.get("endpoints") or []
    )


def _wait_for(predicate: Callable[[], bool], timeout: float, message: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(2)
    raise AssertionError(message)


@pytest.mark.timeout(300)
def test_frontend_guard_is_ready_and_fetched_keys_verify_real_token(
    integration_env: IntegrationEnvironment, rule: TokenRule
) -> None:
    contract = rule.contract
    frontend_svc = required_value(integration_env.lifecycle, "temporalService")
    pods = json.loads(
        contract.kubectl(
            "get",
            "pods",
            "-n",
            contract.namespace,
            "-l",
            f"app.kubernetes.io/component=frontend,app.kubernetes.io/instance={contract.release}",
            "-o",
            "json",
        ).stdout
    )["items"]
    assert pods, "No frontend pod found"
    assert _service_has_ready_endpoints(contract, contract.namespace, frontend_svc)

    # Fetch a real operator token (signed by the cluster's signing key) once and verify
    # against the JWKS file seen by every frontend pod.
    token_result = contract.kubectl(
        "create",
        "token",
        rule.operator,
        "--namespace",
        contract.namespace,
        f"--audience={rule.audience('admin')}",
        "--duration=3600s",
    )
    raw_token = token_result.stdout.strip()

    for pod in pods:
        pod_name = pod["metadata"]["name"]
        assert pod_ready(pod), pod_name
        (guard_status,) = (
            status
            for status in pod["status"]["initContainerStatuses"]
            if status["name"] == "token-guard"
        )
        assert guard_status["ready"] is True
        assert guard_status["started"] is True

        # Verify temporal-frontend mounts /run/temporal-token-keys read-only and has no API token.
        (server_spec,) = pod["spec"]["containers"]
        server_mounts = {m["mountPath"]: m for m in server_spec["volumeMounts"]}
        assert server_mounts["/run/temporal-token-keys"].get("readOnly") is True
        assert "/var/run/secrets/kubernetes.io/serviceaccount" not in server_mounts

        jwks_raw = contract.kubectl(
            "exec",
            "-n",
            contract.namespace,
            pod_name,
            "-c",
            "temporal-frontend",
            "--",
            "/bin/sh",
            "-c",
            "test ! -e /var/run/secrets/kubernetes.io/serviceaccount/token && "
            "cat /run/temporal-token-keys/jwks.json",
        ).stdout
        jwks = json.loads(jwks_raw)
        assert jwks.get("keys")
        try:
            _verify_jwt_with_jwks(raw_token, jwks)
        except Exception as exc:  # noqa: BLE001 -- never echo the raw token in traceback
            raise AssertionError(
                f"JWKS signature check failed on {pod_name}: {type(exc).__name__}"
            ) from None


def _guard_test_pod_manifest(
    *,
    namespace: str,
    name: str,
    image: str,
    service_account: str,
    policy_name: str,
    audience: str,
    api_server: str = "https://kubernetes.default.svc",
    ca_file: str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
) -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {"app": name},
        },
        "spec": {
            "automountServiceAccountToken": False,
            "serviceAccountName": service_account,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 10001,
                "runAsGroup": 10001,
                "fsGroup": 10001,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "initContainers": [
                {
                    "name": "token-guard",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "restartPolicy": "Always",
                    "command": ["python", "-m", "temporal_access.token_guard"],
                    "args": [
                        "--audience",
                        audience,
                        "--policy",
                        policy_name,
                        "--binding",
                        policy_name,
                        "--namespace",
                        namespace,
                        "--service-account",
                        service_account,
                        "--keys-file",
                        "/run/temporal-token-keys/jwks.json",
                        "--port",
                        "8086",
                        "--api-server",
                        api_server,
                        "--token-file",
                        "/var/run/secrets/kubernetes.io/serviceaccount/token",
                        "--ca-file",
                        ca_file,
                    ],
                    "securityContext": {
                        "runAsNonRoot": True,
                        "readOnlyRootFilesystem": True,
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "ports": [
                        {
                            "name": "guard-probe",
                            "containerPort": 8086,
                            "protocol": "TCP",
                        }
                    ],
                    "startupProbe": {
                        "httpGet": {"path": "/started", "port": "guard-probe"},
                        "periodSeconds": 2,
                        "failureThreshold": 300,
                    },
                    "readinessProbe": {
                        "httpGet": {"path": "/ready", "port": "guard-probe"},
                        "periodSeconds": 2,
                    },
                    "livenessProbe": {
                        "httpGet": {"path": "/alive", "port": "guard-probe"},
                        "periodSeconds": 10,
                    },
                    "env": [
                        {"name": "HOME", "value": "/tmp"},
                        {"name": "USER", "value": "temporal"},
                    ],
                    "volumeMounts": [
                        {"name": "token-keys", "mountPath": "/run/temporal-token-keys"},
                        {
                            "name": "kube-api-access",
                            "mountPath": "/var/run/secrets/kubernetes.io/serviceaccount",
                            "readOnly": True,
                        },
                        {"name": "guard-tmp", "mountPath": "/tmp"},
                    ],
                }
            ],
            "containers": [
                {
                    "name": "frontend-stub",
                    "image": image,
                    "imagePullPolicy": "IfNotPresent",
                    "command": ["python", "-c", "import time; time.sleep(600)"],
                    "securityContext": {
                        "runAsNonRoot": True,
                        "readOnlyRootFilesystem": True,
                        "allowPrivilegeEscalation": False,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "env": [
                        {"name": "HOME", "value": "/tmp"},
                        {"name": "USER", "value": "temporal"},
                    ],
                    "volumeMounts": [
                        {
                            "name": "token-keys",
                            "mountPath": "/run/temporal-token-keys",
                            "readOnly": True,
                        },
                        {"name": "scratch", "mountPath": "/tmp"},
                    ],
                }
            ],
            "volumes": [
                {"name": "token-keys", "emptyDir": {"sizeLimit": "1Mi"}},
                {"name": "guard-tmp", "emptyDir": {"sizeLimit": "16Mi"}},
                {"name": "scratch", "emptyDir": {"sizeLimit": "16Mi"}},
                {
                    "name": "kube-api-access",
                    "projected": {
                        "defaultMode": 0o440,
                        "sources": [
                            {
                                "serviceAccountToken": {
                                    "expirationSeconds": 3600,
                                    "path": "token",
                                }
                            },
                            {
                                "configMap": {
                                    "name": "kube-root-ca.crt",
                                    "items": [{"key": "ca.crt", "path": "ca.crt"}],
                                }
                            },
                        ],
                    },
                },
            ],
        },
    }


@pytest.mark.timeout(400)
def test_token_guard_fails_closed_and_recovers_on_rule_and_crash_events(
    integration_env: IntegrationEnvironment, rule: TokenRule
) -> None:
    contract = rule.contract
    image = _guard_image(integration_env)
    suffix = secrets.token_hex(4)
    ns = f"guard-test-{suffix}"
    policy_name = f"guard-test-policy-{suffix}"
    sa = "guard-sa"
    audience = f"guard-test-{suffix}.{ns}.svc/rule-check"

    policy_obj = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": policy_name},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "resourceRules": [
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "operations": ["CREATE"],
                        "resources": ["serviceaccounts/token"],
                    }
                ]
            },
            "matchConditions": [
                {
                    "name": "only-this-test",
                    "expression": f"object.spec.audiences.exists(a, a == '{audience}')",
                }
            ],
            "validations": [
                {
                    "expression": "false",
                    "reason": "Forbidden",
                    "message": "refused by guard test policy",
                }
            ],
        },
    }
    binding_obj = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": policy_name},
        "spec": {
            "policyName": policy_name,
            "validationActions": ["Deny", "Audit"],
        },
    }

    try:
        contract.kubectl("create", "namespace", ns)
        contract.kubectl("create", "serviceaccount", sa, "-n", ns)
        _apply_obj(
            contract,
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": sa, "namespace": ns},
                "rules": [
                    {
                        "apiGroups": [""],
                        "resources": ["serviceaccounts/token"],
                        "resourceNames": [sa],
                        "verbs": ["create"],
                    }
                ],
            },
        )
        _apply_obj(
            contract,
            {
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": sa, "namespace": ns},
                "roleRef": {
                    "apiGroup": "rbac.authorization.k8s.io",
                    "kind": "Role",
                    "name": sa,
                },
                "subjects": [{"kind": "ServiceAccount", "name": sa, "namespace": ns}],
            },
        )
        _apply_obj(
            contract,
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "guard-pod", "namespace": ns},
                "spec": {
                    "selector": {"app": "guard-pod"},
                    "ports": [{"name": "rpc", "port": 7233, "targetPort": 7233}],
                },
            },
        )

        # 1. Policy exists WITHOUT binding -> main container must not start, Service has no ready endpoints.
        _apply_obj(contract, policy_obj)
        _apply_obj(
            contract,
            _guard_test_pod_manifest(
                namespace=ns,
                name="guard-pod",
                image=image,
                service_account=sa,
                policy_name=policy_name,
                audience=audience,
            ),
        )
        _wait_for(
            lambda: "Restoring the rule" in _pod_logs(contract, ns, "guard-pod"),
            timeout=90,
            message="guard did not log Restoring the rule without binding",
        )
        pod = _pod_json(contract, ns, "guard-pod")
        assert not pod_ready(pod)
        assert not _service_has_ready_endpoints(contract, ns, "guard-pod")
        main_statuses = (pod.get("status") or {}).get("containerStatuses") or []
        assert not any(
            (st.get("state") or {}).get("running") for st in main_statuses
        ), f"frontend-stub started without binding: {main_statuses}"

        # 2. Add binding -> main container starts and Service gains ready endpoint.
        _apply_obj(contract, binding_obj)
        _wait_for(
            lambda: (
                pod_ready(_pod_json(contract, ns, "guard-pod"))
                and _service_has_ready_endpoints(contract, ns, "guard-pod")
            ),
            timeout=90,
            message="guard pod did not become ready after binding was created",
        )

        # 3. Delete binding -> pod turns not ready within 150 s and Service loses ready endpoints.
        contract.kubectl("delete", "validatingadmissionpolicybinding", policy_name)
        _wait_for(
            lambda: (
                not pod_ready(_pod_json(contract, ns, "guard-pod"))
                and not _service_has_ready_endpoints(contract, ns, "guard-pod")
            ),
            timeout=150,
            message="guard pod stayed ready after binding was deleted",
        )
        _apply_obj(contract, binding_obj)
        _wait_for(
            lambda: (
                pod_ready(_pod_json(contract, ns, "guard-pod"))
                and _service_has_ready_endpoints(contract, ns, "guard-pod")
            ),
            timeout=90,
            message="guard pod did not recover after binding was restored",
        )

        # 4. Wrong rule (Audit-only binding) -> pod turns not ready within 150 s, then recovers.
        contract.kubectl(
            "patch",
            "validatingadmissionpolicybinding",
            policy_name,
            "--type=merge",
            "-p",
            json.dumps({"spec": {"validationActions": ["Audit"]}}),
        )
        _wait_for(
            lambda: (
                not pod_ready(_pod_json(contract, ns, "guard-pod"))
                and not _service_has_ready_endpoints(contract, ns, "guard-pod")
            ),
            timeout=150,
            message="guard pod stayed ready when binding was Audit-only",
        )
        contract.kubectl(
            "patch",
            "validatingadmissionpolicybinding",
            policy_name,
            "--type=merge",
            "-p",
            json.dumps({"spec": {"validationActions": ["Deny", "Audit"]}}),
        )
        _wait_for(
            lambda: pod_ready(_pod_json(contract, ns, "guard-pod")),
            timeout=90,
            message="guard pod did not recover after Deny was restored",
        )

        # 5. Kill the guard process -> guard restarts, pod becomes ready again, main container is NOT restarted.
        before_restarts = _guard_restart_count(_pod_json(contract, ns, "guard-pod"))
        kill_res = contract.kubectl(
            "exec",
            "-n",
            ns,
            "guard-pod",
            "-c",
            "token-guard",
            "--",
            "python",
            "-c",
            "import os, signal; os.kill(1, signal.SIGTERM)",
            check=False,
        )
        assert kill_res.returncode in (0, 137, 143), (
            f"SIGTERM delivery failed (rc={kill_res.returncode}): {kill_res.stderr}"
        )
        _wait_for(
            lambda: _guard_restarted_and_ready(
                contract, ns, "guard-pod", before_restarts=before_restarts
            ),
            timeout=90,
            message="guard did not restart and recover after SIGTERM",
        )
        pod_after_kill = _pod_json(contract, ns, "guard-pod")
        (main_after_kill,) = pod_after_kill["status"]["containerStatuses"]
        assert main_after_kill["restartCount"] == 0
    finally:
        contract.kubectl(
            "delete",
            "validatingadmissionpolicybinding",
            policy_name,
            "--ignore-not-found",
            check=False,
        )
        contract.kubectl(
            "delete",
            "validatingadmissionpolicy",
            policy_name,
            "--ignore-not-found",
            check=False,
        )
        contract.kubectl("delete", "namespace", ns, "--wait=false", check=False)


@pytest.mark.timeout(240)
def test_token_guard_blocks_startup_on_unreachable_api_or_missing_ca(
    integration_env: IntegrationEnvironment, rule: TokenRule
) -> None:
    contract = rule.contract
    image = _guard_image(integration_env)
    suffix = secrets.token_hex(4)
    ns = f"guard-block-{suffix}"
    sa = "guard-sa"
    policy_name = f"guard-block-policy-{suffix}"
    audience = f"guard-block-{suffix}.{ns}.svc/rule-check"

    try:
        contract.kubectl("create", "namespace", ns)
        contract.kubectl("create", "serviceaccount", sa, "-n", ns)

        # Wrong API server address -> pod waits on /started and logs networkPolicy.kubeApiServer.cidrs.
        _apply_obj(
            contract,
            _guard_test_pod_manifest(
                namespace=ns,
                name="guard-bad-api",
                image=image,
                service_account=sa,
                policy_name=policy_name,
                audience=audience,
                api_server="https://127.0.0.1:1",
            ),
        )
        # Missing CA bundle -> pod waits on /started and logs cannot read CA file.
        _apply_obj(
            contract,
            _guard_test_pod_manifest(
                namespace=ns,
                name="guard-missing-ca",
                image=image,
                service_account=sa,
                policy_name=policy_name,
                audience=audience,
                ca_file="/nonexistent/ca.crt",
            ),
        )
        _wait_for(
            lambda: (
                "networkPolicy.kubeApiServer.cidrs"
                in _pod_logs(contract, ns, "guard-bad-api")
            ),
            timeout=90,
            message="guard did not log networkPolicy.kubeApiServer.cidrs on unreachable API server",
        )
        _wait_for(
            lambda: (
                "cannot read CA file" in _pod_logs(contract, ns, "guard-missing-ca")
            ),
            timeout=90,
            message="guard-missing-ca did not log cannot read CA file",
        )
        for pod_name in ("guard-bad-api", "guard-missing-ca"):
            pod = _pod_json(contract, ns, pod_name)
            assert not pod_ready(pod), pod_name
            assert not any(
                (st.get("state") or {}).get("running")
                for st in (pod.get("status") or {}).get("containerStatuses") or []
            ), pod_name
    finally:
        contract.kubectl("delete", "namespace", ns, "--wait=false", check=False)
