"""Who gets a token for Temporal, asked of the real API server and the real kubelet."""

import base64
import json
import re
import secrets
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest

from tests.integration.conftest import (
    ClusterContract,
    IntegrationEnvironment,
    Resource,
    helm_upgrade,
    migrator_pod_spec,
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


def token_claims(token: str) -> dict[str, Any]:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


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
