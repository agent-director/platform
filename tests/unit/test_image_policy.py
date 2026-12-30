"""Unit tests for tools/scripts/image_policy.py.

The policy and its binding are built here from the interface, not from the chart's files, and
kubectl is a fake that answers like an API server with that policy.
"""

import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import image_policy, images
from scripts.image_policy import (
    Cluster,
    ImagePolicyError,
    NotReady,
    PolicyMismatch,
)

RELEASE = "image-policy"
NAME = "image-policy-approved-images"
CONTEXT = "kind-test"
API = "ghcr.io/agent-director/unified-api@sha256:" + "a" * 64
RELAY = "ghcr.io/agent-director/relay@sha256:" + "b" * 64
POSTGRES = "docker.io/library/postgres@sha256:" + "c" * 64
OLD = "ghcr.io/agent-director/old@sha256:" + "d" * 64
NEXUS = "localhost:5001/nexus:latest"
# Sorted, as the chart renders it. The probe uses the first first-party entry.
IMAGES = sorted([API, RELAY, POSTGRES])
NAMESPACES = ["platform", "agent-substrate", "agent-workloads", "ate-system"]
PROBE = "image-policy.invalid/probe@sha256:" + "0" * 64
MARKER = "SECRET-MARKER-4711"
USER_KINDS = (
    "pods,deployments.apps,statefulsets.apps,daemonsets.apps,jobs.batch,cronjobs.batch"
)

Answer = subprocess.CompletedProcess[str]
Pair = dict[str, Any]


def revision_of(images_: list[str]) -> str:
    return hashlib.sha256("\n".join(images_).encode()).hexdigest()[:12]


REVISION = revision_of(IMAGES)

POLICY_TEMPLATE = """\
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: @NAME@
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods, pods/ephemeralcontainers]}
  matchConditions:
    - name: images-changed
      expression: >-
        request.operation == 'CREATE' ||
        object.spec.containers.map(c, c.image) != oldObject.spec.containers.map(c, c.image) ||
        object.spec.?initContainers.orValue([]).map(c, c.image) != oldObject.spec.?initContainers.orValue([]).map(c, c.image) ||
        object.spec.?ephemeralContainers.orValue([]).map(c, c.image) != oldObject.spec.?ephemeralContainers.orValue([]).map(c, c.image)
  variables:
    - name: approved
      expression: @APPROVED@
    - name: raw
      expression: >-
        object.spec.containers.map(c, c.image) +
        object.spec.?initContainers.orValue([]).map(c, c.image) +
        object.spec.?ephemeralContainers.orValue([]).map(c, c.image) +
        object.spec.?volumes.orValue([]).filter(v, has(v.image)).map(v, v.image.?reference.orValue(''))
    - name: refs
      expression: >-
        variables.raw.map(r, !r.contains('@') ? r :
          (r.split('@')[0].lastIndexOf(':') > r.split('@')[0].lastIndexOf('/')
            ? r.substring(0, r.split('@')[0].lastIndexOf(':')) : r.split('@')[0]) + '@' + r.split('@')[1])
  validations:
    - expression: "variables.raw.all(r, r.split('@').size() <= 2)"
      message: an image reference holds more than one digest
    - expression: "variables.refs.all(r, r in variables.approved)"
      messageExpression: @MESSAGE@
"""


def make_pair(
    images_: list[str] | None = None,
    namespaces: list[str] | None = None,
    *,
    release: str = RELEASE,
    actions: tuple[str, ...] = ("Deny", "Audit"),
    defaults: bool = False,
) -> Pair:
    """A policy and binding as the chart renders them; ``defaults`` adds what the server fills."""
    listed = IMAGES if images_ is None else images_
    name = f"{release}-approved-images"
    approved = "[" + ", ".join(f"'{image}'" for image in listed) + "]"
    message = (
        f"'image not approved (list {revision_of(listed)}): ' + "
        "variables.refs.filter(r, !(r in variables.approved)).join(', ') + "
        "'; see CONTRIBUTING.md'"
    )
    text = (
        POLICY_TEMPLATE.replace("@NAME@", name)
        .replace("@APPROVED@", json.dumps(approved))
        .replace("@MESSAGE@", json.dumps(message))
    )
    policy = yaml.safe_load(text)
    expression = {
        "key": "kubernetes.io/metadata.name",
        "operator": "In",
        "values": NAMESPACES if namespaces is None else namespaces,
    }
    binding: dict[str, Any] = {
        "apiVersion": "admissionregistration.k8s.io/v1",
        "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": name},
        "spec": {
            "policyName": name,
            "validationActions": list(actions),
            "matchResources": {"namespaceSelector": {"matchExpressions": [expression]}},
        },
    }
    if defaults:
        constraints = policy["spec"]["matchConstraints"]
        constraints.update(
            matchPolicy="Equivalent", namespaceSelector={}, objectSelector={}
        )
        constraints["resourceRules"][0]["scope"] = "*"
        for validation in policy["spec"]["validations"]:
            validation["reason"] = "Invalid"
        resources = binding["spec"]["matchResources"]
        resources.update(matchPolicy="Equivalent", objectSelector={})
    return {"policy": policy, "binding": binding}


def workload(spec: dict[str, Any], kind: str = "Deployment") -> dict[str, Any]:
    return {
        "kind": kind,
        "metadata": {"name": "x"},
        "spec": {"template": {"spec": spec}},
    }


def runs(image: object) -> dict[str, Any]:
    """The spec of a pod with one container."""
    return {"containers": [{"name": "c", "image": image}]}


def render(pair: Pair, *workloads: dict[str, Any], image: str = RELAY) -> str:
    """What a deploy checks: the policy, then the workloads."""
    return yaml.safe_dump_all(
        [pair["policy"], pair["binding"], workload(runs(image)), *workloads]
    )


def done(returncode: int = 0, stdout: str = "", stderr: str = "") -> Answer:
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


def denial(
    image: str, *, revision: str = REVISION, policy: str = NAME, binding: str = NAME
) -> str:
    return (
        'Error from server (Invalid): error when creating "STDIN": pods '
        '"image-policy-probe-x4k2p" is invalid: : '
        f"ValidatingAdmissionPolicy '{policy}' with binding '{binding}' denied request: "
        f"image not approved (list {revision}): {image}; see CONTRIBUTING.md"
    )


def warning(
    image: str, *, revision: str = REVISION, policy: str = NAME, binding: str = NAME
) -> str:
    return (
        f"Warning: Validation failed for ValidatingAdmissionPolicy '{policy}' with binding "
        f"'{binding}': image not approved (list {revision}): {image}; see CONTRIBUTING.md"
    )


class Clock:
    """A clock that only moves when something sleeps or a kubectl call takes time."""

    def __init__(self) -> None:
        self.now = 1000.0
        self.start = self.now

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds

    @property
    def elapsed(self) -> float:
        return self.now - self.start


@dataclass
class Call:
    argv: list[str]
    stdin: str | None
    timeout: float

    @property
    def arguments(self) -> list[str]:
        return self.argv[self.argv.index("--request-timeout=10s") + 1 :]


Hook = Callable[[Call], Answer | None]


@dataclass
class Kubectl:
    """Answers the kubectl calls of the script as an API server with this policy would."""

    clock: Clock
    pair: Pair = field(default_factory=make_pair)
    images: list[str] = field(default_factory=lambda: list(IMAGES))
    enforcing: bool = True
    existing: set[str] = field(default_factory=lambda: set(NAMESPACES))
    kubeconfig: str | None = None
    # Seconds that each call takes.
    tick: float = 0.0
    calls: list[Call] = field(default_factory=list)
    hooks: list[Hook] = field(default_factory=list)
    # What runs in each namespace.
    objects: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    def __call__(
        self, argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        owned = ["--kubeconfig", self.kubeconfig] if self.kubeconfig else []
        prefix = ["kubectl", *owned, "--context", CONTEXT, "--request-timeout=10s"]
        assert list(argv[: len(prefix)]) == prefix
        call = Call(list(argv), stdin, timeout)
        self.calls.append(call)
        self.clock.now += self.tick
        for hook in self.hooks:
            answer = hook(call)
            if answer is not None:
                return answer
        return self.answer(call)

    def answer(self, call: Call) -> Answer:
        match call.arguments:
            case ["get", "validatingadmissionpolicy", name, "-o", "json"]:
                assert name == NAME
                return done(stdout=json.dumps(self.pair["policy"]))
            case ["get", "validatingadmissionpolicybinding", name, "-o", "json"]:
                assert name == NAME
                return done(stdout=json.dumps(self.pair["binding"]))
            case [
                "get",
                "validatingadmissionpolicybinding",
                name,
                "--ignore-not-found",
                "-o",
                "json",
            ]:
                assert name == NAME
                binding = self.pair["binding"]
                return done(stdout=json.dumps(binding) if binding else "")
            case [
                "get",
                "validatingadmissionpolicy",
                name,
                "--ignore-not-found",
                "-o",
                "json",
            ]:
                assert name == NAME
                policy = self.pair["policy"]
                return done(stdout=json.dumps(policy) if policy else "")
            case ["get", kinds, "--namespace", namespace, "-o", "json"]:
                assert kinds == USER_KINDS
                items = self.objects.get(namespace, [])
                return done(stdout=json.dumps({"kind": "List", "items": items}))
            case ["get", "namespace", name, "--ignore-not-found", "-o", "name"]:
                return done(
                    stdout=f"namespace/{name}\n" if name in self.existing else ""
                )
            case [
                "create",
                "--dry-run=server",
                "--namespace",
                namespace,
                "-f",
                "-",
                "-o",
                "name",
            ]:
                return self.admit(namespace, json.loads(call.stdin or ""))
        raise AssertionError(f"unexpected kubectl call: {call.arguments}")

    def admit(self, namespace: str, pod: dict[str, Any]) -> Answer:
        image = pod["spec"]["containers"][0]["image"]
        revision = revision_of(self.images)
        if image in self.images:
            return done(stdout="pod/image-policy-probe-x4k2p\n")
        if self.enforcing:
            return done(1, "", denial(image, revision=revision))
        return done(
            0, "pod/image-policy-probe-x4k2p\n", warning(image, revision=revision)
        )

    def on(self, hook: Hook) -> None:
        self.hooks.append(hook)

    def probes(self) -> list[tuple[str, str]]:
        """The namespace and image of every dry run, in order."""
        return [
            (
                call.arguments[3],
                json.loads(call.stdin or "")["spec"]["containers"][0]["image"],
            )
            for call in self.calls
            if call.arguments[0] == "create"
        ]

    def unapproved(self) -> list[str]:
        return [namespace for namespace, image in self.probes() if image == PROBE]

    def set_policy(
        self,
        images_: list[str] | None = None,
        namespaces: list[str] | None = None,
        actions: tuple[str, ...] = ("Deny", "Audit"),
    ) -> None:
        self.images = list(IMAGES if images_ is None else images_)
        self.enforcing = actions == ("Deny", "Audit")
        self.pair = make_pair(self.images, namespaces, actions=actions)


@dataclass
class Result:
    code: int
    out: str
    err: str


def go(capsys: pytest.CaptureFixture[str], kubectl: Kubectl, *argv: str) -> Result:
    code = image_policy.main(
        [*argv],
        runner=kubectl,
        clock=kubectl.clock,
        sleep=kubectl.clock.sleep,
    )
    captured = capsys.readouterr()
    return Result(code, captured.out, captured.err)


def waiting(*extra: str) -> list[str]:
    return ["wait-active", "--context", CONTEXT, "--release", RELEASE, *extra]


def world(**options: Any) -> Kubectl:
    return Kubectl(Clock(), **options)


def stdin_of(monkeypatch: pytest.MonkeyPatch, text: str) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO(text))


# Names and revision


def test_policy_name_is_the_release_with_a_suffix() -> None:
    assert image_policy.policy_name("image-policy") == "image-policy-approved-images"


def test_policy_name_has_at_most_63_characters_for_the_longest_release() -> None:
    name = image_policy.policy_name("a" * 53)
    assert name == "a" * 47 + "-approved-images"
    assert len(name) == 63


def test_policy_name_trims_one_dash_after_truncating_like_sprig() -> None:
    assert image_policy.policy_name("a" * 46 + "-b") == "a" * 46 + "-approved-images"
    assert image_policy.policy_name("a" * 45 + "--b") == "a" * 45 + "--approved-images"


def test_list_revision_is_twelve_hex_digits_of_the_newline_joined_list() -> None:
    assert (
        image_policy.list_revision(["a", "b"])
        == hashlib.sha256(b"a\nb").hexdigest()[:12]
    )
    assert (
        image_policy.list_revision(["a", "b"])
        != hashlib.sha256(b"a,b").hexdigest()[:12]
    )
    assert image_policy.list_revision(["b", "a"]) != image_policy.list_revision(
        ["a", "b"]
    )
    assert re.fullmatch(r"[0-9a-f]{12}", image_policy.list_revision(IMAGES))


# First-party images


@pytest.mark.parametrize("tag", ["local", "integration", "1.2.3", "0.0.0-rc.1"])
def test_first_party_references_lists_every_image_that_images_py_finds(
    tag: str,
) -> None:
    names = sorted({definition["name"] for definition in images.image_definitions()})
    assert names
    assert image_policy.first_party_references(tag) == [
        f"ghcr.io/agent-director/{name}:{tag}" for name in names
    ]


def test_first_party_references_reads_the_given_root(tmp_path: Path) -> None:
    for name in ("zeta", "alpha"):
        (tmp_path / "images" / name).mkdir(parents=True)
        (tmp_path / "images" / name / "Dockerfile").write_text("FROM scratch\n")
    assert image_policy.first_party_references("v1", tmp_path) == [
        "ghcr.io/agent-director/alpha:v1",
        "ghcr.io/agent-director/zeta:v1",
    ]


@pytest.mark.parametrize(
    "tag",
    [
        "",
        " ",
        "a b",
        "v1\n",
        "-x",
        ".x",
        "x:y",
        "x/y",
        "x@sha256:" + "a" * 64,
        "a" * 129,
        '"',
        "$(id)",
    ],
)
def test_first_party_references_refuses_a_bad_tag(tag: str) -> None:
    with pytest.raises(ImagePolicyError, match="tag"):
        image_policy.first_party_references(tag)


def test_first_party_references_refuses_a_root_without_images(tmp_path: Path) -> None:
    with pytest.raises(ImagePolicyError, match="images.py"):
        image_policy.first_party_references("v1", tmp_path)


def test_chart_namespaces_reads_the_values(tmp_path: Path) -> None:
    (tmp_path / "values.yaml").write_text("namespaces: [platform, agent-substrate]\n")
    assert image_policy.chart_namespaces(tmp_path) == ["platform", "agent-substrate"]


@pytest.mark.parametrize(
    "text",
    [
        "{}\n",
        "namespaces: []\n",
        "namespaces: [Bad]\n",
        "namespaces: [1]\n",
        "namespaces: x\n",
        "[]\n",
    ],
)
def test_chart_namespaces_refuses_values_without_a_valid_list(
    tmp_path: Path, text: str
) -> None:
    (tmp_path / "values.yaml").write_text(text)
    with pytest.raises(ImagePolicyError, match="namespaces"):
        image_policy.chart_namespaces(tmp_path)


# Namespaces of a render

DEFAULTS = ["agent-substrate", "agent-workloads", "ate-system", "platform"]
EXCLUDED = "openshift-sandboxed-containers-operator"


def namespace_object(name: str) -> dict[str, Any]:
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}


def thing(kind: str, name: str = "x", namespace: str | None = None) -> dict[str, Any]:
    metadata: dict[str, Any] = {"name": name}
    if namespace is not None:
        metadata["namespace"] = namespace
    return {"apiVersion": "v1", "kind": kind, "metadata": metadata}


def render_of(
    *extra: dict[str, Any],
    created: tuple[str, ...] = ("agent-workloads", "ate-system"),
    platform: str = "platform",
) -> list[dict[str, Any]]:
    return [
        *(namespace_object(name) for name in created),
        thing("Deployment", namespace=platform),
        thing("Service"),
        *extra,
    ]


def namespaces_of(
    documents: list[dict[str, Any]],
    *,
    platform: str = "platform",
    substrate: str = "agent-substrate",
    operator: str = "platform-operators",
    extra: tuple[str, ...] = (),
) -> list[str]:
    return image_policy.workload_namespaces(
        documents,
        platform_namespace=platform,
        substrate_namespace=substrate,
        operator_namespace=operator,
        defaults=DEFAULTS,
        extra=extra,
    )


def test_workload_namespaces_of_a_default_render() -> None:
    assert namespaces_of(render_of()) == sorted([*DEFAULTS, "platform-operators"])


def test_workload_namespaces_sees_a_namespace_only_through_a_role_or_network_policy() -> (
    None
):
    documents = render_of(
        thing("Role", namespace="roles-only"),
        thing("NetworkPolicy", namespace="policy-only"),
    )
    assert {"roles-only", "policy-only"} <= set(namespaces_of(documents))


def test_workload_namespaces_reads_the_items_of_a_list() -> None:
    inner = {
        "apiVersion": "v1",
        "kind": "List",
        "items": [thing("Role", namespace="in-a-list")],
    }
    assert "in-a-list" in namespaces_of(render_of(inner))
    outer = {"apiVersion": "v1", "kind": "List", "items": [inner]}
    assert "in-a-list" in namespaces_of(render_of(outer))


@pytest.mark.parametrize("kind", ["PodList", "DeploymentList", "ConfigMap"])
def test_workload_namespaces_refuses_another_object_with_items(kind: str) -> None:
    holder = {**thing(kind), "items": [thing("Pod", namespace="hidden")]}
    nested = {"apiVersion": "v1", "kind": "List", "items": [holder]}
    for extra in (holder, nested):
        with pytest.raises(ImagePolicyError, match=f"a {kind} object .* items"):
            namespaces_of(render_of(extra))


def test_workload_namespaces_drops_a_default_that_a_renamed_release_namespace_replaced() -> (
    None
):
    documents = render_of(thing("Role", namespace="substrate-2"), platform="apps")
    found = namespaces_of(documents, platform="apps", substrate="substrate-2")
    assert "platform" not in found
    assert "agent-substrate" not in found
    assert {"apps", "substrate-2"} <= set(found)


def test_workload_namespaces_keeps_the_default_when_the_release_keeps_its_name() -> (
    None
):
    found = namespaces_of(render_of(), platform="platform", substrate="agent-substrate")
    assert {"platform", "agent-substrate"} <= set(found)


def test_workload_namespaces_drops_a_chart_namespace_that_the_render_renamed() -> None:
    documents = render_of(created=("workloads-2", "ate-system"))
    found = namespaces_of(documents)
    assert "agent-workloads" not in found
    assert {"workloads-2", "ate-system"} <= set(found)


def test_workload_namespaces_drops_both_chart_namespaces_when_both_were_renamed() -> (
    None
):
    found = namespaces_of(render_of(created=("w", "s")))
    assert "agent-workloads" not in found
    assert "ate-system" not in found


def test_workload_namespaces_leaves_out_the_excluded_namespace() -> None:
    documents = render_of(
        namespace_object(EXCLUDED),
        thing("OperatorGroup", namespace=EXCLUDED),
        thing("Subscription", namespace=EXCLUDED),
    )
    assert EXCLUDED not in namespaces_of(documents)


@pytest.mark.parametrize(
    "kind", ["Deployment", "Secret", "Role", "ConfigMap", "Job", "Pod"]
)
def test_workload_namespaces_refuses_a_workload_in_an_excluded_namespace(
    kind: str,
) -> None:
    documents = render_of(thing(kind, namespace=EXCLUDED))
    with pytest.raises(ImagePolicyError, match=EXCLUDED):
        namespaces_of(documents)


SYSTEM = ["default", "kube-system", "kube-x", "openshift", "openshift-dns", EXCLUDED]


@pytest.mark.parametrize("name", SYSTEM)
def test_workload_namespaces_never_covers_a_system_namespace(name: str) -> None:
    documents = render_of(thing("RoleBinding", namespace=name))
    with pytest.raises(ImagePolicyError, match=f"a RoleBinding object .* {name}"):
        namespaces_of(documents)
    cases: list[tuple[dict[str, Any], str]] = [
        ({"platform": name}, "NAMESPACE"),
        ({"substrate": name}, "SUBSTRATE_NAMESPACE"),
        ({"operator": name}, "PROVIDER_NAMESPACE"),
        ({"extra": (name,)}, "--namespace"),
    ]
    for options, variable in cases:
        with pytest.raises(ImagePolicyError, match=f"^{variable} is {name}, a system"):
            namespaces_of(render_of(), **options)


def test_workload_namespaces_accepts_names_that_resemble_a_system_namespace() -> None:
    names = ("defaults", "kubernetes", "my-kube-system", "openshifts")
    assert set(names) <= set(namespaces_of(render_of(), extra=names))


def test_workload_namespaces_adds_the_extra_namespaces() -> None:
    assert "mock-tailnet" in namespaces_of(render_of(), extra=("mock-tailnet",))


def test_workload_namespaces_refuses_a_render_without_a_namespace_object() -> None:
    with pytest.raises(ImagePolicyError, match="Namespace"):
        namespaces_of([thing("Deployment", namespace="platform")])


@pytest.mark.parametrize("name", ["Bad", "a_b", "-a", "a" * 64, "", "a b"])
def test_workload_namespaces_refuses_an_invalid_namespace(name: str) -> None:
    with pytest.raises(ImagePolicyError):
        namespaces_of(render_of(thing("Role", namespace=name)))


# The policy that a cluster serves


def parse(pair: Pair, release: str = RELEASE) -> image_policy.Policy:
    return image_policy.parse_policy(pair["policy"], pair["binding"], release)


def test_parse_policy_reads_a_rendered_pair() -> None:
    assert parse(make_pair()) == image_policy.Policy(
        NAME, True, REVISION, tuple(IMAGES), tuple(NAMESPACES)
    )


def test_parse_policy_reads_report_mode() -> None:
    policy = parse(make_pair(actions=("Warn", "Audit")))
    assert policy.enforcing is False


def test_parse_policy_accepts_the_values_that_the_server_fills_in() -> None:
    assert parse(make_pair(defaults=True)).enforcing is True


def test_parse_policy_compares_expressions_after_squeezing_whitespace() -> None:
    pair = make_pair()
    spec = pair["policy"]["spec"]
    spec["matchConditions"][0]["expression"] = " ".join(
        spec["matchConditions"][0]["expression"].split()
    ).replace(" || ", "  ||\n   ")
    spec["variables"][2]["expression"] = "\n".join(
        spec["variables"][2]["expression"].split(" ")
    )
    assert parse(pair).enforcing is True


def test_parse_policy_takes_the_revision_from_the_list_and_not_from_an_annotation() -> (
    None
):
    pair = make_pair()
    pair["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-list-revision": "ffffffffffff"
    }
    assert parse(pair).revision == REVISION


def test_parse_policy_uses_the_release_for_the_names() -> None:
    pair = make_pair(release="other")
    assert parse(pair, "other").name == "other-approved-images"
    with pytest.raises(PolicyMismatch, match="metadata.name"):
        parse(pair)


def test_parse_policy_reads_a_list_of_one_and_tag_references() -> None:
    listed = [NEXUS, "ghcr.io/agent-director/api:local"]
    assert parse(make_pair(listed)).approved == tuple(listed)


class Delete:
    """Marks a field that a case removes."""


DELETE = Delete()
Change = Callable[[Any], Any] | Any


def swap_in(pair: Pair, path: tuple[str | int, ...], change: Change) -> Pair:
    target: Any = pair
    for key in path[:-1]:
        target = target[key]
    last = path[-1]
    if isinstance(change, Delete):
        del target[last]
    elif callable(change):
        target[last] = change(target[last])
    else:
        target[last] = change
    return pair


def rule_text(rule: dict[str, Any]) -> list[dict[str, Any]]:
    return [rule, copy.deepcopy(rule)]


APPROVED = ("policy", "spec", "variables", 0, "expression")
RULE = ("policy", "spec", "matchConstraints", "resourceRules", 0)
CONSTRAINTS = ("policy", "spec", "matchConstraints")
SELECTOR = ("binding", "spec", "matchResources", "namespaceSelector")
EXPRESSION = (*SELECTOR, "matchExpressions", 0)
VALIDATION_0 = ("policy", "spec", "validations", 0)
VALIDATION_1 = ("policy", "spec", "validations", 1)
CONDITION = ("policy", "spec", "matchConditions", 0)

# One broken field each: (id, message fragment, path, new value or function of the old one).
REFUSED: list[tuple[str, str, tuple[str | int, ...], Change]] = [
    (
        "policy-kind",
        "policy kind",
        ("policy", "kind"),
        "ValidatingAdmissionPolicyBinding",
    ),
    (
        "policy-api-version",
        "policy apiVersion",
        ("policy", "apiVersion"),
        "admissionregistration.k8s.io/v1beta1",
    ),
    (
        "policy-name",
        "policy metadata.name",
        ("policy", "metadata", "name"),
        "other-approved-images",
    ),
    ("policy-no-metadata", "policy metadata", ("policy", "metadata"), "x"),
    ("policy-not-an-object", "policy spec", ("policy", "spec"), "x"),
    ("binding-kind", "binding kind", ("binding", "kind"), "ValidatingAdmissionPolicy"),
    ("binding-api-version", "binding apiVersion", ("binding", "apiVersion"), "v1"),
    (
        "binding-name",
        "binding metadata.name",
        ("binding", "metadata", "name"),
        "other-approved-images",
    ),
    (
        "binding-policy-name",
        "binding spec.policyName",
        ("binding", "spec", "policyName"),
        "other-approved-images",
    ),
    (
        "param-kind",
        "policy spec",
        ("policy", "spec", "paramKind"),
        {"apiVersion": "v1", "kind": "ConfigMap"},
    ),
    ("audit-annotations", "policy spec", ("policy", "spec", "auditAnnotations"), []),
    ("no-validations", "policy spec", ("policy", "spec", "validations"), DELETE),
    (
        "param-ref",
        "binding spec",
        ("binding", "spec", "paramRef"),
        {"name": "x", "namespace": "y"},
    ),
    (
        "failure-policy-ignore",
        "policy spec.failurePolicy",
        ("policy", "spec", "failurePolicy"),
        "Ignore",
    ),
    (
        "failure-policy-absent",
        "policy spec",
        ("policy", "spec", "failurePolicy"),
        DELETE,
    ),
    (
        "constraints-extra-field",
        "policy spec.matchConstraints",
        (*CONSTRAINTS, "resourceNames"),
        ["x"],
    ),
    (
        "match-policy-exact",
        "policy spec.matchConstraints.matchPolicy",
        (*CONSTRAINTS, "matchPolicy"),
        "Exact",
    ),
    (
        "policy-namespace-selector",
        "policy spec.matchConstraints.namespaceSelector",
        (*CONSTRAINTS, "namespaceSelector"),
        {"matchLabels": {"a": "b"}},
    ),
    (
        "policy-object-selector",
        "policy spec.matchConstraints.objectSelector",
        (*CONSTRAINTS, "objectSelector"),
        {"matchExpressions": [{"key": "a", "operator": "Exists"}]},
    ),
    (
        "exclude-resource-rules",
        "policy spec.matchConstraints.excludeResourceRules",
        (*CONSTRAINTS, "excludeResourceRules"),
        [{"resources": ["pods"]}],
    ),
    (
        "two-rules",
        "policy spec.matchConstraints.resourceRules",
        (*CONSTRAINTS, "resourceRules"),
        rule_text,
    ),
    (
        "no-rule",
        "policy spec.matchConstraints.resourceRules",
        (*CONSTRAINTS, "resourceRules"),
        [],
    ),
    ("rule-api-groups", "resourceRules[0].apiGroups", (*RULE, "apiGroups"), ["apps"]),
    (
        "rule-api-versions",
        "resourceRules[0].apiVersions",
        (*RULE, "apiVersions"),
        ["v1", "v1beta1"],
    ),
    (
        "rule-no-update",
        "resourceRules[0].operations",
        (*RULE, "operations"),
        ["CREATE"],
    ),
    (
        "rule-delete",
        "resourceRules[0].operations",
        (*RULE, "operations"),
        ["CREATE", "UPDATE", "DELETE"],
    ),
    ("rule-no-ephemeral", "resourceRules[0].resources", (*RULE, "resources"), ["pods"]),
    (
        "rule-more-resources",
        "resourceRules[0].resources",
        (*RULE, "resources"),
        ["pods", "pods/ephemeralcontainers", "pods/exec"],
    ),
    (
        "rule-resources-not-text",
        "resourceRules[0].resources",
        (*RULE, "resources"),
        [1, 2],
    ),
    ("rule-scope", "resourceRules[0].scope", (*RULE, "scope"), "Namespaced"),
    ("rule-extra-field", "resourceRules[0]", (*RULE, "resourceNames"), ["x"]),
    (
        "no-condition",
        "policy spec.matchConditions",
        ("policy", "spec", "matchConditions"),
        [],
    ),
    (
        "two-conditions",
        "policy spec.matchConditions",
        ("policy", "spec", "matchConditions"),
        rule_text,
    ),
    ("condition-name", "matchConditions[0].name", (*CONDITION, "name"), "always"),
    (
        "condition-false",
        "matchConditions[0].expression",
        (*CONDITION, "expression"),
        "false",
    ),
    (
        "condition-create-only",
        "matchConditions[0].expression",
        (*CONDITION, "expression"),
        lambda text: text.replace("request.operation == 'CREATE' ||", ""),
    ),
    ("condition-extra-field", "matchConditions[0]", (*CONDITION, "message"), "x"),
    (
        "variables-swapped",
        "policy spec.variables",
        ("policy", "spec", "variables"),
        lambda items: [items[1], items[0], items[2]],
    ),
    (
        "variables-without-refs",
        "policy spec.variables",
        ("policy", "spec", "variables"),
        lambda items: items[:2],
    ),
    (
        "variable-extra-field",
        "policy spec.variables[0]",
        ("policy", "spec", "variables", 0, "x"),
        "y",
    ),
    ("approved-empty", "policy spec.variables.approved", APPROVED, "[]"),
    ("approved-double-quotes", "policy spec.variables.approved", APPROVED, '["a"]'),
    ("approved-unclosed", "policy spec.variables.approved", APPROVED, "['a'"),
    ("approved-no-space", "policy spec.variables.approved", APPROVED, "['a','b']"),
    (
        "approved-concatenated",
        "policy spec.variables.approved",
        APPROVED,
        lambda text: text + " + ['x']",
    ),
    ("approved-empty-entry", "policy spec.variables.approved", APPROVED, "['']"),
    ("approved-backslash", "policy spec.variables.approved", APPROVED, "['a\\']"),
    ("approved-space", "policy spec.variables.approved", APPROVED, "['a b']"),
    ("approved-newline", "policy spec.variables.approved", APPROVED, "['a\nb']"),
    ("approved-not-text", "policy spec.variables.approved", APPROVED, ["a"]),
    (
        "raw-without-volumes",
        "policy spec.variables.raw",
        ("policy", "spec", "variables", 1, "expression"),
        lambda text: text.replace(
            " + object.spec.?volumes.orValue([]).filter(v, has(v.image)).map(v, v.image.?reference.orValue(''))",
            "",
        ),
    ),
    (
        "refs-keeps-the-tag",
        "policy spec.variables.refs",
        ("policy", "spec", "variables", 2, "expression"),
        "variables.raw",
    ),
    (
        "one-validation",
        "policy spec.validations",
        ("policy", "spec", "validations"),
        lambda items: items[:1],
    ),
    (
        "three-validations",
        "policy spec.validations",
        ("policy", "spec", "validations"),
        lambda items: [*items, items[0]],
    ),
    (
        "validation-0-expression",
        "validations[0].expression",
        (*VALIDATION_0, "expression"),
        "true",
    ),
    (
        "validation-0-message",
        "validations[0].message",
        (*VALIDATION_0, "message"),
        "fine",
    ),
    (
        "validation-0-reason",
        "validations[0].reason",
        (*VALIDATION_0, "reason"),
        "Forbidden",
    ),
    (
        "validation-0-extra-field",
        "validations[0]",
        (*VALIDATION_0, "messageExpression"),
        "'x'",
    ),
    (
        "validation-1-expression",
        "validations[1].expression",
        (*VALIDATION_1, "expression"),
        "true",
    ),
    (
        "validation-1-reason",
        "validations[1].reason",
        (*VALIDATION_1, "reason"),
        "Unauthorized",
    ),
    (
        "validation-1-extra-field",
        "validations[1]",
        (*VALIDATION_1, "message"),
        "fine",
    ),
    (
        "message-with-another-revision",
        "validations[1].messageExpression",
        (*VALIDATION_1, "messageExpression"),
        lambda text: text.replace(REVISION, "0" * 12),
    ),
    (
        "message-without-the-pointer",
        "validations[1].messageExpression",
        (*VALIDATION_1, "messageExpression"),
        lambda text: text.replace(" + '; see CONTRIBUTING.md'", ""),
    ),
    (
        "message-filter-always",
        "validations[1].messageExpression",
        (*VALIDATION_1, "messageExpression"),
        lambda text: text.replace("!(r in variables.approved)", "true"),
    ),
    (
        "actions-audit-only",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        ["Audit"],
    ),
    (
        "actions-deny-only",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        ["Deny"],
    ),
    (
        "actions-warn-deny",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        ["Warn", "Deny"],
    ),
    (
        "actions-three",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        ["Deny", "Audit", "Warn"],
    ),
    (
        "actions-duplicate",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        ["Deny", "Deny"],
    ),
    (
        "actions-text",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        "Deny",
    ),
    (
        "actions-empty",
        "binding spec.validationActions",
        ("binding", "spec", "validationActions"),
        [],
    ),
    (
        "no-match-resources",
        "binding spec",
        ("binding", "spec", "matchResources"),
        DELETE,
    ),
    (
        "binding-resource-rules",
        "binding spec.matchResources.resourceRules",
        ("binding", "spec", "matchResources", "resourceRules"),
        [{"resources": ["pods"]}],
    ),
    (
        "binding-exclude-rules",
        "binding spec.matchResources.excludeResourceRules",
        ("binding", "spec", "matchResources", "excludeResourceRules"),
        [{"resources": ["pods"]}],
    ),
    (
        "binding-object-selector",
        "binding spec.matchResources.objectSelector",
        ("binding", "spec", "matchResources", "objectSelector"),
        {"matchLabels": {"a": "b"}},
    ),
    (
        "binding-match-policy",
        "binding spec.matchResources.matchPolicy",
        ("binding", "spec", "matchResources", "matchPolicy"),
        "Exact",
    ),
    (
        "binding-extra-field",
        "binding spec.matchResources",
        ("binding", "spec", "matchResources", "x"),
        "y",
    ),
    (
        "selector-match-labels",
        "namespaceSelector.matchLabels",
        (*SELECTOR, "matchLabels"),
        {"a": "b"},
    ),
    ("selector-extra-field", "namespaceSelector", (*SELECTOR, "x"), "y"),
    (
        "selector-two-expressions",
        "namespaceSelector.matchExpressions",
        (*SELECTOR, "matchExpressions"),
        rule_text,
    ),
    (
        "selector-no-expression",
        "namespaceSelector.matchExpressions",
        (*SELECTOR, "matchExpressions"),
        [],
    ),
    ("selector-key", "matchExpressions[0].key", (*EXPRESSION, "key"), "name"),
    (
        "selector-operator",
        "matchExpressions[0].operator",
        (*EXPRESSION, "operator"),
        "NotIn",
    ),
    ("selector-no-values", "matchExpressions[0].values", (*EXPRESSION, "values"), []),
    (
        "selector-invalid-value",
        "matchExpressions[0].values",
        (*EXPRESSION, "values"),
        ["Platform"],
    ),
    ("selector-number", "matchExpressions[0].values", (*EXPRESSION, "values"), [1]),
    (
        "selector-duplicate",
        "matchExpressions[0].values",
        (*EXPRESSION, "values"),
        ["platform", "platform"],
    ),
    (
        "selector-not-a-list",
        "matchExpressions[0].values",
        (*EXPRESSION, "values"),
        "platform",
    ),
    ("selector-expression-extra-field", "matchExpressions[0]", (*EXPRESSION, "x"), "y"),
]


@pytest.mark.parametrize(
    ("fragment", "path", "change"),
    [pytest.param(*case[1:], id=case[0]) for case in REFUSED],
)
@pytest.mark.parametrize("defaults", [False, True], ids=["rendered", "served"])
def test_parse_policy_refuses_each_changed_field(
    fragment: str, path: tuple[str | int, ...], change: Change, defaults: bool
) -> None:
    pair = swap_in(make_pair(defaults=defaults), path, change)
    with pytest.raises(PolicyMismatch) as refusal:
        parse(pair)
    assert fragment in str(refusal.value)


@pytest.mark.parametrize("pair", [None, "x", [], 1])
def test_parse_policy_refuses_what_is_not_an_object(pair: Any) -> None:
    good = make_pair()
    with pytest.raises(PolicyMismatch, match="policy"):
        image_policy.parse_policy(pair, good["binding"], RELEASE)
    with pytest.raises(PolicyMismatch, match="binding"):
        image_policy.parse_policy(good["policy"], pair, RELEASE)


def test_parse_policy_never_shows_a_value_of_the_object() -> None:
    pair = make_pair()
    pair["policy"]["spec"]["failurePolicy"] = MARKER
    with pytest.raises(PolicyMismatch) as refusal:
        parse(pair)
    assert MARKER not in str(refusal.value)


def test_read_policy_reads_the_policy_and_then_the_binding() -> None:
    kubectl = world()
    policy = image_policy.read_policy(Cluster(CONTEXT, None, kubectl), RELEASE)
    assert policy.revision == REVISION
    assert [call.arguments for call in kubectl.calls] == [
        ["get", "validatingadmissionpolicy", NAME, "-o", "json"],
        ["get", "validatingadmissionpolicybinding", NAME, "-o", "json"],
    ]


def test_read_policy_refuses_an_edited_live_policy() -> None:
    kubectl = world()
    kubectl.pair["policy"]["spec"]["failurePolicy"] = "Ignore"
    with pytest.raises(PolicyMismatch, match="failurePolicy"):
        image_policy.read_policy(Cluster(CONTEXT, None, kubectl), RELEASE)


@pytest.mark.parametrize(
    "answer",
    [
        done(1, "", "Error from server (NotFound)"),
        done(0, "", ""),
        done(0, "[]"),
        done(0, "<html>"),
        done(0, "null"),
        done(1, json.dumps(make_pair()["policy"]), "Unable to connect to the server"),
    ],
    ids=["failed", "empty", "list", "not-json", "null", "object-with-exit-1"],
)
def test_read_policy_is_not_ready_when_kubectl_gives_no_object(answer: Answer) -> None:
    kubectl = world()
    kubectl.on(
        lambda call: (
            answer
            if call.arguments[:2] == ["get", "validatingadmissionpolicy"]
            else None
        )
    )
    with pytest.raises(NotReady, match="validatingadmissionpolicy"):
        image_policy.read_policy(Cluster(CONTEXT, None, kubectl), RELEASE)


# Cluster calls


def test_run_tool_returns_the_exit_status_and_both_streams() -> None:
    code = "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"
    result = image_policy.run_tool(
        [sys.executable, "-c", code], stdin=None, timeout=30.0
    )
    assert (result.returncode, result.stdout, result.stderr) == (3, "out\n", "err\n")


@pytest.mark.parametrize(("stdin", "read"), [(None, "''"), ("text", "'text'")])
def test_run_tool_never_passes_on_its_own_standard_input(
    tmp_path: Path, stdin: str | None, read: str
) -> None:
    code = "import sys; print(repr(sys.stdin.read()))"
    inherited = tmp_path / "stdin"
    inherited.write_text("inherited")
    saved = os.dup(0)
    try:
        with inherited.open() as file:
            os.dup2(file.fileno(), 0)
        result = image_policy.run_tool(
            [sys.executable, "-c", code], stdin=stdin, timeout=30.0
        )
    finally:
        os.dup2(saved, 0)
        os.close(saved)
    assert result.stdout.strip() == read


def test_run_tool_stops_a_process_that_does_not_answer() -> None:
    code = "import time; time.sleep(30)"
    with pytest.raises(subprocess.TimeoutExpired):
        image_policy.run_tool([sys.executable, "-c", code], stdin=None, timeout=0.2)


def test_every_call_names_the_context_and_the_kubeconfig_when_given() -> None:
    assert Cluster("c").argv("get", "x") == [
        "kubectl",
        "--context",
        "c",
        "--request-timeout=10s",
        "get",
        "x",
    ]
    assert Cluster("c", "/k/config").argv("get", "x") == [
        "kubectl",
        "--kubeconfig",
        "/k/config",
        "--context",
        "c",
        "--request-timeout=10s",
        "get",
        "x",
    ]


def test_wait_active_passes_the_kubeconfig_on_every_call(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(kubeconfig="/k/config")
    result = go(capsys, kubectl, *waiting("--kubeconfig", "/k/config"))
    assert result.code == 0
    assert kubectl.calls
    assert all(
        call.argv[1:3] == ["--kubeconfig", "/k/config"] for call in kubectl.calls
    )


# wait-active: what a proof is


def test_wait_active_proves_an_active_policy(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert result.err == ""
    assert f"{NAME}: enforcing [Deny, Audit], list revision {REVISION}" in result.out
    for namespace in NAMESPACES:
        assert f"namespace {namespace}: refused {PROBE}, admitted {RELAY}" in result.out
    assert "list: 3 entries, 0 tag references" in result.out


def test_wait_active_probes_with_the_first_first_party_entry_of_the_live_list(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    assert go(capsys, kubectl, *waiting()).code == 0
    assert {image for _, image in kubectl.probes()} == {PROBE, RELAY}


def test_the_probe_is_a_restricted_dry_run_pod_in_the_namespace_of_each_call() -> None:
    kubectl = world()
    image_policy.wait_active(
        Cluster(CONTEXT, None, kubectl),
        RELEASE,
        clock=kubectl.clock,
        sleep=kubectl.clock.sleep,
    )
    call = next(call for call in kubectl.calls if call.arguments[0] == "create")
    assert call.arguments == [
        "create",
        "--dry-run=server",
        "--namespace",
        call.arguments[3],
        "-f",
        "-",
        "-o",
        "name",
    ]
    assert call.timeout == 20.0
    pod = json.loads(call.stdin or "")
    spec = pod["spec"]
    assert pod["metadata"] == {
        "generateName": "image-policy-probe-",
        "namespace": call.arguments[3],
    }
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"] == {
        "runAsNonRoot": True,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    (container,) = spec["containers"]
    # A quota refuses a pod without them.
    small = {"cpu": "10m", "memory": "16Mi"}
    assert container["resources"] == {"requests": small, "limits": small}
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }


def test_five_fast_rounds_do_not_pass_before_five_seconds(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    # Rounds start at 0, 1, 2, ... s. The fifth is at 4 s, so a sixth is needed.
    assert len(kubectl.unapproved()) == 6
    assert kubectl.clock.elapsed >= 5.0
    assert "6 rounds in a row over 5.0 s" in result.out


def test_a_slow_round_counts_from_the_start_of_the_first_round_of_the_streak() -> None:
    kubectl = world(existing={"platform"}, tick=0.5)
    proof = image_policy.wait_active(
        Cluster(CONTEXT, None, kubectl),
        RELEASE,
        clock=kubectl.clock,
        sleep=kubectl.clock.sleep,
    )
    # Eight calls make a round of 4 s, and 1 s passes between rounds. The fifth ends at 24 s.
    assert (proof.rounds, proof.seconds) == (5, 24.0)


def test_a_failed_round_resets_the_streak(capsys: pytest.CaptureFixture[str]) -> None:
    kubectl = world(existing={"platform"})

    def fail_the_third(call: Call) -> Answer | None:
        if (
            call.arguments[0] == "create"
            and len(kubectl.unapproved()) == 3
            and not seen
        ):
            seen.append(True)
            return done(1, "", "Unable to connect to the server: EOF")
        return None

    seen: list[bool] = []
    kubectl.on(fail_the_third)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    # Two good rounds, the failure, and then five in a row over five seconds: rounds 4 to 9.
    assert len(kubectl.unapproved()) == 9


def test_a_changed_set_of_namespaces_restarts_the_streak(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})

    def create_a_namespace(call: Call) -> Answer | None:
        if call.arguments[0] == "create" and len(kubectl.unapproved()) == 2:
            kubectl.existing.add("ate-system")
        return None

    kubectl.on(create_a_namespace)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    # Two rounds with one namespace, then a new set: five rounds over five seconds.
    assert kubectl.unapproved().count("ate-system") == 6
    assert "namespace ate-system: refused" in result.out


def test_a_changed_list_restarts_the_streak(capsys: pytest.CaptureFixture[str]) -> None:
    kubectl = world(existing={"platform"})

    def replace_the_list(call: Call) -> Answer | None:
        if call.arguments[0] == "get" and len(kubectl.unapproved()) == 2 and not seen:
            seen.append(True)
            kubectl.set_policy(sorted([*IMAGES, OLD]))
        return None

    seen: list[bool] = []
    kubectl.on(replace_the_list)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert len(kubectl.unapproved()) == 8
    assert revision_of(sorted([*IMAGES, OLD])) in result.out


def test_read_errors_are_retried_until_the_deadline(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    failures = [
        done(1, "", "Unable to connect to the server"),
        done(1, "", "etcdserver: request timed out"),
    ]

    def fail_twice(call: Call) -> Answer | None:
        if call.arguments[:2] == ["get", "validatingadmissionpolicy"] and failures:
            return failures.pop(0)
        return None

    kubectl.on(fail_twice)
    assert go(capsys, kubectl, *waiting()).code == 0
    assert not failures


# wait-active: answers that are not a proof


def refuses(text: str, code: int = 1) -> Hook:
    def hook(call: Call) -> Answer | None:
        if call.arguments[0] == "create" and PROBE in (call.stdin or ""):
            return done(code, "", text)
        return None

    return hook


def answers_the_approved_probe(answer: Answer) -> Hook:
    def hook(call: Call) -> Answer | None:
        if call.arguments[0] == "create" and PROBE not in (call.stdin or ""):
            return answer
        return None

    return hook


@pytest.mark.parametrize(
    "reason",
    [
        "failed quota: small: must specify requests.storage for: probe",
        'violates PodSecurity "restricted:latest": runAsNonRoot != true',
        "[minimum cpu usage per Container is 100m, but request is 10m]",
        "maximum memory usage per Pod is 8Mi, but limit is 16777216",
    ],
    ids=["quota-needs-more", "pod-security", "minimum", "maximum"],
)
def test_a_probe_that_a_rule_of_the_namespace_rejects_fails_at_once(
    capsys: pytest.CaptureFixture[str], reason: str
) -> None:
    text = f'Error from server (Forbidden): pods "p" is forbidden: {reason}'
    for hook in (refuses(text), answers_the_approved_probe(done(1, "", text))):
        kubectl = world(existing={"platform"})
        kubectl.on(hook)
        result = go(capsys, kubectl, *waiting())
        assert result.code == 1
        assert "a rule of namespace platform other than the image policy" in result.err
        assert reason in result.err
        assert kubectl.clock.elapsed == 0


def probe_resources(call: Call) -> dict[str, str]:
    (container,) = json.loads(call.stdin or "")["spec"]["containers"]
    assert container["resources"]["requests"] == container["resources"]["limits"]
    return container["resources"]["requests"]


def test_the_probe_asks_for_the_least_that_a_limit_range_accepts(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})

    def limit_range(call: Call) -> Answer | None:
        if call.arguments[0] != "create":
            return None
        asked = probe_resources(call)
        # The API server names the minimum of a container and of a pod, in any order.
        low = [
            f"minimum {what} usage per {scope} is {least}, but request is {asked.get(what)}"
            for what, scope, least, enough in (
                ("cpu", "Pod", "0.1", {"0.1"}),
                ("cpu", "Container", "50m", {"50m", "0.1"}),
                ("memory", "Container", "64Mi", {"64Mi"}),
            )
            if asked[what] not in enough
        ]
        text = f'pods "p" is forbidden: [{", ".join(low)}]'
        return done(1, "", text) if low else None

    kubectl.on(limit_range)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    asked = [
        probe_resources(call) for call in kubectl.calls if call.arguments[0] == "create"
    ]
    assert asked[0] == {"cpu": "10m", "memory": "16Mi"}
    assert asked[-1] == {"cpu": "0.1", "memory": "64Mi"}


USED_UP = (
    'Error from server (Forbidden): pods "p" is forbidden: exceeded quota: small, '
    "requested: pods=1, used: pods=9, limited: pods=9"
)


def test_a_quota_without_room_is_retried_for_a_minute(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    full = answers_the_approved_probe(done(1, "", USED_UP))
    kubectl.on(lambda call: full(call) if kubectl.clock.elapsed < 50 else None)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert 50 <= kubectl.clock.elapsed < 60


def test_a_quota_that_stays_full_ends_the_wait_after_a_minute(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.on(answers_the_approved_probe(done(1, "", USED_UP)))
    result = go(capsys, kubectl, *waiting())
    assert result.code == 1
    assert "exceeded quota: small" in result.err
    assert "it had none for 60 s" in result.err
    assert 60 <= kubectl.clock.elapsed < 65


def test_only_an_unbroken_time_without_room_in_a_quota_ends_the_wait(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    full = answers_the_approved_probe(done(1, "", USED_UP))
    # Room for a moment after 40 seconds, then none until 90.
    kubectl.on(
        lambda call: (
            full(call)
            if kubectl.clock.elapsed < 90 and int(kubectl.clock.elapsed) != 40
            else None
        )
    )
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert kubectl.clock.elapsed >= 90


def hangs(call: Call) -> Answer | None:
    if call.arguments[0] == "create" and PROBE in (call.stdin or ""):
        raise subprocess.TimeoutExpired(call.argv, call.timeout)
    return None


def cannot_start(call: Call) -> Answer | None:
    if call.arguments[0] == "create":
        raise FileNotFoundError(2, "No such file or directory", "kubectl")
    return None


# (id, hook, text that the failure message must show)
NOT_A_PROOF: list[tuple[str, Hook, str]] = [
    (
        "another-policy",
        refuses(denial(PROBE, policy="other-policy", binding="other-policy")),
        "other-policy",
    ),
    (
        "another-policy-with-this-binding",
        refuses(denial(PROBE, policy="other-policy")),
        "other-policy",
    ),
    (
        "another-binding",
        refuses(denial(PROBE, binding="other-binding")),
        "other-binding",
    ),
    ("stale-revision", refuses(denial(PROBE, revision="f" * 12)), "f" * 12),
    (
        "another-image",
        refuses(denial("ghcr.io/agent-director/other:1")),
        "ghcr.io/agent-director/other:1",
    ),
    (
        "missing-service-account",
        refuses(
            'Error from server (Forbidden): error looking up service account platform/default: serviceaccount "default" not found'
        ),
        "serviceaccount",
    ),
    (
        "terminating-namespace",
        refuses(
            "Error from server (Forbidden): unable to create new content in namespace platform because it is being terminated"
        ),
        "being terminated",
    ),
    (
        "transport-error",
        refuses(
            "Unable to connect to the server: dial tcp 127.0.0.1:6443: connect: connection refused"
        ),
        "connection refused",
    ),
    ("exit-status-alone", refuses("boom"), "boom"),
    ("exit-zero-without-text", refuses("", code=0), "exit 0"),
    ("exit-zero-with-the-refusal-text", refuses(denial(PROBE), code=0), "exit 0"),
    ("hung-kubectl", hangs, "timed out"),
    ("kubectl-cannot-start", cannot_start, "could not run"),
    (
        "refuses-everything",
        answers_the_approved_probe(done(1, "", denial(RELAY))),
        "approved image",
    ),
    (
        "approved-without-a-pod",
        answers_the_approved_probe(done(0, "", "")),
        "approved image",
    ),
    (
        "approved-names-the-policy",
        answers_the_approved_probe(done(0, "pod/x\n", warning(RELAY))),
        "approved image",
    ),
    (
        "approved-fails-for-another-reason",
        answers_the_approved_probe(done(1, "", "Unable to connect")),
        "Unable to connect",
    ),
    (
        "approved-fails-after-printing-a-pod",
        answers_the_approved_probe(done(1, "pod/x\n", "Unable to connect")),
        "Unable to connect",
    ),
]

# What a report-mode policy must not be taken for: (id, hook, text that the message must show).
NOT_A_WARNING: list[tuple[str, Hook, str]] = [
    ("admitted-without-a-warning", refuses("", code=0), "exit 0"),
    ("refused-with-the-warning-text", refuses(warning(PROBE), code=1), "exit 1"),
    (
        "stale-revision",
        refuses(warning(PROBE, revision="f" * 12), code=0),
        "f" * 12,
    ),
    (
        "another-policy",
        refuses(warning(PROBE, policy="other-policy"), code=0),
        "other-policy",
    ),
    (
        "another-binding",
        refuses(warning(PROBE, binding="other-binding"), code=0),
        "other-binding",
    ),
    (
        "another-image",
        refuses(warning("ghcr.io/agent-director/other:1"), code=0),
        "ghcr.io/agent-director/other:1",
    ),
    ("a-refusal", refuses(denial(PROBE), code=1), "denied request"),
]


@pytest.mark.parametrize(
    ("hook", "shown"),
    [pytest.param(case[1], case[2], id=case[0]) for case in NOT_A_PROOF],
)
def test_wait_active_does_not_pass_on_an_answer_that_is_not_the_proof(
    capsys: pytest.CaptureFixture[str], hook: Hook, shown: str
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.on(hook)
    result = go(capsys, kubectl, *waiting("--timeout", "20"))
    assert result.code == 1
    assert result.out == ""
    assert result.err.startswith("image-policy: not active after 20 s; last answer: ")
    assert "namespace platform" in result.err
    assert shown in result.err
    assert kubectl.clock.elapsed < 40


def test_a_hung_round_stops_at_the_deadline() -> None:
    kubectl = world(existing=set(NAMESPACES), tick=20.0)
    kubectl.on(hangs)
    with pytest.raises(ImagePolicyError, match="not active"):
        image_policy.wait_active(
            Cluster(CONTEXT, None, kubectl),
            RELEASE,
            timeout=30.0,
            clock=kubectl.clock,
            sleep=kubectl.clock.sleep,
        )
    assert kubectl.clock.elapsed < 100


def test_a_warning_is_not_a_refusal_in_enforce_mode(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.on(refuses(warning(PROBE), code=0))
    assert go(capsys, kubectl, *waiting("--timeout", "10")).code == 1


@pytest.mark.parametrize(
    ("hook", "shown"),
    [pytest.param(case[1], case[2], id=case[0]) for case in NOT_A_WARNING],
)
def test_report_mode_does_not_pass_on_an_answer_that_is_not_the_warning(
    capsys: pytest.CaptureFixture[str], hook: Hook, shown: str
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.set_policy(actions=("Warn", "Audit"))
    kubectl.on(hook)
    result = go(capsys, kubectl, *waiting("--allow-report", "--timeout", "10"))
    assert result.code == 1
    assert result.out == ""
    assert shown in result.err


def test_the_deadline_stops_the_probes_of_a_round(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()

    def slow_first_answer(call: Call) -> Answer | None:
        if call.arguments[0] == "create":
            kubectl.clock.now += 100.0
        return None

    kubectl.on(slow_first_answer)
    result = go(capsys, kubectl, *waiting("--timeout", "30"))
    assert result.code == 1
    assert "not active after 30 s" in result.err
    assert len(kubectl.probes()) == 2


# wait-active: report mode and edited policies


def test_report_mode_fails_before_any_probe_without_allow_report(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    kubectl.set_policy(actions=("Warn", "Audit"))
    result = go(capsys, kubectl, *waiting())
    assert result.code == 1
    assert "report mode" in result.err
    assert kubectl.probes() == []


def test_report_mode_passes_with_allow_report_when_the_policy_warns(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.set_policy(actions=("Warn", "Audit"))
    result = go(capsys, kubectl, *waiting("--allow-report"))
    assert result.code == 0, result.err
    assert "report [Warn, Audit]" in result.out
    assert (
        f"namespace platform: admitted with a warning {PROBE}, admitted {RELAY}"
        in result.out
    )


def test_allow_report_does_not_excuse_an_enforcing_policy_that_admits(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.on(refuses("", code=0))
    assert go(capsys, kubectl, *waiting("--allow-report", "--timeout", "10")).code == 1


@pytest.mark.parametrize(
    ("path", "change"),
    [
        (("binding", "spec", "validationActions"), ["Audit"]),
        (("binding", "spec", "validationActions"), ["Deny"]),
        (("policy", "spec", "failurePolicy"), "Ignore"),
        (
            ("binding", "spec", "matchResources", "objectSelector"),
            {"matchLabels": {"a": "b"}},
        ),
        (("binding", "spec", "paramRef"), {"name": "x"}),
        (("policy", "spec", "matchConditions"), []),
    ],
    ids=[
        "audit-only",
        "deny-only",
        "fail-open",
        "object-selector",
        "param-ref",
        "no-condition",
    ],
)
def test_an_edited_live_policy_fails_at_once_without_a_probe(
    capsys: pytest.CaptureFixture[str], path: tuple[str, ...], change: Any
) -> None:
    kubectl = world()
    swap_in(kubectl.pair, path, change)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 1
    assert kubectl.probes() == []
    assert kubectl.clock.elapsed == 0


# wait-active: namespaces


def test_namespaces_that_do_not_exist_are_skipped_and_named(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform", "agent-substrate"})
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert "namespace agent-workloads: skipped, it does not exist" in result.out
    assert "namespace ate-system: skipped, it does not exist" in result.out
    assert {namespace for namespace, _ in kubectl.probes()} == {
        "platform",
        "agent-substrate",
    }


def test_no_existing_covered_namespace_is_an_error(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing=set())
    result = go(capsys, kubectl, *waiting("--timeout", "5"))
    assert result.code == 1
    assert "no covered namespace exists" in result.err
    assert kubectl.probes() == []


def test_all_needs_every_covered_namespace(capsys: pytest.CaptureFixture[str]) -> None:
    kubectl = world(existing={"platform", "agent-substrate", "agent-workloads"})
    result = go(capsys, kubectl, *waiting("--all", "--timeout", "5"))
    assert result.code == 1
    assert "namespace ate-system does not exist" in result.err
    assert kubectl.probes() == []


def test_all_passes_when_every_namespace_exists(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    result = go(capsys, kubectl, *waiting("--all"))
    assert result.code == 0, result.err
    assert "skipped" not in result.out


def test_require_needs_the_namespace_without_all(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    result = go(
        capsys,
        kubectl,
        *waiting(
            "--require", "platform", "--require", "agent-substrate", "--timeout", "5"
        ),
    )
    assert result.code == 1
    assert "namespace agent-substrate does not exist" in result.err


def test_require_passes_when_the_namespaces_exist(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform", "agent-substrate"})
    result = go(
        capsys,
        kubectl,
        *waiting("--require", "platform", "--require", "agent-substrate"),
    )
    assert result.code == 0, result.err


def test_require_needs_the_binding_to_cover_the_namespace(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform", "elsewhere"})
    result = go(capsys, kubectl, *waiting("--require", "elsewhere", "--timeout", "5"))
    assert result.code == 1
    assert "required namespace elsewhere" in result.err


def test_a_failed_namespace_lookup_is_not_a_missing_namespace(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform", "agent-substrate"})

    def lookup_fails(call: Call) -> Answer | None:
        if call.arguments[:3] == ["get", "namespace", "agent-substrate"]:
            return done(1, "", "Unable to connect to the server: EOF")
        return None

    kubectl.on(lookup_fails)
    result = go(capsys, kubectl, *waiting("--timeout", "10"))
    assert result.code == 1
    assert "kubectl get namespace agent-substrate failed" in result.err
    assert kubectl.probes() == []


@pytest.mark.parametrize(
    "answer",
    [
        done(0, "namespace/someone-else\n"),
        done(0, "platform\n"),
        done(0, "namespace/platform\nnamespace/x\n"),
    ],
    ids=["other-name", "bare-name", "two-lines"],
)
def test_an_unexpected_lookup_answer_is_not_an_existing_namespace(
    capsys: pytest.CaptureFixture[str], answer: Answer
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.on(
        lambda call: answer if call.arguments[:2] == ["get", "namespace"] else None
    )
    result = go(capsys, kubectl, *waiting("--timeout", "5"))
    assert result.code == 1
    assert "unexpected answer" in result.err


def test_lookups_use_ignore_not_found() -> None:
    kubectl = world()
    image_policy.wait_active(
        Cluster(CONTEXT, None, kubectl),
        RELEASE,
        clock=kubectl.clock,
        sleep=kubectl.clock.sleep,
    )
    lookups = [
        call.arguments for call in kubectl.calls if call.arguments[1] == "namespace"
    ]
    assert lookups
    assert all(
        arguments[3:] == ["--ignore-not-found", "-o", "name"] for arguments in lookups
    )


# wait-active: the rendered policy


def expect_file(tmp_path: Path, pair: Pair) -> str:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump_all([pair["policy"], pair["binding"]]))
    return str(path)


def test_expect_passes_when_the_live_policy_is_the_rendered_one(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world(pair=make_pair(defaults=True))
    result = go(
        capsys, kubectl, *waiting("--expect", expect_file(tmp_path, make_pair()))
    )
    assert result.code == 0, result.err


FEWER = NAMESPACES[:-1]
REPORT = ("Warn", "Audit")
# (id, live policy, rendered policy, what the last answer names)
DIFFERENT: list[tuple[str, Pair, Pair, str]] = [
    (
        "extra-image",
        make_pair(sorted([*IMAGES, OLD])),
        make_pair(),
        f"has the extra image {OLD}",
    ),
    (
        "missing-image",
        make_pair(),
        make_pair(sorted([*IMAGES, OLD])),
        f"lacks image {OLD}",
    ),
    (
        "extra-namespace",
        make_pair(),
        make_pair(namespaces=FEWER),
        "has the extra namespace ate-system",
    ),
    (
        "missing-namespace",
        make_pair(namespaces=FEWER),
        make_pair(),
        "lacks namespace ate-system",
    ),
    ("report-mode", make_pair(actions=REPORT), make_pair(), "does not enforce"),
]


@pytest.mark.parametrize(
    ("live", "expected", "shown"),
    [pytest.param(*case[1:], id=case[0]) for case in DIFFERENT],
)
@pytest.mark.parametrize("flags", [(), ("--allow-report",)], ids=["", "allow-report"])
def test_expect_fails_when_the_live_policy_is_another_one(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    live: Pair,
    expected: Pair,
    shown: str,
    flags: tuple[str, ...],
) -> None:
    kubectl = world(pair=copy.deepcopy(live))
    expect = expect_file(tmp_path, expected)
    result = go(
        capsys, kubectl, *waiting("--expect", expect, "--timeout", "10", *flags)
    )
    assert result.code == 1
    assert "not active after 10 s" in result.err
    assert shown in result.err
    assert kubectl.probes() == []


def test_expect_waits_until_the_live_policy_is_the_rendered_one(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.set_policy(sorted([*IMAGES, OLD]))

    def replaced_after_three_seconds(call: Call) -> Answer | None:
        if kubectl.clock.elapsed >= 3:
            kubectl.set_policy()
        return None

    kubectl.on(replaced_after_three_seconds)
    result = go(
        capsys, kubectl, *waiting("--expect", expect_file(tmp_path, make_pair()))
    )
    assert result.code == 0, result.err
    assert OLD not in result.out


def test_without_expect_the_namespaces_of_the_binding_are_not_compared(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    kubectl.set_policy(namespaces=["platform"])
    assert go(capsys, kubectl, *waiting()).code == 0


def test_the_proof_prints_the_whole_list_and_counts_the_tag_references(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    listed = sorted([API, RELAY, POSTGRES, OLD, NEXUS])
    kubectl.set_policy(listed)
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert result.out.endswith(
        "list: 5 entries, 1 tag references\n"
        + "".join(f"  {image}\n" for image in listed)
    )


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[]\n",
        "kind: [x\n",
        yaml.safe_dump(make_pair()["policy"]),
        yaml.safe_dump_all(make_pair(release="other").values()),
        yaml.safe_dump_all(make_pair(actions=("Audit",)).values()),
    ],
    ids=["empty", "list", "bad-yaml", "no-binding", "another-name", "audit-only"],
)
def test_a_bad_expect_file_fails_before_any_kubectl_call(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, text: str
) -> None:
    kubectl = world()
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    result = go(capsys, kubectl, *waiting("--expect", str(path)))
    assert result.code == 1
    assert "image-policy:" in result.err
    assert kubectl.calls == []


def test_a_missing_expect_file_fails_before_any_kubectl_call(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world()
    result = go(capsys, kubectl, *waiting("--expect", str(tmp_path / "none.yaml")))
    assert result.code == 1
    assert kubectl.calls == []


def test_a_list_without_a_first_party_entry_has_nothing_to_probe_with(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.set_policy([POSTGRES])
    result = go(capsys, kubectl, *waiting("--timeout", "5"))
    assert result.code == 1
    assert "no first-party image" in result.err
    assert kubectl.probes() == []


@pytest.mark.parametrize(
    "extra",
    [
        ("--timeout", "0"),
        ("--timeout", "-1"),
        ("--timeout", "nan"),
        ("--timeout", "inf"),
        ("--require", "Bad"),
        ("--release", "Bad_Release"),
    ],
)
def test_wait_active_refuses_bad_arguments(
    capsys: pytest.CaptureFixture[str], extra: tuple[str, ...]
) -> None:
    kubectl = world()
    argv = waiting(*extra)
    if extra[0] == "--release":
        argv = ["wait-active", "--context", CONTEXT, *extra]
    assert go(capsys, kubectl, *argv).code == 1
    assert kubectl.calls == []


def test_a_release_name_of_more_than_53_characters_is_refused(
    capsys: pytest.CaptureFixture[str],
) -> None:
    kubectl = world()
    argv = ["wait-active", "--context", CONTEXT, "--release", "a" * 54]
    assert go(capsys, kubectl, *argv).code == 1
    assert kubectl.calls == []


# check-upgrade


def upgrade(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    kubectl: Kubectl,
    rendered: str,
) -> Result:
    stdin_of(monkeypatch, rendered)
    return go(
        capsys, kubectl, "check-upgrade", "--context", CONTEXT, "--release", RELEASE
    )


def test_check_upgrade_passes_a_first_install(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    kubectl.pair["binding"] = None
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair()))
    assert result.code == 0, result.err
    assert "first install" in result.out
    assert [call.arguments for call in kubectl.calls] == [
        [
            "get",
            "validatingadmissionpolicybinding",
            NAME,
            "--ignore-not-found",
            "-o",
            "json",
        ]
    ]


def test_check_upgrade_passes_when_the_live_binding_is_covered(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair([*IMAGES, OLD])))
    assert result.code == 0, result.err
    assert NAME in result.out


def test_check_upgrade_passes_when_the_rendered_binding_covers_more(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    kubectl.pair = make_pair(namespaces=["platform"])
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair()))
    assert result.code == 0, result.err


def test_check_upgrade_refuses_to_drop_a_namespace_that_still_exists(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world(existing={"platform", "old-name"})
    kubectl.pair = make_pair(namespaces=["platform", "old-name"])
    result = upgrade(
        capsys, monkeypatch, kubectl, render(make_pair(namespaces=["platform"]))
    )
    assert result.code == 1
    assert "old-name" in result.err
    assert "delete the namespace, or deploy with the old name" in result.err


def test_check_upgrade_passes_when_the_dropped_namespace_is_gone(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.pair = make_pair(namespaces=["platform", "old-name"])
    result = upgrade(
        capsys, monkeypatch, kubectl, render(make_pair(namespaces=["platform"]))
    )
    assert result.code == 0, result.err


def test_check_upgrade_refuses_when_the_lookup_of_a_dropped_namespace_fails(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world(existing={"platform"})
    kubectl.pair = make_pair(namespaces=["platform", "old-name"])
    kubectl.on(
        lambda call: (
            done(1, "", "boom") if call.arguments[:2] == ["get", "namespace"] else None
        )
    )
    result = upgrade(
        capsys, monkeypatch, kubectl, render(make_pair(namespaces=["platform"]))
    )
    assert result.code == 1
    assert "old-name" in result.err


@pytest.mark.parametrize(
    "answer",
    [
        done(1, "", "Unable to connect to the server"),
        done(1, "", "Error from server (NotFound): not found"),
    ],
    ids=["unreachable", "not-found-error"],
)
def test_check_upgrade_refuses_when_the_live_binding_cannot_be_read(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, answer: Answer
) -> None:
    kubectl = world()
    kubectl.on(lambda call: answer)
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair()))
    assert result.code == 1
    assert "validatingadmissionpolicybinding" in result.err


def test_check_upgrade_refuses_when_kubectl_hangs(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()

    def hang(call: Call) -> Answer | None:
        raise subprocess.TimeoutExpired(call.argv, call.timeout)

    kubectl.on(hang)
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair()))
    assert result.code == 1
    assert "timed out" in result.err


@pytest.mark.parametrize(
    "live",
    [
        {
            "spec": {
                "matchResources": {"namespaceSelector": {"matchLabels": {"a": "b"}}}
            }
        },
        {"spec": {}},
        {"kind": "x"},
        {"spec": {"matchResources": "x"}},
    ],
    ids=["labels", "no-match-resources", "no-spec", "text"],
)
def test_check_upgrade_refuses_a_live_binding_whose_namespaces_cannot_be_read(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    live: dict[str, Any],
) -> None:
    kubectl = world()
    kubectl.pair["binding"] = live
    result = upgrade(capsys, monkeypatch, kubectl, render(make_pair()))
    assert result.code == 1
    assert "namespaces of the live binding cannot be read" in result.err


def test_check_upgrade_reads_only_the_namespaces_of_the_live_binding(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    live = make_pair(actions=("Audit",))
    live["binding"]["spec"]["paramRef"] = {"name": "x"}
    live["binding"]["spec"]["matchResources"]["objectSelector"] = {
        "matchLabels": {"a": "b"}
    }
    kubectl.pair = live
    assert upgrade(capsys, monkeypatch, kubectl, render(make_pair())).code == 0


def test_check_upgrade_refuses_a_rendered_report_mode(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    result = upgrade(
        capsys, monkeypatch, kubectl, render(make_pair(actions=("Warn", "Audit")))
    )
    assert result.code == 1
    assert "not enforcing" in result.err
    assert kubectl.calls == []


def test_check_upgrade_refuses_a_rendered_pair_that_parse_policy_refuses(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    pair = make_pair()
    pair["policy"]["spec"]["failurePolicy"] = "Ignore"
    result = upgrade(capsys, monkeypatch, kubectl, render(pair))
    assert result.code == 1
    assert "failurePolicy" in result.err
    assert kubectl.calls == []


Documents = Callable[[Pair], list[dict[str, Any]]]
WRONG_COUNTS: list[Documents] = [
    lambda pair: [pair["policy"]],
    lambda pair: [pair["binding"]],
    lambda pair: [pair["policy"], pair["policy"], pair["binding"]],
    lambda pair: [pair["policy"], pair["binding"], pair["binding"]],
    lambda pair: [namespace_object("platform")],
    lambda pair: list(make_pair(release="other").values()),
]


@pytest.mark.parametrize(
    "documents",
    WRONG_COUNTS,
    ids=[
        "no-binding",
        "no-policy",
        "two-policies",
        "two-bindings",
        "neither",
        "another-name",
    ],
)
def test_check_upgrade_needs_exactly_one_policy_and_one_binding(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    documents: Callable[[Pair], list[dict[str, Any]]],
) -> None:
    kubectl = world()
    result = upgrade(
        capsys, monkeypatch, kubectl, yaml.safe_dump_all(documents(make_pair()))
    )
    assert result.code == 1
    assert "not one of each" in result.err
    assert kubectl.calls == []


def test_check_upgrade_ignores_other_objects_of_the_render(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    pair = make_pair()
    other = make_pair(release="other")
    other["policy"]["spec"]["failurePolicy"] = "Ignore"
    text = render(
        pair, namespace_object("image-policy"), other["policy"], other["binding"]
    )
    assert upgrade(capsys, monkeypatch, kubectl, text).code == 0


def pod_with(key: str) -> dict[str, Any]:
    """A pod that runs an approved image, and OLD in the list ``key``."""
    if key == "volumes":
        return {**runs(RELAY), key: [{"name": "v", "image": {"reference": OLD}}]}
    first = runs(RELAY)["containers"] if key == "containers" else []
    return {**runs(RELAY), key: [*first, {"name": "x", "image": OLD}]}


STARTS_OLD: dict[str, dict[str, Any]] = {
    "container": workload(pod_with("containers")),
    "init-container": workload(pod_with("initContainers")),
    "ephemeral-container": workload(pod_with("ephemeralContainers")),
    "image-volume": workload(pod_with("volumes")),
    "pod": {"kind": "Pod", "metadata": {"name": "x"}, "spec": runs(OLD)},
    "cron-job": {
        "kind": "CronJob",
        "metadata": {"name": "x"},
        "spec": {"jobTemplate": workload(runs(OLD))},
    },
    "in-a-list": {"kind": "List", "items": [workload(runs(OLD))]},
    "database": {
        "kind": "postgresql",
        "metadata": {"name": "x"},
        "spec": {"dockerImage": OLD},
    },
}


@pytest.mark.parametrize("case", STARTS_OLD)
def test_check_upgrade_refuses_a_workload_whose_image_is_not_on_the_list(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    kubectl = world()
    result = upgrade(
        capsys, monkeypatch, kubectl, render(make_pair(), STARTS_OLD[case])
    )
    assert result.code == 1
    assert OLD in result.err
    assert RELAY not in result.err
    assert "IMAGE_POLICY_VALUES" in result.err
    assert "third-party-images.yaml" in result.err
    assert kubectl.calls == []
    listed = render(make_pair(sorted([*IMAGES, OLD])), STARTS_OLD[case])
    result = upgrade(capsys, monkeypatch, kubectl, listed)
    assert result.code == 0, result.err
    assert "workloads: 2 images, all on the list" in result.out


def test_check_upgrade_compares_an_image_as_the_policy_does(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    local = "localhost:5001/nexus@sha256:" + "e" * 64
    pair = make_pair(sorted([*IMAGES, local, NEXUS]))
    for image in (RELAY.replace("@", ":1.2.3@"), local, NEXUS):
        text = render(pair, workload(runs(image)))
        result = upgrade(capsys, monkeypatch, kubectl, text)
        assert result.code == 0, result.err
    for image in (RELAY.split("@")[0], "localhost:5001/nexus:other"):
        text = render(pair, workload(runs(image)))
        assert upgrade(capsys, monkeypatch, kubectl, text).code == 1
    text = render(pair, workload(runs(f"{RELAY}@sha256:{'b' * 64}")))
    result = upgrade(capsys, monkeypatch, kubectl, text)
    assert result.code == 1
    assert "more than one digest" in result.err


def test_check_upgrade_refuses_a_stream_without_a_workload(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    kubectl = world()
    pair = make_pair()
    database = STARTS_OLD["database"] | {"spec": {"dockerImage": RELAY}}
    for extra in (namespace_object("x"), database, thing("Secret")):
        text = yaml.safe_dump_all([pair["policy"], pair["binding"], extra])
        result = upgrade(capsys, monkeypatch, kubectl, text)
        assert result.code == 1
        assert "no pod" in result.err
    assert kubectl.calls == []


NO_IMAGE = {"name": "c", "env": [{"name": "KEY", "value": MARKER}]}


@pytest.mark.parametrize(
    "spec",
    [
        {"containers": [NO_IMAGE]},
        {"containers": [{**NO_IMAGE, "image": None}]},
        {"containers": [{**NO_IMAGE, "image": ""}]},
        {"containers": [{**NO_IMAGE, "image": {"tag": MARKER}}]},
        {"containers": [MARKER]},
        {**runs(RELAY), "initContainers": [NO_IMAGE]},
        {**runs(RELAY), "volumes": [{"name": MARKER, "image": {}}]},
    ],
    ids=[
        "missing",
        "null",
        "empty",
        "not-text",
        "container-not-an-object",
        "init-container",
        "volume",
    ],
)
def test_check_upgrade_refuses_a_container_without_an_image(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    spec: dict[str, Any],
) -> None:
    kubectl = world()
    text = render(make_pair(), SECRET, workload(spec))
    result = upgrade(capsys, monkeypatch, kubectl, text)
    assert result.code == 1
    assert (
        "a Deployment object has a container or volume without an image" in result.err
    )
    assert MARKER not in result.out + result.err


# keep-live-list

FINAL: dict[str, list[str]] = {
    "firstPartyImages": ["ghcr.io/agent-director/relay:2"],
    "namespaces": NAMESPACES,
    "previousImages": [],
}


def keep(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, kubectl: Kubectl
) -> Result:
    path = tmp_path / "final.json"
    path.write_text(json.dumps(FINAL))
    return go(
        capsys,
        kubectl,
        *("keep-live-list", "--context", CONTEXT, "--release", RELEASE),
        *("--values", str(path)),
    )


def test_keep_live_list_adds_every_entry_of_the_live_list(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world()
    kubectl.set_policy([RELAY, NEXUS, API])
    result = keep(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert json.loads(result.out) == {
        **FINAL,
        "previousImages": sorted([RELAY, NEXUS, API]),
    }
    assert [call.arguments for call in kubectl.calls] == [
        *[
            [
                "get",
                "validatingadmissionpolicy",
                NAME,
                "--ignore-not-found",
                "-o",
                "json",
            ]
        ]
    ]


def test_keep_live_list_of_a_first_install_is_empty(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world()
    kubectl.pair["policy"] = None
    result = keep(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert json.loads(result.out) == FINAL


def test_keep_live_list_reads_only_the_list_of_a_policy_that_was_changed_by_hand(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world()
    spec = kubectl.pair["policy"]["spec"]
    spec["failurePolicy"] = "Ignore"
    spec["validations"] = []
    spec["variables"].reverse()
    result = keep(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert json.loads(result.out)["previousImages"] == IMAGES


VARIABLES = ("policy", "spec", "variables")
UNREADABLE: list[tuple[tuple[str | int, ...], Change]] = [
    (("policy", "spec"), "x"),
    (VARIABLES, DELETE),
    (VARIABLES, lambda items: items[1:]),
    (VARIABLES, lambda items: [items[0], *items]),
    (VARIABLES, [MARKER]),
    (APPROVED, "[]"),
    (APPROVED, f"['{MARKER}'] + ['x']"),
    (APPROVED, None),
]


@pytest.mark.parametrize(
    ("path", "change"),
    UNREADABLE,
    ids=[
        "no-spec",
        "no-variables",
        "no-list",
        "two-lists",
        "not-an-object",
        "empty-list",
        "expression",
        "not-text",
    ],
)
def test_keep_live_list_refuses_a_list_that_it_cannot_read(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    path: tuple[str | int, ...],
    change: Change,
) -> None:
    kubectl = world()
    swap_in(kubectl.pair, path, change)
    result = keep(capsys, tmp_path, kubectl)
    assert result.code == 1
    assert result.out == ""
    assert "Repairing a manual change" in result.err
    assert MARKER not in result.err


@pytest.mark.parametrize(
    "answer",
    [
        done(1, "", "Unable to connect to the server"),
        done(1, json.dumps(make_pair()["policy"]), "Unable to connect"),
        done(0, "<html>"),
    ],
    ids=["unreachable", "object-with-exit-1", "not-json"],
)
def test_keep_live_list_refuses_when_the_read_fails(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, answer: Answer
) -> None:
    kubectl = world()
    kubectl.on(lambda call: answer)
    result = keep(capsys, tmp_path, kubectl)
    assert result.code == 1
    assert result.out == ""
    assert "Repairing a manual change" in result.err


# wait-unused


def unused(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, kubectl: Kubectl, *extra: str
) -> Result:
    """With a final list that lacks OLD, and a live one that ``kubectl`` answers."""
    final = expect_file(tmp_path, make_pair())
    return go(
        capsys,
        kubectl,
        *("wait-unused", "--context", CONTEXT, "--release", RELEASE),
        *("--final", final, *extra),
    )


def wide_world(**objects: list[dict[str, Any]]) -> Kubectl:
    kubectl = world(objects={"platform": [], **objects})
    kubectl.set_policy(sorted([*IMAGES, OLD]))
    return kubectl


def pod(image: str, phase: str = "Running", **spec: Any) -> dict[str, Any]:
    return {
        "kind": "Pod",
        "metadata": {"name": "db-0"},
        "spec": {**runs(image), **spec},
        "status": {"phase": phase},
    }


def reads(kubectl: Kubectl) -> list[str]:
    return [
        call.arguments[3] for call in kubectl.calls if call.arguments[1] == USER_KINDS
    ]


def test_wait_unused_reads_no_workload_when_the_final_list_drops_nothing(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = world(objects={"platform": [pod(OLD)]})
    kubectl.set_policy([API, RELAY])
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert len(kubectl.calls) == 1
    assert kubectl.clock.elapsed == 0


def test_wait_unused_passes_when_nothing_names_a_dropped_image(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = wide_world(
        platform=[
            pod(OLD, "Succeeded"),
            pod(OLD, "Failed"),
            pod(RELAY),
            workload(runs(API)),
        ]
    )
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert reads(kubectl) == NAMESPACES
    assert kubectl.clock.elapsed == 0


USES_OLD: dict[str, tuple[dict[str, Any], str]] = {
    "running-pod": (pod(OLD), "Pod db-0"),
    "pending-pod": (pod(OLD, "Pending"), "Pod db-0"),
    "unknown-pod": (pod(OLD, "Unknown"), "Pod db-0"),
    "pod-without-a-status": (
        {key: value for key, value in pod(OLD).items() if key != "status"},
        "Pod db-0",
    ),
    "init-container": (
        pod(RELAY, initContainers=[{"name": "i", "image": OLD}]),
        "Pod db-0",
    ),
    "tag-and-digest": (pod(OLD.replace("@", ":1.0.0@")), "Pod db-0"),
    "deployment": (workload(runs(OLD)), "Deployment x"),
    "stateful-set": (workload(runs(OLD), "StatefulSet"), "StatefulSet x"),
    "daemon-set": (workload(runs(OLD), "DaemonSet"), "DaemonSet x"),
    "job": (workload(runs(OLD), "Job"), "Job x"),
    "retrying-job": (
        {
            **workload(runs(OLD), "Job"),
            "status": {
                "failed": 1,
                "conditions": [{"type": "Failed", "status": "False"}],
            },
        },
        "Job x",
    ),
}


@pytest.mark.parametrize("case", USES_OLD)
def test_wait_unused_names_what_still_uses_a_dropped_image(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, case: str
) -> None:
    user, name = USES_OLD[case]
    kubectl = wide_world(**{"ate-system": [user]})
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 1
    assert result.out == ""
    assert f"{name} in namespace ate-system uses {OLD}" in result.err
    assert "IMAGE_POLICY_VALUES" in result.err
    assert 600 <= kubectl.clock.elapsed < 610


def test_wait_unused_stops_at_once_at_a_cron_job(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    nightly = {
        "kind": "CronJob",
        "metadata": {"name": "nightly"},
        "spec": {"jobTemplate": {"spec": {"template": {"spec": runs(OLD)}}}},
    }
    kubectl = wide_world(platform=[nightly])
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 1
    assert "the next run of a CronJob would be refused" in result.err
    assert f"CronJob nightly in namespace platform uses {OLD}" in result.err
    assert kubectl.clock.elapsed == 0


@pytest.mark.parametrize("state", ["Complete", "Failed"])
def test_wait_unused_ignores_a_finished_job(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, state: str
) -> None:
    conditions = [{"type": state, "status": "True"}]
    job = {**workload(runs(OLD), "Job"), "status": {"conditions": conditions}}
    kubectl = wide_world(platform=[job])
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert kubectl.clock.elapsed == 0


def test_wait_unused_waits_until_the_last_pod_is_gone(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = wide_world(platform=[pod(OLD)])

    def replaced_after_a_minute(call: Call) -> Answer | None:
        if kubectl.clock.elapsed >= 60:
            kubectl.objects["platform"] = [pod(RELAY)]
        return None

    kubectl.on(replaced_after_a_minute)
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err
    assert 60 <= kubectl.clock.elapsed < 70


ONE_POD = {"kind": "List", "items": [pod(RELAY)]}


@pytest.mark.parametrize(
    "answer",
    [
        done(1, "", "Unable to connect to the server"),
        done(1, json.dumps(ONE_POD), "daemonsets.apps is forbidden"),
        done(0, ""),
        done(0, "null"),
        done(0, "{}"),
        done(0, json.dumps({"items": None})),
        done(0, json.dumps({"items": ["x"]})),
        done(0, json.dumps({"items": [{"metadata": {"name": "x"}}]})),
        done(0, json.dumps({"items": [{"kind": "Pod", "spec": {}}]})),
    ],
    ids=[
        "unreachable",
        "part-of-the-kinds",
        "empty",
        "null",
        "no-items",
        "items-null",
        "item-text",
        "no-kind",
        "no-name",
    ],
)
def test_wait_unused_never_takes_a_failed_read_for_unused(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, answer: Answer
) -> None:
    kubectl = wide_world()
    broken = [True]
    kubectl.on(
        lambda call: answer if broken[0] and call.arguments[1] == USER_KINDS else None
    )
    result = unused(capsys, tmp_path, kubectl, "--timeout", "20")
    assert result.code == 1
    assert "after 20 s" in result.err
    assert kubectl.clock.elapsed >= 20

    def recovers(call: Call) -> Answer | None:
        broken[0] = kubectl.clock.elapsed < 40
        return None

    kubectl.hooks.insert(0, recovers)
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 0, result.err


def test_wait_unused_retries_the_live_list_but_not_one_that_it_cannot_parse(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = wide_world()
    failures = [done(1, "", "etcdserver: request timed out")] * 2
    kubectl.on(lambda call: failures.pop() if failures else None)
    assert unused(capsys, tmp_path, kubectl).code == 0
    assert failures == []
    kubectl = wide_world()
    swap_in(kubectl.pair, APPROVED, "[]")
    result = unused(capsys, tmp_path, kubectl)
    assert result.code == 1
    assert "Repairing a manual change" in result.err
    assert kubectl.clock.elapsed == 0


def test_wait_unused_refuses_a_bad_render_or_timeout_before_any_kubectl_call(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    kubectl = wide_world()
    bad = tmp_path / "bad.yaml"
    bad.write_text("kind: x\n")
    for extra in (("--timeout", "nan"), ("--final", str(bad))):
        assert unused(capsys, tmp_path, kubectl, *extra).code == 1
    assert kubectl.calls == []


# status

TODAY = date(2026, 12, 27)
EMERGENCY = {
    "image": OLD,
    "reason": "The signing service is down",
    "added": "2026-12-20",
    "review_by": "2026-12-27",
}
RECORD = "agent-director.io/"
CLEAN = {
    f"{RECORD}image-list-revision": REVISION,
    f"{RECORD}image-policy-mode": "enforce",
    f"{RECORD}image-policy-reason": "",
    f"{RECORD}image-policy-allows-tags": "false",
    f"{RECORD}image-policy-includes-test-images": "false",
    f"{RECORD}image-policy-emergency-images": "[]",
    f"{RECORD}image-policy-namespaces": (
        '["agent-substrate","agent-workloads","ate-system","platform"]'
    ),
    f"{RECORD}image-policy-previous-images": "0",
}


@dataclass
class Live:
    """What the cluster holds for ``status``: a policy as the chart installs it, unless changed."""

    pair: Pair = field(default_factory=lambda: make_pair(defaults=True))
    annotations: dict[str, str] = field(default_factory=lambda: dict(CLEAN))
    pods: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    owners: list[dict[str, Any]] = field(default_factory=list)
    broken: str = ""

    def note(self, **changes: str) -> None:
        for key, value in changes.items():
            self.annotations[f"{RECORD}image-policy-{key.replace('_', '-')}"] = value

    def report(self, *actions: str) -> None:
        self.pair["binding"]["spec"]["validationActions"] = list(actions)

    def __call__(self, call: Call) -> Answer | None:
        kind = call.arguments[1]
        if kind == self.broken:
            return done(1, "", "Error from server (Forbidden): no")
        listed = {
            "pods": self.pods,
            "events": self.events,
            image_policy.POD_OWNERS: self.owners,
        }
        if kind not in listed:
            return None
        assert "--all-namespaces" in call.arguments
        return done(stdout=json.dumps({"kind": "List", "items": listed[kind]}))


def status(capsys: pytest.CaptureFixture[str], live: Live, *extra: str) -> Result:
    if live.pair["policy"]:
        live.pair["policy"]["metadata"]["annotations"] = live.annotations
    kubectl = world(pair=live.pair)
    kubectl.on(live)
    code = image_policy.main(
        ["status", "--context", CONTEXT, *extra],
        runner=kubectl,
        clock=kubectl.clock,
        sleep=kubectl.clock.sleep,
        today=lambda: TODAY,
    )
    captured = capsys.readouterr()
    return Result(code, captured.out, captured.err)


def runs_in(
    namespace: str, image: str, phase: str = "Running", **spec: Any
) -> dict[str, Any]:
    return {
        **pod(image, phase, **spec),
        "metadata": {"name": "db-0", "namespace": namespace},
    }


def owner(
    kind: str, spec: dict[str, Any], state: dict[str, Any], **metadata: Any
) -> dict[str, Any]:
    return {
        "kind": kind,
        "metadata": {"name": "x", "namespace": "platform", "uid": "u1", **metadata},
        "spec": spec,
        "status": state,
    }


def refusal(policy: str = NAME, uid: str = "u1") -> dict[str, Any]:
    text = denial(OLD, policy=policy, binding=policy)
    return {"message": f"Error creating: {text}", "involvedObject": {"uid": uid}}


def test_status_of_a_clean_policy_exits_0(capsys: pytest.CaptureFixture[str]) -> None:
    live = Live(
        pods=[
            runs_in("platform", API.replace("@", ":1.0.0@")),
            runs_in("ate-system", OLD, "Succeeded"),
            runs_in("kube-system", "registry.k8s.io/etcd:3"),
            runs_in("elsewhere", API, "Failed"),
        ]
    )
    result = status(capsys, live)
    assert result.code == 0, result.out
    assert result.err == ""
    assert result.out.splitlines() == [
        f"{NAME}: enforcing [Audit, Deny]",
        f"list revision {REVISION}, 3 approved images",
        "emergency images: none",
        "covered namespaces: agent-substrate, agent-workloads, ate-system, platform",
        "pods in the covered namespaces: 1",
        "no Deployment, StatefulSet, DaemonSet or Job waits for a refused pod",
    ]


@pytest.mark.parametrize("missing", ["policy", "binding"])
def test_status_without_a_policy_or_a_binding_exits_3(
    capsys: pytest.CaptureFixture[str], missing: str
) -> None:
    live = Live()
    live.pair[missing] = None
    result = status(capsys, live)
    assert result.code == 3
    assert f"NOT ENFORCING: the {missing} {NAME} does not exist" in result.out


def test_status_of_report_mode_exits_3_and_names_the_reason(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live()
    live.report("Warn", "Audit")
    live.note(mode="report", reason="Signing\nis down")
    result = status(capsys, live)
    assert result.code == 3
    assert f"{NAME}: NOT ENFORCING, report mode [Audit, Warn]" in result.out
    assert 'reason: "Signing\\nis down"' in result.out
    assert "PROBLEM" not in result.out


@pytest.mark.parametrize(
    ("actions", "annotation", "code"),
    [
        (("Audit",), "enforce", 3),
        (("Audit",), "report", 3),
        (("Warn", "Audit"), "enforce", 3),
        ((), "enforce", 3),
        (("Deny",), "enforce", 1),
        (("Deny", "Audit"), "report", 1),
    ],
)
def test_status_takes_the_mode_from_the_binding_and_names_a_manual_change(
    capsys: pytest.CaptureFixture[str],
    actions: tuple[str, ...],
    annotation: str,
    code: int,
) -> None:
    live = Live()
    live.report(*actions)
    live.note(mode=annotation)
    result = status(capsys, live)
    assert result.code == code
    assert "PROBLEM: changed by hand" in result.out
    assert ("NOT ENFORCING" in result.out) == (code == 3)


def test_a_namespace_or_an_image_that_was_changed_by_hand_is_a_problem(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live(make_pair(namespaces=["platform"]))
    result = status(capsys, live)
    assert result.code == 1
    assert "PROBLEM: the covered namespaces are not the ones" in result.out
    # With a matching message, so that the policy is a valid one of another list.
    result = status(capsys, Live(make_pair([*IMAGES, OLD])))
    assert result.code == 1
    assert "PROBLEM: changed by hand: the list is not the one" in result.out


def test_a_binding_of_another_policy_does_not_enforce(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live()
    live.pair["binding"]["spec"]["policyName"] = "other"
    result = status(capsys, live)
    assert result.code == 3
    assert "changed by hand: binding spec.policyName" in result.out
    assert "the binding belongs to another policy" in result.out
    assert "report mode" not in result.out


def test_status_reports_a_weakened_policy_and_still_checks_the_pods(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live(pods=[runs_in("platform", OLD)])
    live.pair["policy"]["spec"]["failurePolicy"] = "Ignore"
    result = status(capsys, live)
    assert result.code == 1
    assert "changed by hand: policy spec.failurePolicy" in result.out
    assert "enforcing" not in result.out
    assert "the binding denies, but the policy or the binding was changed" in result.out
    assert (
        f"pod db-0 in namespace platform runs an unapproved image: {OLD}" in result.out
    )


def test_status_with_an_unreadable_list_does_not_call_every_pod_unapproved(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live(pods=[runs_in("platform", API), runs_in("elsewhere", API)])
    live.pair["policy"]["spec"]["variables"][0]["expression"] = "['a'] + ['b']"
    result = status(capsys, live)
    assert result.code == 1
    assert "the approved images cannot be read" in result.out
    assert "runs an unapproved image" not in result.out
    assert "namespace elsewhere, which the policy does not cover" in result.out


@pytest.mark.parametrize("change", ["tag", "allows_tags", "includes_test_images"])
@pytest.mark.parametrize(("extra", "code"), [((), 4), (("--kind",), 0)])
def test_a_kind_only_switch_needs_the_kind_option(
    capsys: pytest.CaptureFixture[str], change: str, extra: tuple[str, ...], code: int
) -> None:
    live = Live()
    if change == "tag":
        listed = [*IMAGES, "ghcr.io/agent-director/relay:local"]
        live.pair = make_pair(listed)
        live.annotations[f"{RECORD}image-list-revision"] = revision_of(sorted(listed))
    else:
        live.note(**{change: "true"})
    result = status(capsys, live, *extra)
    assert result.code == code, result.out
    assert "kind-only switches that are on: " in result.out
    assert ("only a kind cluster" in result.out) == (code == 4)


def test_report_mode_comes_before_a_kind_only_switch_and_that_before_a_problem(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live(pods=[runs_in("platform", OLD)])
    assert status(capsys, live).code == 1
    live.note(allows_tags="true")
    assert status(capsys, live).code == 4
    assert status(capsys, live, "--kind").code == 1
    live.report("Warn", "Audit")
    live.note(mode="report")
    assert status(capsys, live).code == 3


@pytest.mark.parametrize(
    ("review_by", "code"), [("2026-12-27", 0), ("2026-12-26", 1), ("2026-02-31", 1)]
)
def test_status_marks_an_overdue_emergency_image(
    capsys: pytest.CaptureFixture[str], review_by: str, code: int
) -> None:
    listed = sorted([*IMAGES, OLD])
    live = Live(make_pair(listed), pods=[runs_in("platform", OLD)])
    live.annotations[f"{RECORD}image-list-revision"] = revision_of(listed)
    live.note(emergency_images=json.dumps([{**EMERGENCY, "review_by": review_by}]))
    result = status(capsys, live)
    assert result.code == code, result.out
    assert f"emergency image {OLD}, added 2026-12-20, review by {review_by}" in (
        result.out
    )
    assert ("PROBLEM: OVERDUE" in result.out) == (code == 1)


UNREADABLE_RECORDS = {
    "emergency-images": [None, "x", "1", "{}", "[1]", '[{"image": "a"}]'],
    "previous-images": [None, "", "x"],
    "allows-tags": [None, "", "True"],
    "includes-test-images": [None, "", "True"],
}
RECORD_PROBLEMS = {
    "emergency-images": "emergency images",
    "previous-images": "images of earlier versions",
    "allows-tags": "kind-only switches",
    "includes-test-images": "kind-only switches",
}


@pytest.mark.parametrize(
    ("key", "record"),
    [
        (key, record)
        for key, records in UNREADABLE_RECORDS.items()
        for record in records
    ],
)
def test_a_record_that_is_missing_or_unreadable_is_a_problem(
    capsys: pytest.CaptureFixture[str], key: str, record: str | None
) -> None:
    live = Live()
    del live.annotations[f"{RECORD}image-policy-{key}"]
    if record is not None:
        live.annotations[f"{RECORD}image-policy-{key}"] = record
    result = status(capsys, live)
    assert result.code == 1
    (problem,) = [line for line in result.out.splitlines() if "PROBLEM" in line]
    assert RECORD_PROBLEMS[key] in problem


def test_an_emergency_image_that_the_list_lacks_is_a_problem(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live()
    live.note(emergency_images=json.dumps([EMERGENCY]))
    result = status(capsys, live)
    assert result.code == 1
    assert f"the list lacks the emergency image {OLD}" in result.out


def test_an_unfinished_deploy_is_named_and_is_no_problem(
    capsys: pytest.CaptureFixture[str],
) -> None:
    live = Live()
    live.note(previous_images="2")
    result = status(capsys, live)
    assert result.code == 0
    assert "unfinished deploy: 2 images of earlier versions" in result.out


@pytest.mark.parametrize(
    "running",
    [
        runs_in("platform", OLD),
        runs_in("platform", OLD, "Pending"),
        runs_in("platform", API, initContainers=[{"name": "i", "image": OLD}]),
        runs_in("platform", API, ephemeralContainers=[{"name": "e", "image": OLD}]),
        runs_in("platform", API, volumes=[{"name": "v", "image": {"reference": OLD}}]),
        runs_in("platform", f"{API}@sha256:{'0' * 64}"),
        runs_in("platform", ""),
    ],
    ids=["container", "pending", "init", "ephemeral", "volume", "two-digests", "none"],
)
def test_status_names_a_pod_with_an_unapproved_image(
    capsys: pytest.CaptureFixture[str], running: dict[str, Any]
) -> None:
    result = status(capsys, Live(pods=[running]))
    assert result.code == 1
    assert "pod db-0 in namespace platform runs an unapproved image: " in result.out


def test_status_names_a_pod_of_the_platform_that_the_policy_does_not_cover(
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = status(capsys, Live(pods=[runs_in("renamed", API)]))
    assert result.code == 1
    assert (
        f"pod db-0 in namespace renamed, which the policy does not cover, runs {API}"
        in result.out
    )


SHORT = {
    "ReplicaSet": owner("ReplicaSet", {"replicas": 2}, {"replicas": 1}),
    "StatefulSet": owner("StatefulSet", {}, {}),
    "DaemonSet": owner(
        "DaemonSet", {}, {"desiredNumberScheduled": 2, "currentNumberScheduled": 1}
    ),
    "Job": owner("Job", {"parallelism": 1, "completions": 1}, {}),
    "work-queue-job": owner("Job", {"parallelism": 2}, {"active": 1}),
}
RECOVERED = {
    # Its pod exists and is not ready for another reason.
    "ReplicaSet": owner("ReplicaSet", {"replicas": 1}, {"replicas": 1}),
    "scaled-down": owner("ReplicaSet", {"replicas": 0}, {}),
    "StatefulSet": owner("StatefulSet", {"replicas": 1}, {"replicas": 1}),
    "DaemonSet": owner(
        "DaemonSet", {}, {"desiredNumberScheduled": 1, "currentNumberScheduled": 1}
    ),
    "running-job": owner("Job", {"parallelism": 1, "completions": 1}, {"active": 1}),
    "finished-job": owner(
        "Job",
        {"parallelism": 1, "completions": 1},
        {
            "failed": 7,
            "conditions": [
                {"type": "Failed", "status": "True", "reason": "BackoffLimitExceeded"}
            ],
        },
    ),
    "complete-job": owner(
        "Job",
        {"parallelism": 1, "completions": 1},
        {"succeeded": 1, "conditions": [{"type": "Complete", "status": "True"}]},
    ),
    "suspended-job": owner("Job", {"suspend": True, "completions": 1}, {}),
    "last-pods-of-a-job": owner(
        "Job", {"parallelism": 3, "completions": 3}, {"succeeded": 2, "active": 1}
    ),
    "drained-work-queue": owner("Job", {"parallelism": 3}, {"succeeded": 1}),
    "same-name-later": owner("StatefulSet", {"replicas": 1}, {}, uid="u2"),
}


@pytest.mark.parametrize("case", SHORT)
def test_status_names_an_owner_whose_pod_was_refused(
    capsys: pytest.CaptureFixture[str], case: str
) -> None:
    result = status(capsys, Live(events=[refusal()], owners=[SHORT[case]]))
    assert result.code == 1
    kind = SHORT[case]["kind"]
    assert (
        f"PROBLEM: {kind} x in namespace platform lacks 1 pods, because the policy refused "
        f"its pods: image not approved (list {REVISION}): {OLD}"
    ) in result.out


@pytest.mark.parametrize("ended", [{}, {"failed": 1}], ids=["no-pod", "evicted-pod"])
def test_status_names_a_job_that_failed_because_its_pods_were_refused(
    capsys: pytest.CaptureFixture[str], ended: dict[str, int]
) -> None:
    deadline = {
        "type": "Failed",
        "status": "True",
        "reason": "DeadlineExceeded",
    }
    job = owner("Job", {"completions": 1}, {**ended, "conditions": [deadline]})
    result = status(capsys, Live(events=[refusal()], owners=[job]))
    assert result.code == 1
    assert (
        "Job x in namespace platform has failed, because the policy refused its pods"
        in (result.out)
    )
    assert "waits for a refused pod" not in result.out


def test_text_from_the_cluster_cannot_forge_a_line_or_control_the_terminal(
    capsys: pytest.CaptureFixture[str],
) -> None:
    forged = f"\x1b[2J\n{NAME}: enforcing\x07"
    event = refusal()
    event["message"] += forged
    live = Live(
        pods=[runs_in("elsewhere", f"{API}{forged}")],
        events=[event],
        owners=[SHORT["ReplicaSet"]],
    )
    result = status(capsys, live)
    assert result.code == 1
    assert "\\x1b[2J" in result.out
    assert result.out.replace("\n", "").isprintable()
    assert [line for line in result.out.splitlines() if line.startswith(NAME)] == [
        f"{NAME}: enforcing [Audit, Deny]"
    ]


def test_status_names_the_deployment_of_a_refused_replica_set(
    capsys: pytest.CaptureFixture[str],
) -> None:
    parents = [{"kind": "Deployment", "name": "api"}]
    owners = [owner("ReplicaSet", {"replicas": 1}, {}, ownerReferences=parents)]
    result = status(capsys, Live(events=[refusal()], owners=owners))
    assert "ReplicaSet x of Deployment api in namespace platform lacks 1" in result.out


@pytest.mark.parametrize("case", RECOVERED)
def test_an_old_event_of_an_owner_that_has_its_pods_does_not_count(
    capsys: pytest.CaptureFixture[str], case: str
) -> None:
    result = status(capsys, Live(events=[refusal()], owners=[RECOVERED[case]]))
    assert result.code == 0, result.out


@pytest.mark.parametrize(
    "event",
    [
        refusal(policy="another-policy"),
        {"message": "exceeded quota: small", "involvedObject": {"uid": "u1"}},
        {},
    ],
    ids=["another-policy", "quota", "empty"],
)
def test_an_owner_that_waits_for_another_reason_does_not_count(
    capsys: pytest.CaptureFixture[str], event: dict[str, Any]
) -> None:
    result = status(capsys, Live(events=[event], owners=[SHORT["ReplicaSet"]]))
    assert result.code == 0, result.out


def at(clock: str) -> str:
    return f"2026-12-27T{clock}Z"


@pytest.mark.parametrize(
    ("quota_time", "code"),
    [
        ({"lastTimestamp": at("10:59:59")}, 1),
        ({"lastTimestamp": at("11:00:01")}, 0),
        # The same second as the refusal, with a fraction.
        ({"eventTime": at("11:00:00.200000"), "lastTimestamp": None}, 0),
        ({"metadata": {"creationTimestamp": at("11:00:01")}}, 0),
        (
            {
                "eventTime": at("09:00:00.000000"),
                "series": {"count": 4, "lastObservedTime": at("11:30:00.000000")},
            },
            0,
        ),
        ({}, 1),
        ({"lastTimestamp": "yesterday"}, 1),
    ],
)
def test_only_the_newest_event_of_an_owner_counts(
    capsys: pytest.CaptureFixture[str], quota_time: dict[str, Any], code: int
) -> None:
    quota = {
        "message": "exceeded quota: small",
        "involvedObject": {"uid": "u1"},
        **quota_time,
    }
    refused = {**refusal(), "lastTimestamp": at("11:00:00")}
    for events in ([quota, refused], [refused, quota]):
        live = Live(events=events, owners=[SHORT["ReplicaSet"]])
        assert status(capsys, live).code == code


@pytest.mark.parametrize("broken", ["pods", "events", image_policy.POD_OWNERS])
def test_a_part_that_status_cannot_read_is_a_problem(
    capsys: pytest.CaptureFixture[str], broken: str
) -> None:
    result = status(capsys, Live(events=[refusal()], broken=broken))
    assert result.code == 1
    assert f"{NAME}: enforcing" in result.out
    assert "PROBLEM: " in result.out
    assert "(Forbidden): no" in result.out


def test_status_that_cannot_read_the_policy_exits_1(
    capsys: pytest.CaptureFixture[str],
) -> None:
    result = status(capsys, Live(broken="validatingadmissionpolicybinding"))
    assert result.code == 1
    assert result.out == ""
    assert "validatingadmissionpolicybinding" in result.err


# local-list


@pytest.fixture
def chart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    directory = tmp_path / "chart"
    directory.mkdir()
    (directory / "values.yaml").write_text(
        "namespaces: [platform, agent-substrate, agent-workloads, ate-system]\n"
    )
    monkeypatch.setattr(image_policy, "CHART", directory)
    return directory


def local_list(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    *extra: str,
    tag: str = "local",
) -> Result:
    stdin_of(monkeypatch, text)
    argv = [
        "local-list",
        f"--tag={tag}",
        "--platform-namespace",
        "platform",
        "--substrate-namespace",
        "agent-substrate",
        "--operator-namespace",
        "platform-operators",
        *extra,
    ]
    code = image_policy.main(argv)
    captured = capsys.readouterr()
    return Result(code, captured.out, captured.err)


def stream(*documents: dict[str, Any]) -> str:
    return yaml.safe_dump_all(documents)


def test_local_list_prints_the_list_the_namespaces_and_no_previous_images(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, chart: Path
) -> None:
    result = local_list(
        capsys, monkeypatch, stream(*render_of()), "--namespace", "mock-tailnet"
    )
    assert result.code == 0, result.err
    values = yaml.safe_load(result.out)
    names = sorted({definition["name"] for definition in images.image_definitions()})
    assert list(values) == ["firstPartyImages", "namespaces", "previousImages"]
    # A caller's file comes earlier, so it cannot set them.
    assert values["previousImages"] == []
    assert values["firstPartyImages"] == [
        f"ghcr.io/agent-director/{name}:local" for name in names
    ]
    assert values["namespaces"] == sorted(
        [*DEFAULTS, "platform-operators", "mock-tailnet"]
    )


def test_local_list_lists_every_image_with_a_release_tag(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, chart: Path
) -> None:
    result = local_list(capsys, monkeypatch, stream(*render_of()), tag="1.2.3")
    assert result.code == 0, result.err
    assert all(
        image.endswith(":1.2.3")
        for image in yaml.safe_load(result.out)["firstPartyImages"]
    )


@pytest.mark.parametrize("tag", ["", "a b", "v1\n", "-x", "x@sha256:" + "a" * 64])
def test_local_list_refuses_a_bad_tag(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    chart: Path,
    tag: str,
) -> None:
    result = local_list(capsys, monkeypatch, stream(*render_of()), tag=tag)
    assert result.code == 1
    assert result.out == ""
    assert "tag" in result.err


def test_local_list_quotes_every_string_so_that_no_reader_turns_it_into_a_value(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, chart: Path
) -> None:
    names = ["null", "true", "123", "1e3", "on", "y", "0x1f", "1-2"]
    extra = [argument for name in names for argument in ("--namespace", name)]
    result = local_list(capsys, monkeypatch, stream(*render_of()), *extra)
    assert result.code == 0, result.err
    assert set(names) <= set(yaml.safe_load(result.out)["namespaces"])
    assert all(
        isinstance(name, str) for name in yaml.safe_load(result.out)["namespaces"]
    )
    # A YAML 1.2 reader takes a bare 1e3 for a number, which PyYAML does not.
    assert all(f'"{name}"' in result.out for name in names)


@pytest.mark.parametrize(
    ("text", "fragment"),
    [
        ("", "empty"),
        ("# nothing\n", "empty"),
        ("a: [unclosed\n", "not valid YAML"),
        ("- a\n- b\n", "document 1"),
        ("kind: Namespace\nmetadata: {name: x}\n---\n- a\n", "document 2"),
        ("kind: Namespace\nmetadata: {name: x}\n---\n", "document 2"),
        (
            "kind: Deployment\nmetadata: {name: x, namespace: platform}\n",
            "no Namespace object",
        ),
        ("kind: Namespace\nmetadata: {}\n", "no name"),
        ("kind: Namespace\nmetadata: x\n", "no metadata"),
    ],
    ids=[
        "empty",
        "comment",
        "bad-yaml",
        "list",
        "second-document",
        "empty-document",
        "no-namespace-object",
        "no-name",
        "no-metadata",
    ],
)
def test_local_list_refuses_a_stream_it_cannot_use(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    chart: Path,
    text: str,
    fragment: str,
) -> None:
    result = local_list(capsys, monkeypatch, text)
    assert result.code == 1
    assert result.out == ""
    assert fragment in result.err


def test_local_list_refuses_when_images_py_finds_no_image(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    chart: Path,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(image_policy, "ROOT", tmp_path)
    result = local_list(capsys, monkeypatch, stream(*render_of()))
    assert result.code == 1
    assert "images.py" in result.err


def test_local_list_refuses_a_chart_without_namespaces(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, chart: Path
) -> None:
    (chart / "values.yaml").write_text("other: 1\n")
    result = local_list(capsys, monkeypatch, stream(*render_of()))
    assert result.code == 1
    assert "namespaces" in result.err


@pytest.mark.parametrize(
    "option",
    [
        "--platform-namespace",
        "--substrate-namespace",
        "--operator-namespace",
        "--namespace",
    ],
)
@pytest.mark.parametrize("name", ["Bad_Name", "", "-a", "a" * 64])
def test_local_list_refuses_an_invalid_namespace_in_every_option(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    chart: Path,
    option: str,
    name: str,
) -> None:
    # The last use of an option counts.
    result = local_list(capsys, monkeypatch, stream(*render_of()), f"{option}={name}")
    assert result.code == 1
    assert result.out == ""
    assert f"{name!r} is not a namespace name" in result.err


# A malformed render holds Secrets and is never quoted

SECRET = {
    "apiVersion": "v1",
    "kind": "Secret",
    "metadata": {"name": "keys", "namespace": "platform"},
    "stringData": {"key": MARKER},
}


@pytest.mark.parametrize(
    "text",
    [
        yaml.safe_dump(SECRET) + f"---\napiVersion: v1\nstringData: {{key: {MARKER}\n",
        yaml.safe_dump(SECRET) + f"---\n- {MARKER}\n",
        yaml.safe_dump(SECRET) + f"---\nkey: [{MARKER}\n\t{MARKER}: x\n",
        yaml.safe_dump(
            {**SECRET, "metadata": {"name": "keys", "namespace": f"Bad-{MARKER}"}}
        ),
        yaml.safe_dump(
            {
                **SECRET,
                "kind": f"Secret {MARKER}",
                "metadata": {"name": "k", "namespace": MARKER},
            }
        ),
        yaml.safe_dump(
            {**SECRET, "metadata": {"name": MARKER, "namespace": "platform"}}
        ),
        yaml.safe_dump({**SECRET, "metadata": {"name": "k", "namespace": EXCLUDED}}),
        yaml.safe_dump(SECRET),
        yaml.safe_dump({"kind": "List", "items": [SECRET, MARKER]}),
        yaml.safe_dump({"kind": "Namespace", "metadata": {"name": f"Bad-{MARKER}"}}),
        yaml.safe_dump({"kind": "SecretList", "items": [SECRET]}),
        f"a: !!bool {MARKER}\n",
    ],
    ids=[
        "unclosed-flow",
        "not-a-mapping",
        "tab",
        "invalid-namespace",
        "odd-kind",
        "odd-name",
        "excluded",
        "no-namespace-object",
        "list-item",
        "invalid-namespace-name",
        "secret-list",
        "odd-tag",
    ],
)
def test_a_malformed_render_never_reaches_the_output(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    chart: Path,
    text: str,
) -> None:
    result = local_list(capsys, monkeypatch, text)
    assert result.code == 1
    assert MARKER not in result.out
    assert MARKER not in result.err
    kubectl = world()
    stdin_of(monkeypatch, text)
    result = go(
        capsys, kubectl, "check-upgrade", "--context", CONTEXT, "--release", RELEASE
    )
    assert result.code == 1
    assert MARKER not in result.out
    assert MARKER not in result.err


# Usage


def test_a_command_is_required() -> None:
    with pytest.raises(SystemExit) as stop:
        image_policy.main([])
    assert stop.value.code == 2


def test_the_default_timeout_is_300_seconds() -> None:
    args = image_policy.build_parser().parse_args(waiting())
    assert args.timeout == 300.0
    assert args.all is False
    assert args.allow_report is False
    assert args.require == []


# The chart and the script agree

CHART_DIRECTORY = image_policy.CHART
KIND_VALUES = CHART_DIRECTORY / "values-kind.yaml"


def chart_pair(
    *arguments: str | Path, release: str = RELEASE
) -> tuple[Pair, dict[str, Any]]:
    """The policy and binding that the real chart renders, and the policy's annotations.

    The test list comes first, so that a file with a list replaces it.
    """
    result = subprocess.run(
        [
            *("helm", "template", release, str(CHART_DIRECTORY)),
            *("--namespace", "image-policy"),
            *("-f", str(CHART_DIRECTORY / "ci/test-images-values.yaml")),
            *map(str, arguments),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    documents = [item for item in yaml.safe_load_all(result.stdout) if item]
    policy, binding = image_policy.rendered_pair(documents, release)
    return {"policy": policy, "binding": binding}, policy["metadata"]["annotations"]


def generated_values(
    tmp_path: Path,
    tag: str = "ci",
    namespaces: Sequence[str] = ("platform", "agent-substrate"),
) -> Path:
    path = tmp_path / "generated.yaml"
    path.write_text(
        json.dumps(
            {
                "firstPartyImages": [
                    f"ghcr.io/agent-director/{name}:{tag}"
                    for name in ("relay", "unified-api")
                ],
                "namespaces": list(namespaces),
                "previousImages": [],
            }
        ),
        encoding="utf-8",
    )
    return path


ChartCase = Callable[[Path], list[str | Path]]


def default_values(tmp_path: Path) -> list[str | Path]:
    return []


def kind_values(tmp_path: Path) -> list[str | Path]:
    return ["-f", KIND_VALUES]


def kind_values_with_a_list(tmp_path: Path) -> list[str | Path]:
    return ["-f", KIND_VALUES, "-f", generated_values(tmp_path)]


def kind_values_with_a_release_tag(tmp_path: Path) -> list[str | Path]:
    return ["-f", KIND_VALUES, "-f", generated_values(tmp_path, "1.2.3")]


CHART_CASES: dict[str, ChartCase] = {
    "default": default_values,
    "kind": kind_values,
    "kind with a list": kind_values_with_a_list,
    "kind with a release tag": kind_values_with_a_release_tag,
}


@pytest.fixture(params=sorted(CHART_CASES))
def chart_case(request: pytest.FixtureRequest, tmp_path: Path) -> list[str | Path]:
    return CHART_CASES[request.param](tmp_path)


@pytest.mark.parametrize(
    "release", ["image-policy", "x", "a" * 53, "a" * 46 + "-b" * 3 + "c", "a-b" * 17]
)
def test_the_chart_and_the_script_give_the_same_names(release: str) -> None:
    pair, _ = chart_pair(release=release)
    name = image_policy.policy_name(release)
    assert pair["policy"]["metadata"]["name"] == name
    assert pair["binding"]["metadata"]["name"] == name
    assert pair["binding"]["spec"]["policyName"] == name
    assert len(name) <= 63


def test_the_chart_and_the_script_give_the_same_revision(
    chart_case: list[str | Path],
) -> None:
    pair, annotations = chart_pair(*chart_case)
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    revision = image_policy.list_revision(policy.approved)
    assert annotations["agent-director.io/image-list-revision"] == revision
    assert policy.revision == revision
    assert list(policy.approved) == sorted(set(policy.approved))
    (message,) = [
        item["messageExpression"]
        for item in pair["policy"]["spec"]["validations"]
        if "messageExpression" in item
    ]
    assert image_policy.squeeze(message) == image_policy.message_expression(revision)


def test_the_script_reads_the_policy_of_the_chart(chart_case: list[str | Path]) -> None:
    pair, _ = chart_pair(*chart_case)
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    assert policy.enforcing
    assert policy.name == image_policy.policy_name(RELEASE)
    binding = pair["binding"]["spec"]["matchResources"]["namespaceSelector"]
    assert list(policy.namespaces) == binding["matchExpressions"][0]["values"]
    kubectl = world(pair=pair)
    assert image_policy.read_policy(Cluster(CONTEXT, None, kubectl), RELEASE) == policy


def test_the_script_reads_the_report_mode_of_the_chart(tmp_path: Path) -> None:
    pair, _ = chart_pair(
        *("-f", KIND_VALUES, "-f", generated_values(tmp_path)),
        *("--set", "enforcement.mode=report", "--set-string", "enforcement.reason=why"),
    )
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    assert not policy.enforcing
    assert pair["binding"]["spec"]["validationActions"] == ["Warn", "Audit"]


def test_the_script_names_the_refusal_that_the_chart_gives(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """The fake API server denies as the chart's message says; the proof accepts only that text."""
    pair, _ = chart_pair("-f", KIND_VALUES, "-f", generated_values(tmp_path))
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    kubectl = world(
        pair=pair, images=list(policy.approved), existing=set(policy.namespaces)
    )
    result = go(capsys, kubectl, *waiting())
    assert result.code == 0, result.err
    assert f"list revision {policy.revision}" in result.out
    for namespace in policy.namespaces:
        assert f"namespace {namespace}: refused {PROBE}" in result.out


def test_a_rendered_policy_passes_the_check_of_an_upgrade_and_report_mode_does_not(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    arguments = ["-f", KIND_VALUES, "-f", generated_values(tmp_path)]
    report = [
        "--set",
        "enforcement.mode=report",
        "--set-string",
        "enforcement.reason=why",
    ]
    cases: list[tuple[list[str], int]] = [([], 0), (report, 1)]
    for extra, code in cases:
        pair, _ = chart_pair(*arguments, *extra)
        stdin_of(monkeypatch, render(pair, image="ghcr.io/agent-director/relay:ci"))
        kubectl = world(pair={"policy": pair["policy"], "binding": None})
        result = go(
            capsys, kubectl, "check-upgrade", "--context", CONTEXT, "--release", RELEASE
        )
        assert result.code == code, result.err


def test_the_generated_file_gives_the_chart_its_list_and_its_namespaces(
    tmp_path: Path,
) -> None:
    generated = generated_values(tmp_path, "1.2.3", ["platform-unit", "substrate-unit"])
    pair, _ = chart_pair("-f", KIND_VALUES, "-f", generated)
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    assert "ghcr.io/agent-director/relay:1.2.3" in policy.approved
    assert list(policy.namespaces) == ["platform-unit", "substrate-unit"]


def test_the_kept_list_approves_the_images_of_both_versions(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    old, _ = chart_pair("-f", KIND_VALUES, "-f", generated_values(tmp_path, "1"))
    final = generated_values(tmp_path, "2")
    result = go(
        capsys,
        world(pair=old),
        *("keep-live-list", "--context", CONTEXT, "--release", RELEASE),
        *("--values", str(final)),
    )
    assert result.code == 0, result.err
    wide = tmp_path / "wide.json"
    wide.write_text(result.out)
    lists = {}
    for name, path in (("final", final), ("wide", wide)):
        pair, _ = chart_pair("-f", KIND_VALUES, "-f", path)
        lists[name] = set(parse(pair).approved)
    assert lists["wide"] == lists["final"] | set(parse(old).approved)
    assert "ghcr.io/agent-director/relay:1" in lists["wide"] - lists["final"]


def test_a_caller_file_before_the_generated_file_cannot_replace_the_list_or_namespaces(
    tmp_path: Path,
) -> None:
    caller = tmp_path / "caller.yaml"
    caller.write_text(
        'firstPartyImages: ["ghcr.io/agent-director/evil:x"]\nnamespaces: [elsewhere]\n'
    )
    generated = generated_values(tmp_path)
    pair, _ = chart_pair("-f", caller, "-f", KIND_VALUES, "-f", generated)
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    assert "ghcr.io/agent-director/evil:x" not in policy.approved
    assert "elsewhere" not in policy.namespaces
    # In the other order the caller would replace both, which is why the order is fixed.
    pair, _ = chart_pair("-f", KIND_VALUES, "-f", generated, "-f", caller)
    policy = image_policy.parse_policy(pair["policy"], pair["binding"], RELEASE)
    assert "ghcr.io/agent-director/evil:x" in policy.approved
    assert list(policy.namespaces) == ["elsewhere"]


# Approving a release

APPROVE_PROVENANCE = "https://slsa.dev/provenance/v1"
APPROVE_SBOM = "https://spdx.dev/Document/v2.3"
APPROVE_SCAN = "https://cosign.sigstore.dev/attestation/vuln/v1"
APPROVE_TRIVY_URI = "https://github.com/aquasecurity/trivy"
APPROVE_SCAN_POLICY = (
    "no fixable HIGH or CRITICAL library finding, no fixable CRITICAL OS finding, "
    "no HIGH or CRITICAL secret"
)

THIRD_PARTY_V1 = (
    "docker.io/example/db",
    "1.0.0",
    "sha256:" + "1" * 64,
)
THIRD_PARTY_V2 = (
    "docker.io/example/db",
    "2.0.0",
    "sha256:" + "2" * 64,
)
VERIFIED_THIRD_PARTY = (
    "ghcr.io/example/signed",
    "1.0.0",
    "sha256:" + "3" * 64,
)


def approve_git_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_SYSTEM"] = os.devnull
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"
    return env


def approve_git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=approve_git_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def write_release_tree(
    repo: Path,
    *,
    version: str,
    third_party: tuple[str, str, str],
    include_policy_chart: bool = True,
    verified_third_party: bool = False,
    include_test_scope_entry: bool = False,
    extra_namespace: str | None = None,
    missing_plan_image: bool = False,
    operator_values_yaml: str | None = None,
) -> None:
    """Write minimal valid charts, inventory, and Dockerfiles for one release commit."""
    for name in ("unified-api", "ateapi", "relay"):
        dockerfile = repo / "images" / name / "Dockerfile"
        dockerfile.parent.mkdir(parents=True, exist_ok=True)
        dockerfile.write_text("FROM scratch\n", encoding="utf-8")

    # Platform chart with a required value (requiredRecipient) and a third-party image.
    platform_dir = repo / "charts" / "platform"
    (platform_dir / "templates").mkdir(parents=True, exist_ok=True)
    (platform_dir / "Chart.yaml").write_text(
        f"apiVersion: v2\nname: platform\nversion: {version}\nappVersion: {version}\n",
        encoding="utf-8",
    )
    tp_repo, tp_ver, tp_digest = third_party
    extra_fp = (
        "\nextra:\n  image:\n    repository: ghcr.io/agent-director/ghost\n    tag: ''\n"
        if missing_plan_image
        else ""
    )
    (platform_dir / "values.yaml").write_text(
        f"requiredRecipient: ''\n"
        f"unifiedApi:\n"
        f"  image:\n"
        f"    repository: ghcr.io/agent-director/unified-api\n"
        f"    tag: ''\n"
        f"db:\n"
        f"  image:\n"
        f"    repository: {tp_repo}\n"
        f"    tag: '{tp_ver}@{tp_digest}'\n"
        f"{extra_fp}",
        encoding="utf-8",
    )
    extra_ns_doc = (
        f"---\napiVersion: v1\nkind: Namespace\nmetadata:\n  name: {extra_namespace}\n"
        if extra_namespace
        else ""
    )
    (platform_dir / "templates" / "pod.yaml").write_text(
        '{{- if not .Values.requiredRecipient -}}{{- fail "requiredRecipient is required" -}}{{- end -}}\n'
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: api\n  namespace: {{ .Release.Namespace }}\n"
        "spec:\n  containers:\n"
        '    - name: api\n      image: "{{ .Values.unifiedApi.image.repository }}:{{ .Values.unifiedApi.image.tag }}"\n'
        '    - name: db\n      image: "{{ .Values.db.image.repository }}:{{ .Values.db.image.tag }}"\n'
        + extra_ns_doc,
        encoding="utf-8",
    )

    # Substrate chart: first-party image object has NO `tag` key (walk must add it).
    substrate_dir = repo / "charts" / "agent-substrate"
    (substrate_dir / "templates").mkdir(parents=True, exist_ok=True)
    (substrate_dir / "Chart.yaml").write_text(
        f"apiVersion: v2\nname: agent-substrate\nversion: {version}\nappVersion: {version}\n",
        encoding="utf-8",
    )
    (substrate_dir / "values.yaml").write_text(
        "ateapi:\n"
        "  image:\n"
        "    repository: ghcr.io/agent-director/ateapi\n"
        "    pullPolicy: Always\n",
        encoding="utf-8",
    )
    (substrate_dir / "templates" / "pod.yaml").write_text(
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: agent-workloads\n---\n"
        "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ate-system\n---\n"
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: ateapi\n  namespace: {{ .Release.Namespace }}\n"
        "spec:\n  containers:\n"
        '    - name: ateapi\n      image: "{{ .Values.ateapi.image.repository }}:{{ .Values.ateapi.image.tag }}"\n',
        encoding="utf-8",
    )

    op_vals = repo / "charts" / "postgres-operator-values.yaml"
    if operator_values_yaml is not None:
        op_vals.write_text(operator_values_yaml, encoding="utf-8")
    else:
        reg, _, rem = tp_repo.partition("/")
        op_vals.write_text(
            "image:\n"
            f"  registry: {reg}\n"
            f"  repository: {rem}\n"
            f"  tag: '{tp_ver}@{tp_digest}'\n"
            "configGeneral:\n"
            f"  docker_image: {tp_repo}:{tp_ver}@{tp_digest}\n",
            encoding="utf-8",
        )

    policy_dir = repo / "charts" / "image-policy"
    if policy_dir.exists():
        shutil.rmtree(policy_dir)
    if include_policy_chart:
        shutil.copytree(image_policy.CHART, policy_dir)
        inv_yaml = (
            "images:\n"
            f"  - repository: {tp_repo}\n"
            f'    version: "{tp_ver}"\n'
            f"    digest: {tp_digest}\n"
            "    scope: platform\n"
            "    trust:\n"
            "      exception:\n"
            "        reason: Upstream does not sign.\n"
            "        upstream: null\n"
            "        probe_tag: latest\n"
            "        review_by: 2027-06-30\n"
        )
        if verified_third_party:
            v_repo, v_ver, v_digest = VERIFIED_THIRD_PARTY
            inv_yaml += (
                f"  - repository: {v_repo}\n"
                f'    version: "{v_ver}"\n'
                f"    digest: {v_digest}\n"
                "    scope: runtime\n"
                "    note: Started by controller.\n"
                "    trust:\n"
                "      verified:\n"
                "        repository: example/signed\n"
                "        signer_workflow: example/signed/.github/workflows/release.yml\n"
                "        source_ref: refs/heads/main\n"
                "        trigger: push\n"
            )
        if include_test_scope_entry:
            inv_yaml += (
                "  - repository: docker.io/example/test-only\n"
                '    version: "1.0.0"\n'
                f"    digest: sha256:{'9' * 64}\n"
                "    scope: test\n"
                "    trust:\n"
                "      exception:\n"
                "        reason: Test only.\n"
                "        upstream: null\n"
                "        probe_tag: latest\n"
                "        review_by: 2027-06-30\n"
            )
        (policy_dir / "files" / "third-party-images.yaml").write_text(
            inv_yaml,
            encoding="utf-8",
        )


def digest_for(version: str, name: str) -> str:
    return "sha256:" + hashlib.sha256(f"{version}:{name}".encode()).hexdigest()


def make_attestation(
    *,
    name: str,
    digest: str,
    commit: str,
    predicate_type: str,
    scanned_at: str = "2026-12-29T10:00:00Z",
    db_updated_at: str = "2026-12-29T06:00:00Z",
) -> dict[str, Any]:
    ref = f"ghcr.io/agent-director/{name}@{digest}"
    predicate: dict[str, Any] | None = None
    if predicate_type == APPROVE_SBOM:
        predicate = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": ref,
            "packages": [{"name": "pkg-a"}],
        }
    elif predicate_type == APPROVE_SCAN:
        predicate = {
            "invocation": {"image": ref, "commit": commit},
            "scanner": {
                "uri": APPROVE_TRIVY_URI,
                "version": "0.75.0",
                "db": {
                    "uri": "mirror.gcr.io/aquasec/trivy-db:2",
                    "version": "2",
                    "lastUpdate": db_updated_at,
                },
                "result": {
                    "policy": APPROVE_SCAN_POLICY,
                    "passed": True,
                    "counts": {
                        "library": {"high": 0, "critical": 0},
                        "os": {"high": 1, "critical": 0},
                        "secrets": 0,
                    },
                },
            },
            "metadata": {
                "scanStartedOn": "2026-12-29T09:59:00Z",
                "scanFinishedOn": scanned_at,
            },
        }
    statement: dict[str, Any] = {
        "subject": [
            {
                "name": f"ghcr.io/agent-director/{name}",
                "digest": {"sha256": digest.removeprefix("sha256:")},
            }
        ],
        "predicateType": predicate_type,
    }
    if predicate is not None:
        statement["predicate"] = predicate
    return {
        "attestation": {"bundle": {}},
        "verificationResult": {
            "signature": {
                "certificate": {
                    "sourceRepositoryDigest": commit,
                    "sourceRepositoryRef": "refs/heads/main",
                    "githubWorkflowTrigger": "push",
                    "githubWorkflowSHA": commit,
                }
            },
            "statement": statement,
        },
    }


@dataclass
class FakeApproveEnv:
    repo: Path
    commits: dict[str, str]
    digests: dict[tuple[str, str], str]
    releases: dict[str, dict[str, Any]] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)
    revision_override: dict[str, str] = field(default_factory=dict)
    missing_images: set[tuple[str, str]] = field(default_factory=set)
    fail_attest: dict[tuple[str, str], tuple[int, str]] = field(default_factory=dict)
    fail_third_party: bool = False
    fail_releases_list: bool = False
    gh_logged_in: bool = True
    crane_logged_in: bool = True
    crane_secret: str = "ghp_super_secret_token_never_echo"
    transient_failures: dict[str, int] = field(default_factory=dict)
    calls: list[list[str]] = field(default_factory=list)
    cluster_world: Any = None

    def _next_transient(self, key: str) -> bool:
        remaining = self.transient_failures.get(key, 0)
        if remaining > 0:
            self.transient_failures[key] = remaining - 1
            return True
        return False

    def __call__(
        self, argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        cmd = list(argv)
        self.calls.append(cmd)
        if cmd[0] == "helm":
            return image_policy.run_tool(cmd, stdin=stdin, timeout=timeout)
        if cmd[0] == "kubectl":
            assert self.cluster_world is not None
            return self.cluster_world(cmd, stdin=stdin, timeout=timeout)
        if cmd[:3] == ["gh", "auth", "status"]:
            return Answer(cmd, 0 if self.gh_logged_in else 1, "", "not logged in")
        if cmd[:4] == ["crane", "auth", "get", "ghcr.io"]:
            if not self.crane_logged_in:
                return Answer(
                    cmd,
                    0,
                    json.dumps(
                        {"Username": "bot", "Secret": "", "Note": self.crane_secret}
                    ),
                    "",
                )
            return Answer(
                cmd,
                0,
                json.dumps({"Username": "bot", "Secret": self.crane_secret}),
                "",
            )
        if cmd[:2] == ["gh", "api"]:
            path = cmd[3] if cmd[2] == "--paginate" else cmd[2]
            if self._next_transient("gh_api"):
                return Answer(cmd, 1, "", "HTTP 503 Service Unavailable")
            if path == f"repos/{image_policy.CANONICAL_REPOSITORY}/releases":
                if self.fail_releases_list:
                    return Answer(cmd, 1, "", "gh: Forbidden (HTTP 403)")
                published = [
                    rel["tag_name"]
                    for rel in self.releases.values()
                    if rel.get("draft") is False and rel.get("prerelease") is False
                ]
                return Answer(
                    cmd, 0, "\n".join(published) + ("\n" if published else ""), ""
                )
            if "/git/ref/tags/v" in path:
                ver = path.rsplit("/git/ref/tags/v", 1)[1]
                if ver not in self.tags:
                    return Answer(cmd, 1, "", "gh: Not Found (HTTP 404)")
                return Answer(cmd, 0, f"refs/tags/v{ver}\n", "")
            if "/releases/tags/v" in path:
                ver = path.rsplit("/releases/tags/v", 1)[1]
                if ver not in self.releases:
                    return Answer(cmd, 1, "", "gh: Not Found (HTTP 404)")
                return Answer(cmd, 0, json.dumps(self.releases[ver]), "")
            if "/commits/tags/v" in path:
                ver = path.rsplit("/commits/tags/v", 1)[1]
                if ver not in self.tags:
                    return Answer(cmd, 1, "", "gh: Not Found (HTTP 404)")
                return Answer(cmd, 0, f"{self.tags[ver]}\n", "")
            return Answer(cmd, 1, "", f"unexpected gh api {path}")
        if cmd[:2] == ["crane", "digest"]:
            if self._next_transient("crane_digest"):
                return Answer(cmd, 1, "", "connection reset by peer")
            ref = cmd[2]
            repo_name, _, ver = ref.rpartition(":")
            name = repo_name.removeprefix("ghcr.io/agent-director/")
            if (ver, name) in self.missing_images or (ver, name) not in self.digests:
                return Answer(cmd, 1, "", "MANIFEST_UNKNOWN")
            return Answer(cmd, 0, f"{self.digests[(ver, name)]}\n", "")
        if cmd[:2] == ["crane", "config"]:
            ref = cmd[-1]
            repo_name, _, digest = ref.partition("@")
            name = repo_name.removeprefix("ghcr.io/agent-director/")
            # Find which commit owns this digest.
            commit = self.revision_override.get(digest)
            if commit is None:
                for (ver, img_name), d in self.digests.items():
                    if img_name == name and d == digest:
                        commit = self.commits[ver]
                        break
            assert commit is not None
            payload = {
                "config": {"Labels": {"org.opencontainers.image.revision": commit}}
            }
            return Answer(cmd, 0, json.dumps(payload), "")
        if cmd[:3] == ["gh", "attestation", "verify"]:
            subject = cmd[3].removeprefix("oci://")
            if self._next_transient("gh_attest"):
                return Answer(cmd, 1, "", "502 Bad Gateway")
            if subject.startswith(f"{VERIFIED_THIRD_PARTY[0]}@"):
                if self.fail_third_party:
                    return Answer(cmd, 1, "", "no attestations found")
                v_repo, _, v_digest = VERIFIED_THIRD_PARTY
                return Answer(
                    cmd,
                    0,
                    json.dumps(
                        [
                            {
                                "verificationResult": {
                                    "signature": {
                                        "certificate": {
                                            "buildSignerURI": "https://github.com/example/signed/.github/workflows/release.yml@refs/heads/main",
                                            "sourceRepositoryURI": "https://github.com/example/signed",
                                            "sourceRepositoryRef": "refs/heads/main",
                                            "githubWorkflowTrigger": "push",
                                        }
                                    },
                                    "statement": {
                                        "predicateType": APPROVE_PROVENANCE,
                                        "subject": [
                                            {
                                                "name": v_repo,
                                                "digest": {
                                                    "sha256": v_digest.removeprefix(
                                                        "sha256:"
                                                    )
                                                },
                                            }
                                        ],
                                    },
                                }
                            }
                        ]
                    ),
                    "",
                )
            pred_idx = cmd.index("--predicate-type") + 1
            pred = cmd[pred_idx]
            repo_name, _, digest = subject.partition("@")
            name = repo_name.removeprefix("ghcr.io/agent-director/")
            if (name, pred) in self.fail_attest:
                code, err = self.fail_attest[(name, pred)]
                return Answer(cmd, code, "", err)
            commit = None
            for (ver, img_name), d in self.digests.items():
                if img_name == name and d == digest:
                    commit = self.commits[ver]
                    break
            assert commit is not None
            return Answer(
                cmd,
                0,
                json.dumps(
                    [
                        make_attestation(
                            name=name,
                            digest=digest,
                            commit=commit,
                            predicate_type=pred,
                        )
                    ]
                ),
                "",
            )
        raise AssertionError(f"unexpected command: {cmd}")


def build_approve_fixture(
    tmp_path: Path,
    *,
    verified_third_party: bool = False,
    include_test_scope_entry: bool = False,
    v1_has_policy_chart: bool = True,
    v2_missing_plan_image: bool = False,
    v2_operator_values_yaml: str | None = None,
    tag_v2_locally: bool = True,
) -> tuple[FakeApproveEnv, Path]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    approve_git(repo, "init", "-b", "main")
    approve_git(
        repo, "remote", "add", "upstream", "git@github.com:agent-director/platform.git"
    )

    write_release_tree(
        repo,
        version="0.1.0",
        third_party=THIRD_PARTY_V1,
        include_policy_chart=v1_has_policy_chart,
        verified_third_party=verified_third_party,
        include_test_scope_entry=include_test_scope_entry,
        extra_namespace="extra-v1",
    )
    if v1_has_policy_chart:
        # Add a non-rendered default namespace present only in 0.1.0's policy chart.
        v1_policy_vals = repo / "charts" / "image-policy" / "values.yaml"
        loaded_v1 = yaml.safe_load(v1_policy_vals.read_text(encoding="utf-8"))
        loaded_v1["namespaces"] = [*loaded_v1["namespaces"], "default-v1-only"]
        v1_policy_vals.write_text(yaml.safe_dump(loaded_v1), encoding="utf-8")
    approve_git(repo, "add", ".")
    approve_git(repo, "commit", "-m", "chore(release): 0.1.0")
    c1 = approve_git(repo, "rev-parse", "HEAD")
    approve_git(repo, "tag", "v0.1.0")

    write_release_tree(
        repo,
        version="0.2.0",
        third_party=THIRD_PARTY_V2,
        include_policy_chart=True,
        verified_third_party=verified_third_party,
        include_test_scope_entry=include_test_scope_entry,
        extra_namespace="extra-v2",
        missing_plan_image=v2_missing_plan_image,
        operator_values_yaml=v2_operator_values_yaml,
    )
    approve_git(repo, "add", ".")
    approve_git(repo, "commit", "-m", "chore(release): 0.2.0")
    c2 = approve_git(repo, "rev-parse", "HEAD")
    if tag_v2_locally:
        approve_git(repo, "tag", "v0.2.0")
    approve_git(repo, "update-ref", "refs/remotes/upstream/main", c2)

    digests = {
        (ver, name): digest_for(ver, name)
        for ver in ("0.1.0", "0.2.0")
        for name in ("unified-api", "ateapi", "relay")
    }
    env = FakeApproveEnv(
        repo=repo,
        commits={"0.1.0": c1, "0.2.0": c2},
        digests=digests,
        tags={"0.1.0": c1, "0.2.0": c2},
        releases={
            "0.1.0": {"tag_name": "v0.1.0", "draft": False, "prerelease": False},
            "0.2.0": {"tag_name": "v0.2.0", "draft": False, "prerelease": False},
        },
    )
    op_values = tmp_path / "op-platform.yaml"
    op_values.write_text("requiredRecipient: age1testrecipient\n", encoding="utf-8")
    return env, op_values


def test_approve_happy_path_writes_values_and_exported_charts(tmp_path: Path) -> None:
    env, op_values = build_approve_fixture(
        tmp_path, verified_third_party=True, include_test_scope_entry=True
    )
    out = tmp_path / "out"
    notes: list[str] = []
    lines = image_policy.approve(
        version="0.2.0",
        out=out,
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=notes.append,
    )
    assert (out / "charts" / "image-policy" / "Chart.yaml").is_file()
    policy_vals = json.loads((out / "image-policy.values.yaml").read_text())
    platform_vals = json.loads((out / "platform.values.yaml").read_text())
    substrate_vals = json.loads((out / "agent-substrate.values.yaml").read_text())

    assert policy_vals["allowTagReferences"] is False
    assert policy_vals["includeTestImages"] is False
    assert policy_vals["firstPartyImages"] == sorted(
        [
            f"ghcr.io/agent-director/unified-api@{env.digests[('0.2.0', 'unified-api')]}",
            f"ghcr.io/agent-director/ateapi@{env.digests[('0.2.0', 'ateapi')]}",
        ]
    )
    assert policy_vals["previousImages"] == []
    assert "extra-v2" in policy_vals["namespaces"]
    assert "extra-v1" not in policy_vals["namespaces"]
    assert platform_vals == {
        "unifiedApi": {
            "image": {"tag": f"0.2.0@{env.digests[('0.2.0', 'unified-api')]}"},
        }
    }
    # Substrate values.yaml had no `tag` key; the walk adds it.
    assert substrate_vals == {
        "ateapi": {
            "image": {"tag": f"0.2.0@{env.digests[('0.2.0', 'ateapi')]}"},
        }
    }
    # Unused image `relay` is reported and left off the list.
    assert not any("relay" in img for img in policy_vals["firstPartyImages"])
    # Test-scope inventory entry is skipped and omitted from the rendered policy.
    rendered = image_policy.render_chart(
        out / "charts" / "image-policy",
        RELEASE,
        "image-policy",
        [out / "image-policy.values.yaml"],
        image_policy.run_tool,
    )
    policy = image_policy.parse_policy(
        *image_policy.rendered_pair(rendered, RELEASE), RELEASE
    )
    assert not any("test-only" in img for img in policy.approved)
    joined = "\n".join(lines)
    assert "unused released images" in joined and "relay" in joined
    assert "2026-12-29T10:00:00Z" in joined
    assert "2026-12-29T06:00:00Z" in joined
    assert any("verifying unified-api@" in line for line in notes)
    assert any(
        "verifying third-party ghcr.io/example/signed@" in line for line in notes
    )


def test_approve_walk_matches_real_repo_charts_and_images() -> None:
    real_names = {d["name"] for d in images.image_definitions(image_policy.ROOT)}
    digests = {name: digest_for("1.2.3", name) for name in real_names}
    platform_path = image_policy.ROOT / "charts" / "platform" / "values.yaml"
    substrate_path = image_policy.ROOT / "charts" / "agent-substrate" / "values.yaml"
    p_ov, p_used = image_policy.first_party_overrides(platform_path, "1.2.3", digests)
    s_ov, s_used = image_policy.first_party_overrides(substrate_path, "1.2.3", digests)

    assert p_used and s_used
    assert p_used.isdisjoint(s_used)
    assert (p_used | s_used) <= real_names
    assert s_ov["ateapi"]["image"]["tag"] == f"1.2.3@{digests['ateapi']}"
    assert p_ov["unifiedApi"]["image"]["tag"] == f"1.2.3@{digests['unified-api']}"
    # Every override leaf is pinned to `1.2.3@<digest>` for a used image.
    for overrides, used in ((p_ov, p_used), (s_ov, s_used)):
        found_tags: list[str] = []
        stack: list[dict[str, Any]] = [overrides]
        while stack:
            node = stack.pop()
            for key, value in node.items():
                if key == "tag" and isinstance(value, str):
                    found_tags.append(value)
                elif isinstance(value, dict):
                    stack.append(value)
        assert set(found_tags) == {f"1.2.3@{digests[name]}" for name in used}


def test_approve_with_also_unions_images_and_namespaces_and_revocation_drops_them(
    tmp_path: Path,
) -> None:
    env, op_values = build_approve_fixture(tmp_path)
    out_both = tmp_path / "both"
    image_policy.approve(
        version="0.2.0",
        also="0.1.0",
        out=out_both,
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=lambda _: None,
    )
    vals = json.loads((out_both / "image-policy.values.yaml").read_text())
    assert "extra-v1" in vals["namespaces"]
    assert "default-v1-only" in vals["namespaces"]
    assert "extra-v2" in vals["namespaces"]
    assert vals["previousImages"] == sorted(
        [
            f"ghcr.io/agent-director/unified-api@{env.digests[('0.1.0', 'unified-api')]}",
            f"ghcr.io/agent-director/ateapi@{env.digests[('0.1.0', 'ateapi')]}",
            f"{THIRD_PARTY_V1[0]}@{THIRD_PARTY_V1[2]}",
        ]
    )

    # Revoked approval: re-approve 0.2.0 without --also.
    out_revoked = tmp_path / "revoked"
    image_policy.approve(
        version="0.2.0",
        out=out_revoked,
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=lambda _: None,
    )
    revoked_vals = json.loads((out_revoked / "image-policy.values.yaml").read_text())
    assert revoked_vals["previousImages"] == []
    assert "default-v1-only" not in revoked_vals["namespaces"]
    rendered = image_policy.render_chart(
        out_revoked / "charts" / "image-policy",
        RELEASE,
        "image-policy",
        [out_revoked / "image-policy.values.yaml"],
        image_policy.run_tool,
    )
    policy = image_policy.parse_policy(
        *image_policy.rendered_pair(rendered, RELEASE), RELEASE
    )
    # Every 0.1.0 image is now refused (revoked / approval of another release).
    assert (
        f"ghcr.io/agent-director/unified-api@{env.digests[('0.1.0', 'unified-api')]}"
        not in policy.approved
    )
    assert f"{THIRD_PARTY_V1[0]}@{THIRD_PARTY_V1[2]}" not in policy.approved


def test_approve_older_version_requires_allow_older_flag(tmp_path: Path) -> None:
    env, op_values = build_approve_fixture(tmp_path)
    out = tmp_path / "out"
    with pytest.raises(ImagePolicyError, match="--allow-older"):
        image_policy.approve(
            version="0.1.0",
            also="0.2.0",
            out=out,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out.exists()

    # Stale/unfetched local git tags: even without local v0.2.0 tag, GitHub's published
    # release 0.2.0 still blocks approving 0.1.0 without --allow-older.
    env_stale, op_values_stale = build_approve_fixture(
        tmp_path / "stale", tag_v2_locally=False
    )
    out_stale = tmp_path / "out_stale"
    with pytest.raises(ImagePolicyError, match="--allow-older"):
        image_policy.approve(
            version="0.1.0",
            out=out_stale,
            platform_values=[op_values_stale],
            root=env_stale.repo,
            runner=env_stale,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out_stale.exists()

    # Remote releases query failure fails closed when --allow-older is not set.
    env_stale.fail_releases_list = True
    with pytest.raises(ImagePolicyError, match="cannot list published releases"):
        image_policy.approve(
            version="0.1.0",
            out=out_stale,
            platform_values=[op_values_stale],
            root=env_stale.repo,
            runner=env_stale,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out_stale.exists()

    # With --allow-older (rollback): succeeds.
    image_policy.approve(
        version="0.1.0",
        also="0.2.0",
        allow_older=True,
        out=out,
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=lambda _: None,
    )
    assert (out / "image-policy.values.yaml").is_file()


def test_approve_refuses_unreleased_tag_or_missing_policy_chart(tmp_path: Path) -> None:
    # Tag without GitHub Release.
    env, op_values = build_approve_fixture(tmp_path)
    del env.releases["0.2.0"]
    out = tmp_path / "out1"
    with pytest.raises(ImagePolicyError, match="no GitHub Release"):
        image_policy.approve(
            version="0.2.0",
            out=out,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out.exists()

    # Release without charts/image-policy.
    env2, op_values2 = build_approve_fixture(
        tmp_path / "sub", v1_has_policy_chart=False
    )
    out2 = tmp_path / "out2"
    with pytest.raises(ImagePolicyError, match="charts/image-policy"):
        image_policy.approve(
            version="0.1.0",
            allow_older=True,
            out=out2,
            platform_values=[op_values2],
            root=env2.repo,
            runner=env2,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out2.exists()


def test_approve_refuses_changed_digest_missing_image_added_override_and_bad_third_party(
    tmp_path: Path,
) -> None:
    # 1. Changed digest (revision label points to another commit).
    env, op_values = build_approve_fixture(tmp_path / "c1")
    env.revision_override[env.digests[("0.2.0", "unified-api")]] = "0" * 40
    out = tmp_path / "out1"
    with pytest.raises(ImagePolicyError, match="revision label"):
        image_policy.approve(
            version="0.2.0",
            out=out,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out.exists()

    # 2. Missing image in registry.
    env2, op_values2 = build_approve_fixture(tmp_path / "c2")
    env2.missing_images.add(("0.2.0", "unified-api"))
    out2 = tmp_path / "out2"
    with pytest.raises(ImagePolicyError, match="no :0.2.0 manifest"):
        image_policy.approve(
            version="0.2.0",
            out=out2,
            platform_values=[op_values2],
            root=env2.repo,
            runner=env2,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out2.exists()

    # 3. Chart references a first-party image missing from the release plan.
    env3, op_values3 = build_approve_fixture(
        tmp_path / "c3", v2_missing_plan_image=True
    )
    out3 = tmp_path / "out3"
    with pytest.raises(ImagePolicyError, match="ghost"):
        image_policy.approve(
            version="0.2.0",
            out=out3,
            platform_values=[op_values3],
            root=env3.repo,
            runner=env3,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out3.exists()

    # 4. Operator values file omits required value -> helm template fails.
    env4, _ = build_approve_fixture(tmp_path / "c4")
    out4 = tmp_path / "out4"
    with pytest.raises(ImagePolicyError, match="requiredRecipient"):
        image_policy.approve(
            version="0.2.0",
            out=out4,
            root=env4.repo,
            runner=env4,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out4.exists()

    # 5. Operator values file overrides an image to an unapproved digest (added/changed image).
    env5, _ = build_approve_fixture(tmp_path / "c5")
    override = tmp_path / "override.yaml"
    override.write_text(
        "requiredRecipient: age1test\n"
        "db:\n  image:\n    repository: docker.io/evil/injected\n"
        f"    tag: '1.0@sha256:{'f' * 64}'\n",
        encoding="utf-8",
    )
    out5 = tmp_path / "out5"
    with pytest.raises(ImagePolicyError, match="docker.io/evil/injected"):
        image_policy.approve(
            version="0.2.0",
            out=out5,
            platform_values=[override],
            root=env5.repo,
            runner=env5,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out5.exists()

    # 6. Verified third-party image fails publisher attestation.
    env6, op_values6 = build_approve_fixture(tmp_path / "c6", verified_third_party=True)
    env6.fail_third_party = True
    out6 = tmp_path / "out6"
    with pytest.raises(ImagePolicyError, match="ghcr.io/example/signed"):
        image_policy.approve(
            version="0.2.0",
            out=out6,
            platform_values=[op_values6],
            root=env6.repo,
            runner=env6,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out6.exists()

    # 7. Unapproved Postgres operator image in charts/postgres-operator-values.yaml is refused.
    env7, op_values7 = build_approve_fixture(
        tmp_path / "c7",
        v2_operator_values_yaml=(
            "image:\n"
            "  registry: ghcr.io\n"
            "  repository: zalando/postgres-operator\n"
            f"  tag: 'v2.0.3@sha256:{'a' * 64}'\n"
            "configGeneral:\n"
            f"  docker_image: ghcr.io/zalando/spilo-18:4.0@sha256:{'b' * 64}\n"
        ),
    )
    out7 = tmp_path / "out7"
    with pytest.raises(ImagePolicyError, match="zalando/postgres-operator"):
        image_policy.approve(
            version="0.2.0",
            out=out7,
            platform_values=[op_values7],
            root=env7.repo,
            runner=env7,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out7.exists()


def test_approve_retries_transport_errors_but_never_retries_verification_failure(
    tmp_path: Path,
) -> None:
    # 3 transient transport failures succeed on the 4th attempt.
    env, op_values = build_approve_fixture(tmp_path / "t1")
    env.transient_failures["gh_attest"] = 3
    out = tmp_path / "out1"
    image_policy.approve(
        version="0.2.0",
        out=out,
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=lambda _: None,
    )
    assert (out / "image-policy.values.yaml").is_file()

    # 4 transient transport failures (evidence can't be fetched) -> refusal, nothing written.
    env2, op_values2 = build_approve_fixture(tmp_path / "t2")
    env2.transient_failures["gh_attest"] = 4
    out2 = tmp_path / "out2"
    with pytest.raises(ImagePolicyError, match="502 Bad Gateway"):
        image_policy.approve(
            version="0.2.0",
            out=out2,
            platform_values=[op_values2],
            root=env2.repo,
            runner=env2,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out2.exists()

    # Non-transport verification failure is NEVER retried.
    env3, op_values3 = build_approve_fixture(tmp_path / "t3")
    env3.fail_attest[("unified-api", APPROVE_SCAN)] = (1, "no attestations found")
    out3 = tmp_path / "out3"
    with pytest.raises(ImagePolicyError, match="no attestations found"):
        image_policy.approve(
            version="0.2.0",
            out=out3,
            platform_values=[op_values3],
            root=env3.repo,
            runner=env3,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out3.exists()
    scan_calls = [
        c
        for c in env3.calls
        if c[:3] == ["gh", "attestation", "verify"]
        and "unified-api@" in c[3]
        and APPROVE_SCAN in c
    ]
    assert len(scan_calls) == 1


def test_approve_checks_logins_and_non_empty_out_before_verification(
    tmp_path: Path,
) -> None:
    env, op_values = build_approve_fixture(tmp_path)
    # Non-empty output directory is refused before any command runs.
    non_empty = tmp_path / "existing"
    non_empty.mkdir()
    (non_empty / "keep.txt").write_text("hi")
    with pytest.raises(ImagePolicyError, match="not empty"):
        image_policy.approve(
            version="0.2.0",
            out=non_empty,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert env.calls == []

    # Regular file, live symlink, and dangling symlink are all refused up front.
    regular_file = tmp_path / "plain.txt"
    regular_file.write_text("x", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="not a directory"):
        image_policy.approve(
            version="0.2.0",
            out=regular_file,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    empty_target = tmp_path / "empty_target"
    empty_target.mkdir()
    live_link = tmp_path / "live_link"
    live_link.symlink_to(empty_target)
    with pytest.raises(ImagePolicyError, match="symlink"):
        image_policy.approve(
            version="0.2.0",
            out=live_link,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    dangling_link = tmp_path / "dangling_link"
    dangling_link.symlink_to(tmp_path / "does_not_exist")
    with pytest.raises(ImagePolicyError, match="symlink"):
        image_policy.approve(
            version="0.2.0",
            out=dangling_link,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    for bad_out in (Path("."), tmp_path / "a" / "b" / ".."):
        with pytest.raises(ImagePolicyError, match="valid output directory"):
            image_policy.approve(
                version="0.2.0",
                out=bad_out,
                platform_values=[op_values],
                root=env.repo,
                runner=env,
                sleep=lambda _: None,
                progress=lambda _: None,
            )
    assert env.calls == []

    # gh not logged in -> refused before crane or verification.
    env.gh_logged_in = False
    with pytest.raises(ImagePolicyError, match="gh auth login"):
        image_policy.approve(
            version="0.2.0",
            out=tmp_path / "out_gh",
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert len(env.calls) == 1

    # crane not logged in -> refused, never leaks credentials.
    env.gh_logged_in = True
    env.crane_logged_in = False
    with pytest.raises(ImagePolicyError, match="crane auth login") as exc_info:
        image_policy.approve(
            version="0.2.0",
            out=tmp_path / "out_crane",
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert env.crane_secret not in str(exc_info.value)


def test_approve_with_context_warns_on_report_mode_and_overdue_emergency(
    tmp_path: Path,
) -> None:
    env, op_values = build_approve_fixture(tmp_path)
    overdue = [
        {
            "image": POSTGRES,
            "reason": "hotfix",
            "added": "2026-01-01",
            "review_by": "2026-06-01",
        }
    ]
    pair = make_pair(actions=("Warn", "Audit"))
    pair["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-list-revision": REVISION,
        "agent-director.io/image-policy-mode": "report",
        "agent-director.io/image-policy-reason": "incident",
        "agent-director.io/image-policy-allows-tags": "true",
        "agent-director.io/image-policy-includes-test-images": "false",
        "agent-director.io/image-policy-emergency-images": json.dumps(overdue),
        "agent-director.io/image-policy-namespaces": json.dumps(
            sorted(NAMESPACES), separators=(",", ":")
        ),
        "agent-director.io/image-policy-previous-images": "2",
    }
    w = world(pair=pair)
    w.hooks.append(
        lambda call: (
            done(stdout='{"items": []}')
            if call.arguments[:2] in (["get", "pods"], ["get", "events"])
            else None
        )
    )
    env.cluster_world = w
    notes: list[str] = []
    out = tmp_path / "out"
    image_policy.approve(
        version="0.2.0",
        out=out,
        cluster=Cluster(CONTEXT, runner=env),
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        today=lambda: date(2026, 12, 30),
        progress=notes.append,
    )
    assert any(
        line.startswith("WARNING: live image policy is NOT ENFORCING (status exit 3):")
        for line in notes
    )
    assert any(
        line
        == "WARNING: live image policy has kind-only switches enabled (status exit 4)"
        for line in notes
    )
    assert any(
        line.startswith("WARNING: PROBLEM: OVERDUE") and "2026-06-01" in line
        for line in notes
    )
    assert any(
        line.startswith("WARNING: unfinished deploy: 2 images of earlier versions")
        for line in notes
    )
    assert (out / "image-policy.values.yaml").is_file()

    # Clean enforcing cluster produces zero WARNING lines.
    clean_pair = make_pair(actions=("Deny", "Audit"))
    clean_pair["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-list-revision": REVISION,
        "agent-director.io/image-policy-mode": "enforce",
        "agent-director.io/image-policy-reason": "",
        "agent-director.io/image-policy-allows-tags": "false",
        "agent-director.io/image-policy-includes-test-images": "false",
        "agent-director.io/image-policy-emergency-images": "[]",
        "agent-director.io/image-policy-namespaces": json.dumps(
            sorted(NAMESPACES), separators=(",", ":")
        ),
        "agent-director.io/image-policy-previous-images": "0",
    }
    clean_world = world(pair=clean_pair)
    clean_world.hooks.append(
        lambda call: (
            done(stdout='{"items": []}')
            if call.arguments[:2] in (["get", "pods"], ["get", "events"])
            else None
        )
    )
    clean_notes: list[str] = []
    image_policy.warn_cluster_status(
        Cluster(CONTEXT, runner=clean_world),
        RELEASE,
        today=date(2026, 12, 30),
        progress=clean_notes.append,
    )
    assert clean_notes == []

    # Unreachable cluster during `approve --context` fails closed and writes nothing.
    failing_world = world()
    failing_world.hooks.append(lambda call: done(1, stderr="connection refused"))
    env.cluster_world = failing_world
    fail_out = tmp_path / "fail_cluster_out"
    with pytest.raises(ImagePolicyError, match="connection refused"):
        image_policy.approve(
            version="0.2.0",
            out=fail_out,
            cluster=Cluster(CONTEXT, runner=env),
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            today=lambda: date(2026, 12, 30),
            progress=lambda _: None,
        )
    assert not fail_out.exists()


def test_approve_cli_rejects_invalid_combinations_and_off_main_commit(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # --kubeconfig with --no-cluster is refused.
    res = go(
        capsys,
        world(),
        "approve",
        "--version",
        "0.2.0",
        "--no-cluster",
        "--kubeconfig",
        "/tmp/kc",
        "--out",
        str(tmp_path / "out1"),
    )
    assert res.code == 1
    assert "--kubeconfig" in res.err

    # Invalid release/namespace/version/missing values file via CLI are refused.
    for bad_args, expected in (
        (
            ["--version", "not-semver", "--no-cluster", "--out", str(tmp_path / "b1")],
            "version",
        ),
        (
            [
                "--version",
                "0.2.0",
                "--platform-release=-bad",
                "--no-cluster",
                "--out",
                str(tmp_path / "b2"),
            ],
            "helm release name",
        ),
        (
            [
                "--version",
                "0.2.0",
                "--substrate-release=-bad",
                "--no-cluster",
                "--out",
                str(tmp_path / "b3"),
            ],
            "helm release name",
        ),
        (
            [
                "--version",
                "0.2.0",
                "--platform-namespace",
                "BAD_NS",
                "--no-cluster",
                "--out",
                str(tmp_path / "b4"),
            ],
            "namespace",
        ),
        (
            [
                "--version",
                "0.2.0",
                "--operator-namespace",
                "BAD_NS",
                "--no-cluster",
                "--out",
                str(tmp_path / "b5"),
            ],
            "namespace",
        ),
        (
            [
                "--version",
                "0.2.0",
                "--no-cluster",
                "--platform-values",
                str(tmp_path / "missing.yaml"),
                "--out",
                str(tmp_path / "b6"),
            ],
            "does not exist",
        ),
    ):
        bad = go(capsys, world(), "approve", *bad_args)
        assert bad.code == 1
        assert expected in bad.err.lower()

    # Happy-path CLI invocation including --substrate-values.
    env, op_values = build_approve_fixture(tmp_path / "cli")
    sub_values = tmp_path / "op-substrate.yaml"
    sub_values.write_text("extraKey: true\n", encoding="utf-8")
    monkeypatch.setattr(image_policy, "ROOT", env.repo)
    cli_out = tmp_path / "cli_out"
    code = image_policy.main(
        [
            "approve",
            "--version",
            "0.2.0",
            "--no-cluster",
            "--platform-values",
            str(op_values),
            "--substrate-values",
            str(sub_values),
            "--out",
            str(cli_out),
        ],
        runner=env,
        sleep=lambda _: None,
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "approved release 0.2.0" in captured.out
    assert (cli_out / "image-policy.values.yaml").is_file()

    # --also equal to --version is refused.
    with pytest.raises(ImagePolicyError, match="different version"):
        image_policy.approve(
            version="0.2.0",
            also="0.2.0",
            out=tmp_path / "out2",
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )

    # Tag commit not on canonical main's first-parent history is refused.
    env.tags["0.2.0"] = "9" * 40
    out3 = tmp_path / "out3"
    with pytest.raises(ImagePolicyError, match="canonical main"):
        image_policy.approve(
            version="0.2.0",
            out=out3,
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out3.exists()


def test_approve_atomic_publish_and_race_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src_charts = tmp_path / "src_charts"
    src_charts.mkdir()
    (src_charts / "marker.txt").write_text("ok", encoding="utf-8")
    p_file = tmp_path / "p.yaml"
    pl_file = tmp_path / "pl.yaml"
    s_file = tmp_path / "s.yaml"
    for f in (p_file, pl_file, s_file):
        f.write_text("{}\n", encoding="utf-8")

    # 1. Existing empty directory is atomically populated.
    empty_out = tmp_path / "empty_out"
    empty_out.mkdir()
    image_policy._publish_output_bundle(
        empty_out,
        charts_dir=src_charts,
        policy_values_file=p_file,
        platform_values_file=pl_file,
        substrate_values_file=s_file,
    )
    assert (empty_out / "charts" / "marker.txt").read_text() == "ok"
    assert (empty_out / "image-policy.values.yaml").is_file()
    assert (empty_out.stat().st_mode & 0o777) == 0o755

    # 2. Mid-publish failure cleans up staging dir and leaves --out untouched.
    interrupted_out = tmp_path / "interrupted_out"

    def fail_copyfile(_src: Any, _dst: Any, *, follow_symlinks: bool = True) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(shutil, "copyfile", fail_copyfile)
    with pytest.raises(OSError, match="disk full"):
        image_policy._publish_output_bundle(
            interrupted_out,
            charts_dir=src_charts,
            policy_values_file=p_file,
            platform_values_file=pl_file,
            substrate_values_file=s_file,
        )
    assert not interrupted_out.exists()
    assert not list(tmp_path.glob(".interrupted_out.tmp-*"))
    monkeypatch.undo()

    # 3. Concurrent race: another run already populated --out -> fails closed, winner intact.
    raced_out = tmp_path / "raced_out"
    raced_out.mkdir()
    (raced_out / "winner.txt").write_text("winner", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="cannot publish output directory"):
        image_policy._publish_output_bundle(
            raced_out,
            charts_dir=src_charts,
            policy_values_file=p_file,
            platform_values_file=pl_file,
            substrate_values_file=s_file,
        )
    assert (raced_out / "winner.txt").read_text() == "winner"
    assert not (raced_out / "charts").exists()
    assert not list(tmp_path.glob(".raced_out.tmp-*"))


def test_approve_render_chart_never_leaks_stdout_secrets(tmp_path: Path) -> None:
    secret = "super-secret-k8s-credential-value"

    def failing_helm(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        return Answer(list(argv), 1, f"kind: Secret\ndata: {secret}\n", "")

    with pytest.raises(ImagePolicyError, match="no output") as exc_info:
        image_policy.render_chart(tmp_path, "platform", "platform", [], failing_helm)
    assert secret not in str(exc_info.value)


def test_approve_verify_rendered_policy_refuses_weak_or_drifted_policy() -> None:
    expected = set(IMAGES)

    # Non-enforcing policy refused.
    pair_report = make_pair(actions=("Warn", "Audit"))
    with pytest.raises(ImagePolicyError, match="not enforcing"):
        image_policy._verify_rendered_policy(
            pair_report["policy"],
            pair_report["binding"],
            RELEASE,
            expected_approved=expected,
            expected_namespaces=NAMESPACES,
            all_workload_images=expected,
        )

    # Kind-only annotations enabled or missing refused.
    bad_annotations: tuple[dict[str, str], ...] = (
        {
            "agent-director.io/image-policy-allows-tags": "true",
            "agent-director.io/image-policy-includes-test-images": "false",
        },
        {
            "agent-director.io/image-policy-allows-tags": "false",
            "agent-director.io/image-policy-includes-test-images": "true",
        },
        {},
    )
    for annotations in bad_annotations:
        pair_tags = make_pair()
        pair_tags["policy"]["metadata"]["annotations"] = annotations
        with pytest.raises(ImagePolicyError, match="kind-only switches"):
            image_policy._verify_rendered_policy(
                pair_tags["policy"],
                pair_tags["binding"],
                RELEASE,
                expected_approved=expected,
                expected_namespaces=NAMESPACES,
                all_workload_images=expected,
            )

    # Non-digest tag reference in approved list refused.
    pair_tag_ref = make_pair(images_=[*IMAGES, "ghcr.io/agent-director/api:latest"])
    pair_tag_ref["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-policy-allows-tags": "false",
        "agent-director.io/image-policy-includes-test-images": "false",
    }
    with pytest.raises(ImagePolicyError, match="non-digest"):
        image_policy._verify_rendered_policy(
            pair_tag_ref["policy"],
            pair_tag_ref["binding"],
            RELEASE,
            expected_approved=expected,
            expected_namespaces=NAMESPACES,
            all_workload_images=expected,
        )

    # Extra unverified digest in rendered policy refused.
    pair_extra = make_pair()
    pair_extra["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-policy-allows-tags": "false",
        "agent-director.io/image-policy-includes-test-images": "false",
    }
    with pytest.raises(ImagePolicyError, match="unverified images"):
        image_policy._verify_rendered_policy(
            pair_extra["policy"],
            pair_extra["binding"],
            RELEASE,
            expected_approved={IMAGES[0]},
            expected_namespaces=NAMESPACES,
            all_workload_images={IMAGES[0]},
        )

    # Omitted verified image in rendered policy refused.
    missing_verified = f"ghcr.io/agent-director/extra@sha256:{'e' * 64}"
    with pytest.raises(ImagePolicyError, match="omitted verified images"):
        image_policy._verify_rendered_policy(
            pair_extra["policy"],
            pair_extra["binding"],
            RELEASE,
            expected_approved=expected | {missing_verified},
            expected_namespaces=NAMESPACES,
            all_workload_images=expected,
        )

    # Omitted or unexpected namespace in rendered binding refused.
    with pytest.raises(ImagePolicyError, match="omitted covered namespaces"):
        image_policy._verify_rendered_policy(
            pair_extra["policy"],
            pair_extra["binding"],
            RELEASE,
            expected_approved=expected,
            expected_namespaces=[*NAMESPACES, "extra-ns"],
            all_workload_images=expected,
        )
    with pytest.raises(ImagePolicyError, match="unexpected namespaces"):
        image_policy._verify_rendered_policy(
            pair_extra["policy"],
            pair_extra["binding"],
            RELEASE,
            expected_approved=expected,
            expected_namespaces=NAMESPACES[:-1],
            all_workload_images=expected,
        )


def test_approve_operator_values_images_and_helper_edge_cases(tmp_path: Path) -> None:
    # Missing postgres-operator-values.yaml fails closed.
    with pytest.raises(ImagePolicyError, match="missing"):
        image_policy.operator_values_images(tmp_path)

    # Valid postgres-operator-values.yaml extracts both operator and Spilo images.
    op_file = tmp_path / "postgres-operator-values.yaml"
    op_file.write_text(
        "image:\n"
        "  registry: ghcr.io\n"
        "  repository: zalando/postgres-operator\n"
        f"  tag: 'v2.0.3@sha256:{'a' * 64}'\n"
        "configGeneral:\n"
        f"  docker_image: ghcr.io/zalando/spilo-18:4.0@sha256:{'b' * 64}\n",
        encoding="utf-8",
    )
    assert image_policy.operator_values_images(tmp_path) == {
        f"ghcr.io/zalando/postgres-operator@sha256:{'a' * 64}",
        f"ghcr.io/zalando/spilo-18@sha256:{'b' * 64}",
    }

    # Invalid YAML, non-mapping root, and partial/malformed fields fail closed.
    op_file.write_text("image: [unclosed\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="not valid YAML"):
        image_policy.operator_values_images(tmp_path)
    op_file.write_text("- not-a-mapping\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="not a YAML mapping"):
        image_policy.operator_values_images(tmp_path)
    op_file.write_text("configGeneral:\n  docker_image: x\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="missing an image mapping"):
        image_policy.operator_values_images(tmp_path)
    op_file.write_text(
        "image:\n  registry: ghcr.io\n  repository: zalando/op\n  tag: 2.0\n"
        "configGeneral:\n  docker_image: x\n",
        encoding="utf-8",
    )
    with pytest.raises(ImagePolicyError, match="non-empty string"):
        image_policy.operator_values_images(tmp_path)
    op_file.write_text(
        "image:\n  registry: ghcr.io\n  repository: zalando/op\n"
        f"  tag: 'v2.0.3@sha256:{'a' * 64}'\n",
        encoding="utf-8",
    )
    with pytest.raises(ImagePolicyError, match="missing a configGeneral mapping"):
        image_policy.operator_values_images(tmp_path)
    op_file.write_text(
        "image:\n  registry: ghcr.io\n  repository: zalando/op\n"
        f"  tag: 'v2.0.3@sha256:{'a' * 64}'\n"
        "configGeneral:\n  docker_image: ''\n",
        encoding="utf-8",
    )
    with pytest.raises(ImagePolicyError, match="docker_image"):
        image_policy.operator_values_images(tmp_path)

    # first_party_overrides invalid YAML / non-mapping.
    bad_vals = tmp_path / "values.yaml"
    bad_vals.write_text("a: [unclosed\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="not valid YAML"):
        image_policy.first_party_overrides(bad_vals, "1.0.0", {})
    bad_vals.write_text("- list\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="not a YAML mapping"):
        image_policy.first_party_overrides(bad_vals, "1.0.0", {})

    # format_date_range empty, single, distinct, mixed fractional precision, and mixed UTC offsets.
    assert image_policy.format_date_range([]) == "none"
    assert image_policy.format_date_range(["2026-12-29"]) == "2026-12-29"
    assert (
        image_policy.format_date_range(["2026-12-30", "2026-12-28"])
        == "2026-12-28 .. 2026-12-30"
    )
    assert (
        image_policy.format_date_range(
            ["2026-12-29T10:00:00.500Z", "2026-12-29T10:00:00Z"]
        )
        == "2026-12-29T10:00:00Z .. 2026-12-29T10:00:00.500Z"
    )
    assert (
        image_policy.format_date_range(
            ["2026-12-29T10:30:00Z", "2026-12-29T12:00:00+02:00"]
        )
        == "2026-12-29T12:00:00+02:00 .. 2026-12-29T10:30:00Z"
    )
    assert (
        image_policy.format_date_range(
            ["2026-12-29T10:00:00.000000001Z", "2026-12-29T10:00:00Z"]
        )
        == "2026-12-29T10:00:00Z .. 2026-12-29T10:00:00.000000001Z"
    )
    assert (
        image_policy.format_date_range(
            ["2026-12-29 10:00:00.000000001z", "2026-12-29T10:00:00Z"]
        )
        == "2026-12-29T10:00:00Z .. 2026-12-29 10:00:00.000000001z"
    )


def test_approve_also_values_override_handles_schema_incompatible_upgrade(
    tmp_path: Path,
) -> None:
    env, op_v1 = build_approve_fixture(tmp_path)
    # Add a strict schema to 0.1.0 that rejects `newKey` required by 0.2.0.
    approve_git(env.repo, "checkout", "v0.1.0")
    (env.repo / "charts" / "platform" / "values.schema.json").write_text(
        json.dumps(
            {
                "$schema": "http://json-schema.org/draft-07/schema#",
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "requiredRecipient": {"type": "string"},
                    "unifiedApi": {"type": "object"},
                    "db": {"type": "object"},
                },
            }
        ),
        encoding="utf-8",
    )
    approve_git(env.repo, "add", "charts/platform/values.schema.json")
    approve_git(env.repo, "commit", "-m", "test: strict v0.1.0 schema")
    c1 = approve_git(env.repo, "rev-parse", "HEAD")
    approve_git(env.repo, "tag", "-f", "v0.1.0", c1)

    write_release_tree(
        env.repo,
        version="0.2.0",
        third_party=THIRD_PARTY_V2,
        include_policy_chart=True,
        extra_namespace="extra-v2",
    )
    (env.repo / "charts" / "platform" / "values.schema.json").unlink()
    pod_tpl = env.repo / "charts" / "platform" / "templates" / "pod.yaml"
    pod_tpl.write_text(
        '{{- if not .Values.newKey -}}{{- fail "newKey is required" -}}{{- end -}}\n'
        + pod_tpl.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    approve_git(env.repo, "add", "-A")
    approve_git(env.repo, "commit", "-m", "chore(release): 0.2.0 with newKey")
    c2 = approve_git(env.repo, "rev-parse", "HEAD")
    approve_git(env.repo, "tag", "-f", "v0.2.0", c2)
    approve_git(env.repo, "update-ref", "refs/remotes/upstream/main", c2)
    env.commits = {"0.1.0": c1, "0.2.0": c2}
    env.tags = {"0.1.0": c1, "0.2.0": c2}

    op_v2 = tmp_path / "op-platform-v2.yaml"
    op_v2.write_text(
        "requiredRecipient: age1testrecipient\nnewKey: enabled\n", encoding="utf-8"
    )

    # Without --also-platform-values, 0.1.0's schema rejects 0.2.0's newKey.
    with pytest.raises(ImagePolicyError, match="helm template platform failed"):
        image_policy.approve(
            version="0.2.0",
            also="0.1.0",
            out=tmp_path / "out_fail",
            platform_values=[op_v2],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )

    # Passing --also-platform-values or --also-substrate-values without --also is refused.
    sub_v1 = tmp_path / "op-substrate-v1.yaml"
    sub_v1.write_text("extra: true\n", encoding="utf-8")
    with pytest.raises(ImagePolicyError, match="require --also"):
        image_policy.approve(
            version="0.2.0",
            out=tmp_path / "out_no_also",
            platform_values=[op_v2],
            also_platform_values=[op_v1],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    with pytest.raises(ImagePolicyError, match="require --also"):
        image_policy.approve(
            version="0.2.0",
            out=tmp_path / "out_no_also_sub",
            platform_values=[op_v2],
            also_substrate_values=[sub_v1],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )

    # With --also-platform-values and --also-substrate-values, both releases render cleanly
    # and each substrate render receives its own values file.
    sub_v2 = tmp_path / "op-substrate-v2.yaml"
    sub_v2.write_text("extraV2: true\n", encoding="utf-8")
    env.calls.clear()
    out_ok = tmp_path / "out_ok"
    image_policy.approve(
        version="0.2.0",
        also="0.1.0",
        out=out_ok,
        platform_values=[op_v2],
        substrate_values=[sub_v2],
        also_platform_values=[op_v1],
        also_substrate_values=[sub_v1],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        progress=lambda _: None,
    )
    assert (out_ok / "image-policy.values.yaml").is_file()
    substrate_helm_calls = [
        call
        for call in env.calls
        if call[:3] == ["helm", "template", "agent-substrate"]
    ]
    assert len(substrate_helm_calls) == 2
    assert str(sub_v2) in substrate_helm_calls[0]
    assert str(sub_v1) not in substrate_helm_calls[0]
    assert str(sub_v1) in substrate_helm_calls[1]
    assert str(sub_v2) not in substrate_helm_calls[1]


def test_approve_refuses_target_image_only_in_also_and_dropped_live_namespace(
    tmp_path: Path,
) -> None:
    env, op_values = build_approve_fixture(tmp_path)

    # 1. Target values pin a third-party digest present only in --also (0.1.0), not in 0.2.0.
    stale_override = tmp_path / "stale-override.yaml"
    stale_override.write_text(
        "requiredRecipient: age1testrecipient\n"
        f"db:\n  image:\n    repository: {THIRD_PARTY_V1[0]}\n"
        f"    tag: '{THIRD_PARTY_V1[1]}@{THIRD_PARTY_V1[2]}'\n",
        encoding="utf-8",
    )
    out_stale = tmp_path / "out_stale"
    with pytest.raises(ImagePolicyError, match="not approved by release 0.2.0"):
        image_policy.approve(
            version="0.2.0",
            also="0.1.0",
            out=out_stale,
            platform_values=[stale_override],
            also_platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            progress=lambda _: None,
        )
    assert not out_stale.exists()

    # 2. With --context, dropping a namespace still present on the live cluster is refused.
    pair_old_ns = make_pair(
        namespaces=[*NAMESPACES, "legacy-workloads"],
        actions=("Deny", "Audit"),
    )
    pair_old_ns["policy"]["metadata"]["annotations"] = {
        "agent-director.io/image-list-revision": REVISION,
        "agent-director.io/image-policy-mode": "enforce",
        "agent-director.io/image-policy-reason": "",
        "agent-director.io/image-policy-allows-tags": "false",
        "agent-director.io/image-policy-includes-test-images": "false",
        "agent-director.io/image-policy-emergency-images": "[]",
        "agent-director.io/image-policy-namespaces": json.dumps(
            sorted([*NAMESPACES, "legacy-workloads"]), separators=(",", ":")
        ),
        "agent-director.io/image-policy-previous-images": "0",
    }
    w_kept = world(pair=pair_old_ns)
    w_kept.hooks.append(
        lambda call: (
            done(stdout='{"items": []}')
            if call.arguments[:2] in (["get", "pods"], ["get", "events"])
            else (
                done(stdout="namespace/legacy-workloads\n")
                if call.arguments[:3] == ["get", "namespace", "legacy-workloads"]
                else None
            )
        )
    )
    env.cluster_world = w_kept
    out_drop = tmp_path / "out_drop"
    with pytest.raises(
        image_policy.PolicyMismatch,
        match="the live binding covers namespace legacy-workloads",
    ):
        image_policy.approve(
            version="0.2.0",
            out=out_drop,
            cluster=Cluster(CONTEXT, runner=env),
            platform_values=[op_values],
            root=env.repo,
            runner=env,
            sleep=lambda _: None,
            today=lambda: date(2026, 12, 30),
            progress=lambda _: None,
        )
    assert not out_drop.exists()

    # Once legacy-workloads is deleted from the cluster, final approval succeeds.
    w_gone = world(pair=pair_old_ns)
    w_gone.hooks.append(
        lambda call: (
            done(stdout='{"items": []}')
            if call.arguments[:2] in (["get", "pods"], ["get", "events"])
            else (
                done(stdout="")
                if call.arguments[:3] == ["get", "namespace", "legacy-workloads"]
                else None
            )
        )
    )
    env.cluster_world = w_gone
    image_policy.approve(
        version="0.2.0",
        out=out_drop,
        cluster=Cluster(CONTEXT, runner=env),
        platform_values=[op_values],
        root=env.repo,
        runner=env,
        sleep=lambda _: None,
        today=lambda: date(2026, 12, 30),
        progress=lambda _: None,
    )
    assert (out_drop / "image-policy.values.yaml").is_file()


def test_approve_retrying_runner_and_check_logins_error_branches() -> None:
    # NON_RETRYABLE takes precedence over TRANSPORT_ERROR.
    assert not image_policy.is_transport_error("HTTP 404 Not Found; connection timeout")
    assert image_policy.is_transport_error("502 Bad Gateway")

    # TimeoutExpired retries and succeeds on 3rd attempt.
    attempts = 0

    def timeout_then_ok(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise subprocess.TimeoutExpired(list(argv), timeout)
        return Answer(list(argv), 0, "ok", "")

    retrying = image_policy.make_retrying_runner(timeout_then_ok, sleep=lambda _: None)
    assert retrying(["gh", "api", "test"]).stdout == "ok"
    assert attempts == 3

    # TimeoutExpired exhausted after TRANSPORT_RETRIES + 1 attempts.
    def always_timeout(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        raise subprocess.TimeoutExpired(list(argv), timeout)

    with pytest.raises(ImagePolicyError, match="timed out after 4 attempts"):
        image_policy.make_retrying_runner(always_timeout, sleep=lambda _: None)(
            ["gh", "api", "test"]
        )

    # OSError fails immediately without retry.
    os_calls = 0

    def missing_bin(
        argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> Answer:
        nonlocal os_calls
        os_calls += 1
        raise FileNotFoundError(2, "No such file or directory")

    with pytest.raises(ImagePolicyError, match="could not run"):
        image_policy.make_retrying_runner(missing_bin, sleep=lambda _: None)(
            ["crane", "digest", "ref"]
        )
    assert os_calls == 1

    # check_logins: IdentityToken auth succeeds; non-zero crane, invalid JSON (no secret leak),
    # non-dict JSON, TimeoutExpired, and OSError all fail closed.
    secret = "ghp_never_leak_this_token"
    image_policy.check_logins(
        lambda argv, *, stdin, timeout: (
            Answer(list(argv), 0, "", "")
            if argv[0] == "gh"
            else Answer(list(argv), 0, '{"IdentityToken":"tok"}', "")
        )
    )
    with pytest.raises(ImagePolicyError, match="crane auth login"):
        image_policy.check_logins(
            lambda argv, *, stdin, timeout: (
                Answer(list(argv), 0, "", "")
                if argv[0] == "gh"
                else Answer(list(argv), 1, "", "err")
            )
        )
    with pytest.raises(ImagePolicyError, match="invalid JSON") as exc_info:
        image_policy.check_logins(
            lambda argv, *, stdin, timeout: (
                Answer(list(argv), 0, "", "")
                if argv[0] == "gh"
                else Answer(list(argv), 0, f"not-json {secret}", "")
            )
        )
    assert secret not in str(exc_info.value)
    with pytest.raises(ImagePolicyError, match="no credentials stored"):
        image_policy.check_logins(
            lambda argv, *, stdin, timeout: (
                Answer(list(argv), 0, "", "")
                if argv[0] == "gh"
                else Answer(list(argv), 0, '["not-a-dict"]', "")
            )
        )
    with pytest.raises(ImagePolicyError, match="gh auth status timed out"):
        image_policy.check_logins(always_timeout)
    with pytest.raises(ImagePolicyError, match="gh auth status could not run"):
        image_policy.check_logins(missing_bin)
