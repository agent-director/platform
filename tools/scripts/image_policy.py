"""The image policy's lists, and the proof that the policy is active.

``local-list`` turns the rendered workload charts into the values that the ``image-policy`` chart
needs, ``check-upgrade`` refuses an upgrade that would weaken the live policy or refuse a rendered
workload, ``keep-live-list`` adds the live list to those values, for as long as an upgrade is in
progress, ``wait-active`` proves on a real API server that the live policy is the rendered one and
refuses an image that is not on its list, ``wait-unused`` waits until nothing uses the images
that the last step of a deploy takes off the list, ``status`` reports whether the live policy
enforces and what needs attention, and ``approve`` verifies a released version's signed evidence
and writes the values files and exported charts for a cluster deployment. It needs PyYAML, so it
runs with ``uv run --locked``.

The control fails closed. An exit status alone never counts as a refusal, text that is not
expected never counts as success, and every error of kubectl is retried until the deadline or
ends in exit 1.
"""

import argparse
import functools
import hashlib
import importlib.util
import io
import json
import math
import os
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, Protocol, cast

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "charts/image-policy"
FIRST_PARTY = "ghcr.io/agent-director/"
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
LABEL = re.compile(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?")
LABEL_LENGTH = 63
RELEASE_LENGTH = 53
# What the policy chart takes of a release name, so that a name has at most 63 characters.
NAME_LENGTH = 47

PLATFORM = "platform"
SUBSTRATE = "agent-substrate"
# The substrate chart creates these. Without a Namespace object of the same name, the chart's
# value renamed it.
CHART_CREATED = ("agent-workloads", "ate-system")
# The namespaces of the cluster's own pods, whose images no list names.
SYSTEM_NAMESPACE = re.compile(r"default|kube-.*|openshift(-.*)?")
# The system namespace that a chart uses: OLM installs Red Hat's operator there.
EXCLUDED_NAMESPACE = "openshift-sandboxed-containers-operator"
# What the render may put into it.
EXCLUDED_KINDS = frozenset({"Namespace", "OperatorGroup", "Subscription"})

# The parts of a pod spec that hold containers.
CONTAINER_LISTS = ("containers", "initContainers", "ephemeralContainers")

# What can start a pod with an image of its own, or runs one. A ReplicaSet follows its Deployment.
IMAGE_USERS = {
    "Pod": "pods",
    "Deployment": "deployments.apps",
    "StatefulSet": "statefulsets.apps",
    "DaemonSet": "daemonsets.apps",
    "Job": "jobs.batch",
    "CronJob": "cronjobs.batch",
}
# What creates pods itself, and records an event when a pod is refused.
POD_OWNERS = "replicasets.apps,statefulsets.apps,daemonsets.apps,jobs.batch,replicationcontrollers"

COMMAND_TIMEOUT = 30.0
REQUEST_TIMEOUT = "10s"
# A probe that does not answer is a failure, not a refusal.
PROBE_TIMEOUT = 20.0
# The proof is 5 rounds, and with 5 namespaces each is 17 kubectl calls, which a slow node needs
# minutes for.
DEFAULT_TIMEOUT = 300.0
# How long wait-unused gives the operators to replace their pods, and how often it looks.
UNUSED_TIMEOUT = 600.0
UNUSED_PAUSE = 5.0
ROUNDS = 5
MIN_SECONDS = 5.0
PAUSE = 1.0
DETAIL_LIMIT = 300
PROBE_IMAGE = "image-policy.invalid/probe@sha256:" + "0" * 64
# A quota refuses a pod that names no requests or limits.
PROBE_RESOURCES = {"cpu": "10m", "memory": "16Mi"}
# A LimitRange names the least that it accepts, and the probe then asks for that. One refusal can
# hide another, so the probe tries more than once.
PROBE_MINIMUM = re.compile(
    r"minimum (\S+) usage per \S+ is ([0-9]+(?:\.[0-9]+)?[A-Za-z]*)"
)
PROBE_RETRIES = 4
# Refusals by the namespace's own rules, which waiting does not change.
PROBE_REJECTED = re.compile(
    r"failed quota|violates PodSecurity|(?:minimum|maximum) \S+ usage per "
)
# A rollout that runs old and new pods together can use up a quota for a moment.
QUOTA_USED_UP = "exceeded quota"
QUOTA_PATIENCE = 60.0

API_VERSION = "admissionregistration.k8s.io/v1"
POLICY_KIND = "ValidatingAdmissionPolicy"
BINDING_KIND = "ValidatingAdmissionPolicyBinding"
NAMESPACE_KEY = "kubernetes.io/metadata.name"
ENFORCING = ("Audit", "Deny")
REPORTING = ("Audit", "Warn")
ANNOTATION_PREFIX = "agent-director.io/"
REPAIR = "see Repairing a manual change in charts/image-policy/README.md"

# The exit codes of status. Argparse uses 2 for a usage error.
CLEAN = 0
NEEDS_ATTENTION = 1
NOT_ENFORCING = 3
KIND_ONLY = 4
NO_REFUSED_POD = "no Deployment, StatefulSet, DaemonSet or Job waits for a refused pod"


def squeeze(text: str) -> str:
    """The text with every run of whitespace replaced by one space."""
    return " ".join(text.split())


# The texts that the policy chart renders. A live or rendered policy is accepted only when its
# expressions equal these after whitespace is squeezed.
IMAGES_CHANGED = squeeze(
    """
    request.operation == 'CREATE' ||
    object.spec.containers.map(c, c.image) != oldObject.spec.containers.map(c, c.image) ||
    object.spec.?initContainers.orValue([]).map(c, c.image)
      != oldObject.spec.?initContainers.orValue([]).map(c, c.image) ||
    object.spec.?ephemeralContainers.orValue([]).map(c, c.image)
      != oldObject.spec.?ephemeralContainers.orValue([]).map(c, c.image)
    """
)
RAW = squeeze(
    """
    object.spec.containers.map(c, c.image) +
    object.spec.?initContainers.orValue([]).map(c, c.image) +
    object.spec.?ephemeralContainers.orValue([]).map(c, c.image) +
    object.spec.?volumes.orValue([]).filter(v, has(v.image)).map(v, v.image.?reference.orValue(''))
    """
)
REFS = squeeze(
    """
    variables.raw.map(r, !r.contains('@') ? r :
      (r.split('@')[0].lastIndexOf(':') > r.split('@')[0].lastIndexOf('/')
        ? r.substring(0, r.split('@')[0].lastIndexOf(':')) : r.split('@')[0])
      + '@' + r.split('@')[1])
    """
)
ONE_DIGEST = "variables.raw.all(r, r.split('@').size() <= 2)"
ONE_DIGEST_MESSAGE = "an image reference holds more than one digest"
ALL_APPROVED = "variables.refs.all(r, r in variables.approved)"
MESSAGE_PREFIX = "'image not approved (list "
MESSAGE_SUFFIX = (
    "): ' + variables.refs.filter(r, !(r in variables.approved)).join(', ')"
    " + '; see CONTRIBUTING.md'"
)
# ['a', 'b'] with `, ` between the entries. An entry is printable ASCII without a quote, a
# backslash or a space, so `', '` only separates entries.
APPROVED = re.compile(r"\['[!-&(-\[\]-~]+'(?:, '[!-&(-\[\]-~]+')*\]")


class ImagePolicyError(ValueError):
    """A failure that is reported on one line and exits 1."""


class PolicyMismatch(ImagePolicyError):
    """The policy is not the expected one. Waiting does not change that."""


class NotReady(ImagePolicyError):
    """kubectl gave no usable answer, or the cluster does not show the proof yet."""


class DeadlinePassed(NotReady):
    """The deadline came during a round."""


class QuotaUsedUp(NotReady):
    """A quota has no room for the probe pod at the moment."""


def message_expression(revision: str) -> str:
    return f"{MESSAGE_PREFIX}{revision}{MESSAGE_SUFFIX}"


def denied_by(name: str) -> str:
    """How every refusal by the policy in ``name`` starts."""
    return f"ValidatingAdmissionPolicy '{name}' with binding '{name}' denied request: "


def refusal_text(name: str, revision: str, image: str) -> str:
    """What kubectl prints when the policy in ``name`` denies a request."""
    return f"{denied_by(name)}image not approved (list {revision}): {image}"


def warning_text(name: str, revision: str, image: str) -> str:
    """What kubectl prints when the policy in ``name`` only warns."""
    return (
        f"Validation failed for ValidatingAdmissionPolicy '{name}' with binding '{name}': "
        f"image not approved (list {revision}): {image}"
    )


def policy_name(release: str) -> str:
    """The name of the policy and its binding, as the chart builds it from the release."""
    return f"{release[:NAME_LENGTH].removesuffix('-')}-approved-images"


def list_revision(images: Sequence[str]) -> str:
    return hashlib.sha256("\n".join(images).encode()).hexdigest()[:12]


def is_namespace(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= LABEL_LENGTH
        and LABEL.fullmatch(value) is not None
    )


def is_tag_reference(image: str) -> bool:
    return "@" not in image


# Kubernetes


class Runner(Protocol):
    def __call__(
        self, argv: Sequence[str], *, stdin: str | None, timeout: float
    ) -> subprocess.CompletedProcess[str]: ...


def run_tool(
    argv: Sequence[str], *, stdin: str | None, timeout: float
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        input=stdin or "",
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def detail(result: subprocess.CompletedProcess[str]) -> str:
    """What kubectl said, on one line and cut short."""
    text = squeeze(result.stderr or result.stdout or "")
    return text[:DETAIL_LIMIT] or "no output"


@dataclass(frozen=True)
class Cluster:
    """The cluster that kubectl reaches with this context and kubeconfig."""

    context: str
    kubeconfig: str | None = None
    runner: Runner = run_tool

    def argv(self, *arguments: str) -> list[str]:
        owned = ["--kubeconfig", self.kubeconfig] if self.kubeconfig else []
        return [
            "kubectl",
            *owned,
            "--context",
            self.context,
            f"--request-timeout={REQUEST_TIMEOUT}",
            *arguments,
        ]

    def run(
        self,
        *arguments: str,
        stdin: str | None = None,
        timeout: float = COMMAND_TIMEOUT,
    ) -> subprocess.CompletedProcess[str]:
        """Run one kubectl process. A process that cannot run or does not answer is not ready."""
        command = shlex.join(arguments[:2])
        try:
            return self.runner(self.argv(*arguments), stdin=stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise NotReady(f"kubectl {command} timed out") from None
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise NotReady(f"kubectl {command} could not run: {reason}") from None

    def find_object(self, kind: str, name: str) -> dict[str, Any] | None:
        """The object, or None when kubectl says that there is none."""
        result = self.run("get", kind, name, "--ignore-not-found", "-o", "json")
        if result.returncode != 0:
            raise NotReady(f"kubectl get {kind} {name} failed: {detail(result)}")
        if not result.stdout.strip():
            return None
        return json_object(result.stdout, f"kubectl get {kind} {name}")

    def get_object(self, kind: str, name: str) -> dict[str, Any]:
        result = self.run("get", kind, name, "-o", "json")
        if result.returncode != 0:
            raise NotReady(f"kubectl get {kind} {name} failed: {detail(result)}")
        return json_object(result.stdout, f"kubectl get {kind} {name}")


def json_object(text: str, source: str) -> dict[str, Any]:
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        # The original error carries the text.
        raise NotReady(f"{source} did not return JSON") from None
    if not isinstance(loaded, dict):
        raise NotReady(f"{source} did not return a JSON object")
    return cast(dict[str, Any], loaded)


def read_items(cluster: Cluster, what: str, *arguments: str) -> list[dict[str, Any]]:
    """The objects of one ``kubectl get``. Only a complete answer counts."""
    source = f"kubectl get {what}"
    result = cluster.run("get", *arguments, "-o", "json")
    if result.returncode != 0:
        raise NotReady(f"{source} failed: {detail(result)}")
    items = json_object(result.stdout, source).get("items")
    if not isinstance(items, list):
        raise NotReady(f"{source} gave no list")
    if not all(isinstance(item, dict) for item in cast(list[Any], items)):
        raise NotReady(f"{source} gave an unexpected object")
    return cast(list[dict[str, Any]], items)


def namespace_exists(cluster: Cluster, name: str) -> bool:
    """Whether the namespace exists. Only an empty answer means that it does not."""
    result = cluster.run("get", "namespace", name, "--ignore-not-found", "-o", "name")
    if result.returncode != 0:
        raise NotReady(f"kubectl get namespace {name} failed: {detail(result)}")
    answer = result.stdout.strip()
    if not answer:
        return False
    if answer == f"namespace/{name}":
        return True
    raise NotReady(f"kubectl get namespace {name} gave an unexpected answer")


# The policy and its binding


@dataclass(frozen=True)
class Policy:
    name: str
    enforcing: bool
    revision: str
    approved: tuple[str, ...]
    namespaces: tuple[str, ...]


def mismatch(where: str, problem: str = "is not the expected one") -> PolicyMismatch:
    return PolicyMismatch(f"{where} {problem}")


def mapping(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise mismatch(where, "is not an object")
    return cast(dict[str, Any], value)


def sequence(value: object, where: str) -> list[Any]:
    if not isinstance(value, list):
        raise mismatch(where, "is not a list")
    return cast(list[Any], value)


def fields(
    value: object,
    where: str,
    required: Collection[str],
    optional: Collection[str] = (),
) -> dict[str, Any]:
    """The object, if it has every required field and no field beyond the optional ones."""
    found = mapping(value, where)
    if set(found) - set(required) - set(optional) or set(required) - set(found):
        raise mismatch(where, "has other fields than expected")
    return found


def squeezed(value: object) -> str | None:
    return squeeze(value) if isinstance(value, str) else None


def sorted_texts(value: object) -> list[str] | None:
    if not isinstance(value, list):
        return None
    texts = cast(list[Any], value)
    if not all(isinstance(text, str) for text in texts):
        return None
    return sorted(cast(list[str], texts))


def check_empty_selector(value: object, where: str) -> None:
    """Accept a selector that selects everything, which is what the server fills in."""
    if value is None:
        return
    selector = fields(value, where, (), ("matchLabels", "matchExpressions"))
    if any(selector.values()):
        raise mismatch(where, "is not empty")


def selector_namespaces(value: object, where: str) -> tuple[str, ...]:
    """The namespaces of a selector that is one ``In`` expression on the namespace name."""
    selector = fields(value, where, ("matchExpressions",), ("matchLabels",))
    if selector.get("matchLabels"):
        raise mismatch(f"{where}.matchLabels", "is not empty")
    expressions = sequence(selector["matchExpressions"], f"{where}.matchExpressions")
    if len(expressions) != 1:
        raise mismatch(f"{where}.matchExpressions", "is not one expression")
    expression = fields(
        expressions[0], f"{where}.matchExpressions[0]", ("key", "operator", "values")
    )
    if expression["key"] != NAMESPACE_KEY:
        raise mismatch(f"{where}.matchExpressions[0].key")
    if expression["operator"] != "In":
        raise mismatch(f"{where}.matchExpressions[0].operator")
    values = sequence(expression["values"], f"{where}.matchExpressions[0].values")
    names = tuple(str(value) for value in values)
    if (
        not values
        or not all(is_namespace(value) for value in values)
        or len(set(names)) != len(names)
    ):
        raise mismatch(
            f"{where}.matchExpressions[0].values", "is not a list of unique namespaces"
        )
    return names


def approved_list(value: object) -> tuple[str, ...]:
    where = "policy spec.variables.approved"
    if not isinstance(value, str) or APPROVED.fullmatch(value) is None:
        raise mismatch(where, "is not a list of quoted plain image references")
    return tuple(value[2:-2].split("', '"))


def check_reason(validation: Mapping[str, Any], where: str) -> None:
    # Invalid is what the server uses when no reason is set.
    if validation.get("reason", "Invalid") != "Invalid":
        raise mismatch(f"{where}.reason")


def check_object(value: object, kind: str, name: str, label: str) -> dict[str, Any]:
    found = mapping(value, label)
    if found.get("apiVersion") != API_VERSION:
        raise mismatch(f"{label} apiVersion")
    if found.get("kind") != kind:
        raise mismatch(f"{label} kind")
    metadata = mapping(found.get("metadata"), f"{label} metadata")
    if metadata.get("name") != name:
        raise mismatch(f"{label} metadata.name")
    return mapping(found.get("spec"), f"{label} spec")


def parse_policy(policy: object, binding: object, release: str) -> Policy:
    """The policy and its binding, accepted only when nothing in them weakens the control.

    Both are checked field by field against the chart's own text. The approved list is read from
    the variable that the expressions use, and the revision is computed from it, never taken from
    an annotation or a message.
    """
    name = policy_name(release)

    spec = fields(
        check_object(policy, POLICY_KIND, name, "policy"),
        "policy spec",
        (
            "failurePolicy",
            "matchConstraints",
            "matchConditions",
            "variables",
            "validations",
        ),
    )
    if spec["failurePolicy"] != "Fail":
        raise mismatch("policy spec.failurePolicy")

    where = "policy spec.matchConstraints"
    constraints = fields(
        spec["matchConstraints"],
        where,
        ("resourceRules",),
        ("matchPolicy", "namespaceSelector", "objectSelector", "excludeResourceRules"),
    )
    if constraints.get("matchPolicy", "Equivalent") != "Equivalent":
        raise mismatch(f"{where}.matchPolicy")
    check_empty_selector(
        constraints.get("namespaceSelector"), f"{where}.namespaceSelector"
    )
    check_empty_selector(constraints.get("objectSelector"), f"{where}.objectSelector")
    if constraints.get("excludeResourceRules"):
        raise mismatch(f"{where}.excludeResourceRules", "is not empty")
    rules = sequence(constraints["resourceRules"], f"{where}.resourceRules")
    if len(rules) != 1:
        raise mismatch(f"{where}.resourceRules", "is not exactly one rule")
    rule = fields(
        rules[0],
        f"{where}.resourceRules[0]",
        ("apiGroups", "apiVersions", "operations", "resources"),
        ("scope",),
    )
    if rule["apiGroups"] != [""]:
        raise mismatch(f"{where}.resourceRules[0].apiGroups")
    if rule["apiVersions"] != ["v1"]:
        raise mismatch(f"{where}.resourceRules[0].apiVersions")
    if sorted_texts(rule["operations"]) != ["CREATE", "UPDATE"]:
        raise mismatch(f"{where}.resourceRules[0].operations")
    if sorted_texts(rule["resources"]) != ["pods", "pods/ephemeralcontainers"]:
        raise mismatch(f"{where}.resourceRules[0].resources")
    if rule.get("scope", "*") != "*":
        raise mismatch(f"{where}.resourceRules[0].scope")

    where = "policy spec.matchConditions"
    conditions = sequence(spec["matchConditions"], where)
    if len(conditions) != 1:
        raise mismatch(where, "is not exactly one condition")
    condition = fields(conditions[0], f"{where}[0]", ("name", "expression"))
    if condition["name"] != "images-changed":
        raise mismatch(f"{where}[0].name")
    if squeezed(condition["expression"]) != IMAGES_CHANGED:
        raise mismatch(f"{where}[0].expression")

    where = "policy spec.variables"
    variables = [
        fields(variable, f"{where}[{index}]", ("name", "expression"))
        for index, variable in enumerate(sequence(spec["variables"], where))
    ]
    if [variable["name"] for variable in variables] != ["approved", "raw", "refs"]:
        raise mismatch(where, "are not approved, raw and refs")
    approved = approved_list(variables[0]["expression"])
    if squeezed(variables[1]["expression"]) != RAW:
        raise mismatch(f"{where}.raw")
    if squeezed(variables[2]["expression"]) != REFS:
        raise mismatch(f"{where}.refs")

    where = "policy spec.validations"
    validations = sequence(spec["validations"], where)
    if len(validations) != 2:
        raise mismatch(where, "are not exactly two validations")
    first = fields(
        validations[0], f"{where}[0]", ("expression", "message"), ("reason",)
    )
    check_reason(first, f"{where}[0]")
    if squeezed(first["expression"]) != ONE_DIGEST:
        raise mismatch(f"{where}[0].expression")
    if squeezed(first["message"]) != ONE_DIGEST_MESSAGE:
        raise mismatch(f"{where}[0].message")
    second = fields(
        validations[1], f"{where}[1]", ("expression", "messageExpression"), ("reason",)
    )
    check_reason(second, f"{where}[1]")
    if squeezed(second["expression"]) != ALL_APPROVED:
        raise mismatch(f"{where}[1].expression")
    revision = list_revision(approved)
    if squeezed(second["messageExpression"]) != message_expression(revision):
        raise mismatch(f"{where}[1].messageExpression")

    bound = fields(
        check_object(binding, BINDING_KIND, name, "binding"),
        "binding spec",
        ("policyName", "validationActions", "matchResources"),
    )
    if bound["policyName"] != name:
        raise mismatch("binding spec.policyName")
    actions = sorted_texts(bound["validationActions"])
    if actions == list(ENFORCING):
        enforcing = True
    elif actions == list(REPORTING):
        enforcing = False
    else:
        raise mismatch(
            "binding spec.validationActions", "is not [Deny, Audit] or [Warn, Audit]"
        )
    where = "binding spec.matchResources"
    resources = fields(
        bound["matchResources"],
        where,
        ("namespaceSelector",),
        ("objectSelector", "matchPolicy", "resourceRules", "excludeResourceRules"),
    )
    if resources.get("matchPolicy", "Equivalent") != "Equivalent":
        raise mismatch(f"{where}.matchPolicy")
    check_empty_selector(resources.get("objectSelector"), f"{where}.objectSelector")
    if resources.get("resourceRules"):
        raise mismatch(f"{where}.resourceRules", "is not empty")
    if resources.get("excludeResourceRules"):
        raise mismatch(f"{where}.excludeResourceRules", "is not empty")
    namespaces = selector_namespaces(
        resources["namespaceSelector"], f"{where}.namespaceSelector"
    )
    return Policy(name, enforcing, revision, approved, namespaces)


def differences(live: Policy, expected: Policy) -> list[str]:
    """What a live policy has more or less than the expected one."""
    found: list[str] = []
    for what, have, want in (
        ("image", live.approved, expected.approved),
        ("namespace", live.namespaces, expected.namespaces),
    ):
        found += [f"lacks {what} {item}" for item in want if item not in have]
        found += [f"has the extra {what} {item}" for item in have if item not in want]
    if live.enforcing != expected.enforcing:
        found.append("enforces" if live.enforcing else "does not enforce")
    return found


def approved_images(live: Mapping[str, Any]) -> list[str]:
    """The approved list of a live policy. Nothing else of the policy is read."""
    where = "live policy spec"
    spec = mapping(live.get("spec"), where)
    variables = [
        mapping(item, f"{where}.variables")
        for item in sequence(spec.get("variables"), f"{where}.variables")
    ]
    lists = [item for item in variables if item.get("name") == "approved"]
    if len(lists) != 1:
        raise mismatch(f"{where}.variables", "does not hold one approved list")
    return sorted(approved_list(lists[0].get("expression")))


def covered_namespaces(live: Mapping[str, Any]) -> tuple[str, ...]:
    """The namespaces of a live binding. Nothing else of the binding is read."""
    where = "live binding spec"
    resources = mapping(
        mapping(live.get("spec"), where).get("matchResources"),
        f"{where}.matchResources",
    )
    return selector_namespaces(
        resources.get("namespaceSelector"), f"{where}.matchResources.namespaceSelector"
    )


def live_list(cluster: Cluster, release: str) -> list[str]:
    """The approved list of the live policy, empty when there is no policy.

    Another change by hand does not stop a repair, because only the list is read.
    """
    try:
        live = cluster.find_object("validatingadmissionpolicy", policy_name(release))
        return [] if live is None else approved_images(live)
    except ImagePolicyError as error:
        # The type tells a caller whether another read can help.
        raise type(error)(f"the live list cannot be read: {error}; {REPAIR}") from None


def read_policy(cluster: Cluster, release: str) -> Policy:
    """The live policy and binding of ``release``, accepted by ``parse_policy``."""
    name = policy_name(release)
    policy = cluster.get_object("validatingadmissionpolicy", name)
    binding = cluster.get_object("validatingadmissionpolicybinding", name)
    return parse_policy(policy, binding, release)


# Namespaces and images of a render


class ImagesModule(Protocol):
    def image_definitions(self, root: Path) -> list[dict[str, str]]: ...


def _load_sibling_module(module_name: str, filename: str) -> Any:
    # Loaded by path, as release.py does: bare sibling imports fail under pytest.
    spec = importlib.util.spec_from_file_location(
        module_name, Path(__file__).with_name(filename)
    )
    if spec is None or spec.loader is None:
        raise ImagePolicyError(f"cannot load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@functools.cache
def images_module() -> ImagesModule:
    return cast(ImagesModule, _load_sibling_module("images", "images.py"))


def first_party_references(tag: str, root: Path = ROOT) -> list[str]:
    """``ghcr.io/agent-director/<name>:<tag>`` for every image that images.py finds."""
    if TAG.fullmatch(tag) is None:
        raise ImagePolicyError("the tag must match [A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
    try:
        definitions = images_module().image_definitions(root)
    except ValueError as error:
        raise ImagePolicyError(f"images.py: {error}") from None
    names = sorted(definition["name"] for definition in definitions)
    return [f"{FIRST_PARTY}{name}:{tag}" for name in names]


def chart_namespaces(chart: Path) -> list[str]:
    """The namespaces that the chart's values.yaml covers by default."""
    try:
        values = yaml.safe_load((chart / "values.yaml").read_text())
    except yaml.YAMLError:
        raise ImagePolicyError(f"{chart / 'values.yaml'} is not valid YAML") from None
    listed = values.get("namespaces") if isinstance(values, dict) else None
    if (
        not isinstance(listed, list)
        or not listed
        or not all(is_namespace(name) for name in cast(list[Any], listed))
    ):
        raise ImagePolicyError(f"{chart / 'values.yaml'} has no list of namespaces")
    return [str(name) for name in cast(list[Any], listed)]


Manifest = dict[str, Any]


def describe(manifest: Manifest) -> str:
    """The kind of a rendered object when it is plain text; its content is never shown."""
    kind = manifest.get("kind")
    plain = isinstance(kind, str) and re.fullmatch(r"[A-Za-z0-9]{1,40}", kind)
    return f"a {kind} object" if plain else "an object"


def rendered_objects(documents: Iterable[Manifest]) -> Iterator[Manifest]:
    """Every object of the documents, with the items of a List in place of the List.

    A typed list, such as a PodList, is refused: its items would escape every check.
    """
    for document in documents:
        items = document.get("items")
        if document.get("kind") != "List":
            if isinstance(items, list):
                raise ImagePolicyError(f"{describe(document)} has a list of items")
            yield document
            continue
        for item in items or []:
            if not isinstance(item, dict):
                raise ImagePolicyError("an item of a rendered List is not a mapping")
            yield from rendered_objects([cast(Manifest, item)])


def object_name(manifest: Manifest, key: str) -> str | None:
    """The namespace or name in the object's metadata, which must be a namespace name."""
    metadata = manifest.get("metadata")
    if not isinstance(metadata, dict):
        raise ImagePolicyError(f"{describe(manifest)} has no metadata")
    value = cast(dict[str, Any], metadata).get(key)
    if value is None:
        return None
    if not is_namespace(value):
        raise ImagePolicyError(f"{describe(manifest)} has an invalid {key}")
    return str(value)


def workload_namespaces(
    documents: Iterable[Manifest],
    *,
    platform_namespace: str,
    substrate_namespace: str,
    operator_namespace: str,
    defaults: Sequence[str],
    extra: Sequence[str] = (),
) -> list[str]:
    """The namespaces that the policy covers: those of the chart's defaults that the render
    still uses, those of the render, and the three release namespaces.

    A default that the caller replaced is dropped, and so are the namespaces of the substrate
    chart when the render holds no Namespace object of that name. A system namespace is refused,
    whoever names it, and so is an object in one.
    """
    named = (
        ("NAMESPACE", platform_namespace),
        ("SUBSTRATE_NAMESPACE", substrate_namespace),
        ("PROVIDER_NAMESPACE", operator_namespace),
        *(("--namespace", name) for name in extra),
    )
    for variable, name in named:
        if SYSTEM_NAMESPACE.fullmatch(name):
            raise ImagePolicyError(
                f"{variable} is {name}, a system namespace: the policy would refuse the "
                "cluster's own pods there. Use another namespace"
            )
    created: set[str] = set()
    used: set[str] = set()
    for manifest in rendered_objects(documents):
        namespace = object_name(manifest, "namespace")
        if manifest.get("kind") == "Namespace":
            name = object_name(manifest, "name")
            if name is None:
                raise ImagePolicyError("a Namespace object has no name")
            namespace = name
        if namespace is None or (
            namespace == EXCLUDED_NAMESPACE and manifest.get("kind") in EXCLUDED_KINDS
        ):
            continue
        if SYSTEM_NAMESPACE.fullmatch(namespace):
            raise ImagePolicyError(
                f"the render puts {describe(manifest)} into the system namespace {namespace}, "
                "which the policy must not cover; use another namespace"
            )
        (created if manifest.get("kind") == "Namespace" else used).add(namespace)
    if not created:
        raise ImagePolicyError("the render has no Namespace object")
    kept = {
        name
        for name in defaults
        if not (name == PLATFORM and platform_namespace != PLATFORM)
        and not (name == SUBSTRATE and substrate_namespace != SUBSTRATE)
        and not (name in CHART_CREATED and name not in created)
    }
    return sorted(created | used | kept | {name for _, name in named})


def policy_reference(value: object, manifest: Manifest) -> str:
    """The image as the policy compares it: a tag in front of a digest is dropped."""
    if not isinstance(value, str) or not value:
        raise ImagePolicyError(
            f"{describe(manifest)} has a container or volume without an image"
        )
    name, *digests = value.split("@")
    if len(digests) > 1:
        raise ImagePolicyError(f"the image {value} holds more than one digest")
    if digests and name.rfind(":") > name.rfind("/"):
        name = name[: name.rfind(":")]
    return "@".join([name, *digests])


def pod_images(node: object) -> Iterator[object]:
    """What every pod spec at any depth names as an image, None where one is missing."""
    if isinstance(node, list):
        for item in cast(list[Any], node):
            yield from pod_images(item)
    if not isinstance(node, dict):
        return
    fields = cast(dict[str, Any], node)
    lists = [
        fields[key] for key in CONTAINER_LISTS if isinstance(fields.get(key), list)
    ]
    for container in (item for items in lists for item in items):
        yield container.get("image") if isinstance(container, dict) else None
    if lists:
        for volume in fields.get("volumes") or []:
            if isinstance(volume, dict) and volume.get("image") is not None:
                source = volume["image"]
                yield source.get("reference") if isinstance(source, dict) else None
    for child in fields.values():
        yield from pod_images(child)


def workload_images(documents: Iterable[Manifest]) -> set[str]:
    """The images that the pods of the documents and a database's ``dockerImage`` name.

    The images that the Postgres operator chooses itself are not in a render.
    """
    found: set[str] = set()
    databases: set[str] = set()
    for manifest in rendered_objects(documents):
        found |= {policy_reference(image, manifest) for image in pod_images(manifest)}
        spec = manifest.get("spec")
        if manifest.get("kind") != "postgresql" or not isinstance(spec, dict):
            continue
        if image := cast(dict[str, Any], spec).get("dockerImage"):
            databases.add(policy_reference(image, manifest))
    if not found:
        raise ImagePolicyError("the stream holds no pod; it needs the workload renders")
    return found | databases


def load_documents(text: str) -> list[dict[str, Any]]:
    """The documents of a render. Errors never quote it: it contains Secrets."""
    try:
        loaded = list(yaml.safe_load_all(text))
    except Exception:  # noqa: BLE001 -- PyYAML also raises KeyError, whose text quotes the scalar
        raise ImagePolicyError("the render is not valid YAML") from None
    if not loaded:
        raise ImagePolicyError("the render is empty")
    for index, document in enumerate(loaded, start=1):
        if not isinstance(document, dict):
            raise ImagePolicyError(f"document {index} of the render is not a mapping")
    return cast(list[dict[str, Any]], loaded)


def local_list(
    documents: Iterable[Manifest],
    *,
    tag: str,
    platform_namespace: str,
    substrate_namespace: str,
    operator_namespace: str,
    extra: Sequence[str] = (),
    chart: Path = CHART,
    root: Path = ROOT,
) -> dict[str, list[str]]:
    """The values of the policy chart for a deploy of ``tag``.

    ``previousImages`` is there so that no earlier values file can set it.
    """
    return {
        "firstPartyImages": first_party_references(tag, root),
        "namespaces": workload_namespaces(
            documents,
            platform_namespace=platform_namespace,
            substrate_namespace=substrate_namespace,
            operator_namespace=operator_namespace,
            defaults=chart_namespaces(chart),
            extra=extra,
        ),
        "previousImages": [],
    }


# Proof


def probe_pod(namespace: str, image: str, resources: Mapping[str, str]) -> str:
    """A pod that Pod Security accepts, so that only this policy can refuse it.

    It names no user: the security context constraints of OpenShift assign one and refuse others.
    """
    return json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"generateName": "image-policy-probe-", "namespace": namespace},
            "spec": {
                "automountServiceAccountToken": False,
                "securityContext": {
                    "runAsNonRoot": True,
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
                "containers": [
                    {
                        "name": "probe",
                        "image": image,
                        "resources": {
                            "requests": dict(resources),
                            "limits": dict(resources),
                        },
                        "securityContext": {
                            "allowPrivilegeEscalation": False,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    }
                ],
            },
        }
    )


def dry_run(
    cluster: Cluster, namespace: str, image: str, resources: Mapping[str, str]
) -> subprocess.CompletedProcess[str]:
    """A server-side dry run of a pod. Each call is a new kubectl process and connection."""
    try:
        return cluster.run(
            "create",
            "--dry-run=server",
            "--namespace",
            namespace,
            "-f",
            "-",
            "-o",
            "name",
            stdin=probe_pod(namespace, image, resources),
            timeout=PROBE_TIMEOUT,
        )
    except NotReady as error:
        raise NotReady(f"namespace {namespace}, probe of {image}: {error}") from None


def probe(
    cluster: Cluster, namespace: str, image: str
) -> subprocess.CompletedProcess[str]:
    """What the API server answers to a pod that only the image policy can refuse."""
    resources = dict(PROBE_RESOURCES)
    result = dry_run(cluster, namespace, image, resources)
    for _ in range(PROBE_RETRIES):
        least = dict(PROBE_MINIMUM.findall(squeeze(result.stderr)))
        if result.returncode == 0 or not least:
            break
        resources |= least
        result = dry_run(cluster, namespace, image, resources)
    answer = squeeze(result.stderr) if result.returncode != 0 else ""
    if QUOTA_USED_UP in answer:
        raise QuotaUsedUp(
            f"namespace {namespace} has no room in its quota for the probe pod: {detail(result)}"
        )
    if PROBE_REJECTED.search(answer):
        raise ImagePolicyError(
            f"a rule of namespace {namespace} other than the image policy rejects the probe pod, "
            f"so nothing can be proven there: {detail(result)}"
        )
    return result


def approved_probe_image(policy: Policy) -> str:
    for image in policy.approved:
        if image.startswith(FIRST_PARTY):
            return image
    raise NotReady(
        f"the live list of {policy.name} has no first-party image to probe with"
    )


def check_unapproved(cluster: Cluster, policy: Policy, namespace: str) -> None:
    """The unapproved image must be refused by this policy, with this revision."""
    result = probe(cluster, namespace, PROBE_IMAGE)
    answer = squeeze(result.stderr)
    if policy.enforcing:
        expected = refusal_text(policy.name, policy.revision, PROBE_IMAGE)
        proven = result.returncode != 0 and expected in answer
    else:
        expected = warning_text(policy.name, policy.revision, PROBE_IMAGE)
        proven = result.returncode == 0 and expected in answer
    if not proven:
        raise NotReady(
            f"namespace {namespace}, unapproved image: the answer (exit {result.returncode}) "
            f"is not the expected {'refusal' if policy.enforcing else 'warning'}: "
            f"{detail(result)}"
        )


def check_approved(
    cluster: Cluster, policy: Policy, namespace: str, image: str
) -> None:
    """The approved image must be admitted without a word from this policy."""
    result = probe(cluster, namespace, image)
    admitted = (
        result.returncode == 0
        and result.stdout.strip().startswith("pod/")
        and policy.name not in squeeze(result.stderr)
    )
    if not admitted:
        raise NotReady(
            f"namespace {namespace}, approved image {image}: not admitted "
            f"(exit {result.returncode}): {detail(result)}"
        )


@dataclass(frozen=True)
class Round:
    """What one round saw: the policy, and the namespaces that it probed and skipped."""

    policy: Policy
    probed: tuple[str, ...]
    skipped: tuple[str, ...]
    image: str


def check_round(
    cluster: Cluster,
    release: str,
    *,
    every: bool,
    require: Sequence[str],
    allow_report: bool,
    expected: Policy | None,
    expired: Callable[[], bool],
) -> Round:
    policy = read_policy(cluster, release)
    # An API server that still serves an older policy shows up here.
    if expected is not None and (found := differences(policy, expected)):
        raise NotReady(
            f"the live policy is not the rendered one: it {', '.join(found)}"
        )
    if not policy.enforcing and not allow_report:
        raise PolicyMismatch(
            f"{policy.name} is in report mode and does not refuse images; "
            "only an emergency may use --allow-report"
        )
    for namespace in require:
        if namespace not in policy.namespaces:
            raise NotReady(
                f"the live binding does not cover required namespace {namespace}"
            )
    existing: list[str] = []
    skipped: list[str] = []
    for namespace in policy.namespaces:
        if expired():
            raise DeadlinePassed("the deadline passed during the round")
        (existing if namespace_exists(cluster, namespace) else skipped).append(
            namespace
        )
    for namespace in policy.namespaces if every else require:
        if namespace in skipped:
            raise NotReady(f"namespace {namespace} does not exist")
    if not existing:
        raise NotReady("no covered namespace exists")
    image = approved_probe_image(policy)
    for namespace in sorted(existing):
        if expired():
            raise DeadlinePassed("the deadline passed during the round")
        check_unapproved(cluster, policy, namespace)
        check_approved(cluster, policy, namespace, image)
    return Round(policy, tuple(sorted(existing)), tuple(sorted(skipped)), image)


@dataclass(frozen=True)
class Proof:
    """What a successful ``wait_active`` showed."""

    seen: Round
    rounds: int
    seconds: float

    def lines(self) -> list[str]:
        policy = self.seen.policy
        mode = "enforcing [Deny, Audit]" if policy.enforcing else "report [Warn, Audit]"
        summary = (
            f"{policy.name}: {mode}, list revision {policy.revision}, "
            f"{self.rounds} rounds in a row over {self.seconds:.1f} s"
        )
        lines = [summary]
        refused = "refused" if policy.enforcing else "admitted with a warning"
        for namespace in self.seen.probed:
            lines.append(
                f"namespace {namespace}: {refused} {PROBE_IMAGE}, admitted {self.seen.image}"
            )
        lines.extend(
            f"namespace {namespace}: skipped, it does not exist"
            for namespace in self.seen.skipped
        )
        tags = sum(1 for image in policy.approved if is_tag_reference(image))
        lines.append(f"list: {len(policy.approved)} entries, {tags} tag references")
        lines.extend(f"  {image}" for image in policy.approved)
        return lines


@dataclass
class QuotaPatience:
    """Ends a wait once a quota has had no room for ``QUOTA_PATIENCE`` seconds without a break."""

    since: float | None = None

    def check(self, error: NotReady | None, started: float, now: float) -> None:
        """Take the result of a round that began at ``started``."""
        if not isinstance(error, QuotaUsedUp):
            self.since = None
        elif self.since is None:
            self.since = started
        elif now - self.since >= QUOTA_PATIENCE:
            raise ImagePolicyError(
                f"{error}; it had none for {QUOTA_PATIENCE:.0f} s, so nothing can be proven there"
            ) from None


def wait_active(
    cluster: Cluster,
    release: str,
    *,
    every: bool = False,
    require: Sequence[str] = (),
    allow_report: bool = False,
    expect: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Proof:
    """Wait until the live policy is the one in the render ``expect`` and refuses an unapproved
    image in every namespace it covers.

    A round succeeds when both probes give the expected answers in every covered namespace that
    exists. The proof needs ``ROUNDS`` successful rounds in a row, with the same policy and the
    same namespaces, and ``MIN_SECONDS`` since the first of them started: an older list refuses
    the probe too, and a cluster can have several API servers. A quota without room for the probe
    pod ends the wait after ``QUOTA_PATIENCE`` seconds.
    """
    expected = read_render(expect, release) if expect is not None else None
    deadline = clock() + timeout
    streak = 0
    streak_start = 0.0
    previous: Round | None = None
    patience = QuotaPatience()
    last = "no round finished"
    while True:
        started = clock()
        try:
            seen = check_round(
                cluster,
                release,
                every=every,
                require=require,
                allow_report=allow_report,
                expected=expected,
                expired=lambda: clock() >= deadline,
            )
        except DeadlinePassed:
            raise ImagePolicyError(
                f"not active after {timeout:g} s; last answer: {last}"
            ) from None
        except NotReady as error:
            streak, previous, last = 0, None, str(error)
            patience.check(error, started, clock())
        else:
            patience.check(None, started, clock())
            if seen != previous:
                streak, streak_start, previous = 0, started, seen
            streak += 1
            elapsed = clock() - streak_start
            if streak >= ROUNDS and elapsed >= MIN_SECONDS:
                return Proof(seen, streak, elapsed)
            last = (
                f"{streak} of {ROUNDS} rounds in a row, "
                f"{elapsed:.1f} of {MIN_SECONDS:.0f} s"
            )
        if clock() >= deadline:
            raise ImagePolicyError(
                f"not active after {timeout:g} s; last answer: {last}"
            )
        sleep(PAUSE)


# wait-unused


def finished(user: Mapping[str, Any]) -> bool:
    """Whether this pod or Job has ended, so that it starts no container any more."""
    status = user.get("status") or {}
    if user.get("kind") == "Pod":
        return status.get("phase") in ("Succeeded", "Failed")
    return user.get("kind") == "Job" and any(
        condition.get("type") in ("Complete", "Failed")
        and condition.get("status") == "True"
        for condition in status.get("conditions") or []
    )


def image_users(cluster: Cluster, namespace: str, images: Collection[str]) -> list[str]:
    """What runs one of the images in the namespace, or can start a pod with it.

    Only a complete answer counts: a read that fails must not look like an unused image.
    """
    what = f"the workloads of namespace {namespace}"
    kinds = ",".join(IMAGE_USERS.values())
    found: list[str] = []
    for user in read_items(cluster, what, kinds, "--namespace", namespace):
        kind, name = user.get("kind"), (user.get("metadata") or {}).get("name")
        if kind not in IMAGE_USERS or not name:
            raise NotReady(f"kubectl get {what} gave an unexpected object")
        if finished(user):
            continue
        used = {policy_reference(image, user) for image in pod_images(user)}
        found += [
            f"{kind} {name} in namespace {namespace} uses {image}"
            for image in sorted(used.intersection(images))
        ]
    return found


def wait_unused(
    cluster: Cluster,
    release: str,
    final: Path,
    *,
    timeout: float = UNUSED_TIMEOUT,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> list[str]:
    """Wait until nothing in the covered namespaces uses an image that the policy in the render
    ``final`` no longer approves.

    An operator can still be replacing its pods when every rollout of the deploy is finished.
    Nothing replaces the image of a CronJob, so one that uses a dropped image fails at once.
    """
    expected = read_render(final, release)
    deadline = clock() + timeout
    while True:
        try:
            dropped = set(live_list(cluster, release)) - set(expected.approved)
            if not dropped:
                return ["the final list drops no image"]
            users = [
                user
                for namespace in expected.namespaces
                for user in image_users(cluster, namespace, dropped)
            ]
            if not users:
                return [
                    f"nothing uses the {len(dropped)} images that the final list drops"
                ]
            last = (
                f"{'; '.join(users)}. The final list lacks these images. Wait until they are "
                "replaced, delete the objects, or list the images in the file that "
                "IMAGE_POLICY_VALUES names, and deploy again"
            )
            if any(user.startswith("CronJob ") for user in users):
                raise ImagePolicyError(
                    f"the next run of a CronJob would be refused: {last}"
                )
        except NotReady as error:
            last = str(error)
        if clock() >= deadline:
            raise ImagePolicyError(
                f"images that the final list drops may still be in use after {timeout:g} s: {last}"
            )
        sleep(UNUSED_PAUSE)


# check-upgrade


def rendered_pair(
    documents: Iterable[Manifest], release: str
) -> tuple[Manifest, Manifest]:
    """The policy and binding of ``release``. Another chart can have a policy of its own."""
    name = policy_name(release)
    objects = [
        item
        for item in rendered_objects(documents)
        if item.get("kind") in (POLICY_KIND, BINDING_KIND)
        and mapping(item.get("metadata"), "policy metadata").get("name") == name
    ]
    policies = [item for item in objects if item["kind"] == POLICY_KIND]
    bindings = [item for item in objects if item["kind"] == BINDING_KIND]
    if len(policies) != 1 or len(bindings) != 1:
        raise ImagePolicyError(
            f"the render holds {len(policies)} policies and {len(bindings)} bindings "
            f"named {name}, not one of each"
        )
    return policies[0], bindings[0]


def read_render(path: Path, release: str) -> Policy:
    """The policy in a file with the render of the policy chart."""
    return parse_policy(
        *rendered_pair(load_documents(path.read_text()), release), release
    )


def _check_live_namespaces_not_dropped(cluster: Cluster, rendered: Policy) -> list[str]:
    live = cluster.find_object("validatingadmissionpolicybinding", rendered.name)
    if live is None:
        return ["live binding: none, this is a first install"]
    try:
        covered = covered_namespaces(live)
    except PolicyMismatch as error:
        raise PolicyMismatch(
            f"the namespaces of the live binding cannot be read: {error}"
        ) from None
    dropped = [name for name in covered if name not in rendered.namespaces]
    still_there = [name for name in dropped if namespace_exists(cluster, name)]
    if still_there:
        raise PolicyMismatch(
            f"the live binding covers namespace {', '.join(still_there)}, which the rendered "
            "one does not, and it still exists; delete the namespace, or deploy with the old name"
        )
    return [
        f"live binding: {len(covered)} namespaces, none of them dropped while it exists"
    ]


def check_upgrade(
    cluster: Cluster, documents: Iterable[Manifest], release: str
) -> list[str]:
    """Refuse a rendered policy that weakens the live one or that would refuse a rendered
    workload, before the release is upgraded.

    The documents are the renders of the policy chart and of the workload charts. The policy must
    pass ``parse_policy`` and enforce, and list every image of the workloads. The live binding
    must not cover a namespace that the rendered one drops and that still exists: the policy would
    stop covering its pods. Of the live objects only the binding's namespace selector is read, so
    that this check does not stop the repair of a policy that was changed by hand. An upgrade
    alone may not repair it; see charts/image-policy/README.md.
    """
    documents = list(documents)
    policy, binding = rendered_pair(documents, release)
    rendered = parse_policy(policy, binding, release)
    if not rendered.enforcing:
        raise PolicyMismatch(
            f"the rendered {rendered.name} is not enforcing ([Deny, Audit]); "
            "an upgrade must not switch enforcement off"
        )
    images = workload_images(documents)
    if missing := sorted(images - set(rendered.approved)):
        raise ImagePolicyError(
            "the policy would refuse the rendered workloads, because these images are not on "
            f"the list: {', '.join(missing)}; add an image that you built to additionalImages in "
            "the file that IMAGE_POLICY_VALUES names, and a third-party image to "
            "charts/image-policy/files/third-party-images.yaml. The mock tailnet needs "
            "includeTestImages, which that file must not switch off"
        )
    summary = (
        f"{rendered.name}: enforcing, list revision {rendered.revision}, "
        f"{len(rendered.namespaces)} namespaces"
    )
    lines = [summary, f"workloads: {len(images)} images, all on the list"]
    return [*lines, *_check_live_namespaces_not_dropped(cluster, rendered)]


# status


@dataclass
class Report:
    """What ``status`` prints, and what decides its exit code."""

    lines: list[str] = field(default_factory=list)
    enforcing: bool = False
    kind_only: bool = False
    problems: int = 0

    def say(self, line: str) -> None:
        """Add a line. Text from the cluster cannot start a new one or control the terminal."""
        self.lines.append(
            "".join(char if char.isprintable() else repr(char)[1:-1] for char in line)
        )

    def problem(self, line: str) -> None:
        self.say(f"PROBLEM: {line}")
        self.problems += 1

    @property
    def code(self) -> int:
        if not self.enforcing:
            return NOT_ENFORCING
        if self.kind_only:
            return KIND_ONLY
        return NEEDS_ATTENTION if self.problems else CLEAN


def utc_today() -> date:
    return datetime.now(UTC).date()


def report_emergency_images(
    report: Report, recorded: str | None, approved: Collection[str] | None, today: date
) -> None:
    """The emergency images that the chart recorded in an annotation of the policy."""
    if recorded is None:
        report.problem(
            "the policy does not say which images are emergency images: it was changed by hand "
            "or comes from an older chart; deploy it again"
        )
        return
    try:
        entries = [
            {key: str(entry[key]) for key in ("image", "added", "review_by", "reason")}
            for entry in sequence(json.loads(recorded), "the record")
        ]
    except (ValueError, TypeError, KeyError):
        report.problem(f"the record of the emergency images cannot be read; {REPAIR}")
        return
    if not entries:
        report.say("emergency images: none")
    for entry in entries:
        line = (
            f"emergency image {entry['image']}, added {entry['added']}, review by "
            f"{entry['review_by']}, reason {json.dumps(entry['reason'])}"
        )
        try:
            overdue = date.fromisoformat(entry["review_by"]) < today
        except ValueError:
            overdue = True
        if overdue:
            report.problem(f"OVERDUE {line}")
        else:
            report.say(line)
        if approved is not None and entry["image"] not in approved:
            report.problem(
                f"the list lacks the emergency image {entry['image']}: changed by hand; {REPAIR}"
            )


def unapproved_images(pod: Manifest, approved: Collection[str]) -> list[str]:
    """What the pod names as an image and the policy would refuse."""
    found: set[str] = set()
    for image in pod_images(pod.get("spec")):
        try:
            reference = policy_reference(image, pod)
        except ImagePolicyError:
            reference = str(image)
        if reference not in approved:
            found.add(reference)
    return sorted(found)


def report_pods(
    report: Report,
    cluster: Cluster,
    covered: Collection[str],
    approved: Collection[str] | None,
) -> None:
    """Pods that the policy would refuse now, and pods of the platform that it does not cover."""
    checked = 0
    for pod in read_items(cluster, "the pods", "pods", "--all-namespaces"):
        if finished(pod):
            continue
        metadata = pod.get("metadata") or {}
        where = f"pod {metadata.get('name')} in namespace {metadata.get('namespace')}"
        if metadata.get("namespace") in covered:
            checked += 1
            if approved is not None and (images := unapproved_images(pod, approved)):
                report.problem(f"{where} runs an unapproved image: {', '.join(images)}")
        elif own := sorted(
            {
                image
                for image in pod_images(pod.get("spec"))
                if isinstance(image, str) and image.startswith(FIRST_PARTY)
            }
        ):
            report.problem(
                f"{where}, which the policy does not cover, runs {', '.join(own)}"
            )
    report.say(f"pods in the covered namespaces: {checked}")


def event_time(event: Manifest) -> datetime:
    """When the event was last seen. Which field says so depends on what recorded it."""
    seen = (
        (event.get("series") or {}).get("lastObservedTime")
        or event.get("lastTimestamp")
        or event.get("eventTime")
        or (event.get("metadata") or {}).get("creationTimestamp")
    )
    try:
        return datetime.fromisoformat(str(seen)).astimezone(UTC)
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)


def missing_pods(owner: Manifest) -> int:
    """How many pods the owner still has to create. A refused pod never exists."""
    spec, status = owner.get("spec") or {}, owner.get("status") or {}
    if owner.get("kind") == "DaemonSet":
        return status.get("desiredNumberScheduled", 0) - status.get(
            "currentNumberScheduled", 0
        )
    if owner.get("kind") != "Job":
        return spec.get("replicas", 1) - status.get("replicas", 0)
    if finished(owner) or spec.get("suspend"):
        return 0
    wanted = spec.get("parallelism", 1)
    succeeded = status.get("succeeded", 0)
    if (completions := spec.get("completions")) is not None:
        wanted = min(wanted, completions - succeeded)
    elif succeeded:
        # A Job without completions creates no pod after the first one that succeeded.
        return 0
    return wanted - status.get("active", 0)


def failed_without_its_pods(owner: Manifest) -> bool:
    """Whether this is a Job that failed because it could not get its pods: no pod of it ever
    ended, or it ran out of time."""
    status = owner.get("status") or {}
    failures = [
        condition
        for condition in status.get("conditions") or []
        if condition.get("type") == "Failed" and condition.get("status") == "True"
    ]
    return owner.get("kind") == "Job" and any(
        condition.get("reason") == "DeadlineExceeded"
        or not (status.get("failed") or status.get("succeeded"))
        for condition in failures
    )


def refusals_by_owner(cluster: Cluster, name: str) -> dict[str, str]:
    """Why the policy refused a pod, by the uid of the owner that wanted to create it.

    Only the newest event of an owner says why it lacks a pod now.
    """
    events = read_items(
        cluster,
        "the events",
        "events",
        "--all-namespaces",
        "--field-selector",
        "reason=FailedCreate",
    )
    refusals: dict[str, str] = {}
    for event in sorted(events, key=event_time):
        uid = str((event.get("involvedObject") or {}).get("uid"))
        refusals.pop(uid, None)
        message = squeeze(str(event.get("message")))
        _, refused, reason = message.partition(denied_by(name))
        if refused:
            refusals[uid] = reason[:DETAIL_LIMIT]
    return refusals


def report_blocked_owners(report: Report, cluster: Cluster, name: str) -> None:
    """Owners that lack pods because this policy refused them.

    An event outlives its cause, so it counts only while its owner still lacks a pod.
    """
    refusals = refusals_by_owner(cluster, name)
    owners = (
        read_items(cluster, "the owners of pods", POD_OWNERS, "--all-namespaces")
        if refusals
        else []
    )
    blocked = False
    for owner in owners:
        metadata = owner.get("metadata") or {}
        reason = refusals.get(str(metadata.get("uid")))
        if reason is None:
            continue
        if failed_without_its_pods(owner):
            state = "has failed"
        elif (missing := missing_pods(owner)) > 0:
            state = f"lacks {missing} pods"
        else:
            continue
        blocked = True
        parents = "".join(
            f" of {parent.get('kind')} {parent.get('name')}"
            for parent in metadata.get("ownerReferences") or []
        )
        report.problem(
            f"{owner.get('kind')} {metadata.get('name')}{parents} in namespace "
            f"{metadata.get('namespace')} {state}, because the policy refused its pods: {reason}"
        )
    if not blocked:
        report.say(NO_REFUSED_POD)


def annotation_of(policy: Mapping[str, Any], key: str) -> str | None:
    """What the chart recorded under this key, None when it is missing."""
    annotations = (policy.get("metadata") or {}).get("annotations") or {}
    value = annotations.get(f"{ANNOTATION_PREFIX}{key}")
    return value if isinstance(value, str) else None


def report_mode(
    report: Report, policy: Manifest, binding: Manifest, release: str
) -> None:
    """Whether the policy enforces. The binding decides that, not what an annotation says."""
    name = policy_name(release)
    spec = binding.get("spec") or {}
    actions = sorted_texts(spec.get("validationActions")) or []
    bound = spec.get("policyName") == name
    report.enforcing = bound and "Deny" in actions
    changed: PolicyMismatch | None = None
    try:
        parse_policy(policy, binding, release)
    except PolicyMismatch as error:
        changed = error
    if report.enforcing and changed:
        mode = "the binding denies, but the policy or the binding was changed by hand"
    elif report.enforcing:
        mode = "enforcing"
    elif bound:
        mode = "NOT ENFORCING, report mode"
    else:
        mode = "NOT ENFORCING, the binding belongs to another policy"
    report.say(f"{name}: {mode} [{', '.join(actions)}]")
    if reason := annotation_of(policy, "image-policy-reason"):
        report.say(f"reason: {json.dumps(reason)}")
    if changed:
        report.problem(f"changed by hand: {changed}; {REPAIR}")
    recorded = annotation_of(policy, "image-policy-mode")
    if recorded != ("enforce" if report.enforcing else "report"):
        report.problem(
            f"changed by hand: the policy says that its mode is {recorded}, and the binding "
            f"does something else; {REPAIR}"
        )


def report_list(report: Report, policy: Manifest) -> list[str] | None:
    """The approved list, None when it cannot be read."""
    approved: list[str] | None = None
    try:
        approved = approved_images(policy)
    except PolicyMismatch as error:
        report.problem(f"the approved images cannot be read: {error}")
    else:
        revision = list_revision(approved)
        report.say(f"list revision {revision}, {len(approved)} approved images")
        if annotation_of(policy, "image-list-revision") != revision:
            report.problem(
                "changed by hand: the list is not the one whose revision the policy records; "
                f"{REPAIR}"
            )
    earlier = annotation_of(policy, "image-policy-previous-images")
    if earlier is None or not earlier.isdecimal():
        report.problem(
            "the policy does not say how many images of earlier versions it approves: it was "
            "changed by hand or comes from an older chart; deploy it again"
        )
    elif earlier != "0":
        report.say(
            f"unfinished deploy: {earlier} images of earlier versions are still approved; run "
            "the deploy again to finish it"
        )
    return approved


def report_switches(
    report: Report, policy: Manifest, approved: Iterable[str], *, kind: bool
) -> None:
    """The switches that only a kind cluster may have."""
    tags = annotation_of(policy, "image-policy-allows-tags")
    test_images = annotation_of(policy, "image-policy-includes-test-images")
    switches: list[str] = []
    if tags == "true" or any(is_tag_reference(image) for image in approved):
        switches.append("allowTagReferences")
    if test_images == "true":
        switches.append("includeTestImages")
    if not {tags, test_images} <= {"true", "false"}:
        report.problem(
            "the policy does not say whether its kind-only switches are on: it was changed by "
            "hand or comes from an older chart; deploy it again"
        )
    report.kind_only = bool(switches) and not kind
    if switches:
        hint = "" if kind else ", which only a kind cluster may have"
        report.say(f"kind-only switches that are on: {', '.join(switches)}{hint}")


def report_namespaces(
    report: Report, policy: Manifest, binding: Manifest
) -> tuple[str, ...]:
    """The namespaces that the binding covers."""
    covered = covered_namespaces(binding)
    report.say(f"covered namespaces: {', '.join(sorted(covered))}")
    recorded = annotation_of(policy, "image-policy-namespaces")
    if recorded != json.dumps(sorted(covered), separators=(",", ":")):
        report.problem(
            "the covered namespaces are not the ones that the policy records: it was changed "
            f"by hand or comes from an older chart; {REPAIR}"
        )
    return covered


def policy_status(cluster: Cluster, release: str, *, kind: bool, today: date) -> Report:
    """Whether the live policy enforces, and everything about it that needs attention.

    A policy that was changed by hand is reported, and what can still be read of it is used. A
    part that cannot be read counts as a problem.
    """
    report = Report()
    name = policy_name(release)
    policy = cluster.find_object("validatingadmissionpolicy", name)
    binding = cluster.find_object("validatingadmissionpolicybinding", name)
    if policy is None or binding is None:
        missing = "policy" if policy is None else "binding"
        report.say(f"NOT ENFORCING: the {missing} {name} does not exist")
        return report
    report_mode(report, policy, binding, release)
    approved = report_list(report, policy)
    report_switches(report, policy, approved or (), kind=kind)
    emergency = annotation_of(policy, "image-policy-emergency-images")
    report_emergency_images(report, emergency, approved, today)
    try:
        covered = report_namespaces(report, policy, binding)
        report_pods(report, cluster, covered, approved)
    except ImagePolicyError as error:
        report.problem(f"the pods were not checked: {error}")
    try:
        report_blocked_owners(report, cluster, name)
    except ImagePolicyError as error:
        report.problem(f"refused pods were not looked up: {error}")
    return report


# approve

APPROVE_COMMAND_TIMEOUT = 30.0
TRANSPORT_RETRIES = 3
TRANSPORT_RETRY_PAUSE = 2.0
TRANSPORT_ERROR = re.compile(
    r"timed?\s*out|timeout|connection reset|connection refused|unexpected eof|\beof\b|"
    r"temporary failure|no such host|network is unreachable|tls handshake|"
    r"bad gateway|service unavailable|gateway timeout|http 50[0234]|status 50[0234]|"
    r"\b50[234]\b|i/o timeout|dial tcp",
    re.IGNORECASE,
)
NON_RETRYABLE = re.compile(
    r"MANIFEST_UNKNOWN|HTTP 40[0134]|404 Not Found|no attestations|"
    r"verification failed|unauthorized|forbidden",
    re.IGNORECASE,
)
DEFAULT_PLATFORM_RELEASE = "platform"
DEFAULT_SUBSTRATE_RELEASE = "agent-substrate"
DEFAULT_PLATFORM_NAMESPACE = "platform"
DEFAULT_SUBSTRATE_NAMESPACE = "agent-substrate"
INVENTORY_SUBPATH = Path("image-policy") / "files" / "third-party-images.yaml"
INVENTORY_RELPATH = f"charts/{INVENTORY_SUBPATH.as_posix()}"
OPERATOR_VALUES_FILENAME = "postgres-operator-values.yaml"
CANONICAL_REPOSITORY = "agent-director/platform"


class ToolRunner(Protocol):
    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]: ...


class ReleaseImageProto(Protocol):
    name: str
    digest: str


class EvidenceProto(Protocol):
    name: str
    digest: str
    scanned_at: str
    db_updated_at: str


class ReleaseModule(Protocol):
    def canonical_main(self, root: Path) -> str: ...
    def commit_of(self, root: Path, ref: str) -> str: ...
    def first_parent(self, root: Path, ref: str) -> list[str]: ...
    def is_newest_release(self, root: Path, version: str) -> bool: ...
    def parse_version(self, text: str) -> tuple[int, int, int]: ...
    def released_commit(self, version: str, runner: ToolRunner) -> str: ...
    def image_plan(
        self, root: Path, sha: str, runner: ToolRunner, tag: str | None = None
    ) -> list[ReleaseImageProto]: ...
    def verify_image_evidence(
        self,
        image: ReleaseImageProto,
        sha: str,
        chain: Sequence[str],
        runner: ToolRunner,
    ) -> EvidenceProto: ...


class InventoryImageProto(Protocol):
    repository: str
    digest: str
    scope: str
    trust: object

    @property
    def name(self) -> str: ...


class InventoryModule(Protocol):
    Verified: type[object]

    def parse_inventory(self, text: str, name: str) -> list[InventoryImageProto]: ...
    def verify_evidence(
        self, repository: str, digest: str, trust: Any, runner: ToolRunner
    ) -> str: ...


@functools.cache
def release_module() -> ReleaseModule:
    return cast(ReleaseModule, _load_sibling_module("release", "release.py"))


@functools.cache
def inventory_module() -> InventoryModule:
    return cast(
        InventoryModule,
        _load_sibling_module("image_inventory", "image_inventory.py"),
    )


def _run_checked(
    argv: Sequence[str], *, label: str, runner: Runner, timeout: float
) -> subprocess.CompletedProcess[str]:
    try:
        return runner(argv, stdin=None, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ImagePolicyError(f"{label} timed out") from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise ImagePolicyError(f"{label} could not run: {reason}") from None


def is_transport_error(stderr: str) -> bool:
    return (
        not NON_RETRYABLE.search(stderr) and TRANSPORT_ERROR.search(stderr) is not None
    )


def make_retrying_runner(
    runner: Runner, *, sleep: Callable[[float], None] = time.sleep
) -> ToolRunner:
    """Wrap ``runner`` so transient transport errors retry up to ``TRANSPORT_RETRIES`` times.

    A failed verification, missing tag or authorization error is never retried.
    """

    def call(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        command = shlex.join(argv[:3])
        for attempt in range(TRANSPORT_RETRIES + 1):
            try:
                result = runner(argv, stdin=None, timeout=APPROVE_COMMAND_TIMEOUT)
            except subprocess.TimeoutExpired:
                if attempt < TRANSPORT_RETRIES:
                    sleep(TRANSPORT_RETRY_PAUSE)
                    continue
                raise ImagePolicyError(
                    f"{command} timed out after {TRANSPORT_RETRIES + 1} attempts"
                ) from None
            except OSError as error:
                reason = error.strerror or type(error).__name__
                raise ImagePolicyError(f"{command} could not run: {reason}") from None
            if (
                result.returncode != 0
                and attempt < TRANSPORT_RETRIES
                and is_transport_error(result.stderr)
            ):
                sleep(TRANSPORT_RETRY_PAUSE)
                continue
            return result
        raise AssertionError("unreachable")  # pragma: no cover

    return call


def check_logins(runner: Runner) -> None:
    """Verify both GitHub CLI and GHCR logins before any verification starts.

    Never quotes ``crane auth get`` stdout in an error, because it carries credentials.
    """
    gh = _run_checked(
        ["gh", "auth", "status", "--hostname", "github.com", "--active"],
        label="gh auth status",
        runner=runner,
        timeout=COMMAND_TIMEOUT,
    )
    if gh.returncode != 0:
        raise ImagePolicyError("gh is not logged in to github.com; run `gh auth login`")

    crane = _run_checked(
        ["crane", "auth", "get", "ghcr.io"],
        label="crane auth get ghcr.io",
        runner=runner,
        timeout=COMMAND_TIMEOUT,
    )
    if crane.returncode != 0:
        raise ImagePolicyError(
            "not logged in to ghcr.io; run `crane auth login ghcr.io`"
        )
    try:
        creds = json.loads(crane.stdout)
    except json.JSONDecodeError:
        raise ImagePolicyError(
            "crane auth get ghcr.io returned invalid JSON; run `crane auth login ghcr.io`"
        ) from None
    if not isinstance(creds, dict) or not (
        creds.get("Secret") or creds.get("IdentityToken")
    ):
        raise ImagePolicyError(
            "not logged in to ghcr.io (no credentials stored); run `crane auth login ghcr.io`"
        )


def is_newest_published_release(
    root: Path, version: str, tool_runner: ToolRunner
) -> bool:
    """True when no local release tag or published GitHub Release is newer than ``version``."""
    rel = release_module()
    target = rel.parse_version(version)
    if not rel.is_newest_release(root, version):
        return False
    result = tool_runner(
        [
            "gh",
            "api",
            "--paginate",
            f"repos/{CANONICAL_REPOSITORY}/releases",
            "--jq",
            ".[] | select(.draft == false and .prerelease == false) | .tag_name",
        ]
    )
    if result.returncode != 0:
        err = squeeze(result.stderr)[:DETAIL_LIMIT] or "no output"
        raise ImagePolicyError(
            f"cannot list published releases in {CANONICAL_REPOSITORY}: {err}"
        )
    for raw_tag in result.stdout.splitlines():
        tag = raw_tag.strip()
        if not tag.startswith("v"):
            continue
        try:
            published = rel.parse_version(tag[1:])
        except ValueError:
            continue
        if published > target:
            return False
    return True


def export_charts(root: Path, commit: str, version: str, dest: Path) -> Path:
    """Export ``charts/`` from ``commit`` into ``dest`` using ``git archive``."""
    try:
        archive = subprocess.run(
            ["git", "archive", "--format=tar", commit, "--", "charts"],
            cwd=root,
            capture_output=True,
            timeout=COMMAND_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ImagePolicyError(f"git archive of {commit[:12]} timed out") from None
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise ImagePolicyError(f"git archive could not run: {reason}") from None
    if archive.returncode != 0:
        stderr = squeeze(archive.stderr.decode("utf-8", "replace"))[:DETAIL_LIMIT]
        raise ImagePolicyError(
            f"cannot export charts/ from release {version} ({commit[:12]}): {stderr}"
        )
    try:
        with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tar:
            tar.extractall(path=dest, filter="data")
    except (tarfile.TarError, OSError) as error:
        raise ImagePolicyError(
            f"cannot unpack charts/ for release {version} ({commit[:12]}): {error}"
        ) from None
    charts_dir = dest / "charts"
    if not (charts_dir / "image-policy" / "Chart.yaml").is_file():
        raise ImagePolicyError(
            f"release {version} ({commit[:12]}) does not contain charts/image-policy "
            "and cannot be approved"
        )
    for chart_name in ("platform", "agent-substrate"):
        if not (charts_dir / chart_name / "Chart.yaml").is_file():
            raise ImagePolicyError(
                f"release {version} ({commit[:12]}) does not contain charts/{chart_name}"
            )
    return charts_dir


def first_party_overrides(
    values_path: Path, version: str, digests: Mapping[str, str]
) -> tuple[dict[str, Any], set[str]]:
    """Walk a chart's ``values.yaml`` for first-party image objects and pin ``version@digest``.

    Adds ``tag`` even when the source object omits it (as ``charts/agent-substrate`` does).
    Fails if any first-party repository in the chart has no digest in ``digests``.
    """
    try:
        loaded = yaml.safe_load(values_path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        raise ImagePolicyError(f"{values_path} is not valid YAML") from None
    if not isinstance(loaded, dict):
        raise ImagePolicyError(f"{values_path} is not a YAML mapping")

    used: set[str] = set()

    def walk(node: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        repo = node.get("repository")
        if isinstance(repo, str) and repo.startswith(FIRST_PARTY):
            name = repo.removeprefix(FIRST_PARTY)
            if name not in digests:
                raise ImagePolicyError(
                    f"{values_path.parent.name}/{values_path.name} references first-party "
                    f"image {name!r}, which is missing from release {version}"
                )
            used.add(name)
            out["tag"] = f"{version}@{digests[name]}"
        for key, value in node.items():
            if isinstance(value, dict):
                child = walk(cast(Mapping[str, Any], value))
                if child:
                    out[key] = child
        return out

    overrides = walk(cast(Mapping[str, Any], loaded))
    return overrides, used


def operator_values_images(charts_dir: Path) -> set[str]:
    """The Postgres operator and Spilo images from ``charts/postgres-operator-values.yaml``."""
    path = charts_dir / OPERATOR_VALUES_FILENAME
    if not path.is_file():
        raise ImagePolicyError(f"{path.name} is missing from exported charts/")
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        raise ImagePolicyError(f"{path.name} is not valid YAML") from None
    if not isinstance(loaded, dict):
        raise ImagePolicyError(f"{path.name} is not a YAML mapping")
    data = cast(dict[str, Any], loaded)
    dummy: Manifest = {"kind": "PostgresOperatorValues"}
    image = data.get("image")
    if not isinstance(image, dict):
        raise ImagePolicyError(f"{path.name} is missing an image mapping")
    img = cast(dict[str, Any], image)
    registry = img.get("registry")
    repository = img.get("repository")
    tag = img.get("tag")
    if not (
        isinstance(registry, str)
        and registry
        and isinstance(repository, str)
        and repository
        and isinstance(tag, str)
        and tag
    ):
        raise ImagePolicyError(
            f"{path.name} image must set non-empty string registry, repository, and tag"
        )
    config = data.get("configGeneral")
    if not isinstance(config, dict):
        raise ImagePolicyError(f"{path.name} is missing a configGeneral mapping")
    docker_image = cast(dict[str, Any], config).get("docker_image")
    if not isinstance(docker_image, str) or not docker_image:
        raise ImagePolicyError(
            f"{path.name} configGeneral.docker_image must be a non-empty string"
        )
    return {
        policy_reference(f"{registry}/{repository}:{tag}", dummy),
        policy_reference(docker_image, dummy),
    }


def render_chart(
    chart_dir: Path,
    release: str,
    namespace: str,
    values_files: Sequence[Path],
    runner: Runner,
) -> list[Manifest]:
    argv = ["helm", "template", release, str(chart_dir), "--namespace", namespace]
    for path in values_files:
        argv.extend(["-f", str(path)])
    result = _run_checked(
        argv,
        label=f"helm template {chart_dir.name}",
        runner=runner,
        timeout=APPROVE_COMMAND_TIMEOUT,
    )
    if result.returncode != 0:
        # Never fall back to stdout, which can hold rendered Kubernetes Secrets.
        err = squeeze(result.stderr)[:DETAIL_LIMIT] or "no output"
        raise ImagePolicyError(f"helm template {chart_dir.name} failed: {err}")
    return load_documents(result.stdout)


RFC3339_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[Tt ](?P<time>\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>[Zz]|[+-]\d{2}:\d{2})$"
)


def _timestamp_sort_key(text: str) -> tuple[int, int, str, str]:
    match = RFC3339_RE.fullmatch(text)
    if match is not None:
        try:
            whole = datetime.fromisoformat(
                f"{match.group('date')}T{match.group('time')}{match.group('tz').upper()}"
            )
        except ValueError:
            return (1, 0, "", text)
        frac = (match.group("frac") or "").rstrip("0")
        return (0, int(whole.astimezone(UTC).timestamp()), frac, text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return (1, 0, "", text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    utc = parsed.astimezone(UTC)
    frac = f"{utc.microsecond:06d}".rstrip("0")
    return (0, int(utc.replace(microsecond=0).timestamp()), frac, text)


def format_date_range(values: Sequence[str]) -> str:
    ordered = sorted(set(values), key=_timestamp_sort_key)
    if not ordered:
        return "none"
    return ordered[0] if len(ordered) == 1 else f"{ordered[0]} .. {ordered[-1]}"


@dataclass(frozen=True)
class ChartTargets:
    platform_release: str
    substrate_release: str
    platform_namespace: str
    substrate_namespace: str
    operator_namespace: str
    platform_values: tuple[Path, ...]
    substrate_values: tuple[Path, ...]


@dataclass(frozen=True)
class VerifiedRelease:
    version: str
    commit: str
    charts_dir: Path
    evidence: tuple[EvidenceProto, ...]
    inventory_approved: tuple[str, ...]
    platform_overrides: dict[str, Any]
    substrate_overrides: dict[str, Any]
    used_first_party: tuple[str, ...]
    unused_first_party: tuple[str, ...]


def _verify_third_party_inventory(
    charts_dir: Path,
    version: str,
    commit: str,
    tool_runner: ToolRunner,
    progress: Callable[[str], None],
) -> tuple[str, ...]:
    inv = inventory_module()
    inv_path = charts_dir / INVENTORY_SUBPATH
    if not inv_path.is_file():
        raise ImagePolicyError(
            f"release {version} ({commit[:12]}) lacks {INVENTORY_RELPATH}"
        )
    try:
        inventory_entries = inv.parse_inventory(
            inv_path.read_text(encoding="utf-8"), INVENTORY_RELPATH
        )
    except ValueError as error:
        raise ImagePolicyError(f"release {version}: {error}") from None

    inventory_approved: list[str] = []
    for entry in inventory_entries:
        if entry.scope == "test":
            continue
        if isinstance(entry.trust, inv.Verified):
            progress(f"  verifying third-party {entry.name}...")
            try:
                inv.verify_evidence(
                    entry.repository, entry.digest, entry.trust, tool_runner
                )
            except ValueError as error:
                raise ImagePolicyError(f"release {version}: {error}") from None
        inventory_approved.append(entry.name)
    return tuple(sorted(set(inventory_approved)))


def verify_release_version(
    *,
    root: Path,
    version: str,
    chain: Sequence[str],
    dest: Path,
    tool_runner: ToolRunner,
    progress: Callable[[str], None],
) -> VerifiedRelease:
    """Resolve, export, and verify every first-party and verified third-party image of ``version``."""
    rel = release_module()
    try:
        commit = rel.released_commit(version, tool_runner)
    except ValueError as error:
        raise ImagePolicyError(str(error)) from None
    if commit not in chain:
        raise ImagePolicyError(
            f"release v{version} ({commit[:12]}) is not on canonical main's first-parent "
            "history; run `git fetch <canonical remote> --tags` and try again"
        )
    progress(f"verifying release {version} ({commit[:12]})...")
    charts_dir = export_charts(root, commit, version, dest)

    try:
        plan = rel.image_plan(root, commit, tool_runner, tag=version)
    except ValueError as error:
        raise ImagePolicyError(f"release {version}: {error}") from None

    evidence: list[EvidenceProto] = []
    for image in plan:
        progress(f"  verifying {image.name}@{image.digest[:19]}...")
        try:
            evidence.append(
                rel.verify_image_evidence(image, commit, chain, tool_runner)
            )
        except ValueError as error:
            raise ImagePolicyError(f"release {version}: {error}") from None

    inventory_approved = _verify_third_party_inventory(
        charts_dir, version, commit, tool_runner, progress
    )

    digests = {image.name: image.digest for image in plan}
    platform_overrides, platform_used = first_party_overrides(
        charts_dir / "platform" / "values.yaml", version, digests
    )
    substrate_overrides, substrate_used = first_party_overrides(
        charts_dir / "agent-substrate" / "values.yaml", version, digests
    )
    used_names = platform_used | substrate_used
    if not used_names:
        raise ImagePolicyError(
            f"release {version}: no first-party image found in charts/platform or charts/agent-substrate"
        )
    unused_names = sorted(set(digests) - used_names)
    if unused_names:
        progress(
            f"  unused released images (left off approved list): {', '.join(unused_names)}"
        )
    used_refs = tuple(
        sorted(f"{FIRST_PARTY}{name}@{digests[name]}" for name in used_names)
    )
    return VerifiedRelease(
        version=version,
        commit=commit,
        charts_dir=charts_dir,
        evidence=tuple(evidence),
        inventory_approved=inventory_approved,
        platform_overrides=platform_overrides,
        substrate_overrides=substrate_overrides,
        used_first_party=used_refs,
        unused_first_party=tuple(unused_names),
    )


def warn_cluster_status(
    cluster: Cluster,
    release: str,
    *,
    today: date,
    progress: Callable[[str], None],
) -> None:
    """Run ``policy_status`` before approving and warn loudly on any live policy issue."""
    report = policy_status(cluster, release, kind=False, today=today)
    if report.code == NOT_ENFORCING:
        progress(
            f"WARNING: live image policy is NOT ENFORCING (status exit {NOT_ENFORCING}): "
            f"{report.lines[0] if report.lines else 'no details'}"
        )
    if report.kind_only:
        progress(
            f"WARNING: live image policy has kind-only switches enabled (status exit {KIND_ONLY})"
        )
    for line in report.lines:
        if line.startswith(("PROBLEM:", "unfinished deploy:")):
            progress(f"WARNING: {line}")


def _validate_output_dir(out: Path) -> None:
    if out.name in ("", ".", "..") or ".." in out.parts:
        raise ImagePolicyError(
            f"{out} is not a valid output directory path; pass a concrete directory name"
        )
    if out.is_symlink():
        raise ImagePolicyError(f"{out} is a symlink; pass a new or empty directory")
    if out.exists():
        if not out.is_dir():
            raise ImagePolicyError(f"{out} exists and is not a directory")
        if any(out.iterdir()):
            raise ImagePolicyError(f"{out} is not empty; pass a new or empty directory")


def _write_json_values(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return path


def _render_release_workloads(
    verified: VerifiedRelease,
    stage: Path,
    prefix: str,
    targets: ChartTargets,
    runner: Runner,
) -> tuple[Path, Path, list[Manifest], set[str]]:
    platform_file = _write_json_values(
        stage / f"{prefix}platform.values.yaml", verified.platform_overrides
    )
    substrate_file = _write_json_values(
        stage / f"{prefix}agent-substrate.values.yaml", verified.substrate_overrides
    )
    docs = [
        *render_chart(
            verified.charts_dir / "platform",
            targets.platform_release,
            targets.platform_namespace,
            [*targets.platform_values, platform_file],
            runner,
        ),
        *render_chart(
            verified.charts_dir / "agent-substrate",
            targets.substrate_release,
            targets.substrate_namespace,
            [*targets.substrate_values, substrate_file],
            runner,
        ),
    ]
    images = workload_images(docs) | operator_values_images(verified.charts_dir)
    return platform_file, substrate_file, docs, images


def _verify_rendered_policy(
    policy_obj: Manifest,
    binding_obj: Manifest,
    release: str,
    *,
    expected_approved: set[str],
    expected_namespaces: Collection[str],
    all_workload_images: set[str],
) -> Policy:
    rendered_policy = parse_policy(policy_obj, binding_obj, release)
    if not rendered_policy.enforcing:
        raise ImagePolicyError(
            f"rendered policy {rendered_policy.name} is not enforcing"
        )
    if (
        annotation_of(policy_obj, "image-policy-allows-tags") != "false"
        or annotation_of(policy_obj, "image-policy-includes-test-images") != "false"
    ):
        raise ImagePolicyError(
            f"rendered policy {rendered_policy.name} has kind-only switches enabled"
        )
    tag_refs = [img for img in rendered_policy.approved if is_tag_reference(img)]
    if tag_refs:
        raise ImagePolicyError(
            "rendered policy contains non-digest image references: "
            f"{', '.join(tag_refs)}"
        )
    rendered_set = set(rendered_policy.approved)
    missing = sorted(all_workload_images - rendered_set)
    if missing:
        raise ImagePolicyError(
            f"the rendered policy would refuse these chart images: {', '.join(missing)}"
        )
    unexpected = sorted(rendered_set - expected_approved)
    if unexpected:
        raise ImagePolicyError(
            f"rendered policy contains unverified images: {', '.join(unexpected)}"
        )
    omitted = sorted(expected_approved - rendered_set)
    if omitted:
        raise ImagePolicyError(
            f"rendered policy omitted verified images: {', '.join(omitted)}"
        )
    rendered_ns = set(rendered_policy.namespaces)
    expected_ns = set(expected_namespaces)
    missing_ns = sorted(expected_ns - rendered_ns)
    if missing_ns:
        raise ImagePolicyError(
            f"rendered policy omitted covered namespaces: {', '.join(missing_ns)}"
        )
    extra_ns = sorted(rendered_ns - expected_ns)
    if extra_ns:
        raise ImagePolicyError(
            f"rendered policy covers unexpected namespaces: {', '.join(extra_ns)}"
        )
    return rendered_policy


def _publish_output_bundle(
    out: Path,
    *,
    charts_dir: Path,
    policy_values_file: Path,
    platform_values_file: Path,
    substrate_values_file: Path,
) -> None:
    if out.name in ("", ".", "..") or ".." in out.parts:
        raise ImagePolicyError(
            f"{out} is not a valid output directory path; pass a concrete directory name"
        )
    if out.is_symlink():
        raise ImagePolicyError(f"{out} is a symlink; pass a new or empty directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    bundle = Path(tempfile.mkdtemp(dir=out.parent, prefix=f".{out.name}.tmp-"))
    try:
        shutil.copytree(charts_dir, bundle / "charts")
        shutil.copyfile(policy_values_file, bundle / "image-policy.values.yaml")
        shutil.copyfile(platform_values_file, bundle / "platform.values.yaml")
        shutil.copyfile(substrate_values_file, bundle / "agent-substrate.values.yaml")
        os.chmod(bundle, 0o755)
        try:
            os.rename(bundle, out)
        except OSError as error:
            reason = error.strerror or type(error).__name__
            raise ImagePolicyError(
                f"cannot publish output directory {out}: {reason}"
            ) from None
    except BaseException:
        shutil.rmtree(bundle, ignore_errors=True)
        raise


def _format_approval_summary(
    *,
    primary: VerifiedRelease,
    secondary: VerifiedRelease | None,
    rendered_policy: Policy,
    previous_images: Sequence[str],
    namespaces: Sequence[str],
    out: Path,
) -> list[str]:
    lines = [
        f"approved release {primary.version} ({primary.commit[:12]})",
    ]
    if secondary is not None:
        lines.append(
            f"also approved for upgrade/rollback: {secondary.version} ({secondary.commit[:12]})"
        )
    lines.append(
        f"list revision {rendered_policy.revision}, {len(rendered_policy.approved)} approved images "
        f"({len(primary.used_first_party)} first-party, {len(previous_images)} previous)"
    )
    lines.append(f"covered namespaces: {', '.join(namespaces)}")
    for verified in (primary, secondary) if secondary is not None else (primary,):
        scans = [item.scanned_at for item in verified.evidence]
        dbs = [item.db_updated_at for item in verified.evidence]
        lines.append(
            f"release {verified.version}: scan {format_date_range(scans)}, "
            f"vulnerability DB {format_date_range(dbs)}"
        )
    if primary.unused_first_party:
        lines.append(
            f"unused released images (left off approved list): {', '.join(primary.unused_first_party)}"
        )
    lines.append(
        f"wrote {out / 'image-policy.values.yaml'}, {out / 'platform.values.yaml'}, "
        f"{out / 'agent-substrate.values.yaml'}, {out / 'charts'}"
    )
    return lines


def approve(
    *,
    version: str,
    out: Path,
    also: str | None = None,
    cluster: Cluster | None = None,
    release: str = "image-policy",
    platform_values: Sequence[Path] = (),
    substrate_values: Sequence[Path] = (),
    also_platform_values: Sequence[Path] = (),
    also_substrate_values: Sequence[Path] = (),
    platform_namespace: str = DEFAULT_PLATFORM_NAMESPACE,
    substrate_namespace: str = DEFAULT_SUBSTRATE_NAMESPACE,
    operator_namespace: str | None = None,
    platform_release: str = DEFAULT_PLATFORM_RELEASE,
    substrate_release: str = DEFAULT_SUBSTRATE_RELEASE,
    allow_older: bool = False,
    root: Path = ROOT,
    runner: Runner = run_tool,
    sleep: Callable[[float], None] = time.sleep,
    today: Callable[[], date] = utc_today,
    progress: Callable[[str], None] | None = None,
) -> list[str]:
    """Verify a released version's signed evidence and write its approval bundle to ``out``.

    Writes nothing to ``out`` unless every check succeeds, and publishes atomically.
    """
    say = (
        progress
        if progress is not None
        else (lambda line: print(line, file=sys.stderr))
    )
    if also is None and (also_platform_values or also_substrate_values):
        raise ImagePolicyError(
            "--also-platform-values and --also-substrate-values require --also"
        )
    op_namespace = (
        operator_namespace if operator_namespace is not None else platform_namespace
    )
    targets = ChartTargets(
        platform_release=platform_release,
        substrate_release=substrate_release,
        platform_namespace=platform_namespace,
        substrate_namespace=substrate_namespace,
        operator_namespace=op_namespace,
        platform_values=tuple(platform_values),
        substrate_values=tuple(substrate_values),
    )
    secondary_targets = ChartTargets(
        platform_release=platform_release,
        substrate_release=substrate_release,
        platform_namespace=platform_namespace,
        substrate_namespace=substrate_namespace,
        operator_namespace=op_namespace,
        platform_values=(
            tuple(also_platform_values)
            if also_platform_values
            else targets.platform_values
        ),
        substrate_values=(
            tuple(also_substrate_values)
            if also_substrate_values
            else targets.substrate_values
        ),
    )

    rel = release_module()
    try:
        rel.parse_version(version)
        if also is not None:
            rel.parse_version(also)
    except ValueError as error:
        raise ImagePolicyError(str(error)) from None
    if also is not None and also == version:
        raise ImagePolicyError("--also must name a different version than --version")

    _validate_output_dir(out)
    for values_file in (
        *targets.platform_values,
        *targets.substrate_values,
        *also_platform_values,
        *also_substrate_values,
    ):
        if not values_file.is_file():
            raise ImagePolicyError(f"values file does not exist: {values_file}")

    check_logins(runner)

    if cluster is not None:
        warn_cluster_status(cluster, release, today=today(), progress=say)

    try:
        main_ref = rel.canonical_main(root)
        head_sha = rel.commit_of(root, main_ref)
        chain = rel.first_parent(root, head_sha)
    except ValueError as error:
        raise ImagePolicyError(str(error)) from None

    tool_runner = make_retrying_runner(runner, sleep=sleep)
    if not allow_older:
        try:
            newest = is_newest_published_release(root, version, tool_runner)
        except ValueError as error:
            raise ImagePolicyError(str(error)) from None
        if not newest:
            raise ImagePolicyError(
                f"release {version} is not the newest published release; pass --allow-older to approve it"
            )

    with tempfile.TemporaryDirectory(prefix="image-policy-approve-") as temp:
        stage = Path(temp)
        primary = verify_release_version(
            root=root,
            version=version,
            chain=chain,
            dest=stage / "primary",
            tool_runner=tool_runner,
            progress=say,
        )
        secondary: VerifiedRelease | None = None
        if also is not None:
            secondary = verify_release_version(
                root=root,
                version=also,
                chain=chain,
                dest=stage / "also",
                tool_runner=tool_runner,
                progress=say,
            )

        primary_platform_file, primary_substrate_file, all_docs, primary_images = (
            _render_release_workloads(primary, stage, "", targets, runner)
        )
        current_set = set(primary.used_first_party) | set(primary.inventory_approved)
        primary_missing = sorted(primary_images - current_set)
        if primary_missing:
            raise ImagePolicyError(
                f"release {primary.version} charts reference images not approved by release "
                f"{primary.version}: {', '.join(primary_missing)}"
            )
        all_workload_images = set(primary_images)
        if secondary is not None:
            _, _, also_docs, also_images = _render_release_workloads(
                secondary, stage, "also-", secondary_targets, runner
            )
            all_docs.extend(also_docs)
            all_workload_images |= also_images

        default_namespaces = set(chart_namespaces(primary.charts_dir / "image-policy"))
        if secondary is not None:
            default_namespaces |= set(
                chart_namespaces(secondary.charts_dir / "image-policy")
            )
        namespaces = workload_namespaces(
            all_docs,
            platform_namespace=targets.platform_namespace,
            substrate_namespace=targets.substrate_namespace,
            operator_namespace=targets.operator_namespace,
            defaults=tuple(sorted(default_namespaces)),
        )

        previous_images: list[str] = (
            sorted(
                (set(secondary.used_first_party) | set(secondary.inventory_approved))
                - current_set
            )
            if secondary is not None
            else []
        )

        policy_values = {
            "allowTagReferences": False,
            "includeTestImages": False,
            "firstPartyImages": list(primary.used_first_party),
            "namespaces": namespaces,
            "previousImages": previous_images,
        }
        policy_values_file = _write_json_values(
            stage / "image-policy.values.yaml", policy_values
        )

        rendered_policy_docs = render_chart(
            primary.charts_dir / "image-policy",
            release,
            "image-policy",
            [policy_values_file],
            runner,
        )
        policy_obj, binding_obj = rendered_pair(rendered_policy_docs, release)
        rendered_policy = _verify_rendered_policy(
            policy_obj,
            binding_obj,
            release,
            expected_approved=current_set | set(previous_images),
            expected_namespaces=namespaces,
            all_workload_images=all_workload_images,
        )
        if cluster is not None:
            _check_live_namespaces_not_dropped(cluster, rendered_policy)

        _publish_output_bundle(
            out,
            charts_dir=primary.charts_dir,
            policy_values_file=policy_values_file,
            platform_values_file=primary_platform_file,
            substrate_values_file=primary_substrate_file,
        )

    return _format_approval_summary(
        primary=primary,
        secondary=secondary,
        rendered_policy=rendered_policy,
        previous_images=previous_images,
        namespaces=sorted(rendered_policy.namespaces),
        out=out,
    )


# Commands


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="image_policy.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    command = commands.add_parser(
        "local-list",
        help="Print the values of the policy chart for a deploy.",
        description="Read both renders as one YAML stream on stdin and print "
        "firstPartyImages, namespaces and an empty previousImages.",
    )
    command.add_argument("--tag", required=True, help="tag of the first-party images")
    command.add_argument("--platform-namespace", required=True)
    command.add_argument("--substrate-namespace", required=True)
    command.add_argument("--operator-namespace", required=True)
    command.add_argument(
        "--namespace",
        action="append",
        default=[],
        help="one more namespace to cover; repeatable",
    )

    def add_cluster(
        command: argparse.ArgumentParser, release: str | None = None
    ) -> None:
        command.add_argument("--context", required=True, help="kubectl context")
        command.add_argument("--kubeconfig", help="kubeconfig file")
        command.add_argument(
            "--release",
            required=release is None,
            default=release,
            help="Helm release of the policy",
        )

    command = commands.add_parser(
        "check-upgrade",
        help="Check a rendered policy against the workloads and the live policy.",
        description="Read the renders of the image-policy chart, the platform chart and the "
        "substrate chart as one YAML stream on stdin. Fail before an upgrade that would weaken "
        "the live policy, or whose list lacks an image of the workloads.",
    )
    add_cluster(command)

    command = commands.add_parser(
        "keep-live-list",
        help="Print the values of a deploy with the live list as previousImages.",
        description="Read the values file of a deploy and the approved list of the live policy. "
        "While an upgrade is in progress, the policy then also approves the images of earlier "
        "versions.",
    )
    add_cluster(command)
    command.add_argument(
        "--values", type=Path, required=True, help="what local-list printed"
    )

    command = commands.add_parser(
        "wait-unused",
        help="Wait until nothing uses an image that the final list drops.",
        description="Read the pods and the workloads of every covered namespace. A policy that "
        "drops an image which a pod still runs would refuse that pod when it is replaced.",
    )
    add_cluster(command)
    command.add_argument(
        "--final",
        type=Path,
        required=True,
        help="render of the policy chart with the final list",
    )
    command.add_argument(
        "--timeout", type=float, default=UNUSED_TIMEOUT, help="seconds"
    )

    command = commands.add_parser(
        "wait-active",
        help="Wait until the live policy refuses an unapproved image.",
        description="Probe every covered namespace with a server-side dry run.",
    )
    add_cluster(command)
    command.add_argument(
        "--expect",
        type=Path,
        help="render of the policy chart that the live policy must equal",
    )
    command.add_argument(
        "--all", action="store_true", help="every covered namespace must exist"
    )
    command.add_argument(
        "--require",
        action="append",
        default=[],
        help="a namespace that must be covered and exist; repeatable",
    )
    command.add_argument(
        "--allow-report", action="store_true", help="accept the report mode"
    )
    command.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT, help="seconds"
    )

    command = commands.add_parser(
        "status",
        help="Report whether the live policy enforces, and what needs attention.",
        description="Exit status: 0 enforcing and clean; 3 report mode, or no policy; 4 a "
        "kind-only switch is on without --kind; 1 a problem: a pod with an unapproved image, "
        "an owner whose pods are refused, a pod of the platform outside the covered "
        "namespaces, an overdue emergency image, a change by hand, or something that cannot be "
        "read. When several apply, 3 comes before 4 and 4 before 1.",
    )
    add_cluster(command, release="image-policy")
    command.add_argument(
        "--kind", action="store_true", help="accept the switches for kind clusters"
    )

    command = commands.add_parser(
        "approve",
        help="Verify a release's signed evidence and write its values files and charts.",
        description="Verify the provenance, SBOM and scan attestations of a released version "
        "(and optionally a second version for an upgrade or rollback), export its charts, "
        "check that the rendered policy approves every workload image, and write the values "
        "files into an empty output directory.",
    )
    command.add_argument(
        "--version", required=True, help="released version X.Y.Z to approve"
    )
    command.add_argument(
        "--also",
        help="running version A.B.C to keep approved during an upgrade or rollback",
    )
    target = command.add_mutually_exclusive_group(required=True)
    target.add_argument("--context", help="kubectl context to check status on first")
    target.add_argument(
        "--no-cluster",
        action="store_true",
        help="skip the live cluster status check (first install)",
    )
    command.add_argument("--kubeconfig", help="kubeconfig file (with --context)")
    command.add_argument(
        "--release", default="image-policy", help="Helm release of the policy"
    )
    command.add_argument(
        "--platform-values",
        type=Path,
        action="append",
        default=[],
        help="operator values file for charts/platform; repeatable",
    )
    command.add_argument(
        "--substrate-values",
        type=Path,
        action="append",
        default=[],
        help="operator values file for charts/agent-substrate; repeatable",
    )
    command.add_argument(
        "--also-platform-values",
        type=Path,
        action="append",
        default=[],
        help="operator values file for --also charts/platform (defaults to --platform-values); repeatable",
    )
    command.add_argument(
        "--also-substrate-values",
        type=Path,
        action="append",
        default=[],
        help="operator values file for --also charts/agent-substrate (defaults to --substrate-values); repeatable",
    )
    command.add_argument(
        "--platform-namespace",
        default=DEFAULT_PLATFORM_NAMESPACE,
        help="namespace of charts/platform",
    )
    command.add_argument(
        "--substrate-namespace",
        default=DEFAULT_SUBSTRATE_NAMESPACE,
        help="namespace of charts/agent-substrate",
    )
    command.add_argument(
        "--operator-namespace",
        default=None,
        help="namespace of the Postgres operator (default: --platform-namespace)",
    )
    command.add_argument(
        "--platform-release",
        default=DEFAULT_PLATFORM_RELEASE,
        help="Helm release of charts/platform",
    )
    command.add_argument(
        "--substrate-release",
        default=DEFAULT_SUBSTRATE_RELEASE,
        help="Helm release of charts/agent-substrate",
    )
    command.add_argument(
        "--allow-older",
        action="store_true",
        help="allow approving a version older than the newest release tag",
    )
    command.add_argument(
        "--out",
        type=Path,
        required=True,
        help="new or empty output directory for the values files and exported charts",
    )
    return parser


def check_arguments(args: argparse.Namespace) -> None:
    for option in ("release", "platform_release", "substrate_release"):
        release = getattr(args, option, None)
        if release is not None and (
            len(release) > RELEASE_LENGTH or LABEL.fullmatch(release) is None
        ):
            raise ImagePolicyError(f"{release!r} is not a Helm release name")
    names: list[str] = [
        *getattr(args, "require", []),
        *getattr(args, "namespace", []),
        *(
            getattr(args, option)
            for option in (
                "platform_namespace",
                "substrate_namespace",
                "operator_namespace",
            )
            if getattr(args, option, None) is not None
        ),
    ]
    for name in names:
        if not is_namespace(name):
            raise ImagePolicyError(f"{name!r} is not a namespace name")
    timeout = getattr(args, "timeout", 1.0)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ImagePolicyError("the timeout must be a positive number of seconds")
    if (
        getattr(args, "command", None) == "approve"
        and getattr(args, "no_cluster", False)
        and getattr(args, "kubeconfig", None) is not None
    ):
        raise ImagePolicyError("--kubeconfig cannot be used with --no-cluster")


def run_command(
    args: argparse.Namespace,
    runner: Runner,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    today: Callable[[], date],
) -> int:
    check_arguments(args)
    if args.command == "local-list":
        values = local_list(
            load_documents(sys.stdin.read()),
            tag=args.tag,
            platform_namespace=args.platform_namespace,
            substrate_namespace=args.substrate_namespace,
            operator_namespace=args.operator_namespace,
            extra=args.namespace,
            chart=CHART,
            root=ROOT,
        )
        # JSON is YAML with every string quoted, so no reader turns 1e3 or null into a value.
        print(json.dumps(values, indent=2))
        return 0
    if args.command == "approve":
        cluster = (
            None if args.no_cluster else Cluster(args.context, args.kubeconfig, runner)
        )
        lines = approve(
            version=args.version,
            also=args.also,
            cluster=cluster,
            release=args.release,
            platform_values=args.platform_values,
            substrate_values=args.substrate_values,
            also_platform_values=args.also_platform_values,
            also_substrate_values=args.also_substrate_values,
            platform_namespace=args.platform_namespace,
            substrate_namespace=args.substrate_namespace,
            operator_namespace=args.operator_namespace,
            platform_release=args.platform_release,
            substrate_release=args.substrate_release,
            allow_older=args.allow_older,
            out=args.out,
            root=ROOT,
            runner=runner,
            sleep=sleep,
            today=today,
        )
        print("\n".join(lines))
        return 0
    cluster = Cluster(args.context, args.kubeconfig, runner)
    if args.command == "keep-live-list":
        values = json_object(args.values.read_text(), str(args.values))
        values["previousImages"] = live_list(cluster, args.release)
        print(json.dumps(values, indent=2))
        return 0
    if args.command == "status":
        report = policy_status(cluster, args.release, kind=args.kind, today=today())
        print("\n".join(report.lines))
        return report.code
    if args.command == "check-upgrade":
        lines = check_upgrade(cluster, load_documents(sys.stdin.read()), args.release)
    elif args.command == "wait-unused":
        lines = wait_unused(
            cluster,
            args.release,
            args.final,
            timeout=args.timeout,
            clock=clock,
            sleep=sleep,
        )
    else:
        proof = wait_active(
            cluster,
            args.release,
            every=args.all,
            require=args.require,
            allow_report=args.allow_report,
            expect=args.expect,
            timeout=args.timeout,
            clock=clock,
            sleep=sleep,
        )
        lines = proof.lines()
    print("\n".join(lines))
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Runner = run_tool,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    today: Callable[[], date] = utc_today,
) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_command(args, runner, clock, sleep, today)
    except (ImagePolicyError, OSError) as error:
        print(f"image-policy: {squeeze(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
