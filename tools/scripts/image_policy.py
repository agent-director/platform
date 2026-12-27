"""The image policy's lists, and the proof that the policy is active.

``local-list`` turns the rendered workload charts into the values that the ``image-policy`` chart
needs, ``check-upgrade`` refuses an upgrade that would weaken the live policy or refuse a rendered
workload, ``keep-live-list`` adds the live list to those values, for as long as an upgrade is in
progress, ``wait-active`` proves on a real API server that the live policy is the rendered one and
refuses an image that is not on its list, and ``wait-unused`` waits until nothing uses the images
that the last step of a deploy takes off the list. It needs PyYAML, so it runs with ``uv run --locked``.

The control fails closed. An exit status alone never counts as a refusal, text that is not
expected never counts as success, and every error of kubectl is retried until the deadline or
ends in exit 1.
"""

import argparse
import functools
import hashlib
import importlib.util
import json
import math
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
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
# Refusals by the namespace's own rules, which waiting does not change.
PROBE_REJECTED = re.compile(
    r"(?:exceeded|failed) quota|violates PodSecurity|(?:minimum|maximum) \S+ usage per "
)

API_VERSION = "admissionregistration.k8s.io/v1"
POLICY_KIND = "ValidatingAdmissionPolicy"
BINDING_KIND = "ValidatingAdmissionPolicyBinding"
NAMESPACE_KEY = "kubernetes.io/metadata.name"
ENFORCING = ("Audit", "Deny")
REPORTING = ("Audit", "Warn")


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


def message_expression(revision: str) -> str:
    return f"{MESSAGE_PREFIX}{revision}{MESSAGE_SUFFIX}"


def refusal_text(name: str, revision: str, image: str) -> str:
    """What kubectl prints when the policy in ``name`` denies a request."""
    return (
        f"ValidatingAdmissionPolicy '{name}' with binding '{name}' denied request: "
        f"image not approved (list {revision}): {image}"
    )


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


def live_list(cluster: Cluster, release: str) -> list[str]:
    """The approved list of the live policy, empty when there is no policy.

    Nothing else of the policy is read, so that another change by hand does not stop a repair.
    """
    where = "live policy spec"
    try:
        live = cluster.find_object("validatingadmissionpolicy", policy_name(release))
        if live is None:
            return []
        spec = mapping(live.get("spec"), where)
        variables = [
            mapping(item, f"{where}.variables")
            for item in sequence(spec.get("variables"), f"{where}.variables")
        ]
        lists = [item for item in variables if item.get("name") == "approved"]
        if len(lists) != 1:
            raise mismatch(f"{where}.variables", "does not hold one approved list")
        return sorted(approved_list(lists[0].get("expression")))
    except ImagePolicyError as error:
        # The type tells a caller whether another read can help.
        raise type(error)(
            f"the live list cannot be read: {error}; see Repairing a manual change in "
            "charts/image-policy/README.md"
        ) from None


def read_policy(cluster: Cluster, release: str) -> Policy:
    """The live policy and binding of ``release``, accepted by ``parse_policy``."""
    name = policy_name(release)
    policy = cluster.get_object("validatingadmissionpolicy", name)
    binding = cluster.get_object("validatingadmissionpolicybinding", name)
    return parse_policy(policy, binding, release)


# Namespaces and images of a render


class ImagesModule(Protocol):
    def image_definitions(self, root: Path) -> list[dict[str, str]]: ...


@functools.cache
def images_module() -> ImagesModule:
    # Loaded by path, as release.py does: `import images` fails under pytest.
    spec = importlib.util.spec_from_file_location(
        "images", Path(__file__).with_name("images.py")
    )
    if spec is None or spec.loader is None:
        raise ImagePolicyError("cannot load images.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(ImagesModule, module)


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


def probe_pod(namespace: str, image: str) -> str:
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
                            "requests": PROBE_RESOURCES,
                            "limits": PROBE_RESOURCES,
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


def probe(
    cluster: Cluster, namespace: str, image: str
) -> subprocess.CompletedProcess[str]:
    """A server-side dry run of a pod. Each call is a new kubectl process and connection."""
    try:
        result = cluster.run(
            "create",
            "--dry-run=server",
            "--namespace",
            namespace,
            "-f",
            "-",
            "-o",
            "name",
            stdin=probe_pod(namespace, image),
            timeout=PROBE_TIMEOUT,
        )
    except NotReady as error:
        raise NotReady(f"namespace {namespace}, probe of {image}: {error}") from None
    if result.returncode != 0 and PROBE_REJECTED.search(squeeze(result.stderr)):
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
    the probe too, and a cluster can have several API servers.
    """
    expected = read_render(expect, release) if expect is not None else None
    deadline = clock() + timeout
    streak = 0
    streak_start = 0.0
    previous: Round | None = None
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
        else:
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


def image_users(cluster: Cluster, namespace: str, images: Collection[str]) -> list[str]:
    """What runs one of the images in the namespace, or can start a pod with it.

    Only a complete answer counts: a read that fails must not look like an unused image.
    """
    source = f"kubectl get the workloads of namespace {namespace}"
    kinds = ",".join(IMAGE_USERS.values())
    result = cluster.run("get", kinds, "--namespace", namespace, "-o", "json")
    if result.returncode != 0:
        raise NotReady(f"{source} failed: {detail(result)}")
    items = json_object(result.stdout, source).get("items")
    if not isinstance(items, list):
        raise NotReady(f"{source} gave no list")
    found: list[str] = []
    for item in cast(list[Any], items):
        user = cast(dict[str, Any], item) if isinstance(item, dict) else {}
        kind, name = user.get("kind"), (user.get("metadata") or {}).get("name")
        if kind not in IMAGE_USERS or not name:
            raise NotReady(f"{source} gave an unexpected object")
        status = user.get("status") or {}
        if kind == "Pod" and status.get("phase") in ("Succeeded", "Failed"):
            continue
        if kind == "Job" and any(
            condition.get("type") in ("Complete", "Failed")
            and condition.get("status") == "True"
            for condition in status.get("conditions") or []
        ):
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
    live = cluster.find_object("validatingadmissionpolicybinding", rendered.name)
    if live is None:
        return [*lines, "live binding: none, this is a first install"]
    try:
        spec = mapping(live.get("spec"), "live binding spec")
        resources = mapping(
            spec.get("matchResources"), "live binding spec.matchResources"
        )
        covered = selector_namespaces(
            resources.get("namespaceSelector"),
            "live binding spec.matchResources.namespaceSelector",
        )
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
        *lines,
        f"live binding: {len(covered)} namespaces, none of them dropped while it exists",
    ]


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

    def add_cluster(command: argparse.ArgumentParser) -> None:
        command.add_argument("--context", required=True, help="kubectl context")
        command.add_argument("--kubeconfig", help="kubeconfig file")
        command.add_argument(
            "--release", required=True, help="Helm release of the policy"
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
    return parser


def check_arguments(args: argparse.Namespace) -> None:
    release = getattr(args, "release", None)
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
            if hasattr(args, option)
        ),
    ]
    for name in names:
        if not is_namespace(name):
            raise ImagePolicyError(f"{name!r} is not a namespace name")
    timeout = getattr(args, "timeout", 1.0)
    if not math.isfinite(timeout) or timeout <= 0:
        raise ImagePolicyError("the timeout must be a positive number of seconds")


def run_command(
    args: argparse.Namespace,
    runner: Runner,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> None:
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
        return
    cluster = Cluster(args.context, args.kubeconfig, runner)
    if args.command == "keep-live-list":
        values = json_object(args.values.read_text(), str(args.values))
        values["previousImages"] = live_list(cluster, args.release)
        print(json.dumps(values, indent=2))
        return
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


def main(
    argv: Sequence[str] | None = None,
    *,
    runner: Runner = run_tool,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    args = build_parser().parse_args(argv)
    try:
        run_command(args, runner, clock, sleep)
    except (ImagePolicyError, OSError) as error:
        print(f"image-policy: {squeeze(str(error))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
