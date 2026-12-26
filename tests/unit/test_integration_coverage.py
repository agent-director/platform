"""The integration cluster must run what the charts deploy by default.

Every chart is rendered twice: with its defaults, as in production, and with the options
that ``test-integration.sh`` and ``deploy.sh`` pass to Helm in CI. An object that only the
first render has is never tested. One that only the second has, or that differs, lets the
tests pass on something production does not run. These tests never deploy or run containers.
"""

import ast
import copy
import difflib
import json
import re
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.release import Exemptions, ReleaseError, read_exemptions
from tests.integration.conftest import REPO_ROOT
from tests.unit.test_chart_contracts import (
    Manifest,
    Setting,
    helm_template,
)
from tests.unit.test_release_contracts import all_pod_templates, integration_steps
from tests.unit.test_scripts import ScriptHarness

EXEMPTIONS_FILE = "tests/integration/coverage-exemptions.toml"
# Values that every production deploy has to set, by chart. Never add a value here that
# switches something off: the guard would no longer ask for it.
REQUIRED_VALUES: dict[str, dict[str, Setting]] = {
    "platform": {"caddyTailscale.tailnet": "example.ts.net"},
}
# Values files that deploy.sh generates in this directory and deletes again. The ones listed
# hold only generated names and secrets, so the renders here do without them.
GENERATED_DIRECTORY = ".cache/deploy/"
GENERATED_VALUES = ("private-values.", "substrate-values.")
VALUE_OPTIONS = {
    "-f",
    "--values",
    "--set",
    "--set-string",
    "--set-json",
    "--set-file",
}
# Options that do not change what Helm renders.
IGNORED_OPTIONS = {"--kube-context", "--kubeconfig", "--timeout"}
IGNORED_FLAGS = {"--install", "--wait", "--wait-for-jobs", "--create-namespace"}
# These images are built from the tree under test, so only their tag may differ.
FIRST_PARTY_TAG = re.compile(r"^(ghcr\.io/agent-director/[^:@]+):[^@]+")

# The fields that must be equal in both renders: by kind, of a pod, and of its containers.
KIND_FIELDS = {
    "NetworkPolicy": ("spec",),
    "Service": ("spec.type",),
    "Role": ("rules",),
    "ClusterRole": ("rules",),
    "RoleBinding": ("roleRef", "subjects"),
    "ClusterRoleBinding": ("roleRef", "subjects"),
}
POD_FIELDS = (
    "securityContext",
    "automountServiceAccountToken",
    "serviceAccountName",
    "hostNetwork",
    "hostPID",
    "hostIPC",
)
CONTAINER_FIELDS = (
    "securityContext",
    "command",
    "args",
    "livenessProbe",
    "readinessProbe",
    "startupProbe",
)

# What a problem says about an object, and what to do about it. The advice is printed once.
NEVER_INSTALLED = "deploy.sh never installs this chart"
NOT_RUN = "deploys it by default, but the integration run does not"
NOT_PRODUCTION = "deploys it in the integration run, but not by default"
STALE = f"exempt in {EXEMPTIONS_FILE}, but"
DIFFERS = "differs between production and the integration run"
ADVICE = {
    NEVER_INSTALLED: (
        "No integration test covers a chart that is not installed. Install it in the "
        "deploy function of tools/scripts/deploy.sh."
    ),
    NOT_RUN: (
        "Run the object in the integration cluster: see charts/platform/values-kind.yaml, "
        "tests/integration/tailnet/values.yaml and the Helm options and values files in "
        "tools/scripts/deploy.sh and test-integration.sh. Only if kind cannot run it, add an [[object]] entry to "
        f"{EXEMPTIONS_FILE} with its kind and name, the reason, and as owner the roadmap "
        "item that removes the entry."
    ),
    NOT_PRODUCTION: (
        "Tests could pass only because of this object. Deploy it by default, or, if only "
        "the tests need it, create it outside the chart, for example in "
        "tests/integration/tailnet. It cannot be exempted."
    ),
    STALE: "Remove the [[object]] entry.",
    DIFFERS: (
        "The tests must check what production runs. Change the chart's default, or remove "
        "the override from the integration values, tools/scripts/deploy.sh or "
        "test-integration.sh. A difference cannot be exempted."
    ),
}


@dataclass(frozen=True)
class Upgrade:
    """One recorded ``helm upgrade``, reduced to what decides the render."""

    release: str
    namespace: str
    values: tuple[str, ...]


@dataclass(frozen=True)
class RenderedChart:
    name: str
    production: list[Manifest]
    integration: list[Manifest]


def ci_profile() -> str:
    """The PROFILE of the integration step in infra-ci.yml; the Makefile defaults to kind."""
    (step,) = (
        step
        for (workflow, _), step in integration_steps().items()
        if workflow == "infra-ci.yml"
    )
    return step.get("env", {}).get("PROFILE", "kind")


def integration_commands(
    directory: Path, profile: str, edit: tuple[str, str] = ("", "")
) -> list[str]:
    """The commands of ``test-integration.sh`` up to the tests, recorded with fake tools.

    ``edit`` replaces one text of the script's copy in ``directory`` by another.
    """
    harness = ScriptHarness(directory)
    for name in ("NAMESPACE", "RELEASE_NAME"):
        # The scripts' own defaults name the objects, as in CI.
        for prefix in ("", "SUBSTRATE_", "PROVIDER_"):
            harness.env.pop(prefix + name, None)
    harness.env.update(
        {"PROFILE": profile, "IMAGE_TAG": "integration", "FAIL_STAGE": "pytest"}
    )
    # deploy.sh reads the substrate port, which NetworkPolicies name, from this chart.
    shutil.copytree(
        REPO_ROOT / "charts/agent-substrate", directory / "charts/agent-substrate"
    )
    helm = shutil.which("helm")
    assert helm is not None
    harness.env["FAKE_HELM"] = helm
    script = directory / "tools/scripts/test-integration.sh"
    text = script.read_text(encoding="utf-8")
    assert edit[0] in text
    script.write_text(text.replace(*edit, 1), encoding="utf-8")
    result = harness.run("test-integration.sh", "owned-unit")
    # The fake pytest's own status: the deployment before it succeeded.
    assert result.returncode == 50, result.stderr
    # Relative paths name the same file in every copy of the repository.
    return [command.replace(f"{directory}/", "") for command in harness.commands]


def is_generated(values_file: str) -> bool:
    if not values_file.startswith(GENERATED_DIRECTORY):
        return False
    assert values_file.removeprefix(GENERATED_DIRECTORY).startswith(GENERATED_VALUES), (
        f"deploy.sh generates {values_file}, which this guard cannot read. If it holds only "
        "generated names and secrets, add its prefix to GENERATED_VALUES. If it can switch "
        "an object off or change one, pass that value with --set instead."
    )
    return True


def recorded_upgrade(commands: Sequence[str], chart: str) -> Upgrade | None:
    """The recorded ``helm upgrade`` of ``charts/<chart>``, or None when there is none.

    A command is the line the fake ``helm`` logged: the arguments after the shell removed its
    quotes, joined by blanks. Splitting at blanks restores them; ``shlex`` would strip quotes
    and backslashes that belong to a value.
    """
    recorded = [
        words
        for words in map(str.split, commands)
        if words[:2] == ["helm", "upgrade"] and f"charts/{chart}" in words
    ]
    if not recorded:
        return None
    assert len(recorded) == 1, f"deploy.sh installs charts/{chart} more than once"
    words = iter(recorded[0][2:])
    positional: list[str] = []
    values: list[str] = []
    namespace = ""
    for word in words:
        if word in VALUE_OPTIONS:
            value = next(words)
            if not is_generated(value):
                values += [word, value]
        elif word == "--namespace":
            namespace = next(words)
        elif word in IGNORED_OPTIONS:
            next(words)
        elif not word.startswith("-"):
            positional.append(word)
        else:
            assert word in IGNORED_FLAGS, (
                f"deploy.sh passes {word} to helm upgrade, which this guard does not know. "
                "Add it to VALUE_OPTIONS if it changes the rendered objects, otherwise to "
                "IGNORED_OPTIONS (takes a value) or IGNORED_FLAGS."
            )
    release, _ = positional
    assert namespace, f"deploy.sh installs charts/{chart} without --namespace"
    return Upgrade(release, namespace, tuple(values))


def documents(result: subprocess.CompletedProcess[str], render: str) -> list[Manifest]:
    assert result.returncode == 0, f"the {render} fails: {result.stderr}"
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def render_both(root: Path, chart: str, upgrade: Upgrade) -> RenderedChart:
    production = helm_template(
        root / "charts" / chart,
        REQUIRED_VALUES.get(chart),
        release=upgrade.release,
        namespace=upgrade.namespace,
    )
    integration = subprocess.run(
        [
            *("helm", "template", upgrade.release, f"charts/{chart}"),
            *("--namespace", upgrade.namespace, *upgrade.values),
        ],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )
    return RenderedChart(
        chart,
        documents(
            production,
            f"production render of charts/{chart} (a value that every deploy has to "
            "set belongs in REQUIRED_VALUES)",
        ),
        documents(integration, f"integration render of charts/{chart}"),
    )


def render_charts(
    root: Path, commands: Sequence[str]
) -> tuple[list[RenderedChart], list[str]]:
    """Both renders of every chart, and a problem for each chart that is never installed."""
    rendered: list[RenderedChart] = []
    problems: list[str] = []
    for path in sorted(root.glob("charts/*/Chart.yaml")):
        chart = path.parent.name
        upgrade = recorded_upgrade(commands, chart)
        if upgrade is None:
            problems.append(f"charts/{chart}: {NEVER_INSTALLED}")
        else:
            rendered.append(render_both(root, chart, upgrade))
    return rendered, problems


def by_identity(manifests: list[Manifest]) -> dict[tuple[str, str], Manifest]:
    objects = {(item["kind"], item["metadata"]["name"]): item for item in manifests}
    assert len(objects) == len(manifests), "two objects share their kind and name"
    return objects


def object_problems(charts: list[RenderedChart], exemptions: Exemptions) -> list[str]:
    """Objects that only one render has, and exemptions that no longer apply."""
    problems: list[str] = []
    exempt = {(item.kind, item.name) for item in exemptions.objects}
    missing: set[tuple[str, str]] = set()
    present: set[tuple[str, str]] = set()
    for chart in charts:
        integration = by_identity(chart.integration)
        present |= integration.keys()
        production = by_identity(chart.production)
        problems += [
            f"{'/'.join(identity)}: charts/{chart.name} {NOT_PRODUCTION}"
            for identity in integration
            if identity not in production
        ]
        for identity in production:
            if identity in integration:
                continue
            missing.add(identity)
            if identity not in exempt:
                problems.append(f"{'/'.join(identity)}: charts/{chart.name} {NOT_RUN}")
    for identity in sorted(exempt - missing):
        state = (
            "the integration run deploys it"
            if identity in present
            else "no chart deploys it by default"
        )
        problems.append(f"{'/'.join(identity)}: {STALE} {state}")
    return problems


def field(document: Manifest, path: str) -> object:
    value: Any = document
    for key in path.split("."):
        value = (value or {}).get(key)
    return value


def compared_parts(document: Manifest) -> dict[str, object]:
    """The parts of an object that both renders must share, by the name a message shows."""
    parts = {
        path: field(document, path) for path in KIND_FIELDS.get(document["kind"], ())
    }
    for template in all_pod_templates([document]):
        pod = template["spec"]
        parts["spec.replicas"] = field(document, "spec.replicas")
        parts |= {f"pod {name}": pod.get(name) for name in POD_FIELDS}
        parts["pod hostPath volumes"] = [
            volume for volume in pod.get("volumes") or [] if "hostPath" in volume
        ]
        for key, label in (
            ("initContainers", "init container"),
            ("containers", "container"),
        ):
            containers = pod.get(key) or []
            parts[f"set of {label}s"] = sorted(item["name"] for item in containers)
            for container in containers:
                where = f"{label} {container['name']}"
                parts[f"{where} image"] = FIRST_PARTY_TAG.sub(r"\1", container["image"])
                parts |= {
                    f"{where} {name}": container.get(name) for name in CONTAINER_FIELDS
                }
    return parts


def difference(production: object, integration: object) -> str:
    before, after = (
        yaml.safe_dump(part).splitlines() for part in (production, integration)
    )
    lines = difflib.unified_diff(
        before, after, "production", "integration", lineterm=""
    )
    return "\n".join(lines)


def difference_problems(charts: list[RenderedChart]) -> list[str]:
    """Objects that integration runs in another form than production."""
    problems: list[str] = []
    for chart in charts:
        integration = by_identity(chart.integration)
        for identity, document in by_identity(chart.production).items():
            if identity not in integration:
                continue
            expected = compared_parts(document)
            actual = compared_parts(integration[identity])
            # A container that one side lacks is reported once, through the names.
            problems += [
                f"{'/'.join(identity)}: {part} {DIFFERS}\n"
                f"{difference(expected[part], actual[part])}"
                for part in expected
                if part in actual and expected[part] != actual[part]
            ]
    return problems


def compare(charts: list[RenderedChart], exemptions: Exemptions) -> list[str]:
    return [*object_problems(charts, exemptions), *difference_problems(charts)]


def coverage_problems(root: Path, commands: Sequence[str]) -> list[str]:
    exemptions = read_exemptions(root / EXEMPTIONS_FILE)
    charts, problems = render_charts(root, commands)
    return problems + compare(charts, exemptions)


def report(problems: list[str]) -> str:
    advice = [
        text
        for reason, text in ADVICE.items()
        if any(reason in problem for problem in problems)
    ]
    return "\n\n" + "\n".join(problems) + "\n\n" + "\n".join(advice)


@pytest.fixture(scope="module")
def commands(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    return integration_commands(tmp_path_factory.mktemp("recorded"), ci_profile())


def test_the_integration_run_covers_every_default_object(commands: list[str]) -> None:
    problems = coverage_problems(REPO_ROOT, commands)
    assert not problems, report(problems)


# What helm template answers differently than an install: the cluster's API versions, and
# whether the release exists. ``lookup`` is not listed: it returns nothing without a cluster,
# and the templates that use it must render the same objects either way.
RENDER_DEPENDENT = re.compile(r"\.Capabilities\b|\.Release\.Is(?:Upgrade|Install)\b")


@pytest.mark.parametrize(
    ("text", "found"),
    [
        ('{{ if .Capabilities.APIVersions.Has "x/v1" }}', True),
        ("{{ if $.Capabilities.KubeVersion.Minor }}", True),
        ("{{- if .Release.IsUpgrade }}", True),
        ("{{ if not $.Release.IsInstall }}", True),
        ('{{ lookup "v1" "Secret" .Release.Namespace "x" }}', False),
        ("{{ .Release.Name }}-{{ .Release.Service }}", False),
    ],
)
def test_the_cluster_dependent_template_names_are_found(text: str, found: bool) -> None:
    assert bool(RENDER_DEPENDENT.search(text)) is found


def test_no_chart_template_depends_on_the_cluster_it_is_rendered_for() -> None:
    """The guard renders without a cluster, so such a template would escape it."""
    templates = REPO_ROOT.glob("charts/*/templates/**/*.*")
    assert [
        str(path) for path in templates if RENDER_DEPENDENT.search(path.read_text())
    ] == []


# --- Positive controls: each change makes the guard fail, for its own reason ----------


@pytest.fixture
def inputs(tmp_path: Path) -> Path:
    """A copy of everything the guard reads besides the recorded commands."""
    shutil.copytree(REPO_ROOT / "charts", tmp_path / "charts")
    shutil.copytree(
        REPO_ROOT / "tests/integration/tailnet", tmp_path / "tests/integration/tailnet"
    )
    shutil.copy(REPO_ROOT / EXEMPTIONS_FILE, tmp_path / EXEMPTIONS_FILE)
    return tmp_path


def append(path: Path, text: str) -> None:
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def reasons(problems: list[str], reason: str) -> set[str]:
    """The objects of the problems that give ``reason``."""
    return {item.partition(": ")[0] for item in problems if reason in item}


def test_guard_reports_an_ingress_that_integration_switches_off(
    inputs: Path, commands: list[str]
) -> None:
    enabled = "--set caddyTailscale.enabled=true"
    assert any(enabled in command for command in commands)
    disabled = [
        command.replace(enabled, "--set caddyTailscale.enabled=false")
        for command in commands
    ]
    missing = reasons(coverage_problems(inputs, disabled), NOT_RUN)
    assert "Deployment/platform-caddy-tailscale" in missing
    assert all("caddy" in name or "tailscale" in name for name in missing), missing


def test_guard_reports_the_profile_without_the_temporal_server(
    inputs: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    recorded = integration_commands(tmp_path_factory.mktemp("recorded"), "kind")
    missing = reasons(coverage_problems(inputs, recorded), NOT_RUN)
    assert {
        f"Deployment/platform-temporal-{role}"
        for role in ("frontend", "history", "matching", "worker")
    } <= missing
    assert all("temporal" in name for name in missing), missing


@pytest.mark.parametrize(
    "edit",
    [
        ('deploy.sh" deploy\n', 'deploy.sh" deploy -- --set frontend.enabled=false\n'),
        (
            "export MOCK_TAILNET=true",
            'export MOCK_TAILNET=true DEPLOY_VALUES="$ROOT/tests/integration/extra.yaml"',
        ),
    ],
    ids=["helm-option", "values-file"],
)
def test_guard_reports_a_workload_that_the_integration_script_switches_off(
    inputs: Path, tmp_path_factory: pytest.TempPathFactory, edit: tuple[str, str]
) -> None:
    (inputs / "tests/integration/extra.yaml").write_text(
        "frontend:\n  enabled: false\n", encoding="utf-8"
    )
    recorded = integration_commands(
        tmp_path_factory.mktemp("recorded"), ci_profile(), edit
    )
    missing = reasons(coverage_problems(inputs, recorded), NOT_RUN)
    assert "Deployment/platform-frontend" in missing
    assert all("frontend" in name for name in missing), missing


def test_guard_names_the_list_for_an_unknown_generated_values_file() -> None:
    command = f"helm upgrade p charts/platform -f {GENERATED_DIRECTORY}new.Ab12"
    with pytest.raises(AssertionError, match="GENERATED_VALUES"):
        recorded_upgrade([command], "platform")


def test_guard_keeps_quotes_and_backslashes_of_the_recorded_values() -> None:
    """The log holds the words after the shell removed its quotes, so none is left to strip."""
    command = (
        'helm upgrade p charts/platform --namespace n --set-json x=["age1"] '
        r"--set y=a\,b --set-string z=it's"
    )
    upgrade = recorded_upgrade([command], "platform")
    assert upgrade is not None
    assert upgrade.values == (
        *("--set-json", 'x=["age1"]'),
        *("--set", r"y=a\,b"),
        *("--set-string", "z=it's"),
    )


def test_guard_reports_a_new_workload_that_the_kind_values_disable(
    inputs: Path, commands: list[str]
) -> None:
    platform = inputs / "charts/platform"
    schema = json.loads((platform / "values.schema.json").read_text(encoding="utf-8"))
    schema["properties"]["extra"] = {"type": "object"}
    (platform / "values.schema.json").write_text(json.dumps(schema), encoding="utf-8")
    append(platform / "values.yaml", "\nextra:\n  enabled: true\n")
    append(platform / "values-kind.yaml", "\nextra:\n  enabled: false\n")
    (platform / "templates/extra.yaml").write_text(
        "{{- if .Values.extra.enabled }}\n"
        "apiVersion: apps/v1\n"
        "kind: Deployment\n"
        "metadata:\n"
        "  name: extra\n"
        "spec:\n"
        "  template:\n"
        "    spec:\n"
        "      containers: [{name: extra, image: registry.example/extra:1}]\n"
        "{{- end }}\n",
        encoding="utf-8",
    )
    (problem,) = coverage_problems(inputs, commands)
    assert problem == f"Deployment/extra: charts/platform {NOT_RUN}"
    assert problem in report([problem])
    assert f"[[object]] entry to {EXEMPTIONS_FILE}" in report([problem])


def test_guard_reports_an_object_that_only_integration_has(
    rendered: list[RenderedChart],
) -> None:
    charts = copy.deepcopy(rendered)
    policy: Manifest = {
        "kind": "NetworkPolicy",
        "metadata": {"name": "allow"},
        "spec": {},
    }
    charts[0].integration.append(policy)
    (problem,) = object_problems(charts, read_exemptions(REPO_ROOT / EXEMPTIONS_FILE))
    assert problem == f"NetworkPolicy/allow: charts/{charts[0].name} {NOT_PRODUCTION}"
    assert "outside the chart" in report([problem])


def test_guard_reports_a_chart_that_is_never_installed(
    inputs: Path, commands: list[str]
) -> None:
    (inputs / "charts/third").mkdir()
    (inputs / "charts/third/Chart.yaml").write_text(
        "apiVersion: v2\nname: third\nversion: 0.0.1\n", encoding="utf-8"
    )
    (problem,) = coverage_problems(inputs, commands)
    assert problem == f"charts/third: {NEVER_INSTALLED}"


@pytest.mark.parametrize(
    ("kind", "name", "state"),
    [
        ("Deployment", "gone", "no chart deploys it by default"),
        (
            "Deployment",
            "platform-frontend",
            "the integration run deploys it",
        ),
    ],
)
def test_guard_reports_a_stale_exemption(
    inputs: Path, commands: list[str], kind: str, name: str, state: str
) -> None:
    append(
        inputs / EXEMPTIONS_FILE,
        f'\n[[object]]\nkind = "{kind}"\nname = "{name}"\nreason = "r"\nowner = "2.1"\n',
    )
    (problem,) = coverage_problems(inputs, commands)
    assert problem == f"{kind}/{name}: {STALE} {state}"


def test_guard_rejects_an_exemption_without_an_owner(
    inputs: Path, commands: list[str]
) -> None:
    entries = len(read_exemptions(inputs / EXEMPTIONS_FILE).objects)
    append(
        inputs / EXEMPTIONS_FILE,
        '\n[[object]]\nkind = "Deployment"\nname = "extra"\nreason = "r"\n',
    )
    with pytest.raises(
        ReleaseError, match=rf"\[\[object\]\] #{entries + 1}: missing owner"
    ):
        coverage_problems(inputs, commands)


@pytest.fixture(scope="module")
def rendered(commands: list[str]) -> list[RenderedChart]:
    return render_charts(REPO_ROOT, commands)[0]


CADDY = "Deployment/platform-caddy-tailscale"
CONTAINER = "spec.template.spec.containers.0"
SCHEMA_JOB = "Job/platform-temporal-schema-1"


@pytest.mark.parametrize(
    ("name", "path", "value", "part"),
    [
        (CADDY, "spec.replicas", 0, "spec.replicas"),
        *(
            (CADDY, f"spec.template.spec.{name}", "changed", f"pod {name}")
            for name in POD_FIELDS
        ),
        (
            CADDY,
            "spec.template.spec.volumes",
            [{"name": "host", "hostPath": {"path": "/"}}],
            "pod hostPath volumes",
        ),
        *(
            (CADDY, f"{CONTAINER}.{name}", ["changed"], f"container caddy {name}")
            for name in CONTAINER_FIELDS
        ),
        # A changed tag of a third-party image, and another repository of our own.
        (
            "Deployment/platform-langfuse",
            f"{CONTAINER}.image",
            "docker.io/langfuse/langfuse:other",
            "container langfuse image",
        ),
        (
            CADDY,
            f"{CONTAINER}.image",
            "ghcr.io/agent-director/caddy:integration",
            "container caddy image",
        ),
        # A container that only production has.
        (CADDY, "spec.template.spec.containers", [], "set of containers"),
        (
            SCHEMA_JOB,
            "spec.template.spec.initContainers",
            [],
            "set of init containers",
        ),
        (
            SCHEMA_JOB,
            "spec.template.spec.initContainers.0.securityContext",
            {},
            "init container setup-default-store securityContext",
        ),
        (
            "NetworkPolicy/platform-workers-netpol",
            "spec.egress",
            [{}],
            "spec",
        ),
        ("Service/platform-frontend", "spec.type", "NodePort", "spec.type"),
        ("Role/agent-substrate-workload-manager", "rules", [], "rules"),
        ("ClusterRole/agent-substrate-pod-observer", "rules", [], "rules"),
        *(
            (name, field, "changed", field)
            for name in (
                "RoleBinding/agent-substrate-workload-manager-binding",
                "ClusterRoleBinding/agent-substrate-pod-observer-binding",
            )
            for field in ("roleRef", "subjects")
        ),
    ],
)
def test_guard_reports_a_difference_between_the_renders(
    rendered: list[RenderedChart], name: str, path: str, value: object, part: str
) -> None:
    charts = copy.deepcopy(rendered)
    (target,) = (
        document
        for chart in charts
        for identity, document in by_identity(chart.integration).items()
        if "/".join(identity) == name
    )
    *parents, last = path.split(".")
    for key in parents:
        target = target[int(key)] if isinstance(target, list) else target[key]
    target[last] = value
    (problem,) = compare(charts, read_exemptions(REPO_ROOT / EXEMPTIONS_FILE))
    assert problem.startswith(f"{name}: {part} {DIFFERS}\n")


# --- Containers that integration tests start themselves ---------------------------------


# Commands on a container that already runs. Extend this for others that start nothing.
DOCKER_COMMANDS = {"port", "logs", "rm"}


def docker_starts(source: str) -> list[int]:
    """Lines that may start a container: ``docker`` with any command not listed above."""
    nodes = list(ast.walk(ast.parse(source)))
    # A docstring is an expression statement: it may mention docker, and starts nothing.
    allowed = {node.value for node in nodes if isinstance(node, ast.Expr)}
    for node in nodes:
        if isinstance(node, ast.Call | ast.List | ast.Tuple):
            items = node.args if isinstance(node, ast.Call) else node.elts
            allowed |= {
                item
                for item, following in pairwise(items)
                if isinstance(following, ast.Constant)
                and following.value in DOCKER_COMMANDS
            }
    return sorted(
        node.lineno
        for node in nodes
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and node not in allowed
        and re.search(r"^docker$|\bdocker\s+(container\s+)?(run|create)\b", node.value)
    )


@pytest.mark.parametrize(
    "source",
    [
        'run_tool("docker", "run", image)',
        'run_tool("docker", "create", image)',
        'run_tool("docker", "container", "run", image)',
        'run_tool("docker", *flags, "run", image)',
        'subprocess.run(["docker", "run", image], check=True)',
        'command = ["docker"] + ["run", image]',
        'subprocess.run(f"docker run {image}", shell=True)',
    ],
)
def test_docker_starts_finds_every_spelling(source: str) -> None:
    assert docker_starts(source) == [1]


def test_docker_starts_ignores_docstrings() -> None:
    assert (
        docker_starts('"""Like docker run."""\ndef f():\n    """docker run"""\n') == []
    )


def test_integration_tests_start_containers_only_with_the_chart_security() -> None:
    directory = REPO_ROOT / "tests/integration"
    found = {
        str(path.relative_to(directory)): docker_starts(
            path.read_text(encoding="utf-8")
        )
        for path in directory.rglob("*.py")
    }
    # The helper itself must be found, or the search has stopped working.
    assert found.pop("container_security.py")
    loose = {name: lines for name, lines in found.items() if lines}
    assert not loose, (
        f"docker outside container_security.py: {loose}. Start containers with "
        "run_hardened, which applies the security settings of the workload in the chart. "
        "A command that starts nothing belongs in DOCKER_COMMANDS."
    )
