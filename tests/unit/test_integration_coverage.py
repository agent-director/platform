"""The integration cluster must run what the charts deploy by default.

Every chart is rendered twice: with its defaults, as in production, and with the options
that ``test-integration.sh`` and ``deploy.sh`` pass to Helm in CI. An object that only the
first render has is never tested. One that only the second has, or that differs, lets the
tests pass on something production does not run. These tests never deploy or run containers.
"""

import ast
import copy
import difflib
import functools
import json
import re
import shutil
import subprocess
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import image_policy, mock_tailnet
from scripts.release import Exemptions, ReleaseError, read_exemptions
from tests.integration.conftest import REPO_ROOT
from tests.unit.test_chart_contracts import (
    Manifest,
    Setting,
    helm_template,
    image_references,
)
from tests.unit.test_image_inventory import OPERATOR_VALUES, document_images, pod_images
from tests.unit.test_release_contracts import all_pod_templates, integration_steps
from tests.unit.test_scripts import ScriptHarness

EXEMPTIONS_FILE = "tests/integration/coverage-exemptions.toml"
# Values that every production deploy has to set, by chart. Never add a value here that
# switches something off: the guard would no longer ask for it.
REQUIRED_VALUES: dict[str, dict[str, Setting]] = {
    "platform": {"caddyTailscale.tailnet": "example.ts.net"},
}
# Values files that deploy.sh generates in this directory and deletes again. The renders that are
# compared here do without the ones listed. The first two hold only generated names and secrets.
# The third holds the list and the namespaces of the image policy, which have tests of their own
# below.
GENERATED_DIRECTORY = ".cache/deploy/"
GENERATED_VALUES = ("private-values.", "substrate-values.", "image-policy-values.")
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
ADMISSION_POLICY = "ValidatingAdmissionPolicy"
ADMISSION_BINDING = "ValidatingAdmissionPolicyBinding"
# The list of images is what differs between a kind deploy and production, and so does its
# revision in the message of the refusal. The rest of the policy must be equal.
LIST_VARIABLE = "approved"
REVISION = re.compile(r"\(list [0-9a-f]{12}\)")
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
NOT_COVERED = "is not a namespace of the image policy"
NOT_APPROVED = "is not on the list of the image policy"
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
    NOT_COVERED: (
        "The policy does not check pods there. Render the chart for `local-list` in "
        "build_image_policy_values of tools/scripts/deploy.sh, which covers the namespaces of "
        "every chart that it reads, and give `local-list` a release namespace of its own with "
        "--namespace. Add a namespace that a default deploy uses to "
        "charts/image-policy/values.yaml too."
    ),
    NOT_APPROVED: (
        "The policy refuses the pod. Add a third-party image to "
        "charts/image-policy/files/third-party-images.yaml. An image of our own is listed "
        "with IMAGE_TAG when tools/scripts/images.py finds its Dockerfile, so its chart must "
        "use that tag."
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
    harness.add_own_images()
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


def admission_parts(document: Manifest) -> dict[str, object]:
    """The whole spec of the image policy or its binding, without the list of images.

    A kind-only weakening, such as another failure policy, other rules or other actions, must
    fail the guard. Only the value of the variable ``approved`` and the revision in the message
    of the refusal may differ, because they come from the list.
    """
    spec: dict[str, Any] = copy.deepcopy(document["spec"])
    parts: dict[str, object] = {"spec keys": sorted(spec)}
    if document["kind"] == ADMISSION_POLICY:
        variables = spec.pop("variables", None) or []
        parts["set of variables"] = [variable["name"] for variable in variables]
        parts |= {
            f"variable {variable['name']}": variable
            for variable in variables
            if variable["name"] != LIST_VARIABLE
        }
        parts["spec.validations"] = [
            {
                key: REVISION.sub("(list REVISION)", value)
                if key == "messageExpression"
                else value
                for key, value in validation.items()
            }
            for validation in spec.pop("validations", None) or []
        ]
    parts |= {f"spec.{key}": value for key, value in spec.items()}
    return parts


def compared_parts(document: Manifest) -> dict[str, object]:
    """The parts of an object that both renders must share, by the name a message shows."""
    parts = {
        path: field(document, path) for path in KIND_FIELDS.get(document["kind"], ())
    }
    if document["kind"] in (ADMISSION_POLICY, ADMISSION_BINDING):
        parts |= admission_parts(document)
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


# The one use that is allowed: the image policy refuses an upgrade without its list of images,
# because Helm drops the values of the earlier release as soon as a value is given. The branch
# only fails and renders nothing, so it cannot change an object. The text must be the helper's
# in charts/image-policy/templates/_helpers.tpl, word for word.
REFUSE_EMPTY_LIST = (
    "{{- if and .Release.IsUpgrade (not .Values.firstPartyImages) -}}\n"
    '{{- fail "firstPartyImages is empty on an upgrade; pass the generated values file '
    '(see charts/image-policy/README.md)" -}}\n'
    "{{- end -}}\n"
)


def cluster_dependent(chart: str, text: str) -> bool:
    """Whether a template of ``chart`` reads what only a cluster answers.

    The helper of the image policy is removed once, and only for that chart.
    """
    if chart == "image-policy":
        text = text.replace(REFUSE_EMPTY_LIST, "", 1)
    return RENDER_DEPENDENT.search(text) is not None


@pytest.mark.parametrize(
    ("chart", "text", "found"),
    [
        ("image-policy", REFUSE_EMPTY_LIST, False),
        (
            "image-policy",
            f'{{{{- define "x" -}}}}\n{REFUSE_EMPTY_LIST}{{{{- end -}}}}\n',
            False,
        ),
        ("platform", REFUSE_EMPTY_LIST, True),
        ("agent-substrate", REFUSE_EMPTY_LIST, True),
        ("image-policy", REFUSE_EMPTY_LIST * 2, True),
        (
            "image-policy",
            REFUSE_EMPTY_LIST + "{{ if .Release.IsUpgrade }}x{{ end }}",
            True,
        ),
        (
            "image-policy",
            REFUSE_EMPTY_LIST + "{{ if .Release.IsInstall }}x{{ end }}",
            True,
        ),
        ("image-policy", REFUSE_EMPTY_LIST + "{{ .Capabilities.KubeVersion }}", True),
        # An object in the branch, an else, another condition and another message.
        (
            "image-policy",
            REFUSE_EMPTY_LIST.replace("{{- fail", "kind: Secret\n{{- fail"),
            True,
        ),
        (
            "image-policy",
            REFUSE_EMPTY_LIST.replace(
                "{{- end -}}", "{{- else -}}\nkind: Secret\n{{- end -}}"
            ),
            True,
        ),
        (
            "image-policy",
            REFUSE_EMPTY_LIST.replace(
                "(not .Values.firstPartyImages)", "(not .Values.other)"
            ),
            True,
        ),
        ("image-policy", REFUSE_EMPTY_LIST.replace("is empty", "is full"), True),
    ],
    ids=[
        "the helper",
        "the helper in a define",
        "the helper in the platform chart",
        "the helper in the substrate chart",
        "the helper twice",
        "a second IsUpgrade",
        "IsInstall",
        "Capabilities",
        "an object in the branch",
        "an else",
        "another condition",
        "another message",
    ],
)
def test_only_the_helper_of_the_image_policy_may_read_the_release_state(
    chart: str, text: str, found: bool
) -> None:
    assert cluster_dependent(chart, text) is found


def test_the_exception_is_the_text_of_the_helper_of_the_image_policy() -> None:
    helpers = (REPO_ROOT / "charts/image-policy/templates/_helpers.tpl").read_text()
    assert helpers.count(REFUSE_EMPTY_LIST) == 1


def test_no_chart_template_depends_on_the_cluster_it_is_rendered_for() -> None:
    """The guard renders without a cluster, so such a template would escape it."""
    templates = REPO_ROOT.glob("charts/*/templates/**/*.*")
    assert [
        str(path)
        for path in templates
        if cluster_dependent(
            path.relative_to(REPO_ROOT / "charts").parts[0], path.read_text()
        )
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
POLICY = f"{ADMISSION_POLICY}/image-policy-approved-images"
BINDING = f"{ADMISSION_BINDING}/image-policy-approved-images"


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
        # The image policy: each part of its spec that only a kind deploy could weaken.
        (POLICY, "spec.failurePolicy", "Ignore", "spec.failurePolicy"),
        (POLICY, "spec.matchConstraints.resourceRules", [], "spec.matchConstraints"),
        (POLICY, "spec.matchConstraints.matchPolicy", "Exact", "spec.matchConstraints"),
        (POLICY, "spec.matchConditions", [], "spec.matchConditions"),
        (POLICY, "spec.validations.1.expression", "true", "spec.validations"),
        (POLICY, "spec.validations.0.message", "changed", "spec.validations"),
        (POLICY, "spec.validations.1.messageExpression", "'x'", "spec.validations"),
        (POLICY, "spec.variables.1.expression", "[]", "variable raw"),
        (POLICY, "spec.variables.2.expression", "[]", "variable refs"),
        (POLICY, "spec.variables", [], "set of variables"),
        (POLICY, "spec.paramKind", {"kind": "Other"}, "spec keys"),
        (BINDING, "spec.policyName", "other", "spec.policyName"),
        (BINDING, "spec.validationActions", ["Audit"], "spec.validationActions"),
        (BINDING, "spec.matchResources.namespaceSelector", {}, "spec.matchResources"),
        (
            BINDING,
            "spec.matchResources.objectSelector",
            {"x": "y"},
            "spec.matchResources",
        ),
        (BINDING, "spec.paramRef", {"name": "x"}, "spec keys"),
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


def test_guard_accepts_the_list_and_the_revision_that_a_kind_deploy_changes(
    rendered: list[RenderedChart],
) -> None:
    charts = copy.deepcopy(rendered)
    target = by_identity(
        next(chart for chart in charts if chart.name == "image-policy").integration
    )[(ADMISSION_POLICY, "image-policy-approved-images")]
    target["spec"]["variables"][0]["expression"] = "['a']"
    validation = target["spec"]["validations"][1]
    validation["messageExpression"] = REVISION.sub(
        "(list 000000000000)", validation["messageExpression"]
    )
    assert compare(charts, read_exemptions(REPO_ROOT / EXEMPTIONS_FILE)) == []


# --- The image policy covers every image and namespace of the integration run ------------

POLICY_RELEASE = "image-policy"
# The IMAGE_TAG that integration_commands gives the deploy.
INTEGRATION_TAG = "integration"


def normalised(reference: str) -> str:
    """A reference as the policy compares it: a tag in front of a digest is dropped."""
    if "@" not in reference:
        return reference
    name, digest = reference.split("@", 1)
    if name.rfind(":") > name.rfind("/"):
        name = name[: name.rfind(":")]
    return f"{name}@{digest}"


def rendered_policy(
    root: Path, values_files: Sequence[Path] = ()
) -> image_policy.Policy:
    """The policy and binding of the real chart with these values files."""
    result = subprocess.run(
        [
            *("helm", "template", POLICY_RELEASE, "charts/image-policy"),
            *("--namespace", POLICY_RELEASE),
            *(word for path in values_files for word in ("-f", str(path))),
        ],
        cwd=root,
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    documents = [item for item in yaml.safe_load_all(result.stdout) if item]
    policy, binding = image_policy.rendered_pair(documents, POLICY_RELEASE)
    return image_policy.parse_policy(policy, binding, POLICY_RELEASE)


@functools.cache
def integration_renders(
    root: Path, commands: tuple[str, ...]
) -> dict[str, list[Manifest]]:
    """The integration render of every chart that the recorded deploy installs.

    The deploy gives the substrate chart its image tag in a generated values file, which the
    guard cannot read, so the render of that chart gets the tag here.
    """
    renders = {
        chart.name: chart.integration for chart in render_charts(root, commands)[0]
    }
    substrate = recorded_upgrade(commands, "agent-substrate")
    assert substrate is not None
    renders["agent-substrate"] = documents(
        subprocess.run(
            [
                *("helm", "template", substrate.release, "charts/agent-substrate"),
                *("--namespace", substrate.namespace, *substrate.values),
                *("--set", f"global.image.tag={INTEGRATION_TAG}"),
            ],
            cwd=root,
            text=True,
            capture_output=True,
            check=False,
        ),
        "integration render of charts/agent-substrate with the image tag",
    )
    return renders


def release_namespaces(commands: Sequence[str]) -> dict[str, str]:
    """The namespace of every release that the run installs, except the policy's own.

    The policy's release has no pod, and every other object of it belongs to the cluster.
    """
    return {
        words[3]: words[words.index("--namespace") + 1]
        for words in map(str.split, commands)
        if words[:3] == ["helm", "upgrade", "--install"] and words[3] != POLICY_RELEASE
    }


@dataclass(frozen=True)
class Starter:
    """Something that starts pods, the namespace it starts them in, and their images."""

    owner: str
    namespace: str
    images: frozenset[str]


def pod_starters(root: Path, commands: tuple[str, ...]) -> list[Starter]:
    """Whatever starts a pod in the run: in the charts, the operator's values and the mock."""
    operator = image_references(
        yaml.safe_load((root / "charts" / OPERATOR_VALUES).read_text())
    )
    provider = recorded_upgrade(commands, "postgres-operator-rbac")
    assert provider is not None
    starters = [
        Starter(f"{OPERATOR_VALUES} {key}", provider.namespace, frozenset({image}))
        for key, image in operator.items()
    ]
    for chart, manifests in integration_renders(root, commands).items():
        upgrade = recorded_upgrade(commands, chart)
        assert upgrade is not None
        for document in manifests:
            if images := document_images(document, operator):
                metadata = document["metadata"]
                starters.append(
                    Starter(
                        f"charts/{chart} {document['kind']}/{metadata['name']}",
                        metadata.get("namespace", upgrade.namespace),
                        frozenset(images),
                    )
                )
    # The mock's pods; its client pod runs the platform's own ingress image.
    ingress = f"ghcr.io/agent-director/caddy-tailscale:{INTEGRATION_TAG}"
    for path in sorted(mock_tailnet.MANIFESTS.glob("*.yaml")):
        for document in yaml.safe_load_all(path.read_text()):
            if document and (images := pod_images(document)):
                metadata = document["metadata"]
                starters.append(
                    Starter(
                        f"{path.name} {document['kind']}/{metadata['name']}",
                        metadata.get("namespace", mock_tailnet.NAMESPACE),
                        frozenset(
                            ingress
                            if image == mock_tailnet.PLACEHOLDER_IMAGE
                            else image
                            for image in images
                        ),
                    )
                )
    return starters


def namespace_problems(
    root: Path, commands: tuple[str, ...], covered: Collection[str]
) -> list[str]:
    """Every namespace of a pod, a Namespace object or a release that is not covered."""
    used = {(item.owner, item.namespace) for item in pod_starters(root, commands)}
    used |= {
        (f"release {release}", namespace)
        for release, namespace in release_namespaces(commands).items()
    }
    for chart, manifests in integration_renders(root, commands).items():
        names = (
            item["metadata"]["name"]
            for item in manifests
            if item["kind"] == "Namespace"
        )
        used |= {(f"charts/{chart} Namespace/{name}", name) for name in names}
    return [
        f"{owner}: {namespace} {NOT_COVERED}"
        for owner, namespace in sorted(used)
        if namespace not in covered
    ]


def image_problems(
    root: Path, commands: tuple[str, ...], approved: Collection[str]
) -> list[str]:
    return sorted(
        f"{item.owner}: {image} {NOT_APPROVED}"
        for item in pod_starters(root, commands)
        for image in item.images
        if normalised(image) not in approved
    )


def policy_of_the_run(
    root: Path, commands: tuple[str, ...], directory: Path
) -> image_policy.Policy:
    """The policy that the deploy of the recorded run installs: its files and its list."""
    renders = integration_renders(root, commands)
    names = {
        chart: recorded_upgrade(commands, chart)
        for chart in ("platform", "agent-substrate", "postgres-operator-rbac")
    }
    platform, substrate, provider = (names[chart] for chart in names)
    assert platform and substrate and provider
    # The two charts that build_image_policy_values renders for the list.
    values = image_policy.local_list(
        [*renders["platform"], *renders["agent-substrate"]],
        tag=INTEGRATION_TAG,
        platform_namespace=platform.namespace,
        substrate_namespace=substrate.namespace,
        operator_namespace=provider.namespace,
        extra=[mock_tailnet.NAMESPACE],
    )
    generated = directory / "image-policy-values.yaml"
    generated.write_text(json.dumps(values), encoding="utf-8")
    # The values files of the recorded upgrade, then the generated one, as the deploy passes them.
    upgrade = recorded_upgrade(commands, "image-policy")
    assert upgrade is not None
    files = [
        root / path
        for flag, path in zip(upgrade.values[::2], upgrade.values[1::2])
        if flag == "-f"
    ]
    return rendered_policy(root, [*files, generated])


@pytest.fixture(scope="module")
def kind_commands(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    return integration_commands(tmp_path_factory.mktemp("recorded"), "kind")


@pytest.fixture(params=["ci", "kind"])
def run_commands(
    request: pytest.FixtureRequest, commands: list[str], kind_commands: list[str]
) -> tuple[str, ...]:
    """The recorded deploy of the CI profile, and one of the kind profile."""
    return tuple(commands if request.param == "ci" else kind_commands)


def test_the_policy_of_a_deploy_covers_every_image_and_namespace_of_the_run(
    run_commands: tuple[str, ...], tmp_path: Path
) -> None:
    policy = policy_of_the_run(REPO_ROOT, run_commands, tmp_path)
    problems = [
        *namespace_problems(REPO_ROOT, run_commands, policy.namespaces),
        *image_problems(REPO_ROOT, run_commands, policy.approved),
    ]
    assert not problems, report(problems)


def test_the_real_renders_pass_the_image_check_of_the_deploy(
    run_commands: tuple[str, ...], tmp_path: Path
) -> None:
    policy = policy_of_the_run(REPO_ROOT, run_commands, tmp_path)
    renders = integration_renders(REPO_ROOT, run_commands)
    workloads = [*renders["platform"], *renders["agent-substrate"]]
    found = image_policy.workload_images(workloads)
    assert found <= set(policy.approved)
    for name in ("unified-api", "vikunja", "ateapi"):
        assert f"ghcr.io/agent-director/{name}:{INTEGRATION_TAG}" in found


def test_the_pods_are_found_where_the_run_starts_them(
    run_commands: tuple[str, ...],
) -> None:
    """If the search found nothing, the test above would pass for nothing."""
    starters = pod_starters(REPO_ROOT, run_commands)
    images = {image for item in starters for image in item.images}
    assert any(
        image.startswith("ghcr.io/agent-director/unified-api:") for image in images
    )
    assert any("headscale" in image for image in images)
    assert any("spilo" in image for image in images)
    for start in ("charts/agent-substrate ", "headscale.yaml ", OPERATOR_VALUES):
        assert any(item.owner.startswith(start) for item in starters), start
    assert mock_tailnet.NAMESPACE in {item.namespace for item in starters}


def test_an_image_that_the_list_does_not_hold_is_found_unapproved(
    run_commands: tuple[str, ...], tmp_path: Path
) -> None:
    approved = set(policy_of_the_run(REPO_ROOT, run_commands, tmp_path).approved)
    for name in ("unified-api", "caddy-tailscale"):
        entry = f"ghcr.io/agent-director/{name}:{INTEGRATION_TAG}"
        assert entry in approved
        missing = image_problems(REPO_ROOT, run_commands, approved - {entry})
        assert missing
        assert all(f": {entry} " in item for item in missing), missing


THIRD_IMAGE = "registry.example/third:1"


@pytest.mark.parametrize(
    ("release_namespace", "manifest", "problems"),
    [
        (
            "platform",
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "third", "namespace": "elsewhere"},
                "spec": {
                    "template": {
                        "spec": {"containers": [{"name": "c", "image": THIRD_IMAGE}]}
                    }
                },
            },
            [
                f"charts/third Deployment/third: elsewhere {NOT_COVERED}",
                f"charts/third Deployment/third: {THIRD_IMAGE} {NOT_APPROVED}",
            ],
        ),
        (
            "platform",
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "elsewhere"},
            },
            [f"charts/third Namespace/elsewhere: elsewhere {NOT_COVERED}"],
        ),
        (
            "elsewhere",
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "third"}},
            [f"release third: elsewhere {NOT_COVERED}"],
        ),
    ],
    ids=["pod", "Namespace object", "release"],
)
def test_a_new_chart_that_the_policy_does_not_know_is_reported(
    inputs: Path,
    commands: list[str],
    release_namespace: str,
    manifest: Manifest,
    problems: list[str],
) -> None:
    chart = inputs / "charts/third"
    (chart / "templates").mkdir(parents=True)
    (chart / "Chart.yaml").write_text("apiVersion: v2\nname: third\nversion: 0.0.1\n")
    (chart / "templates/third.yaml").write_text(json.dumps(manifest))
    install = (
        f"helm upgrade --install third charts/third --namespace {release_namespace}"
    )
    run = (*commands, install)
    policy = policy_of_the_run(inputs, run, inputs)
    found = [
        *namespace_problems(inputs, run, policy.namespaces),
        *image_problems(inputs, run, policy.approved),
    ]
    assert found == problems
    assert "build_image_policy_values" in report(found)
    assert ("third-party-images.yaml" in report(found)) is (len(problems) == 2)


def test_a_test_image_is_not_in_the_default_list_and_is_in_the_kind_list(
    run_commands: tuple[str, ...],
) -> None:
    headscale = "docker.io/headscale/headscale"
    default = rendered_policy(REPO_ROOT)
    kind = rendered_policy(REPO_ROOT, [Path("charts/image-policy/values-kind.yaml")])
    assert not [image for image in default.approved if image.startswith(headscale)]
    assert [image for image in kind.approved if image.startswith(headscale)]
    missing = image_problems(REPO_ROOT, run_commands, default.approved)
    assert any(headscale in item for item in missing)


def test_the_default_namespaces_are_those_of_the_default_renders(
    rendered: list[RenderedChart], commands: list[str]
) -> None:
    used = image_policy.workload_namespaces(
        [document for chart in rendered for document in chart.production],
        platform_namespace="platform",
        substrate_namespace="agent-substrate",
        operator_namespace="platform",
        defaults=(),
        extra=list(release_namespaces(commands).values()),
    )
    chart = image_policy.chart_namespaces(REPO_ROOT / "charts/image-policy")
    assert sorted(chart) == used
    assert sorted(rendered_policy(REPO_ROOT).namespaces) == used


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
