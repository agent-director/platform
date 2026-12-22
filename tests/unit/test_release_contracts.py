"""Contracts for release-managed artifacts: image tags, image labels and workflows."""

import re
import shlex
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.images import image_definitions
from tests.unit.test_chart_contracts import (
    Manifest,
    chart_path,
    pod_containers,
    pod_templates,
    render,
)
from tests.unit.test_scripts import ScriptHarness

ROOT = Path(__file__).absolute().parents[2]
FIRST_PARTY = "ghcr.io/agent-director/"
STATUS_KEY = "io.agent-director.status"
UPSTREAM_VERSION_KEY = "io.agent-director.upstream-version"
UPSTREAM_VERSION_LABEL = f'LABEL {UPSTREAM_VERSION_KEY}="${{AGENT_SUBSTRATE_VERSION}}"'
PLACEHOLDER_LABEL = f'LABEL {STATUS_KEY}="placeholder"'
PLATFORM_KIND_PROFILE = "values-kind.yaml"


def chart_values(chart: Path) -> dict[str, Any]:
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert isinstance(values, dict)
    return values


def first_party_mappings(node: object, path: str = "") -> Iterator[tuple[str, Any]]:
    """Yield every mapping whose repository is a first-party image, with its path."""
    if isinstance(node, dict):
        repository = node.get("repository")
        if isinstance(repository, str) and repository.startswith(FIRST_PARTY):
            yield path, node
        for key, child in node.items():
            yield from first_party_mappings(child, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from first_party_mappings(child, f"{path}[{index}]")


def all_pod_templates(documents: list[Manifest]) -> list[Manifest]:
    """Pod templates of every workload kind; the shared helper covers only Deployment and Job."""
    templates = list(pod_templates(documents).values())
    for document in documents:
        if document["kind"] in ("StatefulSet", "DaemonSet"):
            templates.append(document["spec"]["template"])
        elif document["kind"] == "CronJob":
            templates.append(document["spec"]["jobTemplate"]["spec"]["template"])
    return templates


def rendered_images(documents: list[Manifest]) -> list[str]:
    return [
        container["image"]
        for template in all_pod_templates(documents)
        for container in pod_containers(template)
    ]


def app_version(chart: Path) -> str:
    metadata = yaml.safe_load((chart / "Chart.yaml").read_text())
    return str(metadata["appVersion"])


@pytest.mark.parametrize("name", ["platform", "agent-substrate"])
def test_first_party_images_default_to_app_version(chart_dir: str, name: str) -> None:
    chart = chart_path(chart_dir, name)
    values = chart_values(chart)
    images = dict(first_party_mappings(values))
    assert images, f"no first-party image in {name} values"
    # Substrate images have no tag key and inherit global.image.tag.
    explicit = {path: image["tag"] for path, image in images.items() if "tag" in image}
    assert {path: tag for path, tag in explicit.items() if tag != ""} == {}
    if name == "agent-substrate":
        assert values["global"]["image"]["tag"] == ""


@pytest.mark.parametrize(
    ("name", "profiles"),
    [
        ("platform", ()),
        ("platform", (PLATFORM_KIND_PROFILE,)),
        ("agent-substrate", ()),
    ],
)
def test_rendered_first_party_images_use_the_chart_app_version(
    chart_dir: str, name: str, profiles: tuple[str, ...]
) -> None:
    chart = chart_path(chart_dir, name)
    documents = render(chart, values_files=[chart / profile for profile in profiles])
    images = rendered_images(documents)
    version = app_version(chart)
    first_party = [image for image in images if image.startswith(FIRST_PARTY)]
    assert first_party, f"no first-party image rendered for {name} {profiles}"
    wrong = [image for image in first_party if not image.endswith(f":{version}")]
    assert wrong == []
    assert [image for image in images if image.endswith((":latest", ":"))] == []


def enabling_settings(values: dict[str, Any], paths: list[str]) -> dict[str, bool]:
    """Settings that switch on every component on the way to the given image paths."""
    settings: dict[str, bool] = {}
    for path in paths:
        node: Any = values
        parts = path.split(".")
        for depth, part in enumerate(parts, start=1):
            node = node[part]
            if isinstance(node, dict) and node.get("enabled") is False:
                settings[".".join(parts[:depth]) + ".enabled"] = True
    return settings


def test_every_declared_platform_image_defaults_to_app_version_once_enabled(
    chart_dir: str,
) -> None:
    """A component that is off by default must not hide an empty or stale tag."""
    platform = chart_path(chart_dir, "platform")
    values = chart_values(platform)
    paths = [path for path, _ in first_party_mappings(values)]
    declared = {image["repository"] for _, image in first_party_mappings(values)}
    first_party = [
        image
        for image in rendered_images(render(platform, enabling_settings(values, paths)))
        if image.startswith(FIRST_PARTY)
    ]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    version = app_version(platform)
    assert [image for image in first_party if not image.endswith(f":{version}")] == []


def test_platform_image_tag_override_reaches_every_first_party_image(
    chart_dir: str,
) -> None:
    """deploy.sh and CI pin images through <component>.image.tag, so no image may ignore it."""
    platform = chart_path(chart_dir, "platform")
    values = chart_values(platform)
    paths = [path for path, _ in first_party_mappings(values)]
    declared = {image["repository"] for _, image in first_party_mappings(values)}
    settings = {
        **enabling_settings(values, paths),
        **{f"{path}.tag": "override" for path in paths},
    }
    first_party = [
        image
        for image in rendered_images(render(platform, settings))
        if image.startswith(FIRST_PARTY)
    ]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    assert [image for image in first_party if not image.endswith(":override")] == []


def test_substrate_image_tag_override_reaches_every_first_party_image(
    chart_dir: str,
) -> None:
    substrate = chart_path(chart_dir, "agent-substrate")
    declared = {
        image["repository"]
        for _, image in first_party_mappings(chart_values(substrate))
    }
    images = rendered_images(render(substrate, {"global.image.tag": "override"}))
    first_party = [image for image in images if image.startswith(FIRST_PARTY)]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    assert [image for image in first_party if not image.endswith(":override")] == []


def stage_blocks(dockerfile: str) -> dict[str, str]:
    """Map each stage alias (empty for an unnamed stage) to its instructions."""
    blocks: dict[str, str] = {}
    for block in re.split(r"^(?=FROM )", dockerfile, flags=re.MULTILINE)[1:]:
        alias = re.match(r"FROM .*? AS (\S+)", block)
        blocks[alias[1] if alias else ""] = block
    return blocks


def exported_stage(image: dict[str, str]) -> str:
    """Instructions of the stage an image is built from (an unnamed one is the last)."""
    blocks = stage_blocks((ROOT / image["path"]).read_text())
    return blocks[image["target"]] if image["target"] else list(blocks.values())[-1]


def logical_lines(text: str) -> list[str]:
    """Dockerfile instructions with line continuations joined and comments dropped."""
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        if not pending and (not raw.strip() or raw.lstrip().startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            pending += raw.rstrip()[:-1] + " "
            continue
        lines.append((pending + raw).strip())
        pending = ""
    return lines


def labels(text: str) -> list[tuple[str, str]]:
    """Every key=value pair of every LABEL instruction, in any quoting or grouping."""
    pairs: list[tuple[str, str]] = []
    for line in logical_lines(text):
        if line.upper().startswith("LABEL "):
            for token in shlex.split(line[len("LABEL ") :]):
                key, _, value = token.partition("=")
                pairs.append((key, value))
    return pairs


def mentioning(text: str, key: str) -> list[str]:
    return [line for line in logical_lines(text) if key in line]


def test_label_parser_reads_every_spelling() -> None:
    text = (
        "FROM scratch\n"
        "LABEL a=b\n"
        'LABEL a="b c" k=v\n'
        "LABEL x=y \\\n  z='w'\n"
        "# LABEL ignored=yes\n"
    )
    assert labels(text) == [
        ("a", "b"),
        ("a", "b c"),
        ("k", "v"),
        ("x", "y"),
        ("z", "w"),
    ]


def test_substrate_exports_label_upstream_version() -> None:
    images = [
        image
        for image in image_definitions(ROOT)
        if image["path"] == "images/agent-substrate/Dockerfile"
    ]
    assert images
    for image in images:
        stage = exported_stage(image)
        assert "ARG AGENT_SUBSTRATE_VERSION" in stage.splitlines(), image["name"]
        # Exactly one line, in the canonical spelling: the last label would win, and a
        # hardcoded value would break the single source of the upstream version.
        assert mentioning(stage, UPSTREAM_VERSION_KEY) == [UPSTREAM_VERSION_LABEL], (
            image["name"]
        )


def test_placeholder_labels() -> None:
    dockerfiles = {
        image["name"]: (ROOT / image["path"]).read_text()
        for image in image_definitions(ROOT)
    }
    placeholders = {
        image["name"]
        for image in image_definitions(ROOT)
        if (STATUS_KEY, "placeholder") in labels(exported_stage(image))
    }
    # When a placeholder graduates to a real image, update this set deliberately.
    assert placeholders == {"mcp-server", "relay"}
    statuses = {
        value
        for text in dockerfiles.values()
        for key, value in labels(text)
        if key == STATUS_KEY
    }
    assert statuses == {"placeholder"}
    for name, text in dockerfiles.items():
        assert set(mentioning(text, STATUS_KEY)) <= {PLACEHOLDER_LABEL}, name


# --- Workflow-wide contracts -------------------------------------------------

WORKFLOWS = ROOT / ".github/workflows"
# Workflows that build, release or scan images. Patterns that match no file yet are
# skipped, so each later workflow joins these contracts when it is added.
IMAGE_WORKFLOWS = (
    "build-push.yml",
    "_build-scan.yml",
    "_build-scan-push.yml",
    "release-*.yml",
    "image-security-scan.yml",
)
MISE_WORKFLOWS = (
    "build-push.yml",
    "_build-scan-push.yml",
    "release-*.yml",
    "image-security-scan.yml",
)
NO_CACHE_WORKFLOWS = (
    "_build-scan-push.yml",
    "release-*.yml",
    "image-security-scan.yml",
)


def discover(patterns: tuple[str, ...]) -> list[Path]:
    return sorted({path for pattern in patterns for path in WORKFLOWS.glob(pattern)})


def workflow_steps(path: Path) -> list[dict[str, Any]]:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    return [step for job in workflow["jobs"].values() for step in job.get("steps", ())]


def uses_action(step: dict[str, Any], action: str) -> bool:
    return str(step.get("uses", "")).startswith(action)


def test_workflow_discovery_finds_the_image_pipeline() -> None:
    names = {path.name for path in discover(IMAGE_WORKFLOWS)}
    assert {"build-push.yml", "_build-scan.yml", "_build-scan-push.yml"} <= names


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_checkouts_do_not_persist_credentials(path: Path) -> None:
    checkouts = [s for s in workflow_steps(path) if uses_action(s, "actions/checkout@")]
    assert [
        s
        for s in checkouts
        if s.get("with", {}).get("persist-credentials") is not False
    ] == []


@pytest.mark.parametrize("path", discover(MISE_WORKFLOWS), ids=lambda p: p.name)
def test_release_workflows_disable_mise_cache(path: Path) -> None:
    # The action's default is true.
    mise = [s for s in workflow_steps(path) if uses_action(s, "jdx/mise-action@")]
    assert [s for s in mise if s.get("with", {}).get("cache") is not False] == []


@pytest.mark.parametrize("path", discover(NO_CACHE_WORKFLOWS), ids=lambda p: p.name)
def test_release_workflows_use_no_actions_cache(path: Path) -> None:
    assert [s for s in workflow_steps(path) if uses_action(s, "actions/cache")] == []


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_run_blocks_never_expand_expressions(path: Path) -> None:
    """Values reach scripts through env:, never by expression text inside the script."""
    runs = [s["run"] for s in workflow_steps(path) if "run" in s]
    assert [run for run in runs if "${{" in run] == []


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_multi_line_run_blocks_fail_on_pipeline_errors(path: Path) -> None:
    """Without pipefail a failure on the left of a pipe is silently ignored."""
    runs = [s["run"] for s in workflow_steps(path) if "run" in s]
    unsafe = [
        run
        for run in runs
        if "\n" in run.strip() and not run.startswith("set -euo pipefail\n")
    ]
    assert unsafe == []


def test_image_pipeline_validates_with_bash_regex_not_grep() -> None:
    """grep accepts a multi-line value when any one line matches."""
    runs = [
        step["run"]
        for name in ("_build-scan-push.yml", "build-push.yml")
        for step in workflow_steps(WORKFLOWS / name)
        if "run" in step
    ]
    assert not any("grep" in run for run in runs)
    validations = [run for run in runs if "=~" in run]
    assert any(r"^[0-9a-f]{40}$" in run for run in validations)
    assert sum(r"^sha256:[0-9a-f]{64}$" in run for run in validations) == 2


# --- Integration registry mode -------------------------------------------------

TEST_INTEGRATION = ROOT / "tools/scripts/test-integration.sh"
UNIT_DIGEST = "sha256:" + "ab" * 32
CLUSTER_TOOLS = ("kubectl", "kind", "helm", "docker", "crane")


@pytest.fixture
def harness(tmp_path: Path) -> ScriptHarness:
    return ScriptHarness(tmp_path)


def registry_run(
    harness: ScriptHarness, digests: str | None, **env: str
) -> subprocess.CompletedProcess[str]:
    """Run registry mode; the harness image set is the single image `unit`.

    FAIL_STAGE=pytest stops a run that gets that far before the recording step,
    which the harness cannot execute.
    """
    harness.env.update(
        {"IMAGE_SOURCE": "registry", "IMAGE_TAG": "0.0.1", "FAIL_STAGE": "pytest"}
    )
    if digests is not None:
        digest_file = harness.root / "digests.tsv"
        digest_file.write_text(digests, encoding="utf-8")
        harness.env["IMAGE_DIGESTS_FILE"] = str(digest_file)
    harness.env.update(env)
    return harness.run("test-integration.sh", "owned-unit")


def cluster_calls(harness: ScriptHarness) -> list[str]:
    return [
        command
        for command in harness.commands
        if command.split(maxsplit=1)[0] in CLUSTER_TOOLS
    ]


def test_integration_registry_digest_validation_accepts_a_valid_file(
    harness: ScriptHarness,
) -> None:
    result = registry_run(harness, f"unit\t{UNIT_DIGEST}\n")
    # The fake mise has no crane, so the run still ends non-zero, but only after
    # check-cluster, which is the proof that validation passed.
    assert result.returncode != 0
    assert any(" config view " in f" {c} " for c in cluster_calls(harness))
    assert (
        f"docker pull --platform linux/amd64 ghcr.io/agent-director/unit@{UNIT_DIGEST}"
        in harness.commands
    )
    # IMAGE_SOURCE wins over the harness's BUILD_IMAGES=false.
    assert not any(c.startswith("docker image inspect") for c in harness.commands)


def test_integration_registry_digest_validation_accepts_a_file_without_final_newline(
    harness: ScriptHarness,
) -> None:
    registry_run(harness, f"unit\t{UNIT_DIGEST}")
    # The last line must also be found when the digest is looked up for the pull.
    assert (
        f"docker pull --platform linux/amd64 ghcr.io/agent-director/unit@{UNIT_DIGEST}"
        in harness.commands
    )


@pytest.mark.parametrize(
    ("digests", "env", "message"),
    [
        (None, {}, "non-empty digest file"),
        ("", {}, "non-empty digest file"),
        (None, {"IMAGE_DIGESTS_FILE": "/dev/null"}, "non-empty digest file"),
        (f"unit {UNIT_DIGEST}\n", {}, "Invalid digest file line"),
        (f"unit\t\t{UNIT_DIGEST}\n", {}, "Invalid digest file line"),
        (f"\tunit\t{UNIT_DIGEST}\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}\t\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}\textra\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}\r\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}\n\n", {}, "Invalid digest file line"),
        ("unit\tsha256:abc\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST.upper()}\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}x\n", {}, "Invalid digest file line"),
        (f"Unit\t{UNIT_DIGEST}\n", {}, "Invalid digest file line"),
        (f"unit\t{UNIT_DIGEST}\nunit\t{UNIT_DIGEST}\n", {}, "duplicated [unit]"),
        (f"other\t{UNIT_DIGEST}\n", {}, "missing [unit] unexpected [other]"),
        (f"unit\t{UNIT_DIGEST}\nother\t{UNIT_DIGEST}\n", {}, "unexpected [other]"),
        (f"unit\t{UNIT_DIGEST}\n", {"IMAGE_TAG": "local"}, "strict X.Y.Z"),
        (f"unit\t{UNIT_DIGEST}\n", {"IMAGE_TAG": "0.0.1\n"}, "strict X.Y.Z"),
        (f"unit\t{UNIT_DIGEST}\n", {"IMAGE_TAG": "v0.0.1"}, "strict X.Y.Z"),
        (f"unit\t{UNIT_DIGEST}\n", {"IMAGE_TAG": "0.0"}, "strict X.Y.Z"),
        (f"unit\t{UNIT_DIGEST}\n", {"IMAGE_PLATFORM": "linux/s390x"}, "IMAGE_PLATFORM"),
        (
            f"unit\t{UNIT_DIGEST}\n",
            {"IMAGE_PLATFORM": "linux/amd64 "},
            "IMAGE_PLATFORM",
        ),
    ],
)
def test_integration_registry_digest_validation_fails_before_any_cluster_call(
    harness: ScriptHarness, digests: str | None, env: dict[str, str], message: str
) -> None:
    result = registry_run(harness, digests, **env)
    assert result.returncode == 1, result.stderr
    assert message in result.stderr
    assert cluster_calls(harness) == []


def test_integration_registry_digest_validation_rejects_a_directory(
    harness: ScriptHarness,
) -> None:
    result = registry_run(harness, None, IMAGE_DIGESTS_FILE=str(harness.root))
    assert result.returncode == 1
    assert "non-empty digest file" in result.stderr
    assert cluster_calls(harness) == []


def test_integration_registry_mode_never_passes_a_credential_to_a_tool(
    harness: ScriptHarness,
) -> None:
    harness.env.update({"GH_PAT": "pat-value", "GITHUB_TOKEN": "token-value"})
    registry_run(harness, f"unit\t{UNIT_DIGEST}\n")
    assert harness.commands
    assert not any("-value" in command for command in harness.commands)


def test_integration_image_source_must_be_known(harness: ScriptHarness) -> None:
    harness.env.update({"FAIL_STAGE": "pytest", "IMAGE_SOURCE": "bogus"})
    result = harness.run("test-integration.sh", "owned-unit")
    assert result.returncode == 1
    assert "IMAGE_SOURCE must be build, local or registry" in result.stderr
    assert cluster_calls(harness) == []


def test_integration_deletes_stale_records_before_anything_else(
    harness: ScriptHarness,
) -> None:
    records = harness.root / ".cache/integration"
    records.mkdir(parents=True)
    stale = [
        "expected-ids.tsv",
        "pods.json",
        "node-images-owned-unit-control-plane.json",
        "exercised-images.tsv",
    ]
    for name in (*stale, "unrelated.txt"):
        (records / name).write_text("old", encoding="utf-8")
    harness.env["IMAGE_SOURCE"] = "bogus"
    assert harness.run("test-integration.sh", "owned-unit").returncode == 1
    assert sorted(path.name for path in records.iterdir()) == ["unrelated.txt"]


def test_integration_local_source_runs_the_same_commands_as_build_images_false(
    tmp_path: Path,
) -> None:
    def commands(image_source: str | None) -> list[str]:
        directory = tmp_path / (image_source or "legacy")
        directory.mkdir()
        harness = ScriptHarness(directory)
        harness.env["FAIL_STAGE"] = "pytest"
        if image_source is not None:
            harness.env["IMAGE_SOURCE"] = image_source
        assert harness.run("test-integration.sh", "owned-unit").returncode != 0
        # The root and the random suffix of mktemp names differ per run, and
        # commands in pipelines are logged in either order.
        return sorted(
            re.sub(r"\.[A-Za-z0-9]{8}\b", ".X", c.replace(str(directory), "<root>"))
            for c in harness.commands
        )

    legacy = commands(None)
    assert commands("local") == legacy
    assert any(c.startswith("docker image inspect") for c in legacy)
    assert any(c.startswith("kind load docker-image") for c in legacy)


def test_integration_help_lists_the_image_environment() -> None:
    result = subprocess.run(
        ["/bin/bash", str(TEST_INTEGRATION), "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    for name in (
        "IMAGE_SOURCE",
        "IMAGE_REGISTRY",
        "IMAGE_PLATFORM",
        "IMAGE_DIGESTS_FILE",
    ):
        assert name in result.stdout


# The harness's mise has no tools for the recording step, so this one adds them and
# hands everything else to it. FAIL_RECORD names the one tool that must fail.
RECORDING_MISE = r"""#!/bin/bash
set -euo pipefail
shift 2
note() { printf '%s\n' "$*" >> "$FAKE_LOG"; }
broken() { [[ "${FAIL_RECORD:-}" != "$1" ]] || exit 60; }
case " $* " in
  ' kind get nodes '*) note "$*"; broken nodes; printf '%s\n' owned-unit-control-plane ;;
  ' kubectl '*' get pods -A -o json '*) note "$*"; broken pods; printf '%s' '{"items":[]}' ;;
  ' docker exec '*' crictl images -o json '*) note "$*"; broken crictl; printf '%s' '{"images":[]}' ;;
  ' uv run --no-project tools/scripts/release.py exercised '*)
    note "$*"; broken exercised; printf 'unit\texercised\n' ;;
  ' crane manifest '*) note "$*"; printf '{"config":{"digest":"sha256:%s"}}' "$CONFIG_HEX" ;;
  *) exec "$BASE_MISE" exec -- "$@" ;;
esac
"""
CONFIG_DIGEST = "sha256:" + "cd" * 32
RECORDING_STEPS = ["nodes", "pods", "crictl", "exercised"]


def recording_run(
    harness: ScriptHarness, **env: str
) -> subprocess.CompletedProcess[str]:
    """Run the whole script, including the recording step, with stub tools."""
    bin_dir = harness.root / "bin"
    (bin_dir / "mise").rename(bin_dir / "mise-base")
    (bin_dir / "mise").write_text(RECORDING_MISE, encoding="utf-8")
    (bin_dir / "mise").chmod(0o755)
    harness.env.update(
        {
            "BASE_MISE": str(bin_dir / "mise-base"),
            "CONFIG_HEX": CONFIG_DIGEST.removeprefix("sha256:"),
            **env,
        }
    )
    return harness.run("test-integration.sh", "owned-unit")


def exercised_command(harness: ScriptHarness) -> str:
    (command,) = (c for c in harness.commands if "release.py exercised " in c)
    return command


def test_integration_records_what_ran_in_every_mode(harness: ScriptHarness) -> None:
    result = recording_run(harness)
    assert result.returncode == 0, result.stderr
    records = harness.root / ".cache/integration"
    assert (records / "exercised-images.tsv").read_text() == "unit\texercised\n"
    command = exercised_command(harness)
    assert f"--pods {records}/pods.json" in command
    assert (
        f"--node-images {records}/node-images-owned-unit-control-plane.json" in command
    )
    assert "--extra-image ghcr.io/agent-director/caddy-tailscale:local" in command
    assert "--expected" not in command


def test_integration_registry_mode_compares_the_record_with_the_pulled_digests(
    harness: ScriptHarness,
) -> None:
    digests = harness.root / "digests.tsv"
    digests.write_text(f"unit\t{UNIT_DIGEST}\n", encoding="utf-8")
    result = recording_run(
        harness,
        IMAGE_SOURCE="registry",
        IMAGE_TAG="0.0.1",
        IMAGE_DIGESTS_FILE=str(digests),
    )
    assert result.returncode == 0, result.stderr
    expected = harness.root / ".cache/integration/expected-ids.tsv"
    assert expected.read_text() == f"unit\t{CONFIG_DIGEST}\n"
    assert f"--expected {expected}" in exercised_command(harness)


@pytest.mark.parametrize("step", RECORDING_STEPS)
def test_integration_fails_when_a_recording_step_fails(
    harness: ScriptHarness, step: str
) -> None:
    result = recording_run(harness, FAIL_RECORD=step)
    assert result.returncode != 0
    assert "Integration suite passed" not in result.stdout
    # The step ran; it was not skipped.
    assert harness.commands[-1].startswith(
        {
            "nodes": "kind get nodes",
            "pods": "kubectl",
            "crictl": "docker exec",
            "exercised": "uv run --no-project tools/scripts/release.py exercised",
        }[step]
    )


def test_integration_registry_mode_contract() -> None:
    script = TEST_INTEGRATION.read_text(encoding="utf-8")
    code = script.split("exit 0\nfi\n", 1)[1]

    def at(fragment: str) -> int:
        assert code.count(fragment) == 1, fragment
        return code.index(fragment)

    cleanup = at('rm -f "$INTEGRATION_DIR/expected-ids.tsv"')
    for record in ("pods.json", "node-images-*.json", "exercised-images.tsv"):
        assert record in code[cleanup : at("CLUSTER_NAME=${1:-")]
    assert cleanup < at("set -m")
    check_cluster = at('run_owned "$ROOT/tools/scripts/deploy.sh" check-cluster')
    for message in (
        "IMAGE_DIGESTS_FILE must name a non-empty digest file",
        "Invalid digest file line",
        "digest file names differ from discovered images",
        "IMAGE_TAG must be a strict X.Y.Z version",
        "IMAGE_PLATFORM must be linux/amd64 or linux/arm64",
    ):
        assert at(message) < check_cluster
    assert at("IMAGE_PLATFORM=${IMAGE_PLATFORM:-linux/amd64}") < check_cluster
    assert 'docker pull --platform "$IMAGE_PLATFORM" "$reference" < /dev/null' in code
    assert 'reference="$IMAGE_REGISTRY/$name@$(digest_for "$name")"' in code
    assert (
        'crane manifest --platform "$IMAGE_PLATFORM" "$reference"'
        " | run jq -r .config.digest"
    ) in code
    assert "GH_PAT" not in code
    assert "GITHUB_TOKEN" not in code
    # Recording follows the suite in every mode; only registry mode compares it with
    # the pulled digests.
    suite = at("pytest tests/integration/")
    assert suite < at('get pods -A -o json > "$INTEGRATION_DIR/pods.json"')
    assert suite < at(
        'crictl images -o json > "$INTEGRATION_DIR/node-images-$node.json"'
    )
    assert at("crictl images -o json") < at("release.py exercised")
    assert '--extra-image "$CADDY_IMAGE"' in code
    assert '> "$INTEGRATION_DIR/exercised-images.tsv"' in code
    assert (
        'if [[ "$IMAGE_SOURCE" == registry ]]; then '
        'EXPECTED_ARGS=(--expected "$INTEGRATION_DIR/expected-ids.tsv"); fi'
    ) in code
