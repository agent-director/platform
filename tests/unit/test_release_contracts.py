"""Contracts for release-managed artifacts: image tags, image labels and workflows."""

import json
import re
import shlex
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import release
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


RELEASE_WORKFLOWS = ("release-*.yml",)
MAIN_REF = "github.ref == 'refs/heads/main'"
# Every workflow the discovery-based contracts are written for must exist, so a rename
# cannot leave one outside them.
REQUIRED_WORKFLOWS = {
    "build-push.yml",
    "_build-scan.yml",
    "_build-scan-push.yml",
    "release-prepare.yml",
    "release-promote.yml",
    "image-security-scan.yml",
}


def workflow_jobs(path: Path) -> dict[str, dict[str, Any]]:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    return workflow["jobs"]


def test_workflow_discovery_finds_the_image_pipeline() -> None:
    names = {path.name for path in discover(IMAGE_WORKFLOWS)}
    assert REQUIRED_WORKFLOWS <= names


# This workflow pushes a branch with the token that its checkout stores.
STORES_CREDENTIALS = "update-schemas.yml"


@pytest.mark.parametrize(
    "path",
    [path for path in discover(("*.yml", "*.yaml")) if path.name != STORES_CREDENTIALS],
    ids=lambda p: p.name,
)
def test_checkouts_do_not_persist_credentials(path: Path) -> None:
    checkouts = [s for s in workflow_steps(path) if uses_action(s, "actions/checkout@")]
    assert [
        s
        for s in checkouts
        if s.get("with", {}).get("persist-credentials") is not False
    ] == []


def integration_steps() -> dict[tuple[str, str], dict[str, Any]]:
    """Every workflow step that runs the integration suite, by workflow and step name."""
    return {
        (path.name, step["name"]): step
        for path in discover(("*.yml", "*.yaml"))
        for step in workflow_steps(path)
        if "test-integration" in step.get("run", "")
    }


def test_every_workflow_runs_the_integration_suite_on_the_production_profile() -> None:
    """The coverage guard renders what these steps deploy, so they must not differ from it."""
    steps = integration_steps()
    assert {workflow for workflow, _ in steps} == {
        "infra-ci.yml",
        "release-promote.yml",
    }
    for where, step in steps.items():
        # A variable on make's command line would win over the environment.
        assert step["run"] == "make test-integration", where
        # Set in the step, because $GITHUB_ENV of an earlier step would win over the job.
        assert step.get("env", {}).get("PROFILE") == "full", where
    for workflow in {workflow for workflow, _ in steps}:
        # Extra values would change the deployment without the guard's knowledge.
        text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
        assert re.findall(r"\b(?:DEPLOY|SUBSTRATE)_VALUES\b", text) == [], workflow
    # The Makefile may only mention the option in its help: any assignment or export would
    # reach deploy.sh.
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    makefile = makefile.replace("[DEPLOY_VALUES=<yaml>]", "")
    assert re.findall(r"\b(?:DEPLOY|SUBSTRATE)_VALUES\b", makefile) == []


@pytest.mark.parametrize("path", discover(MISE_WORKFLOWS), ids=lambda p: p.name)
def test_release_workflows_disable_mise_cache(path: Path) -> None:
    # The action's default is true.
    mise = [s for s in workflow_steps(path) if uses_action(s, "jdx/mise-action@")]
    assert [s for s in mise if s.get("with", {}).get("cache") is not False] == []


def test_every_image_workflow_pins_one_exact_mise_version() -> None:
    """Without `version`, the action installs the newest mise release it finds.

    That binary runs beside the id-token and package-write permissions. The version is
    one literal release, the same everywhere, and not below the floor of mise.toml, so a
    Renovate bump of it must change every step at once.
    """
    steps = [
        (path.name, step)
        for path in [*discover(IMAGE_WORKFLOWS), WORKFLOWS / "toolkit-template.yml"]
        for step in workflow_steps(path)
        if uses_action(step, "jdx/mise-action@")
    ]
    assert steps, "no workflow sets up mise"
    versions = {str(step.get("with", {}).get("version")) for _, step in steps}
    assert len(versions) == 1, versions
    (version,) = versions
    assert re.fullmatch(r"\d{4}\.\d{1,2}\.\d{1,2}", version), version
    floor = tomllib.loads((ROOT / "mise.toml").read_text(encoding="utf-8"))[
        "min_version"
    ]
    assert tuple(map(int, version.split("."))) >= tuple(map(int, floor.split(".")))


@pytest.mark.parametrize("path", discover(NO_CACHE_WORKFLOWS), ids=lambda p: p.name)
def test_release_workflows_use_no_actions_cache(path: Path) -> None:
    assert [s for s in workflow_steps(path) if uses_action(s, "actions/cache")] == []
    # The vulnerability databases are downloaded fresh, never restored under a key.
    assert "trivy-db-" not in path.read_text(encoding="utf-8")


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


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_run_blocks_validate_without_grep(path: Path) -> None:
    runs = [s["run"] for s in workflow_steps(path) if "run" in s]
    assert [run for run in runs if re.search(r"\bgrep\b", run)] == []


def code_lines(run: str) -> str:
    return "\n".join(
        line for line in run.splitlines() if not line.lstrip().startswith("#")
    )


MISE_PREFIX = "mise exec -- "
SCRIPT_PREFIX = f"{MISE_PREFIX}uv run --no-project tools/scripts/"
UNWRAPPED_TOOL = re.compile(
    rf"(?<!{re.escape(MISE_PREFIX)})(?<![\w./-])"
    r"(?:gh (?:api|pr|release|attestation|run|issue|label)"
    r"|crane (?:auth|digest|tag|config|manifest)"
    r"|trivy (?:image|fs|convert)"
    r"|uv (?:run|sync|lock)"
    r"|jq (?:-[a-z]+|length))\b"
)
UNWRAPPED_SCRIPT = re.compile(rf"(?<!{re.escape(SCRIPT_PREFIX)})release\.py")
# The signing job checks out nothing, so it has no mise.toml and uses the runner's jq.
RUNNER_JQ_JOB = ("_build-scan-push.yml", "attest")


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_pinned_tools_and_the_release_script_run_through_mise(path: Path) -> None:
    """gh and crane come from mise.toml, and release.py runs from the checked-out ref."""
    runs = [code_lines(s["run"]) for s in workflow_steps(path) if "run" in s]
    unwrapped = [
        (name, tool)
        for name, job in workflow_jobs(path).items()
        for step in job.get("steps", ())
        for tool in UNWRAPPED_TOOL.findall(code_lines(step.get("run", "")))
        if not ((path.name, name) == RUNNER_JQ_JOB and tool.startswith("jq "))
    ]
    assert unwrapped == []
    assert [run for run in runs if UNWRAPPED_SCRIPT.search(run)] == []


SCAN_NAME = "image-security-scan.yml"


@pytest.mark.parametrize(
    "path", discover((*RELEASE_WORKFLOWS, SCAN_NAME)), ids=lambda p: p.name
)
def test_release_jobs_run_only_on_main_and_time_out(path: Path) -> None:
    jobs = workflow_jobs(path)
    assert jobs
    for name, job in jobs.items():
        condition: str = job.get("if") or ""
        if path.name == SCAN_NAME:
            # The scan's jobs also depend on what the job before them found.
            assert condition.split(" && ")[0] == MAIN_REF, name
        else:
            # A status function would drop the implicit success() of the gate.
            assert condition == MAIN_REF, name
        assert isinstance(job.get("timeout-minutes"), int), name


def app_token_ids(job: dict[str, Any]) -> set[str]:
    return {
        step["id"]
        for step in job.get("steps", ())
        if uses_action(step, "actions/create-github-app-token@")
    }


def mentions_token(value: object, ids: set[str]) -> bool:
    text = yaml.safe_dump(value)
    return any(f"steps.{step_id}.outputs.token" in text for step_id in ids)


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_app_tokens_appear_only_in_step_environments(path: Path) -> None:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    top_level = {key: value for key, value in workflow.items() if key != "jobs"}
    assert ".outputs.token" not in yaml.safe_dump(top_level)
    for name, job in workflow["jobs"].items():
        ids = app_token_ids(job)
        if not ids:
            continue
        where = f"{path.name}:{name}"
        assert not mentions_token(job.get("env"), ids), where
        assert not mentions_token(job.get("outputs"), ids), where
        assert not mentions_token(job.get("if"), ids), where
        # Steps that upload artifacts would publish whatever they were given.
        assert not any(
            uses_action(step, "actions/upload-artifact@") for step in job["steps"]
        ), where
        for step in job["steps"]:
            outside_env = {key: value for key, value in step.items() if key != "env"}
            assert not mentions_token(outside_env, ids), (where, step.get("name"))
            for variable in ("GITHUB_ENV", "GITHUB_PATH"):
                assert variable not in step.get("run", ""), (where, step.get("name"))


def version_of(action: str) -> tuple[int, ...]:
    return tuple(int(part) for part in action.partition("@v")[2].split("."))


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_app_token_steps_authenticate_with_oidc(path: Path) -> None:
    for job in workflow_jobs(path).values():
        for step in job.get("steps", ()):
            if not uses_action(step, "actions/create-github-app-token@"):
                continue
            inputs = step.get("with", {})
            # OIDC needs v3.5.0 and no private key; skipping revocation would leave the token alive.
            assert version_of(step["uses"]) >= (3, 5, 0)
            assert inputs["client-id"].startswith("${{ vars.")
            assert {"private-key", "app-id", "skip-token-revoke"}.isdisjoint(inputs)
            assert "id-token" in job["permissions"]
            assert job["permissions"]["id-token"] == "write"


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_release_jobs_never_hold_contents_write(path: Path) -> None:
    # Writes to contents go through an App token that one step receives.
    for name, job in workflow_jobs(path).items():
        assert job["permissions"].get("contents") == "read", name
        assert "write-all" not in str(job["permissions"]), name


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_release_workflows_hold_no_personal_or_stored_credentials(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    # deploy.sh turns GH_PAT into an in-cluster pull secret.
    for forbidden in ("GH_PAT", "GH_USER", "secrets."):
        assert forbidden not in text, forbidden


@pytest.mark.parametrize("path", discover(("*.yml",)), ids=lambda p: p.name)
def test_no_workflow_asks_mise_to_persist_its_token(path: Path) -> None:
    """mise-action exports its GitHub token to every later step only when asked to."""
    assert "persist_github_token" not in path.read_text(encoding="utf-8")
    assert [
        step
        for step in workflow_steps(path)
        if uses_action(step, "jdx/mise-action@")
        and "persist_github_token" in step.get("with", {})
    ] == []


DOWNLOAD_PATH = re.compile(r"\$\{\{ runner\.temp \}\}/([a-z][a-z0-9-]*)")


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_downloaded_artifacts_are_unpacked_apart_and_read_as_regular_files(
    path: Path,
) -> None:
    """An artifact's file names are not trusted.

    Unpacked into the workspace, an entry such as tool/tools/scripts/release.py would
    replace the code a later step runs. So each artifact gets a directory of its own under
    the runner's temporary directory, and later steps read only the files they name there,
    after checking that each is a regular file and not a symlink.
    """
    for name, job in workflow_jobs(path).items():
        steps = job.get("steps", [])
        unpacked: list[str] = []
        for index, step in enumerate(steps):
            if not uses_action(step, "actions/download-artifact@"):
                continue
            where = f"{path.name}:{name}:{step.get('name')}"
            inputs = step["with"]
            pattern = "pattern" in inputs
            if pattern:
                # Several artifacts into one directory. Without merging, the action
                # unpacks a single match into the path itself and several into one
                # directory each, so the layout would depend on how many matched.
                assert set(inputs) == {"pattern", "path", "merge-multiple"}, where
                assert inputs["merge-multiple"] is True, where
            else:
                # One named artifact into one fresh directory.
                assert set(inputs) == {"name", "path"}, where
            target = DOWNLOAD_PATH.fullmatch(inputs["path"])
            assert target is not None, where
            directory = target[1]
            assert directory not in unpacked, where
            unpacked.append(directory)
            reads = re.compile(rf"\$RUNNER_TEMP/{re.escape(directory)}[^\s\"')]*")
            files: dict[str, dict[str, Any]] = {}
            for later in steps[index + 1 :]:
                code = code_lines(later.get("run", ""))
                for file in reads.findall(code):
                    if pattern:
                        # The directory goes to release.py vuln-issue only, which reads
                        # the named reports and refuses links (see test_release.py).
                        line = next(ln for ln in code.splitlines() if file in ln)
                        assert file == f"$RUNNER_TEMP/{directory}", (where, file)
                        assert (
                            f'{SCRIPT_PREFIX}release.py vuln-issue --reports "{file}" '
                            in line
                        ), (where, line)
                        files[file] = later
                        continue
                    # Only a named file, never the directory or a pattern in it.
                    assert re.fullmatch(
                        rf"\$RUNNER_TEMP/{re.escape(directory)}/[A-Za-z0-9._-]+", file
                    ), (where, file)
                    if file not in files:
                        guard = next(ln for ln in code.splitlines() if file in ln)
                        assert "! -f" in guard and "-L" in guard, (where, guard)
                        files[file] = later
            assert files, where
            # A guard that can be skipped or may fail without failing the job guards
            # nothing, and neither does a download that may be missing. No exception is
            # made for any step: one that needs a condition has to be raised, not exempted.
            for guarding in (step, *files.values()):
                assert "continue-on-error" not in guarding, (where, guarding["name"])
                assert "if" not in guarding, (where, guarding["name"])


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_run_blocks_name_the_main_branch_only_by_its_full_ref(path: Path) -> None:
    """`origin/main` is looked up in refs/tags first, so a tag of that name wins."""
    runs = [code_lines(s["run"]) for s in workflow_steps(path) if "run" in s]
    assert [
        run for run in runs if re.search(r"(?<!refs/remotes/)origin/main", run)
    ] == []


COMMIT_ENDPOINT = re.compile(r"/commits/(\S*)")


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_commits_are_read_only_through_qualified_refs_or_ids(path: Path) -> None:
    """A branch named like a tag would answer `commits/v1.2.3`; neither form can be shadowed."""
    endpoints = [
        endpoint
        for step in workflow_steps(path)
        if "run" in step
        for endpoint in COMMIT_ENDPOINT.findall(code_lines(step["run"]))
    ]
    allowed = ('heads/main"', 'tags/v$VERSION"', "$OID")
    assert [e for e in endpoints if not e.startswith(allowed)] == []


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_release_artifacts_are_overwritable_and_kept_for_30_days(path: Path) -> None:
    uploads = [
        s for s in workflow_steps(path) if uses_action(s, "actions/upload-artifact@")
    ]
    for step in uploads:
        assert step["with"]["overwrite"] is True, step["name"]
        assert step["with"]["retention-days"] == 30, step["name"]


@pytest.mark.parametrize(
    "path", discover((*RELEASE_WORKFLOWS, SCAN_NAME)), ids=lambda p: p.name
)
def test_release_workflows_pass_a_repository_to_every_gh_call_that_needs_one(
    path: Path,
) -> None:
    """The workspace may not be a git repository, so gh cannot infer one."""
    lines = [
        line
        for step in workflow_steps(path)
        if "run" in step
        for line in code_lines(step["run"]).splitlines()
        if re.search(r"gh (pr|release|issue|label) ", line)
    ]
    assert lines
    assert [line for line in lines if '--repo "$GITHUB_REPOSITORY"' not in line] == []


def test_the_two_apps_use_different_client_ids_and_no_stored_secret() -> None:
    prepare = (WORKFLOWS / "release-prepare.yml").read_text(encoding="utf-8")
    promote = (WORKFLOWS / "release-promote.yml").read_text(encoding="utf-8")
    assert "vars.RELEASE_PREPARE_APP_CLIENT_ID" in prepare
    assert "vars.RELEASE_APP_CLIENT_ID" in promote
    # Neither workflow may name the other App's variable: the prepare App has no tag
    # authority, and the release App must stay behind the release environment.
    assert "RELEASE_APP_" not in prepare
    assert "RELEASE_PREPARE_" not in promote
    for text in (prepare, promote):
        assert "secrets." not in text
        assert "private-key" not in text


def test_image_pipeline_validates_with_bash_regex() -> None:
    """The commit and the digest are checked by an anchored regex, which no grep run can replace."""
    runs = [
        step["run"]
        for name in ("_build-scan-push.yml", "build-push.yml")
        for step in workflow_steps(WORKFLOWS / name)
        if "run" in step
    ]
    validations = [run for run in runs if "=~" in run]
    assert any(r"^[0-9a-f]{40}$" in run for run in validations)
    assert sum(r"^sha256:[0-9a-f]{64}$" in run for run in validations) == 2


# --- Release prepare workflow --------------------------------------------------

PREPARE = WORKFLOWS / "release-prepare.yml"
APP_TOKEN = "${{ steps.app-token.outputs.token }}"
VERSION_INPUT = "${{ inputs.version }}"
STEP_NAMES = [
    "Validate the version",
    "Checkout",
    "Set up mise",
    "Validate the version against the tags and files",
    "Bump the version files",
    "Create the prepare token",
    "Check that main has not moved",
    "Create the release branch",
    "Commit the bump",
    "Require a signed commit",
    "Open the draft pull request",
    "Check the pull request changes only version files",
    "Undo a failed preparation",
]
STRICT_VERSION = r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"


def prepare_steps() -> list[dict[str, Any]]:
    return workflow_jobs(PREPARE)["prepare"]["steps"]


def prepare_step(name: str) -> dict[str, Any]:
    (step,) = (step for step in prepare_steps() if step["name"] == name)
    return step


def prepare_run(name: str) -> str:
    return prepare_step(name)["run"]


def test_release_prepare_is_dispatched_by_hand_with_one_version() -> None:
    workflow = yaml.safe_load(PREPARE.read_text(encoding="utf-8"))
    # PyYAML reads the key `on` as a boolean.
    assert workflow[True] == {
        "workflow_dispatch": {
            "inputs": {
                "version": {
                    "description": "Release version X.Y.Z, higher than every v* tag.",
                    "required": True,
                    "type": "string",
                }
            }
        }
    }
    assert workflow["permissions"] == {}
    assert workflow["concurrency"] == {
        "group": "release-prepare",
        "cancel-in-progress": False,
    }
    assert list(workflow["jobs"]) == ["prepare"]


def test_release_prepare_contract() -> None:
    job = workflow_jobs(PREPARE)["prepare"]
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    assert job["environment"] == "release-prepare"
    # The token may only ever be minted inside the step that needs it.
    assert "env" not in job
    assert [step["name"] for step in job["steps"]] == STEP_NAMES
    text = PREPARE.read_text(encoding="utf-8")
    assert "secrets." not in text
    assert "github.token" not in text
    assert "RELEASE_APP_" not in text
    assert "GITHUB_ENV" not in text


def test_release_prepare_validates_the_version_before_anything_else() -> None:
    first = prepare_steps()[0]
    assert first["env"] == {"VERSION": VERSION_INPUT}
    assert STRICT_VERSION in first["run"]
    assert "=~" in first["run"]


def test_release_prepare_checks_out_main_with_its_tags() -> None:
    (checkout,) = (
        step for step in prepare_steps() if uses_action(step, "actions/checkout@")
    )
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}
    assert "ref" not in checkout["with"]


def test_release_prepare_validates_and_bumps_with_the_workflow_ref_tooling() -> None:
    validate = prepare_run("Validate the version against the tags and files")
    assert validate.splitlines()[1:] == [
        f'{SCRIPT_PREFIX}release.py validate "$VERSION"',
        f"{SCRIPT_PREFIX}release.py suggest",
    ]
    bump = prepare_run("Bump the version files")
    assert bump.splitlines()[1:] == [
        f'{SCRIPT_PREFIX}release.py bump "$VERSION"',
        f'{SCRIPT_PREFIX}release.py check --version "$VERSION"',
    ]
    for name in (
        "Validate the version against the tags and files",
        "Bump the version files",
    ):
        assert prepare_step(name)["env"] == {"VERSION": VERSION_INPUT}


def test_release_prepare_token_is_the_prepare_apps_with_two_permissions() -> None:
    step = prepare_step("Create the prepare token")
    assert step["id"] == "app-token"
    assert uses_action(step, "actions/create-github-app-token@")
    # Exactly these inputs: no key, no owner, no other permission (action.yml, v3.5.0).
    assert step["with"] == {
        "client-id": "${{ vars.RELEASE_PREPARE_APP_CLIENT_ID }}",
        "repositories": "platform",
        "permission-contents": "write",
        "permission-pull-requests": "write",
    }


def test_release_prepare_gives_the_token_to_the_steps_after_it_only() -> None:
    steps = prepare_steps()
    minted = STEP_NAMES.index("Create the prepare token")
    for index, step in enumerate(steps):
        token = step.get("env", {}).get("GH_TOKEN")
        assert token == (APP_TOKEN if index > minted else None), step["name"]
        assert set(step.get("env", {})) <= {"GH_TOKEN", "VERSION", "OID", "PR_URL"}


def test_release_prepare_requires_a_verified_commit_before_the_pull_request() -> None:
    step = prepare_step("Require a signed commit")
    assert step["env"]["OID"] == "${{ steps.commit.outputs.oid }}"
    assert ".commit.verification.verified" in step["run"]
    assert STEP_NAMES.index("Require a signed commit") < STEP_NAMES.index(
        "Open the draft pull request"
    )


def test_release_prepare_opens_a_draft_pull_request_with_a_body_outside_the_checkout() -> (
    None
):
    step = prepare_step("Open the draft pull request")
    assert step["id"] == "pr"
    run = step["run"]
    for fragment in (
        "--draft",
        "--base main",
        '--head "release-prep/$VERSION"',
        '--title "chore(release): $VERSION"',
        '--body-file "$RUNNER_TEMP/body.md"',
        f"{SCRIPT_PREFIX}release.py suggest --format markdown",
        "same version",
    ):
        assert fragment in run, fragment
    assert "body.md" not in run.replace("$RUNNER_TEMP/body.md", "")


def test_release_prepare_limits_the_pull_request_to_version_files() -> None:
    step = prepare_step("Check the pull request changes only version files")
    assert step["env"]["PR_URL"] == "${{ steps.pr.outputs.url }}"
    run = step["run"]
    assert f"{SCRIPT_PREFIX}release.py check --list-files" in run
    assert "echo uv.lock" in run
    assert '"$PR_URL" --repo "$GITHUB_REPOSITORY" --name-only' in run


def test_release_prepare_cleanup_runs_after_a_failure_once_the_branch_exists() -> None:
    step = prepare_step("Undo a failed preparation")
    assert step["if"] == "failure() && steps.branch.outcome == 'success'"
    assert step["env"]["PR_URL"] == "${{ steps.pr.outputs.url }}"
    assert STEP_NAMES[-1] == step["name"]
    run = step["run"]
    assert 'gh pr close "$PR_URL"' in run
    assert 'git/refs/heads/release-prep/$VERSION"' in run
    assert "refs/heads" not in run.replace("git/refs/heads/release-prep/$VERSION", "")


# The scripts themselves run under stub tools: the stubs record each call and answer
# from rules, so what the script does with a result is what is tested. Only mise and the
# tools the runner provides are on the PATH; every pinned tool sits behind `mise exec`,
# so a script that calls one directly fails.
STUB_TOOL = """#!__PYTHON__
import json
import os
import sys

args = sys.argv[1:]
reads = "--input" in args or "--password-stdin" in args or os.environ.get("STUB_READ_STDIN")
stdin = sys.stdin.read() if reads else ""
tool = os.path.basename(sys.argv[0])
script = next((arg for arg in args if arg.endswith("release.py")), None)
entry = {
    "tool": tool,
    "args": args,
    "stdin": stdin,
    # What a `uv run <script>` would execute: the file as it is in the working directory.
    "script": open(script, encoding="utf-8").read() if script and os.path.isfile(script) else None,
    "cwd": os.getcwd(),
    "token_seen": os.environ.get("GH_TOKEN") == os.environ.get("STUB_EXPECT_TOKEN"),
    "docker_config": os.environ.get("DOCKER_CONFIG"),
}
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(entry) + "\\n")
line = " ".join(args)
with open(os.environ["STUB_RULES"], encoding="utf-8") as handle:
    rules = json.load(handle)
for rule in rules:
    if rule["tool"] == tool and rule["match"] in line:
        sys.stdout.write(rule.get("out", ""))
        sys.stderr.write(rule.get("err", ""))
        sys.exit(rule.get("rc", 0))
sys.stderr.write(f"unexpected call: {tool} {line}\\n")
sys.exit(97)
"""
STUB_MISE = """#!/bin/bash
[[ $1 == exec && $2 == -- ]] || exit 90
shift 2
tool=$1
shift
exec "$STUB_BIN/$tool" "$@"
"""
# `date +%s` answers STUB_NOW, so the age of a timestamp can be tested at its bounds.
STUB_DATE = """#!/bin/bash
if [[ $* == +%s && -n ${STUB_NOW:-} ]]; then
  echo "$STUB_NOW"
else
  exec /bin/date "$@"
fi
"""
REPO = "agent-director/platform"
SHA = "a" * 40
OID = "b" * 40
PR_URL = f"https://github.com/{REPO}/pull/7"
SECRET = "ghs_secret_token"
# Tools a runner provides; every other tool is reached through `mise exec`.
RUNNER_TOOLS = ("docker", "make")
MISE_TOOLS = ("gh", "uv", "crane", "trivy")


@dataclass
class StepRun:
    returncode: int
    stdout: str
    stderr: str
    output: str
    calls: list[dict[str, Any]]
    workdir: Path
    temp: Path
    workspace: Path
    summary: str = ""

    def argv(self, tool: str) -> list[list[str]]:
        return [call["args"] for call in self.calls if call["tool"] == tool]


def rule(
    tool: str, match: str, out: str = "", err: str = "", rc: int = 0
) -> dict[str, Any]:
    return {"tool": tool, "match": match, "out": out, "err": err, "rc": rc}


def write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def assert_secret_stays_in_the_environment(
    run: StepRun, secret: str, directories: Sequence[Path]
) -> None:
    """No output, log, file or argument may hold the secret.

    A call that reads a password from stdin is the one place it may appear.
    """
    visible = [
        {**call, "stdin": "" if "--password-stdin" in call["args"] else call["stdin"]}
        for call in run.calls
    ]
    assert secret not in json.dumps(
        [run.stdout, run.stderr, run.output, run.summary, visible]
    )
    for directory in directories:
        for path in directory.rglob("*"):
            if path.is_file():
                assert secret not in path.read_text(errors="replace"), path


def run_script(
    tmp_path: Path,
    step: dict[str, Any],
    rules: Sequence[dict[str, Any]],
    env: dict[str, str],
    *,
    declared: Iterable[str] | None = None,
    files: dict[str, str] | None = None,
    temp_files: dict[str, str] | None = None,
    now: int | None = None,
    swallow_stdin: bool = False,
) -> StepRun:
    """Run one step's script with bash against stub tools.

    ``declared`` names the environment the job and the step declare; ``env`` must
    supply exactly that. A path in ``files`` is relative to the workspace, one in
    ``temp_files`` to the runner's temporary directory.
    """
    expected = set(step.get("env", {})) if declared is None else set(declared)
    assert set(env) == expected, "set exactly the env the step declares"
    bin_dir, tools_dir = tmp_path / "bin", tmp_path / "tools"
    workspace, temp = tmp_path / "work", tmp_path / "temp"
    workdir = workspace / step.get("working-directory", "")
    for directory in (bin_dir, tools_dir, temp, workdir):
        directory.mkdir(parents=True, exist_ok=True)
    stub = STUB_TOOL.replace("__PYTHON__", sys.executable)
    write_executable(bin_dir / "mise", STUB_MISE)
    write_executable(bin_dir / "date", STUB_DATE)
    for tool in RUNNER_TOOLS:
        write_executable(bin_dir / tool, stub)
    for tool in MISE_TOOLS:
        write_executable(tools_dir / tool, stub)
    real_jq = shutil.which("jq")
    assert real_jq, (
        "jq is a pinned tool of the repository, so run the tests through mise"
    )
    if not (tools_dir / "jq").is_symlink():
        (tools_dir / "jq").symlink_to(real_jq)
    for base, contents in ((workspace, files), (temp, temp_files)):
        for relative, text in (contents or {}).items():
            (base / relative).parent.mkdir(parents=True, exist_ok=True)
            (base / relative).write_text(text, encoding="utf-8")
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps(list(rules)), encoding="utf-8")
    log = tmp_path / "calls.log"
    github_output = tmp_path / "github-output"
    summary = tmp_path / "step-summary"
    script = tmp_path / "script.sh"
    script.write_text(step["run"], encoding="utf-8")
    result = subprocess.run(
        ["/bin/bash", "-e", str(script)],
        cwd=workdir,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STUB_BIN": str(tools_dir),
            "STUB_LOG": str(log),
            "STUB_RULES": str(rules_file),
            "STUB_EXPECT_TOKEN": SECRET,
            **({"STUB_NOW": str(now)} if now is not None else {}),
            **({"STUB_READ_STDIN": "1"} if swallow_stdin else {}),
            "GITHUB_OUTPUT": str(github_output),
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_WORKSPACE": str(workspace),
            "GITHUB_ACTOR": "octocat",
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_SHA": SHA,
            "GITHUB_SERVER_URL": "https://github.com",
            "RUNNER_TEMP": str(temp),
            **env,
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )
    run = StepRun(
        result.returncode,
        result.stdout,
        result.stderr,
        github_output.read_text() if github_output.exists() else "",
        calls,
        workdir,
        temp,
        workspace,
        summary.read_text() if summary.exists() else "",
    )
    assert_secret_stays_in_the_environment(run, SECRET, (workspace, temp))
    return run


def run_step(
    tmp_path: Path, name: str, rules: Sequence[dict[str, Any]] = (), **env: str
) -> StepRun:
    """Run one step of the prepare workflow."""
    return run_script(tmp_path, prepare_step(name), rules, env)


def no_command_lines(text: str) -> bool:
    return not any(line.startswith("::") for line in text.splitlines())


@pytest.mark.parametrize("version", ["0.0.1", "1.20.300", "10.0.0"])
def test_release_prepare_accepts_a_strict_version(tmp_path: Path, version: str) -> None:
    run = run_step(tmp_path, "Validate the version", VERSION=version)
    assert (run.returncode, run.stderr) == (0, "")


@pytest.mark.parametrize(
    "version",
    [
        "",
        "1.0",
        "v0.0.1",
        "01.0.0",
        "0.0.1-rc1",
        "0.0.1 ",
        " 0.0.1",
        "0.0.1\n",
        "0.0.1\nextra",
        "0.0.1\n::error::injected",
        "0.0.1; id",
    ],
)
def test_release_prepare_rejects_everything_but_a_strict_version(
    tmp_path: Path, version: str
) -> None:
    run = run_step(tmp_path, "Validate the version", VERSION=version)
    assert run.returncode == 1
    assert run.stderr == "version must be a strict X.Y.Z\n"


def test_release_prepare_stops_when_validation_fails(tmp_path: Path) -> None:
    run = run_step(
        tmp_path,
        "Validate the version against the tags and files",
        [rule("uv", "release.py validate", err="no", rc=1)],
        VERSION="0.0.1",
    )
    assert run.returncode == 1
    assert [argv[-2:] for argv in run.argv("uv")] == [["validate", "0.0.1"]]


def test_release_prepare_suggests_after_validating(tmp_path: Path) -> None:
    run = run_step(
        tmp_path,
        "Validate the version against the tags and files",
        [rule("uv", "release.py ")],
        VERSION="0.0.1",
    )
    assert run.returncode == 0
    assert [argv[3:] for argv in run.argv("uv")] == [
        ["validate", "0.0.1"],
        ["suggest"],
    ]


@pytest.mark.parametrize("failing", ["bump", "check"])
def test_release_prepare_fails_when_the_bump_or_its_check_fails(
    tmp_path: Path, failing: str
) -> None:
    run = run_step(
        tmp_path,
        "Bump the version files",
        [rule("uv", f"release.py {failing}", rc=1), rule("uv", "release.py ")],
        VERSION="0.0.1",
    )
    assert run.returncode == 1


def test_release_prepare_main_check_passes_at_the_dispatched_commit(
    tmp_path: Path,
) -> None:
    run = run_step(
        tmp_path,
        "Check that main has not moved",
        [rule("gh", "commits/heads/main", out=SHA + "\n")],
        GH_TOKEN=SECRET,
    )
    assert run.returncode == 0
    assert run.argv("gh") == [
        ["api", f"repos/{REPO}/commits/heads/main", "--jq", ".sha"]
    ]


@pytest.mark.parametrize("current", ["c" * 40 + "\n", "\n", SHA + "x\n"])
def test_release_prepare_main_check_fails_when_main_moved(
    tmp_path: Path, current: str
) -> None:
    run = run_step(
        tmp_path,
        "Check that main has not moved",
        [rule("gh", "commits/heads/main", out=current)],
        GH_TOKEN=SECRET,
    )
    assert run.returncode == 1
    assert run.stderr == "main moved; dispatch again (do not re-run)\n"


def test_release_prepare_main_check_fails_when_the_api_fails(tmp_path: Path) -> None:
    run = run_step(
        tmp_path,
        "Check that main has not moved",
        [rule("gh", "commits/heads/main", err="HTTP 500", rc=1)],
        GH_TOKEN=SECRET,
    )
    assert run.returncode == 1


def test_release_prepare_creates_the_branch_at_the_dispatched_commit(
    tmp_path: Path,
) -> None:
    run = run_step(
        tmp_path,
        "Create the release branch",
        [rule("gh", "git/refs", out="{}")],
        GH_TOKEN=SECRET,
        VERSION="0.0.1",
    )
    assert run.returncode == 0
    assert run.argv("gh") == [
        [
            "api",
            "--method",
            "POST",
            f"repos/{REPO}/git/refs",
            "-f",
            "ref=refs/heads/release-prep/0.0.1",
            "-f",
            f"sha={SHA}",
        ]
    ]


def test_release_prepare_branch_that_exists_asks_for_its_deletion(
    tmp_path: Path,
) -> None:
    run = run_step(
        tmp_path,
        "Create the release branch",
        [rule("gh", "git/refs", err="gh: Reference already exists (HTTP 422)", rc=1)],
        GH_TOKEN=SECRET,
        VERSION="0.0.1",
    )
    assert run.returncode == 1
    assert "delete the stale release-prep branch first" in run.stderr


def test_release_prepare_other_branch_failures_print_one_inert_line(
    tmp_path: Path,
) -> None:
    run = run_step(
        tmp_path,
        "Create the release branch",
        [rule("gh", "git/refs", err="boom\r\n::error::injected (HTTP 500)\n", rc=1)],
        GH_TOKEN=SECRET,
        VERSION="0.0.1",
    )
    assert run.returncode == 1
    assert "delete the stale" not in run.stderr
    assert run.stderr.count("\n") == 1
    assert "\r" not in run.stderr
    assert no_command_lines(run.stderr)


COMMIT_RULES = [
    rule("uv", "commit-payload", out='{"query":"q"}\n'),
    rule("gh", "api graphql", out=OID + "\n"),
]


def test_release_prepare_commits_the_payload_and_records_the_oid(
    tmp_path: Path,
) -> None:
    run = run_step(
        tmp_path, "Commit the bump", COMMIT_RULES, GH_TOKEN=SECRET, VERSION="0.0.1"
    )
    assert (run.returncode, run.output) == (0, f"oid={OID}\n")
    assert run.argv("uv") == [
        [
            "run",
            "--no-project",
            "tools/scripts/release.py",
            "commit-payload",
            "--base",
            SHA,
            "--branch",
            "release-prep/0.0.1",
            "--version",
            "0.0.1",
        ]
    ]
    assert run.argv("gh") == [
        [
            "api",
            "graphql",
            "--input",
            "-",
            "--jq",
            ".data.createCommitOnBranch.commit.oid",
        ]
    ]
    assert [call["stdin"] for call in run.calls if call["tool"] == "gh"] == [
        '{"query":"q"}\n'
    ]


def test_release_prepare_does_not_commit_when_the_payload_fails(tmp_path: Path) -> None:
    # The payload tool fails while gh succeeds: only pipefail makes the step fail.
    rules = [
        rule("uv", "commit-payload", err="not a bump", rc=1),
        rule("gh", "api graphql", out=OID + "\n"),
    ]
    run = run_step(tmp_path, "Commit the bump", rules, GH_TOKEN=SECRET, VERSION="0.0.1")
    assert run.returncode != 0
    assert run.output == ""


@pytest.mark.parametrize(
    "oid",
    ["null\n", "\n", "B" * 40 + "\n", "b" * 39 + "\n", OID + "\n::set-output x::y\n"],
)
def test_release_prepare_rejects_an_invalid_object_id(tmp_path: Path, oid: str) -> None:
    rules = [rule("uv", "commit-payload", out="{}"), rule("gh", "api graphql", out=oid)]
    run = run_step(tmp_path, "Commit the bump", rules, GH_TOKEN=SECRET, VERSION="0.0.1")
    assert run.returncode == 1
    assert run.output == ""
    assert run.stderr == "the commit has no valid object ID\n"


def test_release_prepare_fails_when_the_graphql_call_fails(tmp_path: Path) -> None:
    rules = [
        rule("uv", "commit-payload", out="{}"),
        rule("gh", "api graphql", err="gh: error", rc=1),
    ]
    run = run_step(tmp_path, "Commit the bump", rules, GH_TOKEN=SECRET, VERSION="0.0.1")
    assert run.returncode == 1
    assert run.output == ""


def test_release_prepare_accepts_only_a_verified_commit(tmp_path: Path) -> None:
    run = run_step(
        tmp_path,
        "Require a signed commit",
        [rule("gh", f"commits/{OID}", out="true\n")],
        GH_TOKEN=SECRET,
        OID=OID,
    )
    assert run.returncode == 0
    assert run.argv("gh") == [
        ["api", f"repos/{REPO}/commits/{OID}", "--jq", ".commit.verification.verified"]
    ]


@pytest.mark.parametrize("verified", ["false\n", "\n", "null\n", "true\nfalse\n"])
def test_release_prepare_rejects_an_unverified_commit(
    tmp_path: Path, verified: str
) -> None:
    run = run_step(
        tmp_path,
        "Require a signed commit",
        [rule("gh", "commits/", out=verified)],
        GH_TOKEN=SECRET,
        OID=OID,
    )
    assert run.returncode == 1
    assert run.stderr == "GitHub did not sign the release commit\n"


PR_RULES = [
    rule("uv", "suggest --format markdown", out="## Commits\n\nSuggested bump: none\n"),
    rule("gh", "pr create", out=PR_URL + "\n"),
]


def test_release_prepare_opens_the_pull_request_as_a_draft(tmp_path: Path) -> None:
    run = run_step(
        tmp_path,
        "Open the draft pull request",
        PR_RULES,
        GH_TOKEN=SECRET,
        VERSION="0.0.1",
    )
    assert (run.returncode, run.output) == (0, f"url={PR_URL}\n")
    body = run.temp / "body.md"
    assert body.read_text() == (
        "Prepares release 0.0.1. Mark this PR ready, merge it, then dispatch "
        "Release Promote with the same version.\n\n"
        "## Commits\n\nSuggested bump: none\n"
    )
    # commit-payload would reject a file left in the checkout.
    assert list(run.workdir.iterdir()) == []
    assert run.argv("gh") == [
        [
            "pr",
            "create",
            "--repo",
            REPO,
            "--draft",
            "--base",
            "main",
            "--head",
            "release-prep/0.0.1",
            "--title",
            "chore(release): 0.0.1",
            "--body-file",
            str(body),
        ]
    ]


@pytest.mark.parametrize(
    "printed",
    [
        "https://github.com/other/repo/pull/7\n",
        PR_URL + "/files\n",
        PR_URL + "x\n",
        "http://github.com/agent-director/platform/pull/7\n",
        "\n",
        "warning\n" + PR_URL + "\n",
        PR_URL + "\n::set-output name=x::y\n",
    ],
)
def test_release_prepare_records_only_a_pull_request_url_of_this_repository(
    tmp_path: Path, printed: str
) -> None:
    rules = [PR_RULES[0], rule("gh", "pr create", out=printed)]
    run = run_step(
        tmp_path, "Open the draft pull request", rules, GH_TOKEN=SECRET, VERSION="0.0.1"
    )
    assert run.returncode == 1
    assert run.output == ""
    assert run.stderr == "gh printed an unexpected pull request URL\n"


def test_release_prepare_does_not_open_a_pull_request_without_a_body(
    tmp_path: Path,
) -> None:
    rules = [rule("uv", "suggest", err="no", rc=1), PR_RULES[1]]
    run = run_step(
        tmp_path, "Open the draft pull request", rules, GH_TOKEN=SECRET, VERSION="0.0.1"
    )
    assert run.returncode == 1
    assert run.argv("gh") == []


DIFF_RULES = [
    rule("uv", "check --list-files", out="apps/ui/package.json\npyproject.toml\n")
]


def run_diff(tmp_path: Path, files: str) -> StepRun:
    return run_step(
        tmp_path,
        "Check the pull request changes only version files",
        [*DIFF_RULES, rule("gh", "pr diff", out=files)],
        GH_TOKEN=SECRET,
        PR_URL=PR_URL,
    )


@pytest.mark.parametrize(
    "files",
    [
        "pyproject.toml\n",
        "apps/ui/package.json\nuv.lock\n",
        "apps/ui/package.json\npyproject.toml\nuv.lock\n",
    ],
)
def test_release_prepare_accepts_a_subset_of_the_version_files_and_the_lock(
    tmp_path: Path, files: str
) -> None:
    run = run_diff(tmp_path, files)
    assert (run.returncode, run.stderr) == (0, "")
    assert run.argv("gh") == [["pr", "diff", PR_URL, "--repo", REPO, "--name-only"]]


@pytest.mark.parametrize(
    "files",
    [
        "",
        "README.md\n",
        "pyproject.toml\nREADME.md\n",
        "pyproject.toml\nuv.lock\nuv.lock.bak\n",
        "pyproject.toml\n::error::x\n",
    ],
)
def test_release_prepare_rejects_any_other_file_in_the_pull_request(
    tmp_path: Path, files: str
) -> None:
    run = run_diff(tmp_path, files)
    assert run.returncode == 1
    assert no_command_lines(run.stderr)
    assert "\r" not in run.stderr


def test_release_prepare_names_unexpected_files_after_a_prefix(tmp_path: Path) -> None:
    run = run_diff(tmp_path, "pyproject.toml\n::error::x\nREADME.md\n")
    assert run.stderr.splitlines() == [
        "unexpected file: ::error::x",
        "unexpected file: README.md",
    ]


def run_cleanup(tmp_path: Path, url: str, rules: Sequence[dict[str, Any]]) -> StepRun:
    return run_step(
        tmp_path,
        "Undo a failed preparation",
        rules,
        GH_TOKEN=SECRET,
        PR_URL=url,
        VERSION="0.0.1",
    )


DELETE_ARGV = [
    "api",
    "--method",
    "DELETE",
    f"repos/{REPO}/git/refs/heads/release-prep/0.0.1",
]


def test_release_prepare_cleanup_closes_its_pull_request_and_deletes_its_branch(
    tmp_path: Path,
) -> None:
    run = run_cleanup(tmp_path, PR_URL, [rule("gh", "pr close"), rule("gh", "DELETE")])
    assert run.returncode == 0
    assert run.argv("gh") == [
        [
            "pr",
            "close",
            PR_URL,
            "--repo",
            REPO,
            "--comment",
            "release-prepare failed verification; re-dispatch",
        ],
        DELETE_ARGV,
    ]


def test_release_prepare_cleanup_closes_no_pull_request_that_was_not_opened(
    tmp_path: Path,
) -> None:
    run = run_cleanup(tmp_path, "", [rule("gh", "DELETE")])
    assert run.returncode == 0
    assert run.argv("gh") == [DELETE_ARGV]


@pytest.mark.parametrize("failing", ["pr close", "DELETE"])
def test_release_prepare_cleanup_still_deletes_the_branch_and_reports_failure(
    tmp_path: Path, failing: str
) -> None:
    rules = [rule("gh", failing, err="no", rc=1), rule("gh", "")]
    run = run_cleanup(tmp_path, PR_URL, rules)
    assert run.returncode == 1
    assert run.argv("gh")[-1] == DELETE_ARGV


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
        result = harness.run("test-integration.sh", "owned-unit")
        # The fake pytest's own status: a run that stops earlier has no full list.
        assert result.returncode == 50, result.stderr
        # The root, the random suffix of mktemp names and the throwaway backup
        # recipient differ per run, and commands in pipelines are logged in either order.
        return sorted(
            re.sub(
                r"age1[0-9a-z]{58}",
                "age1X",
                re.sub(
                    r"\.[A-Za-z0-9]{8}\b", ".X", c.replace(str(directory), "<root>")
                ),
            )
            for c in harness.commands
        )

    legacy = commands(None)
    assert commands("local") == legacy
    assert any(c.startswith("docker image inspect") for c in legacy)
    assert any(c.startswith("kind load docker-image") for c in legacy)


def test_integration_run_owned_survives_a_timeout_inside_the_handshake(
    harness: ScriptHarness,
) -> None:
    """A read that times out drops the bytes it already took from the FIFO."""
    harness.stub_deploy()
    harness.env["FAIL_STAGE"] = "pytest"
    # Split the child's handshake write across a 1.5s gap so bash's `read -t 1`
    # times out mid-line and drops the first byte it already read from the FIFO.
    fake_perl = harness.root / "bin/perl"
    fake_perl.write_text(
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "args = list(sys.argv[1:])\n"
        "if len(args) >= 2 and args[0] == '-e':\n"
        "    args[1] = args[1].replace(\n"
        "        'print $fh \"$$\\n$$\\n\"',\n"
        '        \'syswrite($fh, substr("$$", 0, 1)); select(undef, undef, undef, 1.5); syswrite($fh, substr("$$", 1) . "\\n$$\\n")\',\n'
        "    )\n"
        "os.execv('/usr/bin/perl', ['/usr/bin/perl', *args])\n",
        encoding="utf-8",
    )
    fake_perl.chmod(0o755)
    result = harness.run("test-integration.sh", "owned-unit")
    assert result.returncode == 50, result.stderr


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
    harness.stub_deploy()
    result = recording_run(harness)
    assert result.returncode == 0, result.stderr
    steps = [
        c for c in harness.commands if c.startswith("deploy.sh ") or " pytest " in c
    ]
    *deploys, suite = steps
    assert deploys == ["deploy.sh check-cluster", "deploy.sh deploy"]
    assert " pytest " in suite
    records = harness.root / ".cache/integration"
    assert (records / "exercised-images.tsv").read_text() == "unit\texercised\n"
    command = exercised_command(harness)
    assert f"--pods {records}/pods.json" in command
    assert (
        f"--node-images {records}/node-images-owned-unit-control-plane.json" in command
    )
    assert "--exemptions tests/integration/coverage-exemptions.toml" in command
    assert "--ignore-namespace mock-tailnet" in command
    assert "--expected" not in command


def test_integration_registry_mode_compares_the_record_with_the_pulled_digests(
    harness: ScriptHarness,
) -> None:
    harness.stub_deploy()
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


@pytest.mark.parametrize("source", ["environment", "dotenv"])
@pytest.mark.parametrize(
    ("mode", "creates_secret"), [("registry", False), ("local", True)]
)
def test_integration_registry_mode_stores_no_pull_secret(
    harness: ScriptHarness, source: str, mode: str, creates_secret: bool
) -> None:
    credentials = {"GH_USER": "unit-user", "GH_PAT": "pat-value"}
    if source == "environment":
        harness.env.update(credentials)
    else:
        for name in credentials:
            harness.env.pop(name, None)
        (harness.root / ".env").write_text(
            "".join(f"{name}={value}\n" for name, value in credentials.items()),
            encoding="utf-8",
        )
    digests = harness.root / "digests.tsv"
    digests.write_text(f"unit\t{UNIT_DIGEST}\n", encoding="utf-8")
    result = recording_run(
        harness,
        IMAGE_SOURCE=mode,
        IMAGE_TAG="0.0.1",
        IMAGE_DIGESTS_FILE=str(digests),
    )
    assert result.returncode == 0, result.stderr
    # The local mode shows that this command is what creates the secret.
    assert any("ghcr-secret" in c for c in harness.commands) is creates_secret


@pytest.mark.parametrize("step", RECORDING_STEPS)
def test_integration_fails_when_a_recording_step_fails(
    harness: ScriptHarness, step: str
) -> None:
    harness.stub_deploy()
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
    ), result.stderr


def test_integration_registry_mode_contract() -> None:
    """What no executed test of the script notices: the exact text of four commands.

    The cleanup, the validations, the platform, the reference form and the recording are
    run by the stub-based tests of the script; these four lines are not.
    """
    script = TEST_INTEGRATION.read_text(encoding="utf-8")
    code = script.split("exit 0\nfi\n", 1)[1]
    # The pull must not read the stdin of the script, which feeds the suite.
    assert 'docker pull --platform "$IMAGE_PLATFORM" "$reference" < /dev/null' in code
    # The expected ID comes from the registry for the platform that was pulled.
    assert (
        'crane manifest --platform "$IMAGE_PLATFORM" "$reference"'
        " | run jq -r .config.digest"
    ) in code
    # Its only use is to clear it.
    assert re.findall(r".*GH_PAT.*", code) == ["    export GH_USER='' GH_PAT=''"]
    assert "GITHUB_TOKEN" not in code


# --- Release promote workflow --------------------------------------------------

PROMOTE = WORKFLOWS / "release-promote.yml"
INFRA_CI = WORKFLOWS / "infra-ci.yml"
GITHUB_TOKEN_EXPRESSION = "${{ github.token }}"
APP_TOKEN_EXPRESSION = "${{ steps.app-token.outputs.token }}"
RESOLVED_VERSION = "${{ needs.resolve.outputs.version }}"
RESOLVED_COMMIT = "${{ needs.resolve.outputs.commit }}"
SCAN_STEP = "Scan every image at the full thresholds"
CREATE_STEP = "Create the tag and the GitHub Release"
PLAN_GUARD = "Require the image plan to be a regular file"
RECORD_GUARD = "Require the exercised-image record to be a regular file"
# Downloaded artifacts are read from a directory of their own, as the names they hold.
PLAN = "$RUNNER_TEMP/release-images/images.json"
RECORD = "$RUNNER_TEMP/release-exercised/exercised-images.tsv"
ENVIRONMENT_STEP = "Require a reviewed release environment"
CLIENT_ID_VARIABLE = "${{ vars.RELEASE_APP_CLIENT_ID }}"
RESOLVE_STEPS = [
    "Validate the version",
    "Checkout the workflow ref",
    "Set up mise",
    ENVIRONMENT_STEP,
    "Log in to GHCR",
    "Resolve the release commit",
    "Require an unreleased version",
    "Read the image digests",
    "Verify the attestations",
    "Explain a missing image or attestation",
    "Upload the image plan",
]
VERIFY_STEPS = [
    "Validate the resolved release",
    "Checkout the workflow ref",
    "Set up mise for the workflow ref",
    "Log in to GHCR",
    "Download the image plan",
    PLAN_GUARD,
    "Check the image plan against the registry",
    "Write the digest list",
    "Download the Trivy vulnerability databases",
    SCAN_STEP,
    "Checkout the release commit",
    "Set up mise for the release commit",
    "Configure Docker Hub mirror",
    "Set up project dependencies",
    "Create owned kind cluster",
    "Run the integration suite against the released digests",
    "Keep the exercised-image record",
    "Upload the exercised-image record",
    "Delete the kind cluster",
]
PROMOTE_STEPS = [
    "Validate the resolved release and the age of its scan",
    "Checkout the workflow ref",
    "Set up mise",
    "Log in to GHCR",
    "Download the image plan",
    PLAN_GUARD,
    "Download the exercised-image record",
    RECORD_GUARD,
    "Check the image plan against the registry",
    "Verify the attestations again",
    "Require an unreleased version",
    "Tag the images",
    "Write the release notes",
    "Create the release token",
    CREATE_STEP,
    "Check that the tag points at the release commit",
    "Warn about packages that are not public",
]


def promote_jobs() -> dict[str, dict[str, Any]]:
    return workflow_jobs(PROMOTE)


def promote_steps(job: str) -> list[dict[str, Any]]:
    return promote_jobs()[job]["steps"]


def promote_step(job: str, name: str) -> dict[str, Any]:
    (step,) = (step for step in promote_steps(job) if step["name"] == name)
    return step


def step_names(job: str) -> list[str]:
    return [step["name"] for step in promote_steps(job)]


def promote_run_text(job: str, name: str) -> str:
    return promote_step(job, name)["run"]


def test_release_promote_is_dispatched_by_hand_with_one_version() -> None:
    workflow = yaml.safe_load(PROMOTE.read_text(encoding="utf-8"))
    assert workflow[True] == {
        "workflow_dispatch": {
            "inputs": {
                "version": {
                    "description": (
                        "Release version X.Y.Z, prepared by Release Prepare and merged."
                    ),
                    "required": True,
                    "type": "string",
                }
            }
        }
    }
    assert workflow["permissions"] == {}
    assert workflow["concurrency"] == {"group": "release", "cancel-in-progress": False}
    assert list(workflow["jobs"]) == ["resolve", "verify", "promote"]
    assert step_names("resolve") == RESOLVE_STEPS
    assert step_names("verify") == VERIFY_STEPS
    assert step_names("promote") == PROMOTE_STEPS


def test_release_promote_jobs_are_gated_by_their_predecessors() -> None:
    jobs = promote_jobs()
    assert "needs" not in jobs["resolve"]
    assert jobs["verify"]["needs"] == "resolve"
    assert jobs["promote"]["needs"] == ["resolve", "verify"]
    assert [jobs[name]["timeout-minutes"] for name in jobs] == [15, 90, 20]
    assert jobs["resolve"]["outputs"] == {
        "version": "${{ steps.resolve.outputs.version }}",
        "commit": "${{ steps.resolve.outputs.commit }}",
    }
    assert jobs["verify"]["outputs"] == {
        "scanned_at": "${{ steps.scan.outputs.scanned_at }}"
    }
    assert "outputs" not in jobs["promote"]
    # A status function would drop the implicit success() of the needed jobs.
    assert {job["if"] for job in jobs.values()} == {MAIN_REF}


def test_release_promote_permissions_and_environment() -> None:
    jobs = promote_jobs()
    assert jobs["resolve"]["permissions"] == {
        "contents": "read",
        "packages": "read",
        "actions": "read",
        "attestations": "read",
    }
    assert jobs["verify"]["permissions"] == {"contents": "read", "packages": "read"}
    assert jobs["promote"]["permissions"] == {
        "contents": "read",
        "packages": "write",
        "attestations": "read",
        "id-token": "write",
    }
    assert {name: job.get("environment") for name, job in jobs.items()} == {
        "resolve": None,
        "verify": None,
        "promote": "release",
    }
    assert [
        n for n, j in jobs.items() if j["permissions"].get("packages") == "write"
    ] == ["promote"]
    assert [n for n, j in jobs.items() if "id-token" in j["permissions"]] == ["promote"]


def test_release_promote_jobs_declare_only_the_credentials_they_need() -> None:
    jobs = promote_jobs()
    assert jobs["resolve"]["env"] == {"GH_TOKEN": GITHUB_TOKEN_EXPRESSION}
    # Promote's token is the job's own; the release App's token replaces it in one step.
    assert jobs["promote"]["env"] == {"GH_TOKEN": GITHUB_TOKEN_EXPRESSION}
    # Verify runs the release commit's scripts: nothing in its environment is a credential.
    assert jobs["verify"]["env"] == {
        "CLUSTER_NAME": "release-${{ github.run_id }}-${{ github.run_attempt }}"
    }


def test_release_verify_logs_in_to_the_registry_with_a_variable_deploy_does_not_read() -> (
    None
):
    steps = promote_steps("verify")
    login = promote_step("verify", "Log in to GHCR")
    assert login["env"] == {"REGISTRY_PASSWORD": GITHUB_TOKEN_EXPRESSION}
    for step in steps:
        dump = yaml.safe_dump(step)
        assert ("github.token" in dump) == (step == login), step["name"]
        assert "GH_TOKEN" not in dump and "GITHUB_TOKEN" not in dump, step["name"]
        assert "secrets." not in dump, step["name"]
    # Release-tree scripts see only what the suite needs.
    after = steps[VERIFY_STEPS.index("Checkout the release commit") :]
    allowed = {"IMAGE_SOURCE", "IMAGE_DIGESTS_FILE", "IMAGE_TAG", "PROFILE"}
    assert [s["name"] for s in after if not set(s.get("env", {})) <= allowed] == []


def test_release_promote_checks_out_the_workflow_ref_everywhere_and_the_release_once() -> (
    None
):
    tool = {"path": "tool", "fetch-depth": 0, "persist-credentials": False}
    for job in promote_jobs():
        checkouts = [
            s for s in promote_steps(job) if uses_action(s, "actions/checkout@")
        ]
        expected = [tool]
        if job == "verify":
            expected.append(
                {
                    "path": "release",
                    "ref": RESOLVED_COMMIT,
                    "persist-credentials": False,
                }
            )
        assert [s["with"] for s in checkouts] == expected, job
    # Only the verify job names a ref, and only for the release tree.
    assert [
        job
        for job in promote_jobs()
        if any("ref" in s.get("with", {}) for s in promote_steps(job))
    ] == ["verify"]


def test_release_promote_mise_steps_name_the_tree_they_install() -> None:
    for job in promote_jobs():
        mise = [s for s in promote_steps(job) if uses_action(s, "jdx/mise-action@")]
        trees = ["tool", "release"] if job == "verify" else ["tool"]
        # The version is checked once, for every workflow, by its own test.
        assert [
            {key: value for key, value in s["with"].items() if key != "version"}
            for s in mise
        ] == [{"cache": False, "working_directory": tree} for tree in trees], job


def test_release_promote_runs_each_tool_from_the_tree_that_owns_its_policy() -> None:
    for job in promote_jobs():
        for step in promote_steps(job):
            run = step.get("run", "")
            where = (job, step["name"])
            assert " -C " not in run, where
            if "mise exec" in run or re.search(r"\bmake\b", run):
                assert step.get("working-directory") in ("tool", "release"), where
            if re.search(r"release\.py|trivy|scan-image|gh |crane ", run):
                assert step.get("working-directory") == "tool", where
            if step.get("working-directory") == "release":
                assert job == "verify", where
    # Files the tools write are shared through absolute workspace paths. A downloaded
    # artifact is read from the directory it was unpacked into, never from the workspace.
    artifact_dirs = {"verify": "release-images", "promote": "release-images"}
    for name in ("images.json", "images-now.json", "digests.tsv", "notes.md"):
        for job in promote_jobs():
            for step in promote_steps(job):
                for use in re.findall(rf"\S*{re.escape(name)}\S*", step.get("run", "")):
                    if name == "images.json" and job in artifact_dirs:
                        assert use.startswith(f'"$RUNNER_TEMP/{artifact_dirs[job]}/'), (
                            use
                        )
                    else:
                        assert use.startswith('"$GITHUB_WORKSPACE/'), (name, use)


def uses_release_tree(step: dict[str, Any]) -> bool:
    inputs = step.get("with", {})
    return (
        step.get("working-directory") == "release"
        or "release" in (inputs.get("path"), inputs.get("working_directory"))
        or "release/" in step.get("run", "")
    )


def test_release_verify_touches_the_release_tree_only_after_the_last_scan() -> None:
    steps = promote_steps("verify")
    scan = VERIFY_STEPS.index(SCAN_STEP)
    # mise-action exports the environment of the tree it installs, so a release
    # toolchain set up earlier would reach the scan that must use the workflow ref's policy.
    assert [s["name"] for s in steps[: scan + 1] if uses_release_tree(s)] == []
    assert steps[scan + 1]["name"] == "Checkout the release commit"
    assert all(uses_release_tree(s) for s in steps[scan + 1 : scan + 3])
    assert [i for i, s in enumerate(steps) if "scan-image" in s.get("run", "")] == [
        scan
    ]
    assert [i for i, s in enumerate(steps) if "scanned_at" in s.get("run", "")] == [
        scan
    ]
    assert steps[scan]["id"] == "scan"


def test_release_verify_scans_with_the_workflow_refs_policy_and_fresh_databases() -> (
    None
):
    scan = promote_step("verify", SCAN_STEP)
    assert scan["env"] == {
        "TRIVY_IMAGE_FLAGS": "--skip-db-update --skip-java-db-update"
    }
    assert scan["working-directory"] == "tool"
    assert 'make scan-image IMAGE_REF="$ref" < /dev/null' in scan["run"]
    databases = promote_run_text("verify", "Download the Trivy vulnerability databases")
    assert databases.splitlines()[1:] == [
        f"{MISE_PREFIX}trivy image --config trivy.yaml --download-db-only",
        f"{MISE_PREFIX}trivy image --config trivy.yaml --download-java-db-only",
    ]
    assert (
        promote_step("verify", "Download the Trivy vulnerability databases")[
            "working-directory"
        ]
        == "tool"
    )
    assert (
        promote_step("verify", "Write the digest list")["working-directory"] == "tool"
    )


def test_release_verify_scan_loop_proves_coverage_before_it_writes_the_timestamp() -> (
    None
):
    run = promote_run_text("verify", SCAN_STEP)
    # The list is read into an array first and each scan has its own stdin; bash 3.2
    # has neither mapfile nor a safe empty-array expansion, and the harness runs it.
    assert "refs=()" in run and 'refs+=("$ref")' in run
    assert "mapfile" not in run and "readarray" not in run
    assert "| while" not in run and "| make" not in run
    assert f'expected=$(mise exec -- jq length "{PLAN}")' in run
    assert "[[ $expected =~ ^[1-9][0-9]*$ ]]" in run
    assert "[[ ${#refs[@]} -ne $expected ]]" in run
    assert run.count("scanned_at") == 1
    assert run.splitlines()[-1] == 'echo "scanned_at=$(date +%s)" >> "$GITHUB_OUTPUT"'
    # Counting, comparing and writing happen in that order, after the last scan.
    assert (
        run.index("scanned=$((scanned + 1))")
        < run.index("[[ $scanned -ne $expected ]]")
        < run.index("scanned_at")
    )
    assert run.index("make scan-image") < run.index("scanned=$((scanned + 1))")


def test_release_verify_runs_the_suite_on_the_registry_digests() -> None:
    suite = promote_step(
        "verify", "Run the integration suite against the released digests"
    )
    assert suite["env"] == {
        "IMAGE_SOURCE": "registry",
        "IMAGE_DIGESTS_FILE": "${{ github.workspace }}/digests.tsv",
        "IMAGE_TAG": RESOLVED_VERSION,
        "PROFILE": "full",
    }
    assert (suite["run"], suite["working-directory"]) == (
        "make test-integration",
        "release",
    )
    assert promote_run_text("verify", "Create owned kind cluster") == "make cluster-up"
    assert promote_step("verify", "Create owned kind cluster")["id"] == "cluster"
    digests = promote_run_text("verify", "Write the digest list")
    assert digests.splitlines()[1] == (
        "mise exec -- jq -r '.[] | [.name, .digest] | @tsv' "
        f'"{PLAN}" > "$GITHUB_WORKSPACE/digests.tsv"'
    )


def test_release_verify_publishes_the_exercised_record_from_a_visible_path() -> None:
    copy = promote_run_text("verify", "Keep the exercised-image record")
    # The directory is made without -p, so an existing one stops the step.
    assert 'mkdir "$RUNNER_TEMP/exercised"' in copy.splitlines()
    assert copy.splitlines()[-1] == (
        "cp .cache/integration/exercised-images.tsv "
        '"$RUNNER_TEMP/exercised/exercised-images.tsv"'
    )
    upload = promote_step("verify", "Upload the exercised-image record")
    assert upload["with"]["name"] == "release-exercised"
    assert upload["with"]["path"] == "${{ runner.temp }}/exercised/exercised-images.tsv"
    assert upload["with"]["if-no-files-found"] == "error"


def test_release_verify_tears_the_cluster_down_whenever_one_may_exist() -> None:
    teardown = promote_step("verify", "Delete the kind cluster")
    # release/ exists only once its checkout ran; always() alone would fail without it.
    assert teardown["if"] == "always() && steps.cluster.outcome != 'skipped'"
    assert (teardown["run"], teardown["working-directory"]) == (
        "make teardown",
        "release",
    )
    assert step_names("verify")[-1] == teardown["name"]


def test_release_verify_mirror_step_is_the_one_infra_ci_runs() -> None:
    ours = promote_run_text("verify", "Configure Docker Hub mirror")
    (theirs,) = (
        step["run"]
        for step in yaml.safe_load(INFRA_CI.read_text(encoding="utf-8"))["jobs"][
            "kind-integration"
        ]["steps"]
        if step.get("name") == "Configure Docker Hub mirror"
    )
    assert ours == theirs


def test_release_images_and_exercised_record_travel_as_artifacts() -> None:
    uploads = [
        (job, s["with"]["name"])
        for job in promote_jobs()
        for s in promote_steps(job)
        if uses_action(s, "actions/upload-artifact@")
    ]
    assert uploads == [("resolve", "release-images"), ("verify", "release-exercised")]
    downloads = [
        (job, s["with"])
        for job in promote_jobs()
        for s in promote_steps(job)
        if uses_action(s, "actions/download-artifact@")
    ]
    temp = "${{ runner.temp }}"
    assert downloads == [
        ("verify", {"name": "release-images", "path": f"{temp}/release-images"}),
        ("promote", {"name": "release-images", "path": f"{temp}/release-images"}),
        (
            "promote",
            {"name": "release-exercised", "path": f"{temp}/release-exercised"},
        ),
    ]
    upload = promote_step("resolve", "Upload the image plan")
    assert upload["with"]["path"] == "${{ github.workspace }}/images.json"
    assert upload["with"]["if-no-files-found"] == "error"


def test_build_status_is_diagnostic_and_runs_only_after_a_failure() -> None:
    steps = [
        step
        for job in promote_jobs()
        for step in promote_steps(job)
        if "build-status" in step.get("run", "")
    ]
    assert [s["name"] for s in steps] == ["Explain a missing image or attestation"]
    assert steps[0]["if"] == (
        "failure() && (steps.images.outcome == 'failure' "
        "|| steps.attestations.outcome == 'failure')"
    )
    # Nothing else in the file may look at it: it must not decide whether to release.
    assert PROMOTE.read_text(encoding="utf-8").count("build-status") == 1
    assert 'tee -a "$GITHUB_STEP_SUMMARY"' in steps[0]["run"]


def test_push_build_legs_are_named_for_the_commit_that_build_status_looks_for() -> None:
    workflow = yaml.safe_load(
        (WORKFLOWS / "build-push.yml").read_text(encoding="utf-8")
    )
    name = workflow["jobs"]["build-push"]["name"]
    assert name.startswith(f"{release.BUILD_LEG} (${{{{ matrix.commit }}}}")
    # Every leg is one entry of the matrix that holds the commit.
    assert "matrix.commit" in workflow["jobs"]["build-push"]["with"]["commit"]


def test_release_promote_checks_the_age_of_the_scan_before_any_login_or_write() -> None:
    names = step_names("promote")
    first = promote_step("promote", names[0])
    assert first["env"] == {
        "VERSION": RESOLVED_VERSION,
        "COMMIT": RESOLVED_COMMIT,
        "SCANNED_AT": "${{ needs.verify.outputs.scanned_at }}",
        "RELEASE_APP_CLIENT_ID": CLIENT_ID_VARIABLE,
    }
    run = first["run"]
    assert "[[ $SCANNED_AT =~ ^[0-9]{10}$ ]]" in run
    # Base 10, because a leading zero would make the shell read octal.
    assert "age=$((now - 10#$SCANNED_AT))" in run
    # Both bounds: an upper bound alone would accept a timestamp from the future.
    assert "((age < 0))" in run and "((age > 86400))" in run
    assert "older than 24 h; re-dispatch" in run
    assert "SCANNED_AT" not in "".join(
        yaml.safe_dump(s) for s in promote_steps("promote")[1:]
    )
    # Nothing is read from or written to a registry, or created, before the check.
    assert not re.search(r"crane|docker|gh |release\.py|mise", run)


def test_release_promote_app_token_reaches_only_the_release_creation() -> None:
    token = promote_step("promote", "Create the release token")
    assert token["id"] == "app-token"
    assert token["with"] == {
        "client-id": "${{ vars.RELEASE_APP_CLIENT_ID }}",
        "repositories": "platform",
        "permission-contents": "write",
        "permission-workflows": "write",
    }
    holders = [
        (job, step["name"])
        for job in promote_jobs()
        for step in promote_steps(job)
        if "steps.app-token.outputs.token" in yaml.safe_dump(step)
    ]
    assert holders == [("promote", CREATE_STEP)]
    create = promote_step("promote", CREATE_STEP)
    assert create["env"] == {
        "GH_TOKEN": APP_TOKEN_EXPRESSION,
        "STATE": "${{ steps.tag-state.outputs.state }}",
        "LATEST": "${{ steps.tag-state.outputs.latest }}",
        "VERSION": RESOLVED_VERSION,
        "COMMIT": RESOLVED_COMMIT,
    }
    assert [
        n for n, j in promote_jobs().items() if "app-token" in yaml.safe_dump(j)
    ] == ["promote"]
    # The job's own token is what every other step of promote holds.
    assert promote_jobs()["promote"]["env"]["GH_TOKEN"] == GITHUB_TOKEN_EXPRESSION


def test_release_promote_visibility_check_warns_and_never_fails_the_release() -> None:
    step = promote_step("promote", "Warn about packages that are not public")
    assert step["continue-on-error"] is True
    assert step_names("promote")[-1] == step["name"]
    run = step["run"]
    assert 'DOCKER_CONFIG="$anonymous"' in run
    assert 'anonymous=$(mktemp -d "$RUNNER_TEMP/anonymous.XXXXXXXX")' in run
    assert "::warning::" in run
    assert "[[ $name =~ ^[a-z0-9][a-z0-9._-]*$ ]]" in run


def test_release_promote_rechecks_what_verify_checked_at_promote_time() -> None:
    names = step_names("promote")
    recheck = [
        "Check the image plan against the registry",
        "Verify the attestations again",
        "Require an unreleased version",
    ]
    # All of it, and the tagging, comes after the download and before any release.
    assert [names.index(n) for n in recheck] == sorted(names.index(n) for n in recheck)
    assert names.index(recheck[-1]) < names.index("Tag the images")
    assert names.index("Tag the images") < names.index("Write the release notes")
    assert names.index("Write the release notes") < names.index(
        "Create the release token"
    )
    assert (
        f'{SCRIPT_PREFIX}release.py retag --images "{PLAN}" --version "$VERSION"'
    ) in promote_run_text("promote", "Tag the images")
    notes = promote_run_text("promote", "Write the release notes")
    assert (
        'release.py notes "$VERSION" --commit "$COMMIT" '
        f'--images "{PLAN}" --exercised "{RECORD}" '
        '--out "$GITHUB_WORKSPACE/notes.md"'
    ) in notes


# The promote workflow's own scripts, run under stubs. Each job's declared environment
# is supplied as the job and the step declare it, nothing more.

NOW = 1_800_000_000
CLIENT_ID = "Iv1.0123456789abcdef"
SEE_GUIDE = "; see Cutting a release in CONTRIBUTING.md\n"
NO_CLIENT_ID = "the release App client ID is empty" + SEE_GUIDE
NAMES = ("relay", "ateapi", "unified-api")
VERSION_ENV = "0.0.1"
BAD_VERSIONS = [
    "",
    "1.0",
    "v0.0.1",
    "01.0.0",
    "0.0.1-rc1",
    "0.0.1 ",
    " 0.0.1",
    "0.0.1\n",
    "0.0.1\nextra",
    "0.0.1\n::error::injected",
    "0.0.1; id",
]
BAD_COMMITS = [
    "",
    "a" * 39,
    "a" * 41,
    "A" * 40,
    SHA + "\n",
    SHA + "\n::error::injected",
    SHA + " ",
    "g" * 40,
]


def image_digest_of(name: str) -> str:
    return "sha256:" + f"{sum(map(ord, name)):064x}"


def plan_text(names: Sequence[str] = NAMES) -> str:
    return json.dumps(
        [
            {
                "name": name,
                "digest": image_digest_of(name),
                "placeholder": False,
                "upstream": None,
            }
            for name in names
        ]
    )


def reference(name: str) -> str:
    return f"ghcr.io/agent-director/{name}@{image_digest_of(name)}"


def plan_with(**changes: str | None) -> str:
    """A one-image plan with fields replaced; a value of None removes the field."""
    entry = {**json.loads(plan_text(("relay",)))[0], **changes}
    return json.dumps([{k: v for k, v in entry.items() if v is not None}])


def run_promote(
    tmp_path: Path,
    job: str,
    name: str,
    rules: Sequence[dict[str, Any]] = (),
    /,
    **options: Any,
) -> StepRun:
    """Run one step; files, temp_files, now and swallow_stdin are options, the rest is env."""
    files: dict[str, str] | None = options.pop("files", None)
    temp_files: dict[str, str] | None = options.pop("temp_files", None)
    now: int | None = options.pop("now", None)
    swallow_stdin: bool = options.pop("swallow_stdin", False)
    env: dict[str, str] = options
    step = promote_step(job, name)
    job_env = set(promote_jobs()[job].get("env", {}))
    # The job's variables are not what a test is about: give them their usual values.
    for key in job_env - set(env):
        env[key] = SECRET if key == "GH_TOKEN" else "release-1-1"
    return run_script(
        tmp_path,
        step,
        rules,
        env,
        declared=job_env | set(step.get("env", {})),
        files=files,
        temp_files=temp_files,
        now=now,
        swallow_stdin=swallow_stdin,
    )


SCRIPT = ["run", "--no-project", "tools/scripts/release.py"]


def in_tree(run: StepRun, call: dict[str, Any], tree: str = "tool") -> bool:
    return Path(call["cwd"]).resolve() == (run.workspace / tree).resolve()


@pytest.mark.parametrize("version", ["0.0.1", "1.20.300", "10.0.0"])
def test_release_promote_accepts_a_strict_version(tmp_path: Path, version: str) -> None:
    run = run_promote(tmp_path, "resolve", "Validate the version", VERSION=version)
    assert (run.returncode, run.stderr) == (0, "")


@pytest.mark.parametrize("version", BAD_VERSIONS)
def test_release_promote_rejects_everything_but_a_strict_version(
    tmp_path: Path, version: str
) -> None:
    run = run_promote(tmp_path, "resolve", "Validate the version", VERSION=version)
    assert run.returncode == 1
    assert run.stderr == "version must be a strict X.Y.Z\n"


@pytest.mark.parametrize(
    ("job", "name"),
    [
        ("verify", "Validate the resolved release"),
        ("promote", "Validate the resolved release and the age of its scan"),
    ],
)
@pytest.mark.parametrize(
    ("version", "commit", "message"),
    [
        *[
            (v, SHA, "the resolved version is not a strict X.Y.Z\n")
            for v in BAD_VERSIONS
        ],
        *[
            (
                VERSION_ENV,
                c,
                "the resolved commit is not a 40-character lowercase hex SHA\n",
            )
            for c in BAD_COMMITS
        ],
    ],
)
def test_release_promote_revalidates_what_the_previous_job_resolved(
    tmp_path: Path, job: str, name: str, version: str, commit: str, message: str
) -> None:
    env = {"VERSION": version, "COMMIT": commit}
    if job == "promote":
        env["SCANNED_AT"] = str(NOW)
        env["RELEASE_APP_CLIENT_ID"] = CLIENT_ID
    run = run_promote(tmp_path, job, name, now=NOW, **env)
    assert (run.returncode, run.stderr, run.calls) == (1, message, [])


def test_release_verify_accepts_a_resolved_release(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path, "verify", "Validate the resolved release", VERSION="1.2.3", COMMIT=SHA
    )
    assert (run.returncode, run.stderr) == (0, "")


def age_run(tmp_path: Path, scanned_at: str, now: int = NOW) -> StepRun:
    return run_promote(
        tmp_path,
        "promote",
        "Validate the resolved release and the age of its scan",
        now=now,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
        SCANNED_AT=scanned_at,
        RELEASE_APP_CLIENT_ID=CLIENT_ID,
    )


def test_release_promote_refuses_an_empty_release_app_client_id(
    tmp_path: Path,
) -> None:
    """The variable lives in the environment: an environment that was never set up has none."""
    run = run_promote(
        tmp_path,
        "promote",
        "Validate the resolved release and the age of its scan",
        now=NOW,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
        SCANNED_AT=str(NOW),
        RELEASE_APP_CLIENT_ID="",
    )
    assert (run.returncode, run.stderr, run.calls) == (1, NO_CLIENT_ID, [])


@pytest.mark.parametrize("age", [0, 1, 3600, 86399, 86400])
def test_release_promote_accepts_a_scan_up_to_24_hours_old(
    tmp_path: Path, age: int
) -> None:
    run = age_run(tmp_path, str(NOW - age))
    assert (run.returncode, run.stderr, run.calls) == (0, "", [])


@pytest.mark.parametrize("age", [86401, 86402, 10**6])
def test_release_promote_rejects_a_scan_older_than_24_hours(
    tmp_path: Path, age: int
) -> None:
    run = age_run(tmp_path, str(NOW - age))
    assert run.returncode == 1
    assert run.stderr == "vulnerability scan is older than 24 h; re-dispatch\n"


@pytest.mark.parametrize("ahead", [1, 60, 10**6])
def test_release_promote_rejects_a_scan_from_the_future(
    tmp_path: Path, ahead: int
) -> None:
    run = age_run(tmp_path, str(NOW + ahead))
    assert run.returncode == 1
    assert run.stderr == "the vulnerability scan is dated in the future; re-dispatch\n"


@pytest.mark.parametrize(
    "scanned_at",
    [
        "",
        "abc",
        "179999999",
        "18000000000",
        "1799999999\n",
        " 1799999999",
        "1799999999 ",
        "1799999999\n::error::injected",
        "-179999999",
        "0x6B49D1FF",
        "1.799999999",
    ],
)
def test_release_promote_rejects_a_scan_time_that_is_not_ten_digits(
    tmp_path: Path, scanned_at: str
) -> None:
    run = age_run(tmp_path, scanned_at)
    assert run.returncode == 1
    assert run.stderr == "the scan time is not a 10-digit epoch time\n"
    assert run.calls == []


def test_release_promote_reads_a_leading_zero_as_decimal(tmp_path: Path) -> None:
    # Octal would reject the 9 in 0999999999 instead of finding it far too old.
    run = age_run(tmp_path, "0999999999")
    assert run.stderr == "vulnerability scan is older than 24 h; re-dispatch\n"


@pytest.mark.parametrize(
    ("job", "variable"),
    [("resolve", "GH_TOKEN"), ("verify", "REGISTRY_PASSWORD"), ("promote", "GH_TOKEN")],
)
def test_release_promote_logs_in_with_the_password_on_stdin_only(
    tmp_path: Path, job: str, variable: str
) -> None:
    rules = [rule("crane", "auth login"), rule("docker", "login")]
    run = run_promote(tmp_path, job, "Log in to GHCR", rules, **{variable: SECRET})
    assert run.returncode == 0
    assert [(call["tool"], call["args"]) for call in run.calls] == [
        (
            "crane",
            ["auth", "login", "ghcr.io", "-u", "octocat", "--password-stdin"],
        ),
        ("docker", ["login", "ghcr.io", "-u", "octocat", "--password-stdin"]),
    ]
    assert [call["stdin"] for call in run.calls] == [SECRET + "\n"] * 2
    assert all(in_tree(run, call) for call in run.calls)
    # verify holds no GH_TOKEN, so a tool there could never fall back to one.
    assert [c["token_seen"] for c in run.calls] == [job != "verify"] * 2


@pytest.mark.parametrize("failing", ["crane", "docker"])
def test_release_promote_login_failure_stops_the_job(
    tmp_path: Path, failing: str
) -> None:
    rules = [
        rule(failing, "", err="denied", rc=1),
        rule("crane", ""),
        rule("docker", ""),
    ]
    run = run_promote(tmp_path, "resolve", "Log in to GHCR", rules, GH_TOKEN=SECRET)
    assert run.returncode == 1
    assert [c["tool"] for c in run.calls][-1] == failing


def test_release_resolve_records_the_version_and_resolves_on_the_full_main_ref(
    tmp_path: Path,
) -> None:
    run = run_promote(
        tmp_path,
        "resolve",
        "Resolve the release commit",
        [rule("uv", "release.py resolve")],
        VERSION=VERSION_ENV,
    )
    assert (run.returncode, run.output) == (0, "version=0.0.1\n")
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "resolve",
            "0.0.1",
            "--ref",
            "refs/remotes/origin/main",
            "--github-output",
        ]
    ]
    assert all(in_tree(run, call) for call in run.calls)


def test_release_resolve_fails_when_no_commit_resolves(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "resolve",
        "Resolve the release commit",
        [rule("uv", "resolve", err="no commit", rc=1)],
        VERSION=VERSION_ENV,
    )
    assert run.returncode == 1


READ_ENVIRONMENT = ["api", f"repos/{REPO}/environments/release"]
UNREADABLE = "the release environment cannot be read" + SEE_GUIDE
NO_REVIEWER = "the release environment has no required reviewer" + SEE_GUIDE
NO_BRANCH_POLICY = "the release environment has no deployment branch policy" + SEE_GUIDE
REVIEWER_RULE = {
    "id": 1,
    "type": "required_reviewers",
    "prevent_self_review": False,
    "reviewers": [{"type": "User", "reviewer": {"login": "maintainer"}}],
}
WAIT_RULE = {"id": 2, "type": "wait_timer", "wait_timer": 0}
BRANCH_RULE = {"id": 3, "type": "branch_policy"}
CUSTOM_POLICY = {"protected_branches": False, "custom_branch_policies": True}
PROTECTED_POLICY = {"protected_branches": True, "custom_branch_policies": False}


def environment_body(
    rules: object = (REVIEWER_RULE,), policy: object = CUSTOM_POLICY
) -> str:
    body = {
        "name": "release",
        "protection_rules": rules,
        "deployment_branch_policy": policy,
    }
    return json.dumps(body)


def environment_run(tmp_path: Path, answer: dict[str, Any]) -> StepRun:
    run = run_promote(tmp_path, "resolve", ENVIRONMENT_STEP, [answer])
    # The decision is the only thing the step does, and it reads exactly one resource.
    assert [call["args"] for call in run.calls] == [READ_ENVIRONMENT]
    assert in_tree(run, run.calls[0])
    assert run.calls[0]["token_seen"]
    assert run.output == ""
    return run


def read(out: str, **result: Any) -> dict[str, Any]:
    return rule("gh", "environments/release", out=out, **result)


@pytest.mark.parametrize(
    "body",
    [
        environment_body(),
        environment_body([WAIT_RULE, REVIEWER_RULE, BRANCH_RULE]),
        environment_body([REVIEWER_RULE], PROTECTED_POLICY),
    ],
    ids=["reviewer", "reviewer-among-other-rules", "protected-branches-policy"],
)
def test_release_resolve_accepts_a_reviewed_environment(
    tmp_path: Path, body: str
) -> None:
    run = environment_run(tmp_path, read(body))
    assert (run.returncode, run.stderr) == (0, "")


@pytest.mark.parametrize(
    "answer",
    [
        read(
            '{"message":"Not Found","status":"404"}',
            err="gh: Not Found (HTTP 404)\n",
            rc=1,
        ),
        read(
            '{"message":"Server Error","status":"500"}',
            err="gh: Server Error (HTTP 500)\n",
            rc=1,
        ),
        # A body that would pass, from a call that failed.
        read(environment_body(), err="gh: Bad Gateway (HTTP 502)\n", rc=1),
    ],
    ids=["missing", "server-error", "failed-with-a-good-body"],
)
def test_release_resolve_refuses_an_environment_it_cannot_read(
    tmp_path: Path, answer: dict[str, Any]
) -> None:
    run = environment_run(tmp_path, answer)
    assert run.returncode == 1
    assert run.stderr.endswith(UNREADABLE)


@pytest.mark.parametrize(
    "body",
    [
        environment_body([]),
        environment_body([BRANCH_RULE]),
        environment_body([WAIT_RULE]),
        environment_body([{"id": 1, "type": "required_reviewers", "reviewers": []}]),
        environment_body([{"id": 1, "type": "required_reviewers"}]),
        environment_body([{"id": 1, "type": "required_reviewers", "reviewers": None}]),
        environment_body(None),
        environment_body("required_reviewers"),
        json.dumps({"name": "release", "deployment_branch_policy": CUSTOM_POLICY}),
        json.dumps({"message": "Not Found"}),
        json.dumps([REVIEWER_RULE]),
        "required_reviewers",
        "not json",
        "",
    ],
    ids=[
        "no-rules",
        "only-a-branch-rule",
        "only-a-wait-timer",
        "empty-reviewers",
        "no-reviewers-key",
        "null-reviewers",
        "null-rules",
        "rules-not-a-list",
        "no-rules-key",
        "error-body-with-status-0",
        "list-instead-of-object",
        "text-naming-the-rule",
        "not-json",
        "empty-output",
    ],
)
def test_release_resolve_refuses_an_environment_without_a_required_reviewer(
    tmp_path: Path, body: str
) -> None:
    run = environment_run(tmp_path, read(body))
    # jq says why it could not parse a body before the step gives its own reason.
    assert run.returncode == 1
    assert run.stderr.endswith(NO_REVIEWER)
    assert NO_BRANCH_POLICY not in run.stderr


@pytest.mark.parametrize("policy", [None, "all", [], True])
def test_release_resolve_refuses_an_environment_without_a_deployment_branch_policy(
    tmp_path: Path, policy: object
) -> None:
    run = environment_run(tmp_path, read(environment_body(policy=policy)))
    assert (run.returncode, run.stderr) == (1, NO_BRANCH_POLICY)


def test_release_resolve_refuses_a_missing_branch_policy_key(tmp_path: Path) -> None:
    body = json.dumps({"name": "release", "protection_rules": [REVIEWER_RULE]})
    run = environment_run(tmp_path, read(body))
    assert (run.returncode, run.stderr) == (1, NO_BRANCH_POLICY)


def test_release_resolve_checks_the_environment_before_any_registry_or_attestation_work() -> (
    None
):
    names = step_names("resolve")
    position = names.index(ENVIRONMENT_STEP)
    # Right after the tools exist, and before anything that reaches a registry.
    assert names[position - 1] == "Set up mise"
    step = promote_step("resolve", ENVIRONMENT_STEP)
    assert step["working-directory"] == "tool"
    assert "env" not in step and "if" not in step
    assert "continue-on-error" not in step
    for earlier in promote_steps("resolve")[:position]:
        assert "run" not in earlier or earlier["name"] == "Validate the version"
    first_registry = next(
        index
        for index, other in enumerate(promote_steps("resolve"))
        if re.search(r"crane|docker|release\.py", other.get("run", ""))
    )
    assert position < first_registry
    # The permission to read the environment is one resolve already holds.
    assert promote_jobs()["resolve"]["permissions"]["actions"] == "read"


STATES = [
    ("absent\n", 0, "absent"),
    ("resumable\n", 0, "resumable"),
    ("released\n", 1, None),
    ("conflict\n", 1, None),
    # The state was printed but the command failed: the exit code must not be lost.
    ("absent\n", 1, None),
    ("resumable\n", 1, None),
    ("", 0, None),
    ("\n", 0, None),
    ("ABSENT\n", 0, None),
    ("absent \n", 0, None),
    ("absent\nresumable\n", 0, None),
    ("absent\n::set-output name=state::released\n", 0, None),
    ("absent;id\n", 0, None),
    ("released\n", 0, None),
]


@pytest.mark.parametrize(("printed", "code", "accepted"), STATES)
def test_release_promote_accepts_only_an_exact_state_from_a_successful_tag_state(
    tmp_path: Path, printed: str, code: int, accepted: str | None
) -> None:
    rules = [rule("uv", "tag-state", out=printed, rc=code), rule("uv", "validate")]
    run = run_promote(
        tmp_path,
        "promote",
        "Require an unreleased version",
        rules,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )
    assert run.argv("uv")[0] == [
        *SCRIPT,
        "tag-state",
        "0.0.1",
        "--commit",
        SHA,
        "--github-output",
    ]
    assert (run.returncode == 0) == (accepted is not None)
    # The command records the state and the Latest flag; the step writes no output of
    # its own.
    assert run.output == ""
    # The order is checked again for a new tag only: a re-run of an older attempt
    # skips resolve, and a resumed tag already passed it.
    validation = [*SCRIPT, "validate", "0.0.1", "--tag-order-only"]
    assert (validation in run.argv("uv")) == (accepted == "absent")
    assert len(run.argv("uv")) == (2 if accepted == "absent" else 1)


def test_release_promote_fails_when_the_tag_order_is_wrong(tmp_path: Path) -> None:
    rules = [
        rule("uv", "tag-state", out="absent\n"),
        rule("uv", "validate", err="must be greater than v0.0.9", rc=1),
    ]
    run = run_promote(
        tmp_path,
        "promote",
        "Require an unreleased version",
        rules,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )
    assert run.returncode == 1
    assert run.argv("uv")[-1] == [*SCRIPT, "validate", "0.0.1", "--tag-order-only"]


@pytest.mark.parametrize(("printed", "code", "accepted"), STATES)
def test_release_resolve_checks_the_tag_order_only_for_an_absent_tag(
    tmp_path: Path, printed: str, code: int, accepted: str | None
) -> None:
    rules = [rule("uv", "tag-state", out=printed, rc=code), rule("uv", "validate")]
    run = run_promote(
        tmp_path,
        "resolve",
        "Require an unreleased version",
        rules,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )
    assert (run.returncode == 0) == (accepted is not None)
    validation = [*SCRIPT, "validate", "0.0.1", "--tag-order-only"]
    assert (validation in run.argv("uv")) == (accepted == "absent")


def test_release_resolve_fails_when_the_tag_order_is_wrong(tmp_path: Path) -> None:
    rules = [
        rule("uv", "tag-state", out="absent\n"),
        rule("uv", "validate", err="must be greater than v0.0.9", rc=1),
    ]
    run = run_promote(
        tmp_path,
        "resolve",
        "Require an unreleased version",
        rules,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )
    assert run.returncode == 1


def test_release_resolve_reads_the_digests_into_the_shared_workspace(
    tmp_path: Path,
) -> None:
    run = run_promote(
        tmp_path,
        "resolve",
        "Read the image digests",
        [rule("uv", "release.py images", out=plan_text())],
        COMMIT=SHA,
    )
    assert run.returncode == 0
    assert run.argv("uv") == [[*SCRIPT, "images", SHA]]
    assert (run.workspace / "images.json").read_text() == plan_text()
    assert list(run.workdir.iterdir()) == []


def test_release_resolve_stops_when_the_digests_cannot_be_read(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "resolve",
        "Read the image digests",
        [rule("uv", "images", err="no manifest", rc=1)],
        COMMIT=SHA,
    )
    assert run.returncode == 1


def test_release_resolve_verifies_the_attestations_of_the_downloaded_plan(
    tmp_path: Path,
) -> None:
    run = run_promote(
        tmp_path,
        "resolve",
        "Verify the attestations",
        [rule("uv", "verify-attestations")],
        COMMIT=SHA,
    )
    assert run.returncode == 0
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "verify-attestations",
            SHA,
            "--images",
            str(run.workspace / "images.json"),
        ]
    ]


def test_release_resolve_explains_a_failure_on_the_log_and_the_summary(
    tmp_path: Path,
) -> None:
    line = "build still running, wait for run 7, then re-dispatch\n"
    run = run_promote(
        tmp_path,
        "resolve",
        "Explain a missing image or attestation",
        [rule("uv", "build-status", out=line)],
        COMMIT=SHA,
    )
    assert (run.returncode, run.stdout, run.summary) == (0, line, line)
    assert run.argv("uv") == [[*SCRIPT, "build-status", SHA]]


@pytest.mark.parametrize("job", ["verify", "promote"])
def test_release_promote_compares_the_plan_with_a_fresh_read_of_the_registry(
    tmp_path: Path, job: str
) -> None:
    rules = [
        rule("uv", "release.py images ", out=plan_text()),
        rule("uv", "images-equal"),
    ]
    run = run_promote(
        tmp_path,
        job,
        "Check the image plan against the registry",
        rules,
        COMMIT=SHA,
    )
    assert run.returncode == 0
    ours = run.temp / "release-images/images.json"
    fresh = run.workspace / "images-now.json"
    assert run.argv("uv") == [
        [*SCRIPT, "images", SHA],
        [*SCRIPT, "images-equal", str(ours), str(fresh)],
    ]
    assert fresh.read_text() == plan_text()


@pytest.mark.parametrize("failing", ["images ", "images-equal"])
def test_release_promote_stops_when_the_registry_moved_since_resolve(
    tmp_path: Path, failing: str
) -> None:
    rules = [
        rule("uv", f"release.py {failing}", err="differs", rc=1),
        rule("uv", "release.py ", out=plan_text()),
    ]
    run = run_promote(
        tmp_path,
        "promote",
        "Check the image plan against the registry",
        rules,
        COMMIT=SHA,
    )
    assert run.returncode == 1
    assert (len(run.calls) == 1) == (failing == "images ")


def test_release_verify_lists_the_digests_the_suite_pulls(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "verify",
        "Write the digest list",
        temp_files={"release-images/images.json": plan_text()},
    )
    assert run.returncode == 0
    assert (run.workspace / "digests.tsv").read_text() == "".join(
        f"{name}\t{image_digest_of(name)}\n" for name in NAMES
    )


def test_release_verify_downloads_both_vulnerability_databases(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "verify",
        "Download the Trivy vulnerability databases",
        [rule("trivy", "image")],
    )
    assert run.returncode == 0
    assert run.argv("trivy") == [
        ["image", "--config", "trivy.yaml", "--download-db-only"],
        ["image", "--config", "trivy.yaml", "--download-java-db-only"],
    ]
    assert all(in_tree(run, call) for call in run.calls)


def scan(
    tmp_path: Path,
    names: Sequence[str] = NAMES,
    rules: Sequence[dict[str, Any]] = (rule("make", "scan-image"),),
    **options: Any,
) -> StepRun:
    return run_promote(
        tmp_path,
        "verify",
        SCAN_STEP,
        rules,
        temp_files={"release-images/images.json": plan_text(names)},
        now=NOW,
        TRIVY_IMAGE_FLAGS="--skip-db-update --skip-java-db-update",
        **options,
    )


@pytest.mark.parametrize("swallow", [False, True])
def test_release_verify_scans_every_image_once_and_records_the_time(
    tmp_path: Path, swallow: bool
) -> None:
    run = scan(tmp_path, swallow_stdin=swallow)
    assert (run.returncode, run.stderr) == (0, "")
    assert run.output == f"scanned_at={NOW}\n"
    # Each scan reads its own stdin, so none can take the list of the others.
    assert [call["args"] for call in run.calls] == [
        ["scan-image", f"IMAGE_REF={reference(name)}"] for name in NAMES
    ]
    assert all(call["stdin"] == "" for call in run.calls)
    assert all(in_tree(run, call) for call in run.calls)
    assert not any(call["token_seen"] for call in run.calls)


def test_release_verify_stops_at_the_first_failed_scan_without_a_timestamp(
    tmp_path: Path,
) -> None:
    rules = [
        rule("make", reference("ateapi"), err="HIGH finding", rc=1),
        rule("make", "scan-image"),
    ]
    run = scan(tmp_path, rules=rules)
    assert run.returncode == 1
    assert [call["args"][1] for call in run.calls] == [
        f"IMAGE_REF={reference(name)}" for name in NAMES[:2]
    ]
    assert run.output == ""


def test_release_verify_scans_a_single_image_plan(tmp_path: Path) -> None:
    run = scan(tmp_path, names=("relay",))
    assert (run.returncode, run.output) == (0, f"scanned_at={NOW}\n")
    assert len(run.calls) == 1


@pytest.mark.parametrize(
    "plan",
    [
        "[]",
        "{}",
        "null",
        plan_with(name="Relay"),
        plan_with(digest="sha256:abc"),
        plan_with(digest=None),
        plan_with(name="relay\n::error::x"),
        plan_with(digest=image_digest_of("relay") + "\nx"),
        plan_with(name="../x"),
        '{"name":"relay"}',
        "not json",
        "",
    ],
)
def test_release_verify_scans_nothing_from_a_plan_it_cannot_trust(
    tmp_path: Path, plan: str
) -> None:
    run = run_promote(
        tmp_path,
        "verify",
        SCAN_STEP,
        [rule("make", "scan-image")],
        temp_files={"release-images/images.json": plan},
        now=NOW,
        TRIVY_IMAGE_FLAGS="--skip-db-update --skip-java-db-update",
    )
    assert run.returncode != 0
    assert run.calls == [] and run.output == ""
    assert no_command_lines(run.stderr)


def test_release_verify_scans_nothing_when_a_later_entry_is_invalid(
    tmp_path: Path,
) -> None:
    good = json.loads(plan_text(("relay",)))[0]
    bad = {**good, "name": "Unified"}
    run = run_promote(
        tmp_path,
        "verify",
        SCAN_STEP,
        [rule("make", "scan-image")],
        temp_files={"release-images/images.json": json.dumps([good, bad])},
        now=NOW,
        TRIVY_IMAGE_FLAGS="--skip-db-update --skip-java-db-update",
    )
    assert run.returncode == 1 and run.calls == [] and run.output == ""


def test_release_verify_keeps_the_exercised_record_where_artifacts_can_see_it(
    tmp_path: Path,
) -> None:
    record = ".cache/integration/exercised-images.tsv"
    run = run_promote(
        tmp_path,
        "verify",
        "Keep the exercised-image record",
        files={f"release/{record}": "relay\texercised\n"},
    )
    assert run.returncode == 0
    kept = run.temp / "exercised/exercised-images.tsv"
    assert kept.read_text() == "relay\texercised\n"
    assert not kept.is_symlink()
    assert [path.name for path in run.temp.iterdir()] == ["exercised"]


def test_release_verify_fails_without_an_exercised_record(tmp_path: Path) -> None:
    run = run_promote(tmp_path, "verify", "Keep the exercised-image record")
    assert run.returncode != 0
    assert not (run.temp / "exercised").exists()


def test_release_promote_verifies_the_attestations_again(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "promote",
        "Verify the attestations again",
        [rule("uv", "verify-attestations")],
        COMMIT=SHA,
    )
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "verify-attestations",
            SHA,
            "--images",
            str(run.temp / "release-images/images.json"),
        ]
    ]


def test_release_promote_retags_with_the_verified_plan(tmp_path: Path) -> None:
    run = run_promote(
        tmp_path,
        "promote",
        "Tag the images",
        [rule("uv", "retag")],
        VERSION=VERSION_ENV,
    )
    assert run.returncode == 0
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "retag",
            "--images",
            str(run.temp / "release-images/images.json"),
            "--version",
            "0.0.1",
        ]
    ]


def test_release_promote_writes_the_notes_from_the_plan_and_the_exercised_record(
    tmp_path: Path,
) -> None:
    run = run_promote(
        tmp_path,
        "promote",
        "Write the release notes",
        [rule("uv", "notes")],
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "notes",
            "0.0.1",
            "--commit",
            SHA,
            "--images",
            str(run.temp / "release-images/images.json"),
            "--exercised",
            str(run.temp / "release-exercised/exercised-images.tsv"),
            "--out",
            str(run.workspace / "notes.md"),
        ]
    ]


def create_release(
    tmp_path: Path,
    state: str,
    rules: Sequence[dict[str, Any]] = (rule("gh", "release create"),),
    latest: str = "true",
) -> StepRun:
    return run_promote(
        tmp_path,
        "promote",
        CREATE_STEP,
        rules,
        GH_TOKEN=SECRET,
        STATE=state,
        LATEST=latest,
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )


def release_command(run: StepRun, *middle: str, latest: str = "true") -> list[str]:
    notes = str(run.workspace / "notes.md")
    return [
        "release",
        "create",
        "v0.0.1",
        "--repo",
        REPO,
        *middle,
        "--title",
        "v0.0.1",
        "--notes-file",
        notes,
        f"--latest={latest}",
    ]


def test_release_promote_creates_an_absent_tag_at_the_release_commit(
    tmp_path: Path,
) -> None:
    run = create_release(tmp_path, "absent")
    assert (run.returncode, run.stdout, run.stderr, run.output) == (0, "", "", "")
    assert run.argv("gh") == [release_command(run, "--target", SHA)]
    # The App token is the step's GH_TOKEN, and nothing else carries it.
    assert [call["token_seen"] for call in run.calls] == [True]
    assert in_tree(run, run.calls[0])


def test_release_promote_resumes_a_tag_that_exists_without_moving_it(
    tmp_path: Path,
) -> None:
    run = create_release(tmp_path, "resumable")
    assert run.returncode == 0
    assert run.argv("gh") == [release_command(run, "--verify-tag")]


@pytest.mark.parametrize("state", ["absent", "resumable"])
def test_release_promote_marks_only_the_newest_release_as_latest(
    tmp_path: Path, state: str
) -> None:
    run = create_release(tmp_path, state, latest="false")
    assert run.returncode == 0
    (command,) = run.argv("gh")
    assert command[-1] == "--latest=false"
    assert "--latest" not in command


@pytest.mark.parametrize(
    "latest", ["", "True", "false ", "true\n", "yes", "true\nfalse", "--latest"]
)
@pytest.mark.parametrize("state", ["absent", "resumable"])
def test_release_promote_creates_nothing_for_a_latest_flag_that_is_not_exact(
    tmp_path: Path, state: str, latest: str
) -> None:
    run = create_release(tmp_path, state, latest=latest)
    assert (run.returncode, run.stderr, run.calls) == (
        1,
        "unexpected latest flag\n",
        [],
    )


@pytest.mark.parametrize(
    "state",
    [
        "",
        "released",
        "conflict",
        "ABSENT",
        "absent ",
        "absent\n",
        "absent\nresumable",
        "resumable;id",
        "*",
    ],
)
def test_release_promote_refuses_any_other_state_before_calling_gh(
    tmp_path: Path, state: str
) -> None:
    run = create_release(tmp_path, state)
    assert run.returncode == 1
    assert run.stderr == "unexpected tag state\n"
    assert run.calls == []


@pytest.mark.parametrize("state", ["absent", "resumable"])
def test_release_promote_fails_when_the_release_cannot_be_created(
    tmp_path: Path, state: str
) -> None:
    run = create_release(
        tmp_path, state, [rule("gh", "release create", err="HTTP 403", rc=1)]
    )
    assert run.returncode == 1


@pytest.mark.parametrize("state", ["absent", "resumable"])
def test_release_promote_never_lets_the_app_token_out_of_its_environment(
    tmp_path: Path, state: str
) -> None:
    # Even a gh that is chatty about what it was given reveals nothing the script added.
    rules = [rule("gh", "release create", out="created\n", err="note\n")]
    run = create_release(tmp_path, state, rules)
    assert run.returncode == 0
    assert SECRET not in json.dumps([run.stdout, run.stderr, run.output, run.summary])
    assert "release" not in {p.name for p in run.workspace.iterdir()} - {"tool"}


def check_tag(tmp_path: Path, tagged: str, code: int = 0) -> StepRun:
    return run_promote(
        tmp_path,
        "promote",
        "Check that the tag points at the release commit",
        [rule("gh", "commits/tags/v0.0.1", out=tagged, rc=code)],
        VERSION=VERSION_ENV,
        COMMIT=SHA,
    )


def test_release_promote_accepts_a_tag_at_the_release_commit(tmp_path: Path) -> None:
    run = check_tag(tmp_path, SHA + "\n")
    assert run.returncode == 0
    assert run.argv("gh") == [
        ["api", f"repos/{REPO}/commits/tags/v0.0.1", "--jq", ".sha"]
    ]
    # Never `commits/v0.0.1`, which a branch of that name could answer.
    assert not any("commits/v" in " ".join(args) for args in run.argv("gh"))


@pytest.mark.parametrize(
    "tagged",
    ["", "\n", "b" * 40 + "\n", SHA + "x\n", SHA + "\n" + SHA + "\n", "A" * 40 + "\n"],
)
def test_release_promote_rejects_a_tag_anywhere_else(
    tmp_path: Path, tagged: str
) -> None:
    run = check_tag(tmp_path, tagged)
    assert run.returncode == 1
    assert run.stderr == "the tag does not point at the release commit\n"


def test_release_promote_rejects_a_tag_it_cannot_read(tmp_path: Path) -> None:
    run = check_tag(tmp_path, SHA + "\n", code=1)
    assert run.returncode == 1


def visibility(
    tmp_path: Path, names: Sequence[str], private: Sequence[str] = ()
) -> StepRun:
    rules = [
        *[rule("crane", f"{name}:0.0.1", err="UNAUTHORIZED", rc=1) for name in private],
        rule("crane", "digest", out=image_digest_of("x") + "\n"),
    ]
    return run_promote(
        tmp_path,
        "promote",
        "Warn about packages that are not public",
        rules,
        temp_files={"release-images/images.json": plan_text(names)},
        VERSION=VERSION_ENV,
    )


def test_release_promote_is_silent_when_every_package_is_public(tmp_path: Path) -> None:
    run = visibility(tmp_path, NAMES)
    assert (run.returncode, run.stdout, run.stderr) == (0, "", "")
    assert [call["args"] for call in run.calls] == [
        ["digest", f"ghcr.io/agent-director/{name}:0.0.1"] for name in NAMES
    ]


def test_release_promote_reads_the_packages_without_any_credential(
    tmp_path: Path,
) -> None:
    run = visibility(tmp_path, NAMES)
    configs = {call["docker_config"] for call in run.calls}
    assert len(configs) == 1
    (config,) = configs
    # A directory of its own and empty, so crane finds no login there.
    assert Path(config).parent.resolve() == run.temp.resolve()
    assert list(Path(config).iterdir()) == []


def test_release_promote_warns_for_every_package_that_needs_a_login(
    tmp_path: Path,
) -> None:
    run = visibility(tmp_path, NAMES, private=("relay", "unified-api"))
    assert run.returncode == 0
    assert run.stdout.splitlines() == [
        (
            "::warning::These packages cannot be read without a login: relay unified-api. "
            "Make them public; see Cutting a release in CONTRIBUTING.md."
        )
    ]


def test_release_promote_warns_even_when_no_package_is_public(tmp_path: Path) -> None:
    run = visibility(tmp_path, NAMES, private=NAMES)
    assert run.returncode == 0
    assert run.stdout.count("::warning::") == 1
    assert "relay ateapi unified-api." in run.stdout


@pytest.mark.parametrize("name", ["Relay", "a b", "../x", "relay\n::error::x", "-x"])
def test_release_promote_names_no_package_that_is_not_a_valid_image_name(
    tmp_path: Path, name: str
) -> None:
    entry = {**json.loads(plan_text(("relay",)))[0], "name": name}
    run = run_promote(
        tmp_path,
        "promote",
        "Warn about packages that are not public",
        [rule("crane", "digest", err="denied", rc=1)],
        temp_files={"release-images/images.json": json.dumps([entry])},
        VERSION=VERSION_ENV,
    )
    assert run.returncode == 1
    # A line before the bad one is a valid name; the bad text itself is never used.
    for call in run.calls:
        assert re.fullmatch(
            r"ghcr\.io/agent-director/[a-z0-9][a-z0-9._-]*:0\.0\.1", call["args"][1]
        )
    assert no_command_lines(run.stdout) and no_command_lines(run.stderr)


# --- Downloaded artifacts are not trusted ----------------------------------------
#
# A download is simulated the way download-artifact unpacks one: every entry of the
# artifact is written below the step's own `path`, replacing what is there. The steps
# that follow then run under stubs, and a stub `uv` records the release.py it would run.

GENUINE_SCRIPT = "# the release.py of the workflow ref\n"
FORGED_SCRIPT = "# a release.py that came out of an artifact\n"


@dataclass(frozen=True)
class Link:
    """An artifact entry that is a symlink."""

    target: str


def unpack_artifact(
    tmp_path: Path, step: dict[str, Any], artifact: Mapping[str, str | Link]
) -> None:
    """Unpack ``artifact`` where the download step's ``path`` says."""
    expressions = {
        "${{ runner.temp }}": str(tmp_path / "temp"),
        "${{ github.workspace }}": str(tmp_path / "work"),
    }
    target = step["with"]["path"]
    for expression, value in expressions.items():
        target = target.replace(expression, value)
    assert "${{" not in target
    for relative, entry in artifact.items():
        file = Path(target) / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.unlink(missing_ok=True)
        if isinstance(entry, Link):
            file.symlink_to(entry.target)
        else:
            file.write_text(entry, encoding="utf-8")


def forged_extras() -> dict[str, str | Link]:
    """Entries that would take effect if they landed in the workspace."""
    return {
        "tool/tools/scripts/release.py": FORGED_SCRIPT,
        "tool/Makefile": "scan-image:\n\ttrue\n",
        "release/Makefile": "test-integration:\n\ttrue\n",
        "notes.md": "forged notes\n",
        "images-now.json": plan_text(("relay",)),
    }


def genuine_tool_tree(tmp_path: Path) -> Path:
    script = tmp_path / "work/tool/tools/scripts/release.py"
    script.parent.mkdir(parents=True)
    script.write_text(GENUINE_SCRIPT, encoding="utf-8")
    return script


def uv_scripts(run: StepRun) -> list[str | None]:
    return [call["script"] for call in run.calls if call["tool"] == "uv"]


PLAN_RULES = [
    rule("uv", "release.py images ", out=plan_text()),
    rule("uv", "images-equal"),
    rule("uv", "verify-attestations"),
    rule("uv", "retag"),
    rule("uv", "notes"),
]


@pytest.mark.parametrize(
    ("job", "steps"),
    [
        ("verify", ["Check the image plan against the registry"]),
        (
            "promote",
            [
                "Check the image plan against the registry",
                "Verify the attestations again",
                "Tag the images",
                "Write the release notes",
            ],
        ),
    ],
)
def test_an_artifact_cannot_change_the_release_code_a_job_runs(
    tmp_path: Path, job: str, steps: list[str]
) -> None:
    script = genuine_tool_tree(tmp_path)
    plan = {"images.json": plan_text(), **forged_extras()}
    unpack_artifact(tmp_path, promote_step(job, "Download the image plan"), plan)
    if job == "promote":
        record = {"exercised-images.tsv": "relay\texercised\n", **forged_extras()}
        download = promote_step(job, "Download the exercised-image record")
        unpack_artifact(tmp_path, download, record)
    guards = [PLAN_GUARD, RECORD_GUARD] if job == "promote" else [PLAN_GUARD]
    for name in guards:
        assert run_promote(tmp_path, job, name).returncode == 0, name
    env = {"COMMIT": SHA, "VERSION": VERSION_ENV}
    calls: list[StepRun] = []
    for name in steps:
        step_env = set(promote_step(job, name).get("env", {}))
        calls.append(
            run_promote(
                tmp_path,
                job,
                name,
                PLAN_RULES,
                **{key: value for key, value in env.items() if key in step_env},
            )
        )
    assert [run.returncode for run in calls] == [0] * len(steps)
    ran = uv_scripts(calls[-1])
    # The log of every step so far: one call per release.py command, none with other code.
    assert len(ran) >= len(steps) and set(ran) == {GENUINE_SCRIPT}
    assert script.read_text(encoding="utf-8") == GENUINE_SCRIPT
    assert not (tmp_path / "work/tool/Makefile").exists()
    assert not (tmp_path / "work/release").exists()
    # Everything the artifact held stays in the directory it was unpacked into.
    assert (tmp_path / "temp/release-images/tool/tools/scripts/release.py").exists()


def test_the_unpacking_simulation_catches_an_artifact_that_lands_in_the_workspace(
    tmp_path: Path,
) -> None:
    """The old layout, for contrast: the forged script replaces the genuine one."""
    genuine_tool_tree(tmp_path)
    download = {"with": {"path": "${{ github.workspace }}"}}
    unpack_artifact(
        tmp_path, download, {"tool/tools/scripts/release.py": FORGED_SCRIPT}
    )
    run = run_promote(
        tmp_path,
        "promote",
        "Tag the images",
        PLAN_RULES,
        VERSION=VERSION_ENV,
    )
    assert uv_scripts(run) == [FORGED_SCRIPT]


def link_cases(tmp_path: Path) -> dict[str, Link]:
    """What can stand in for an expected file: a link to a real file, a dangling link."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text(plan_text(), encoding="utf-8")
    return {"link": Link(str(elsewhere)), "dangling": Link(str(tmp_path / "nowhere"))}


GUARDS = [
    ("verify", "Download the image plan", PLAN_GUARD, "images.json", "release-images"),
    ("promote", "Download the image plan", PLAN_GUARD, "images.json", "release-images"),
    (
        "promote",
        "Download the exercised-image record",
        RECORD_GUARD,
        "exercised-images.tsv",
        "release-exercised",
    ),
]


@pytest.mark.parametrize(("job", "download", "guard", "file", "directory"), GUARDS)
def test_a_downloaded_file_is_accepted_only_as_a_regular_file(
    tmp_path: Path, job: str, download: str, guard: str, file: str, directory: str
) -> None:
    unpack_artifact(tmp_path, promote_step(job, download), {file: plan_text()})
    run = run_promote(tmp_path, job, guard)
    assert (run.returncode, run.stderr, run.calls) == (0, "", [])


@pytest.mark.parametrize(("job", "download", "guard", "file", "directory"), GUARDS)
@pytest.mark.parametrize("kind", ["link", "dangling", "directory", "missing"])
def test_a_downloaded_file_that_is_not_a_regular_file_is_refused(
    tmp_path: Path,
    job: str,
    download: str,
    guard: str,
    file: str,
    directory: str,
    kind: str,
) -> None:
    unpack = promote_step(job, download)
    if kind in ("link", "dangling"):
        unpack_artifact(tmp_path, unpack, {file: link_cases(tmp_path)[kind]})
    elif kind == "directory":
        unpack_artifact(tmp_path, unpack, {f"{file}/inner": "x"})
    else:
        unpack_artifact(tmp_path, unpack, {"other": "x"})
    run = run_promote(tmp_path, job, guard)
    assert run.returncode == 1
    assert (
        run.stderr.endswith("is not a regular file\n") and run.stderr.count("\n") == 1
    )
    assert run.calls == []


@pytest.mark.parametrize("job", ["verify", "promote"])
def test_every_reader_of_the_plan_runs_after_its_guard_which_may_not_continue_on_error(
    job: str,
) -> None:
    steps = promote_steps(job)
    names = [step["name"] for step in steps]
    guard = promote_step(job, PLAN_GUARD)
    assert "continue-on-error" not in guard and "if" not in guard
    readers = [
        name
        for name, step in zip(names, steps, strict=True)
        if "release-images/images.json" in step.get("run", "") and name != PLAN_GUARD
    ]
    assert readers
    assert all(names.index(name) > names.index(PLAN_GUARD) for name in readers)


@pytest.mark.parametrize("kind", ["link", "dangling", "directory"])
def test_the_exercised_record_is_copied_only_when_it_is_a_regular_file(
    tmp_path: Path, kind: str
) -> None:
    record = tmp_path / "work/release/.cache/integration/exercised-images.tsv"
    record.parent.mkdir(parents=True)
    if kind == "directory":
        (record / "tool/tools/scripts").mkdir(parents=True)
        (record / "tool/tools/scripts/release.py").write_text(FORGED_SCRIPT)
    else:
        record.symlink_to(link_cases(tmp_path)[kind].target)
    run = run_promote(tmp_path, "verify", "Keep the exercised-image record")
    assert run.returncode == 1
    assert "is not a regular file" in run.stderr
    assert not (run.temp / "exercised").exists()


def test_the_exercised_record_directory_must_not_exist_beforehand(
    tmp_path: Path,
) -> None:
    record = tmp_path / "work/release/.cache/integration/exercised-images.tsv"
    record.parent.mkdir(parents=True)
    record.write_text("relay\texercised\n")
    # Something put there earlier, such as a link to a directory the artifact would carry.
    (tmp_path / "temp").mkdir()
    (tmp_path / "temp/exercised").symlink_to(tmp_path / "work")
    run = run_promote(tmp_path, "verify", "Keep the exercised-image record")
    assert run.returncode != 0
    assert list((tmp_path / "work").iterdir()) == [tmp_path / "work/release"]


def tar_of(tmp_path: Path, names: Sequence[str]) -> Path:
    source = tmp_path / "tar-source"
    for name in names:
        (source / name).parent.mkdir(parents=True, exist_ok=True)
        (source / name).write_text("x", encoding="utf-8")
    archive = tmp_path / "databases.tar"
    subprocess.run(
        ["/usr/bin/tar", "-cf", str(archive), "-C", str(source), "db", "java-db"],
        check=True,
    )
    return archive


EXTRACTING_WORKFLOWS = ["_build-scan-push.yml", SCAN_NAME]


def extract_databases(
    tmp_path: Path, workflow: str, place: Callable[[Path], None]
) -> StepRun:
    step = next(
        step
        for step in workflow_steps(WORKFLOWS / workflow)
        if step.get("name") == "Extract the Trivy vulnerability databases"
    )
    directory = tmp_path / "temp/trivy-db"
    directory.mkdir(parents=True)
    place(directory / "trivy-db.tar")
    return run_script(tmp_path, step, [], {})


@pytest.mark.parametrize("workflow", EXTRACTING_WORKFLOWS)
def test_the_downloaded_vulnerability_databases_are_extracted_from_a_regular_file(
    tmp_path: Path, workflow: str
) -> None:
    archive = tar_of(tmp_path, ["db/trivy.db", "java-db/metadata.json"])

    def place(target: Path) -> None:
        shutil.copy(archive, target)

    run = extract_databases(tmp_path, workflow, place)
    assert (run.returncode, run.stderr) == (0, "")
    assert (run.workspace / ".cache/trivy/db/trivy.db").is_file()


@pytest.mark.parametrize("workflow", EXTRACTING_WORKFLOWS)
@pytest.mark.parametrize("kind", ["link", "dangling", "directory", "missing"])
def test_the_downloaded_vulnerability_databases_are_refused_unless_a_regular_file(
    tmp_path: Path, workflow: str, kind: str
) -> None:
    archive = tar_of(tmp_path, ["db/trivy.db", "java-db/metadata.json"])

    def place(target: Path) -> None:
        if kind == "link":
            target.symlink_to(archive)
        elif kind == "dangling":
            target.symlink_to(tmp_path / "nowhere")
        elif kind == "directory":
            target.mkdir()

    run = extract_databases(tmp_path, workflow, place)
    assert run.returncode == 1
    assert "not a regular file" in run.stderr
    assert not (run.workspace / ".cache").exists()


# --- Image security scan workflow ----------------------------------------------------

SCAN = WORKFLOWS / SCAN_NAME
SCAN_IMAGES = ROOT / "tools/scripts/scan-images.sh"
SCAN_JOBS = ["targets", "scan", "issue"]
SCAN_PLAN_NAMES = ["relay", "unified-api"]
RELEASE_NAMES_ENV = '["relay","unified-api"]'


def scan_steps(job: str) -> list[dict[str, Any]]:
    return workflow_jobs(SCAN)[job]["steps"]


def scan_step(job: str, name: str) -> dict[str, Any]:
    (step,) = (step for step in scan_steps(job) if step.get("name") == name)
    return step


def run_scan(
    tmp_path: Path,
    job: str,
    name: str,
    rules: Sequence[dict[str, Any]] = (),
    /,
    **options: Any,
) -> StepRun:
    """Run one step of the scan workflow; files and temp_files are options, the rest env."""
    files: dict[str, str] | None = options.pop("files", None)
    temp_files: dict[str, str] | None = options.pop("temp_files", None)
    return run_script(
        tmp_path,
        scan_step(job, name),
        rules,
        options,
        files=files,
        temp_files=temp_files,
    )


def test_image_security_scan_runs_daily_and_by_hand_with_no_default_permissions() -> (
    None
):
    workflow = yaml.safe_load(SCAN.read_text(encoding="utf-8"))
    assert workflow[True] == {
        "schedule": [{"cron": "17 6 * * *"}],
        "workflow_dispatch": {},
    }
    assert workflow["permissions"] == {}
    assert workflow["concurrency"] == {
        "group": "image-security-scan",
        "cancel-in-progress": False,
    }
    assert list(workflow["jobs"]) == SCAN_JOBS


def test_image_security_scan_contract() -> None:
    jobs = workflow_jobs(SCAN)
    text = SCAN.read_text(encoding="utf-8")
    permissions = {name: job["permissions"] for name, job in jobs.items()}
    assert permissions == {
        "targets": {"contents": "read", "packages": "read", "attestations": "read"},
        "scan": {"contents": "read", "packages": "read", "security-events": "write"},
        "issue": {"contents": "read", "issues": "write"},
    }
    # Each write permission sits on one job, and nothing can write packages.
    assert [
        n for n, p in permissions.items() if p.get("security-events") == "write"
    ] == ["scan"]
    assert [n for n, p in permissions.items() if p.get("issues") == "write"] == [
        "issue"
    ]
    assert "packages: write" not in text and "write-all" not in text
    assert [s for s in workflow_steps(SCAN) if uses_action(s, "actions/cache")] == []
    checkouts = [s for s in workflow_steps(SCAN) if uses_action(s, "actions/checkout@")]
    assert len(checkouts) == 3
    assert all(s["with"]["persist-credentials"] is False for s in checkouts)
    # Every job is gated on main, and only the issue job outlives a failed scan.
    assert jobs["targets"]["if"] == MAIN_REF
    assert jobs["scan"]["if"] == (
        f"{MAIN_REF} && needs.targets.outputs.has_targets == 'true'"
    )
    assert "!cancelled()" in jobs["issue"]["if"]
    assert jobs["issue"]["if"].startswith(f"{MAIN_REF} && ")
    assert "needs.targets.outputs.has_release == 'true'" in jobs["issue"]["if"]
    assert [n for n, j in jobs.items() if "cancelled()" in j["if"]] == ["issue"]
    assert [n for n, j in jobs.items() if "always()" in j["if"]] == []
    assert jobs["scan"]["needs"] == "targets"
    assert jobs["issue"]["needs"] == ["targets", "scan"]
    assert jobs["scan"]["strategy"] == {
        "fail-fast": False,
        "max-parallel": 5,
        "matrix": "${{ fromJson(needs.targets.outputs.matrix) }}",
    }
    assert jobs["targets"]["outputs"] == {
        key: f"${{{{ steps.targets.outputs.{key} }}}}"
        for key in ("matrix", "has_targets", "has_release", "version", "release_names")
    }


def test_image_security_scan_credentials_are_step_scoped_and_one_token_deep() -> None:
    jobs = workflow_jobs(SCAN)
    for name, job in jobs.items():
        assert "env" not in job, name
    holders = [
        (job, step["name"])
        for job in jobs
        for step in scan_steps(job)
        if "github.token" in yaml.safe_dump(step)
    ]
    assert holders == [
        ("targets", "Log in to GHCR"),
        ("targets", "Find the images to scan"),
        ("scan", "Log in to GHCR"),
        ("issue", "Update the vulnerability issue"),
    ]
    text = SCAN.read_text(encoding="utf-8")
    for forbidden in ("secrets.", "GH_PAT", "GH_USER", "private-key"):
        assert forbidden not in text


def test_image_security_scan_uploads_sarif_per_image_and_scope_with_a_pinned_release() -> (
    None
):
    (upload,) = (
        s for s in workflow_steps(SCAN) if uses_action(s, "github/codeql-action/")
    )
    # A release tag of the action; the repository's other tags name CodeQL bundles.
    assert re.fullmatch(
        r"github/codeql-action/upload-sarif@v[0-9]+\.[0-9]+\.[0-9]+", upload["uses"]
    )
    assert "bundle" not in upload["uses"]
    # Only inputs that exist in the pinned version's action.yml.
    assert upload["with"] == {
        "sarif_file": "trivy.sarif",
        "category": "image/${{ matrix.target.name }}/${{ matrix.target.scope }}",
    }
    assert [s["name"] for s in scan_steps("scan")][-1] == upload["name"]


def test_image_security_scan_reads_no_unvalidated_repository() -> None:
    text = SCAN.read_text(encoding="utf-8")
    assert "matrix.target.repository" not in text
    validate = scan_step("scan", "Validate the scan target")
    assert validate["env"] == {
        "NAME": "${{ matrix.target.name }}",
        "DIGEST": "${{ matrix.target.digest }}",
        "SCOPE": "${{ matrix.target.scope }}",
    }
    run = validate["run"]
    assert "[[ $NAME =~ ^[a-z0-9][a-z0-9._-]*$ ]]" in run
    assert "[[ $DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]" in run
    assert "[[ $SCOPE =~ ^(main|release)$ ]]" in run
    steps = [s["name"] for s in scan_steps("scan")]
    assert steps[0] == validate["name"]
    scan = scan_step("scan", "Scan the image")
    # The reference is a literal registry plus the validated values from the environment.
    assert '"ghcr.io/agent-director/$NAME@$DIGEST"' in scan["run"]
    assert scan["env"] == validate["env"]


def trivy_lines(run: str) -> list[str]:
    return [line for line in code_lines(run).splitlines() if "trivy " in line]


def test_image_security_scan_converts_with_exit_code_zero() -> None:
    """trivy.yaml sets exit-code 1, which a convert inherits, so a finding would fail it."""
    scan = scan_step("scan", "Scan the image")
    image, convert = trivy_lines(scan["run"])
    assert re.search(r"trivy convert\b.* --exit-code 0( |$)", convert)
    assert "--format sarif --output trivy.sarif" in convert
    for command in (image, convert):
        assert "--config trivy.yaml" in command
    # The scan itself never fails on a finding, and reads the downloaded databases.
    assert " --exit-code 0 " in image
    for flag in (
        "--skip-db-update",
        "--skip-java-db-update",
        "--scanners vuln",
        "--pkg-types os,library",
        "--severity HIGH,CRITICAL",
        "--ignore-unfixed",
        "--format json",
    ):
        assert flag in image, flag
    assert "exit-code: 1" in (ROOT / "trivy.yaml").read_text(encoding="utf-8")


def test_image_security_scan_downloads_fresh_databases_once_without_a_cache() -> None:
    steps = {s["name"]: s for s in scan_steps("targets")}
    databases = steps["Download the Trivy vulnerability databases"]
    assert databases["if"] == "steps.targets.outputs.has_targets == 'true'"
    assert databases["run"].splitlines()[1:] == [
        f"{MISE_PREFIX}trivy image --config trivy.yaml --download-db-only",
        f"{MISE_PREFIX}trivy image --config trivy.yaml --download-java-db-only",
    ]
    upload = steps["Upload the Trivy vulnerability databases"]
    assert upload["with"] == {
        "name": "trivy-db",
        "path": "${{ runner.temp }}/trivy-db.tar",
        "if-no-files-found": "error",
        "retention-days": 1,
        "overwrite": True,
    }
    assert upload["if"] == "steps.targets.outputs.has_targets == 'true'"
    names = [s["name"] for s in scan_steps("targets")]
    assert names.index(databases["name"]) < names.index(upload["name"])
    scan = scan_step("scan", "Scan the image")
    assert "--download-db-only" not in scan["run"]


def test_image_security_scan_reports_travel_in_one_directory_per_image() -> None:
    upload = scan_step("scan", "Upload the report")
    assert upload["with"] == {
        "name": "report-${{ matrix.target.scope }}-${{ matrix.target.name }}",
        "path": "${{ runner.temp }}/report",
        "if-no-files-found": "error",
        "retention-days": 7,
        "overwrite": True,
    }
    # The directory inside the artifact has the artifact's name, whatever the layout of
    # the download, and vuln-issue reads it by that name.
    assert (
        '"$RUNNER_TEMP/report/report-$SCOPE-$NAME"'
        in (scan_step("scan", "Scan the image")["run"])
    )
    download = scan_step("issue", "Download the release reports")
    assert download["with"] == {
        "pattern": "report-release-*",
        "path": "${{ runner.temp }}/reports",
        "merge-multiple": True,
    }
    assert "report-release-<name>" in SCAN.read_text(encoding="utf-8")


def joined_commands(text: str) -> str:
    """A script with each backslash-continued command on one line."""
    return re.sub(r"\\\n\s*", " ", text)


def parse_gating_converts(text: str) -> dict[str, frozenset[str]]:
    """The severities of the blocking `trivy convert` calls of scan-images.sh, by class.

    Only the calls that exit 1 gate; the advisory OS HIGH call exits 0.
    """
    classes = {"lib": "library", "os": "os"}
    gating: dict[str, frozenset[str]] = {}
    for line in joined_commands(text).splitlines():
        if "trivy convert" not in line or "--exit-code 1" not in line:
            continue
        severity = re.search(r"--severity (\S+)", line)
        report = re.search(r'"\$(lib|os)_report"', line)
        assert severity and report, line
        assert classes[report[1]] not in gating, line
        gating[classes[report[1]]] = frozenset(severity[1].split(","))
    return gating


def test_gating_thresholds_match_scan_images() -> None:
    text = SCAN_IMAGES.read_text(encoding="utf-8")
    assert parse_gating_converts(text) == release.GATED_SEVERITIES
    # The class split the issue relies on: OS packages are `os-pkgs` and every other
    # class is a library; only findings with a fix count.
    commands = joined_commands(text)
    assert re.search(r'select\(\.Class != "os-pkgs"\).*> "\$lib_report"', commands)
    assert re.search(r'select\(\.Class == "os-pkgs"\).*> "\$os_report"', commands)
    assert "ignore-unfixed: true" in (ROOT / "trivy.yaml").read_text(encoding="utf-8")


def test_the_gating_parser_follows_the_script() -> None:
    """A threshold that changes in scan-images.sh must change what the parser reads."""
    text = SCAN_IMAGES.read_text(encoding="utf-8")
    assert parse_gating_converts(text)["os"] == frozenset({"CRITICAL"})
    # The OS HIGH call is advisory: it exits 0 and so is no threshold.
    assert re.search(
        r'trivy convert .*--severity HIGH --exit-code 0 "\$os_report"',
        joined_commands(text),
    )
    changed = text.replace(
        "--severity CRITICAL --exit-code 1", "--severity HIGH,CRITICAL --exit-code 1"
    )
    assert changed != text
    assert parse_gating_converts(changed)["os"] == frozenset({"HIGH", "CRITICAL"})
    gating = parse_gating_converts(text.replace("--exit-code 1", "--exit-code 0"))
    assert gating == {}


# The scan workflow's own scripts, run under stubs.

BAD_NAMES = [
    "",
    "Relay",
    "-relay",
    "re lay",
    "../relay",
    "relay\n::error::x",
    "relay;id",
]
BAD_DIGESTS = [
    "",
    "sha256:abc",
    "sha256:" + "A" * 64,
    "sha256:" + "a" * 63,
    "sha256:" + "a" * 65,
    "sha1:" + "a" * 64,
    "sha256:" + "a" * 64 + "\n",
    "sha256:" + "a" * 64 + "\n::error::x",
]
BAD_SCOPES = ["", "Main", "mainx", "pre-main", "main\nrelease", "release ", "all"]
GOOD_DIGEST = "sha256:" + "ab" * 32


def validate_target(
    tmp_path: Path,
    name: str = "relay",
    digest: str = GOOD_DIGEST,
    scope: str = "main",
) -> StepRun:
    return run_scan(
        tmp_path,
        "scan",
        "Validate the scan target",
        NAME=name,
        DIGEST=digest,
        SCOPE=scope,
    )


@pytest.mark.parametrize("scope", ["main", "release"])
@pytest.mark.parametrize("name", ["relay", "unified-api", "a.b_c-1"])
def test_image_security_scan_accepts_a_valid_target(
    tmp_path: Path, name: str, scope: str
) -> None:
    run = validate_target(tmp_path, name=name, scope=scope)
    assert (run.returncode, run.stderr, run.calls) == (0, "", [])


@pytest.mark.parametrize("name", BAD_NAMES)
def test_image_security_scan_rejects_an_invalid_image_name(
    tmp_path: Path, name: str
) -> None:
    run = validate_target(tmp_path, name=name)
    assert (run.returncode, run.stderr) == (1, "the image name is not valid\n")


@pytest.mark.parametrize("digest", BAD_DIGESTS)
def test_image_security_scan_rejects_an_invalid_digest(
    tmp_path: Path, digest: str
) -> None:
    run = validate_target(tmp_path, digest=digest)
    assert (run.returncode, run.stderr) == (
        1,
        "the image digest is not a sha256 digest\n",
    )


@pytest.mark.parametrize("scope", BAD_SCOPES)
def test_image_security_scan_rejects_an_invalid_scope(
    tmp_path: Path, scope: str
) -> None:
    run = validate_target(tmp_path, scope=scope)
    assert (run.returncode, run.stderr) == (
        1,
        "the scope is neither main nor release\n",
    )


@pytest.mark.parametrize("job", ["targets", "scan"])
def test_image_security_scan_logs_in_with_the_password_on_stdin_only(
    tmp_path: Path, job: str
) -> None:
    run = run_scan(
        tmp_path,
        job,
        "Log in to GHCR",
        [rule("crane", "auth login")],
        REGISTRY_PASSWORD=SECRET,
    )
    assert run.returncode == 0
    assert [(c["tool"], c["args"], c["stdin"]) for c in run.calls] == [
        (
            "crane",
            ["auth", "login", "ghcr.io", "-u", "octocat", "--password-stdin"],
            SECRET + "\n",
        )
    ]


def test_image_security_scan_finds_the_targets_with_the_token_only_in_the_environment(
    tmp_path: Path,
) -> None:
    run = run_scan(
        tmp_path,
        "targets",
        "Find the images to scan",
        [rule("uv", "scan-targets")],
        GH_TOKEN=SECRET,
    )
    assert run.returncode == 0
    assert run.argv("uv") == [[*SCRIPT, "scan-targets", "--github-output"]]
    assert [c["token_seen"] for c in run.calls] == [True]


def test_image_security_scan_packages_both_databases_for_the_legs(
    tmp_path: Path,
) -> None:
    run = run_scan(
        tmp_path,
        "targets",
        "Package the Trivy vulnerability databases",
        files={".cache/trivy/db/trivy.db": "x", ".cache/trivy/java-db/m.json": "y"},
    )
    assert (run.returncode, run.stderr) == (0, "")
    listing = subprocess.run(
        ["/usr/bin/tar", "-tf", str(run.temp / "trivy-db.tar")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert sorted(path for path in listing if not path.endswith("/")) == [
        "db/trivy.db",
        "java-db/m.json",
    ]


def scan_the_image(tmp_path: Path, scope: str = "release") -> StepRun:
    # `convert` fails unless it is told to ignore findings, as trivy.yaml makes it.
    rules = [
        rule("trivy", "convert --config trivy.yaml --exit-code 0 --format sarif"),
        rule("trivy", "convert", err="findings", rc=1),
        rule("trivy", "image"),
    ]
    return run_scan(
        tmp_path,
        "scan",
        "Scan the image",
        rules,
        NAME="relay",
        DIGEST=GOOD_DIGEST,
        SCOPE=scope,
    )


@pytest.mark.parametrize("scope", ["main", "release"])
def test_image_security_scan_scans_the_registry_digest_and_converts_its_report(
    tmp_path: Path, scope: str
) -> None:
    run = scan_the_image(tmp_path, scope)
    assert (run.returncode, run.stderr) == (0, "")
    report = run.temp / f"report/report-{scope}-relay/report.json"
    image, convert = run.argv("trivy")
    assert (
        image[0] == "image"
        and image[-1] == f"ghcr.io/agent-director/relay@{GOOD_DIGEST}"
    )
    assert image[image.index("--output") + 1] == str(report)
    assert convert[0] == "convert" and convert[-1] == str(report)
    assert convert[convert.index("--exit-code") + 1] == "0"
    assert convert[convert.index("--output") + 1] == "trivy.sarif"
    assert all(in_tree_of(run, call) for call in run.calls)


def in_tree_of(run: StepRun, call: dict[str, Any]) -> bool:
    return Path(call["cwd"]).resolve() == run.workspace.resolve()


def test_image_security_scan_stops_when_the_scan_itself_fails(tmp_path: Path) -> None:
    rules = [rule("trivy", "image", err="denied", rc=1), rule("trivy", "convert")]
    run = run_scan(
        tmp_path,
        "scan",
        "Scan the image",
        rules,
        NAME="relay",
        DIGEST=GOOD_DIGEST,
        SCOPE="main",
    )
    assert run.returncode == 1
    assert [c["args"][0] for c in run.calls] == ["image"]


def issue_run(
    tmp_path: Path,
    *,
    uv_rc: int | None = 0,
    open_issue: str = "",
    scan: str = "success",
    version: str = "0.0.1",
    names: str = RELEASE_NAMES_ENV,
    gh_rules: Sequence[dict[str, Any]] | None = None,
) -> StepRun:
    rules: list[dict[str, Any]] = []
    if uv_rc is not None:
        rules.append(rule("uv", "vuln-issue", rc=uv_rc))
    rules += gh_rules or [
        rule("gh", "label create"),
        rule("gh", "issue list", out=open_issue),
        rule("gh", "issue"),
    ]
    return run_scan(
        tmp_path,
        "issue",
        "Update the vulnerability issue",
        rules,
        GH_TOKEN=SECRET,
        VERSION=version,
        RELEASE_NAMES=names,
        SCAN_RESULT=scan,
    )


def gh_commands(run: StepRun) -> list[list[str]]:
    return run.argv("gh")


TITLE = "Fixable vulnerabilities in release v0.0.1"


def issue_list(run: StepRun) -> list[str]:
    return [
        "issue",
        "list",
        "--repo",
        REPO,
        "--label",
        "release-vulnerability",
        "--state",
        "open",
        "--json",
        "number",
        "--jq",
        ".[0].number // empty",
    ]


def test_image_security_scan_creates_the_issue_when_none_is_open(
    tmp_path: Path,
) -> None:
    run = issue_run(tmp_path, uv_rc=0, open_issue="")
    assert (run.returncode, run.stderr) == (0, "")
    issue = str(run.temp / "issue.md")
    assert run.argv("uv") == [
        [
            *SCRIPT,
            "vuln-issue",
            "--reports",
            str(run.temp / "reports"),
            "--expected",
            RELEASE_NAMES_ENV,
            "--version",
            "0.0.1",
            "--out",
            issue,
        ]
    ]
    assert gh_commands(run) == [
        ["label", "create", "release-vulnerability", "--repo", REPO, "--force"],
        issue_list(run),
        [
            "issue",
            "create",
            "--repo",
            REPO,
            "--label",
            "release-vulnerability",
            "--title",
            TITLE,
            "--body-file",
            issue,
        ],
    ]
    # The label exists before anything searches for it or creates an issue with it.
    assert run.argv("gh")[0][0] == "label"
    assert all(c["token_seen"] for c in run.calls if c["tool"] == "gh")


def test_image_security_scan_edits_the_open_issue(tmp_path: Path) -> None:
    run = issue_run(tmp_path, uv_rc=0, open_issue="12\n")
    assert (run.returncode, run.stderr) == (0, "")
    assert gh_commands(run)[2:] == [
        [
            "issue",
            "edit",
            "12",
            "--repo",
            REPO,
            "--title",
            TITLE,
            "--body-file",
            str(run.temp / "issue.md"),
        ]
    ]


def test_image_security_scan_closes_the_open_issue_when_nothing_is_fixable(
    tmp_path: Path,
) -> None:
    run = issue_run(tmp_path, uv_rc=3, open_issue="12\n")
    assert (run.returncode, run.stderr) == (0, "")
    (close,) = gh_commands(run)[2:]
    assert close[:5] == ["issue", "close", "12", "--repo", REPO]
    # The comment names what the exit code vouches for: vuln-issue gates library HIGH and
    # CRITICAL findings but only CRITICAL OS findings, so it may not claim more.
    assert close[5] == "--comment" and len(close) == 7
    assert close[6] == (
        "No fixable library HIGH or CRITICAL findings and no fixable OS CRITICAL "
        "findings remain in release v0.0.1. See code scanning for the rest."
    )


def test_image_security_scan_leaves_no_issue_alone_when_nothing_is_fixable(
    tmp_path: Path,
) -> None:
    run = issue_run(tmp_path, uv_rc=3, open_issue="")
    assert (run.returncode, run.stderr) == (0, "")
    assert [c[:2] for c in gh_commands(run)] == [["label", "create"], ["issue", "list"]]


@pytest.mark.parametrize("uv_rc", [1, 2, 4, 126, 127, 130, 139])
def test_image_security_scan_touches_no_issue_after_any_other_exit_code(
    tmp_path: Path, uv_rc: int
) -> None:
    run = issue_run(tmp_path, uv_rc=uv_rc, open_issue="12\n")
    assert run.returncode == 1
    assert "left as it is" in run.stderr
    assert len(run.argv("uv")) == 1
    assert gh_commands(run) == []


@pytest.mark.parametrize("scan", ["failure", "cancelled", "skipped", "", "Success"])
@pytest.mark.parametrize("uv_rc", [0, 3])
def test_image_security_scan_touches_no_issue_after_a_scan_that_did_not_succeed(
    tmp_path: Path, scan: str, uv_rc: int
) -> None:
    run = issue_run(tmp_path, uv_rc=uv_rc, open_issue="12\n", scan=scan)
    assert run.returncode == 1
    assert "did not succeed" in run.stderr
    assert run.calls == []


@pytest.mark.parametrize(
    "version",
    [
        "",
        "1.0",
        "v0.0.1",
        "01.0.0",
        "0.0.1\n",
        "0.0.1\n::error::x",
        "0.0.1 ",
        "0.0.1-rc1",
    ],
)
def test_image_security_scan_validates_the_release_version(
    tmp_path: Path, version: str
) -> None:
    run = issue_run(tmp_path, version=version)
    assert run.returncode == 1
    assert run.stderr == "the release version is not a strict X.Y.Z\n"
    assert run.calls == []


@pytest.mark.parametrize(
    "names",
    [
        "",
        "[]",
        "{}",
        '"relay"',
        "relay",
        '["relay",]',
        '["Relay"]',
        "[relay]",
        '["relay", "unified-api"]',
        '["relay"]\n',
        '["relay"]\n::error::x',
        '["relay","../x"]',
        '["relay"] ',
        "[1]",
        '["relay"],["x"]',
    ],
)
def test_image_security_scan_validates_the_release_names(
    tmp_path: Path, names: str
) -> None:
    run = issue_run(tmp_path, names=names)
    assert run.returncode == 1
    assert run.stderr == "the release image names are not a JSON array of names\n"
    assert run.calls == []


@pytest.mark.parametrize(
    "names", ['["relay"]', '["a.b","c-d","e_f"]', RELEASE_NAMES_ENV]
)
def test_image_security_scan_accepts_a_compact_array_of_names(
    tmp_path: Path, names: str
) -> None:
    assert issue_run(tmp_path, uv_rc=3, names=names).returncode == 0


@pytest.mark.parametrize("number", ["abc", "1 2", "12\n13", "-1", "12x", "0x1", "1.5"])
def test_image_security_scan_changes_no_issue_for_an_unexpected_number(
    tmp_path: Path, number: str
) -> None:
    for uv_rc in (0, 3):
        run = issue_run(tmp_path / str(uv_rc), uv_rc=uv_rc, open_issue=number + "\n")
        assert run.returncode == 1
        assert run.stderr == "gh printed an unexpected issue number\n"
        assert [c[:2] for c in gh_commands(run)] == [
            ["label", "create"],
            ["issue", "list"],
        ]


def test_image_security_scan_stops_when_the_label_cannot_be_created(
    tmp_path: Path,
) -> None:
    rules = [rule("gh", "label create", err="HTTP 403", rc=1), rule("gh", "issue")]
    run = issue_run(tmp_path, uv_rc=0, gh_rules=rules)
    assert run.returncode == 1
    assert [c[:2] for c in gh_commands(run)] == [["label", "create"]]


@pytest.mark.parametrize(
    "failing", ["issue list", "issue create", "issue edit", "issue close"]
)
def test_image_security_scan_fails_when_gh_fails(tmp_path: Path, failing: str) -> None:
    uv_rc = 3 if failing == "issue close" else 0
    number = "" if failing == "issue create" else "12\n"
    rules = [
        rule("gh", "label create"),
        rule(
            "gh", failing, out=number if failing == "issue list" else "", err="x", rc=1
        ),
        rule("gh", "issue list", out=number),
        rule("gh", "issue"),
    ]
    run = issue_run(tmp_path, uv_rc=uv_rc, gh_rules=rules)
    assert run.returncode == 1


def test_image_security_scan_issue_job_runs_vuln_issue_through_the_workflow_ref_tooling(
    tmp_path: Path,
) -> None:
    run = issue_run(tmp_path, uv_rc=3)
    assert all(in_tree_of(run, call) for call in run.calls)


# --- CONTRIBUTING ------------------------------------------------------------

CONTRIBUTING = ROOT / "CONTRIBUTING.md"
RELEASE_NOTES_FIXTURE = ROOT / "tests/unit/fixtures/release/notes.md"
CLI_SECTION = "### `release.py` commands"
VERIFY_SECTION = "### Verifying images"
NOTES_VERIFY_SECTION = "## Verify"


def markdown_section(text: str, heading: str) -> str:
    """The lines under ``heading`` up to the next heading of its level or a higher one."""
    level = len(heading) - len(heading.lstrip("#"))
    lines = text.splitlines()
    start = lines.index(heading) + 1
    body: list[str] = []
    in_fence = False
    for line in lines[start:]:
        if line.startswith("```"):
            in_fence = not in_fence
        elif not in_fence and re.match(rf"#{{1,{level}}} ", line):
            break
        body.append(line)
    return "\n".join(body)


def shell_blocks(text: str) -> list[str]:
    return re.findall(r"```sh\n(.*?)\n```", text, flags=re.DOTALL)


def with_placeholders(text: str) -> str:
    """Replace what differs between releases; a digest goes first, as it holds a SHA-sized run."""
    text = re.sub(r"sha256:[0-9a-f]{64}", "<digest>", text)
    text = re.sub(r"\b[0-9a-f]{40}\b", "<sha>", text)
    text = re.sub(r"(ghcr\.io/agent-director/)[a-z0-9._-]+", r"\1<name>", text)
    return re.sub(r"v[0-9]+\.[0-9]+\.[0-9]+", "vX.Y.Z", text)


def parser_commands() -> list[str]:
    """The commands listed in the parser's help, in order."""
    # Python 3.14 colours help when FORCE_COLOR is set, as Nx does.
    help_text = re.sub(r"\x1b\[[0-9;]*m", "", release.build_parser().format_help())
    listing = help_text.split("positional arguments:")[1].split("options:")[0]
    return re.findall(r"^    ([a-z][a-z-]*)(?: |$)", listing, flags=re.MULTILINE)


def test_contributing_lists_release_cli() -> None:
    contributing = CONTRIBUTING.read_text(encoding="utf-8")
    assert contributing.splitlines().count("## Cutting a release") == 1

    commands = parser_commands()
    assert len(commands) == len(set(commands)) > 0
    documented = re.findall(
        r"^- `([a-z][a-z-]*)`:",
        markdown_section(contributing, CLI_SECTION),
        flags=re.MULTILINE,
    )
    assert documented == commands


def test_contributing_gives_the_verification_commands_of_the_release_notes() -> None:
    contributing = CONTRIBUTING.read_text(encoding="utf-8")
    notes = RELEASE_NOTES_FIXTURE.read_text(encoding="utf-8")
    from_notes = [
        with_placeholders(block)
        for block in shell_blocks(markdown_section(notes, NOTES_VERIFY_SECTION))
    ]
    assert len(from_notes) == 5
    assert shell_blocks(markdown_section(contributing, VERIFY_SECTION)) == from_notes
    # A branch of the same name as the tag must never be able to answer.
    assert "commits/tags/vX.Y.Z" in contributing
    assert "commits/v" not in contributing


def test_release_predicate_types_match_build_scan_push_workflow() -> None:
    workflow_path = WORKFLOWS / "_build-scan-push.yml"
    steps = workflow_jobs(workflow_path)["attest"]["steps"]
    (sbom_step,) = (step for step in steps if step["name"] == "Attest the SBOM")
    assert (
        sbom_step["with"]["sbom-path"] == "${{ runner.temp }}/evidence/sbom.spdx.json"
    )
    (scan_step,) = (step for step in steps if step["name"] == "Attest the scan result")
    assert scan_step["with"]["predicate-type"] == release.SCAN_PREDICATE
    (provenance_step,) = (
        step for step in steps if step["name"] == "Attest the build provenance"
    )
    assert "sbom-path" not in provenance_step["with"]
    assert "predicate-type" not in provenance_step["with"]
    assert release.PROVENANCE_PREDICATE == "https://slsa.dev/provenance/v1"
    (check_step,) = (
        step for step in steps if step["name"] == "Check the scan evidence"
    )
    assert '.spdxVersion == "SPDX-2.3"' in check_step["run"]
    assert release.SBOM_PREDICATE == "https://spdx.dev/Document/v2.3"
