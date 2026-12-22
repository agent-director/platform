"""Contracts for release-managed artifacts: image tags, image labels and workflows."""

import json
import re
import shlex
import subprocess
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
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


RELEASE_WORKFLOWS = ("release-*.yml",)
MAIN_REF = "github.ref == 'refs/heads/main'"
# Workflows that exist once their plan task has landed; each later one is added here.
REQUIRED_WORKFLOWS = {
    "build-push.yml",
    "_build-scan.yml",
    "_build-scan-push.yml",
    "release-prepare.yml",
}


def workflow_jobs(path: Path) -> dict[str, dict[str, Any]]:
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    return workflow["jobs"]


def test_workflow_discovery_finds_the_image_pipeline() -> None:
    names = {path.name for path in discover(IMAGE_WORKFLOWS)}
    assert REQUIRED_WORKFLOWS <= names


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
    r"(?:gh (?:api|pr|release|attestation|run|issue)"
    r"|crane (?:digest|tag|config|manifest))\b"
)
UNWRAPPED_SCRIPT = re.compile(rf"(?<!{re.escape(SCRIPT_PREFIX)})release\.py")


@pytest.mark.parametrize("path", discover(IMAGE_WORKFLOWS), ids=lambda p: p.name)
def test_pinned_tools_and_the_release_script_run_through_mise(path: Path) -> None:
    """gh and crane come from mise.toml, and release.py runs from the checked-out ref."""
    runs = [code_lines(s["run"]) for s in workflow_steps(path) if "run" in s]
    assert [run for run in runs if UNWRAPPED_TOOL.search(run)] == []
    assert [run for run in runs if UNWRAPPED_SCRIPT.search(run)] == []


@pytest.mark.parametrize("path", discover(RELEASE_WORKFLOWS), ids=lambda p: p.name)
def test_release_jobs_run_only_on_main_and_time_out(path: Path) -> None:
    jobs = workflow_jobs(path)
    assert jobs
    for name, job in jobs.items():
        # A status function would drop the implicit success() of the gate.
        assert job.get("if") == MAIN_REF, name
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
    assert step["uses"].startswith("actions/create-github-app-token@v3.")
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


def test_release_prepare_main_check_uses_the_qualified_branch_endpoint() -> None:
    run = prepare_run("Check that main has not moved")
    assert 'commits/heads/main" --jq .sha' in run
    # `commits/main` could name a tag; the qualified form cannot.
    assert "commits/main" not in run
    assert 'current != "$GITHUB_SHA"' in run
    assert "main moved; dispatch again (do not re-run)" in run


def test_release_prepare_branch_step_creates_the_release_branch() -> None:
    step = prepare_step("Create the release branch")
    assert step["id"] == "branch"
    run = step["run"]
    assert (
        'gh api --method POST "repos/$GITHUB_REPOSITORY/git/refs" '
        '-f "ref=refs/heads/release-prep/$VERSION" -f "sha=$GITHUB_SHA"'
    ) in run
    assert "HTTP 422" in run
    assert "delete the stale release-prep branch first" in run
    # Nothing may follow a successful creation but the check that it failed or not.
    assert STEP_NAMES.index("Create the release branch") == (
        STEP_NAMES.index("Check that main has not moved") + 1
    )


def test_release_prepare_commit_step_pipes_the_payload_and_checks_the_oid() -> None:
    step = prepare_step("Commit the bump")
    assert step["id"] == "commit"
    run = step["run"]
    assert run.startswith("set -euo pipefail\n")
    assert (
        f'{SCRIPT_PREFIX}release.py commit-payload --base "$GITHUB_SHA" '
        '--branch "release-prep/$VERSION" --version "$VERSION" '
        "| mise exec -- gh api graphql --input - "
        "--jq .data.createCommitOnBranch.commit.oid"
    ) in run
    assert r"=~ ^[0-9a-f]{40}$" in run
    assert 'echo "oid=$oid" >> "$GITHUB_OUTPUT"' in run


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
# from rules, so what the script does with a result is what is tested.
STUB_TOOL = """#!__PYTHON__
import json
import os
import sys

args = sys.argv[1:]
stdin = sys.stdin.read() if "--input" in args else ""
tool = os.path.basename(sys.argv[0])
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"tool": tool, "args": args, "stdin": stdin}) + "\\n")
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
REPO = "agent-director/platform"
SHA = "a" * 40
OID = "b" * 40
PR_URL = f"https://github.com/{REPO}/pull/7"
SECRET = "ghs_secret_token"


@dataclass
class StepRun:
    returncode: int
    stdout: str
    stderr: str
    output: str
    calls: list[dict[str, Any]]
    workdir: Path
    temp: Path

    def argv(self, tool: str) -> list[list[str]]:
        return [call["args"] for call in self.calls if call["tool"] == tool]


def rule(
    tool: str, match: str, out: str = "", err: str = "", rc: int = 0
) -> dict[str, Any]:
    return {"tool": tool, "match": match, "out": out, "err": err, "rc": rc}


def run_step(
    tmp_path: Path, name: str, rules: Sequence[dict[str, Any]] = (), **env: str
) -> StepRun:
    """Run one step's script with bash against stub tools."""
    step = prepare_step(name)
    assert set(env) == set(step.get("env", {})), "set exactly the env the step declares"
    bin_dir = tmp_path / "bin"
    workdir = tmp_path / "work"
    temp = tmp_path / "temp"
    for directory in (bin_dir, workdir, temp):
        directory.mkdir()
    for tool, text in (
        ("mise", STUB_MISE),
        ("gh", STUB_TOOL.replace("__PYTHON__", sys.executable)),
        ("uv", STUB_TOOL.replace("__PYTHON__", sys.executable)),
    ):
        (bin_dir / tool).write_text(text, encoding="utf-8")
        (bin_dir / tool).chmod(0o755)
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps(list(rules)), encoding="utf-8")
    log = tmp_path / "calls.log"
    github_output = tmp_path / "github-output"
    script = tmp_path / "script.sh"
    script.write_text(step["run"], encoding="utf-8")
    result = subprocess.run(
        ["/bin/bash", "-e", str(script)],
        cwd=workdir,
        env={
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "STUB_BIN": str(bin_dir),
            "STUB_LOG": str(log),
            "STUB_RULES": str(rules_file),
            "GITHUB_OUTPUT": str(github_output),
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
        timeout=60,
    )
    calls = (
        [json.loads(line) for line in log.read_text().splitlines()]
        if log.exists()
        else []
    )
    output = github_output.read_text() if github_output.exists() else ""
    run = StepRun(
        result.returncode, result.stdout, result.stderr, output, calls, workdir, temp
    )
    # The token belongs in the environment: no tool argument, log or output may hold it.
    assert SECRET not in json.dumps([run.stdout, run.stderr, run.output, calls])
    return run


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
