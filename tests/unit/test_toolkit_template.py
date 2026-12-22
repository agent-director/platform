import ast
import json
import keyword
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).absolute().parents[2]
TEMPLATE = ROOT / "tools/toolkit-template/template"
PYPROJECT_TEMPLATE = TEMPLATE / "pyproject.toml.jinja"
CI_TEMPLATE = TEMPLATE / ".github/workflows/ci.yml"
COPIER_CONFIG = ROOT / "copier.yml"


def rel(path: Path) -> str:
    return str(path.relative_to(ROOT))


def requirement_pin(text: str, name: str) -> str | None:
    """Return the version in a `<name>==X` requirement, or None when absent."""
    match = re.search(rf"(?<![\w.-]){re.escape(name)}==([^\s\"',;]+)", text)
    return match.group(1) if match else None


def locked_version(package: str) -> str:
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    versions = [p["version"] for p in lock["package"] if p["name"] == package]
    assert len(versions) == 1, f"expected one {package} entry in uv.lock"
    return versions[0]


def assert_pin_matches_lock(package: str) -> None:
    pinned = requirement_pin(PYPROJECT_TEMPLATE.read_text(), package)
    assert pinned is not None, (
        f"add a `{package}==<version>` requirement to dependencies in "
        f"{rel(PYPROJECT_TEMPLATE)}"
    )
    locked = locked_version(package)
    assert pinned == locked, (
        f"in {rel(PYPROJECT_TEMPLATE)} change `{package}=={pinned}` to "
        f"`{package}=={locked}`, the version uv.lock locks"
    )


def test_template_pins_temporalio_to_locked_version() -> None:
    assert_pin_matches_lock("temporalio")


def test_requirement_pin_matches_whole_package_names() -> None:
    text = '"nexus-rpc==1.6.0", "my-nexus-rpc==9.9.9", "rpc==2.0"'
    assert requirement_pin(text, "nexus-rpc") == "1.6.0"
    assert requirement_pin(text, "rpc") == "2.0"
    assert requirement_pin('"x-pytest==1.0"', "pytest") is None
    assert requirement_pin('"pytest>=9"', "pytest") is None


def test_template_pins_nexus_rpc_to_locked_version() -> None:
    assert_pin_matches_lock("nexus-rpc")


def test_template_files_are_inputs_of_the_cached_test_target() -> None:
    project = json.loads((ROOT / "tests/project.json").read_text())
    inputs = project["targets"]["test"]["inputs"]
    assert "{workspaceRoot}/tools/toolkit-template/**/*" in inputs


# ---------------------------------------------------------------------------
# Renovate: the custom managers that read the template's pins.
#
# The tests find managers by the file they claim, never by position in the
# `customManagers` array or by how many there are, and apply their `matchStrings`
# to the real files. A manager that extracts nothing, or the wrong thing, fails here.
# ---------------------------------------------------------------------------

PYPROJECT_PATH = rel(PYPROJECT_TEMPLATE)
CI_PATH = rel(CI_TEMPLATE)
E2E_PATH = "tools/toolkit-template/scripts/e2e.sh"
INSTALL_TOOLS_PATH = "tools/toolkit-template/template/scripts/install-tools.sh"
DOCKERFILE_PATHS = (
    "tools/toolkit-template/template/images/nexus/Dockerfile",
    "tools/toolkit-template/template/images/mcp/Dockerfile",
)
# Renovate leaves these to lock parity with the platform.
LOCK_PARITY_DEPENDENCIES = {"temporalio", "nexus-rpc"}
# The version each setup action hands to the tool it downloads. Renovate's own
# github-actions manager reads these inputs.
SETUP_TOOL_VERSIONS = {
    "astral-sh/setup-uv": r"\d+\.\d+\.\d+",
    "aquasecurity/setup-trivy": r"v\d+\.\d+\.\d+",
}


def renovate_config() -> dict[str, Any]:
    config: dict[str, Any] = json.loads((ROOT / "renovate.json").read_text())
    return config


def renovate_regex(pattern: str) -> re.Pattern[str]:
    """Compile a Renovate `matchStrings` entry (named groups are `(?<name>`)."""
    return re.compile(pattern.replace("(?<", "(?P<"))


def managers_for(path: str) -> list[dict[str, Any]]:
    """The custom managers whose `managerFilePatterns` claim a repository path."""
    managers: list[dict[str, Any]] = []
    for manager in renovate_config()["customManagers"]:
        for pattern in manager["managerFilePatterns"]:
            assert pattern.startswith("/") and pattern.endswith("/"), pattern
            if re.search(pattern[1:-1], path):
                managers.append(manager)
                break
    return managers


def extract(path: str, text: str | None = None) -> list[dict[str, str]]:
    """Apply every manager that claims `path` to the file, as Renovate would."""
    content = (ROOT / path).read_text() if text is None else text
    found: list[dict[str, str]] = []
    for manager in managers_for(path):
        for match_string in manager["matchStrings"]:
            for match in renovate_regex(match_string).finditer(content):
                dependency = {
                    key: value
                    for key, value in match.groupdict().items()
                    if value is not None
                }
                dependency.setdefault(
                    "datasource", manager.get("datasourceTemplate", "")
                )
                found.append(dependency)
    return found


def template_pyproject_pins() -> dict[str, str]:
    """Every `name==version` requirement of the template pyproject, read as TOML."""
    text = PYPROJECT_TEMPLATE.read_text()
    # Every `{% if include_... %}` block counts as present: all pins are read.
    text = re.sub(r"\{%-?[^%]*%\}", "", text)
    text = re.sub(r"\{\{[^}]*\|\s*tojson\s*\}\}", '"x"', text)
    text = re.sub(r"\{\{[^}]*\}\}", "x", text)
    data = tomllib.loads(text)
    requirements = [
        *data["project"]["dependencies"],
        *data["dependency-groups"]["dev"],
        *data["build-system"]["requires"],
    ]
    pins: dict[str, str] = {}
    for requirement in requirements:
        name, separator, version = requirement.partition("==")
        assert separator, f"{requirement!r} is not an exact pin"
        pins[name] = version
    return pins


def template_workflow_steps() -> list[dict[str, Any]]:
    workflow = yaml.safe_load(CI_TEMPLATE.read_text())
    return [step for job in workflow["jobs"].values() for step in job["steps"]]


def test_pyproject_manager_extracts_every_template_pin() -> None:
    pins = template_pyproject_pins()
    assert pins, f"{rel(PYPROJECT_TEMPLATE)} pins no requirement"
    found = extract(PYPROJECT_PATH)
    assert {dependency["datasource"] for dependency in found} == {"pypi"}
    assert {d["depName"]: d["currentValue"] for d in found} == pins


def test_pyproject_manager_ignores_requirements_that_are_not_exact_pins() -> None:
    text = '"pytest>=9", "pytest===9.2.0", "# pytest==9.2.0"'
    assert [d["depName"] for d in extract(PYPROJECT_PATH, text)] == []


def test_lock_parity_pins_are_not_bumped_by_renovate() -> None:
    disabled: set[str] = set()
    for rule in renovate_config()["packageRules"]:
        if (
            rule.get("enabled") is False
            and "custom.regex" in rule.get("matchManagers", [])
            and "tools/toolkit-template/**" in rule.get("matchFileNames", [])
        ):
            disabled |= set(rule.get("matchPackageNames", []))
    assert disabled == LOCK_PARITY_DEPENDENCIES
    assert disabled <= {d["depName"] for d in extract(PYPROJECT_PATH)}


@pytest.mark.parametrize("path", DOCKERFILE_PATHS)
def test_template_dockerfiles_are_left_to_the_builtin_dockerfile_manager(
    path: str,
) -> None:
    assert (ROOT / path).exists()
    assert managers_for(path) == []


def test_template_workflow_is_left_to_the_builtin_github_actions_manager() -> None:
    # Renovate's github-actions manager reads workflows in any `.github/workflows`
    # directory, so the actions and the tool versions of the template's workflow
    # need no custom manager; a custom one would update them twice.
    builtin = re.compile(
        r"(^|/)(workflow-templates|\.(?:github|gitea|forgejo)/(?:workflows|actions))"
        r"/.+\.ya?ml$"
    )
    assert builtin.search(CI_PATH) is not None
    assert managers_for(CI_PATH) == []


@pytest.mark.parametrize(("action", "version"), SETUP_TOOL_VERSIONS.items())
def test_setup_actions_pin_the_tool_they_download(action: str, version: str) -> None:
    versions = [
        str(step.get("with", {}).get("version", ""))
        for step in template_workflow_steps()
        if step.get("uses", "").split("@")[0] == action
    ]
    assert versions, f"{rel(CI_TEMPLATE)} does not use {action}"
    for pinned in versions:
        assert re.fullmatch(version, pinned), (
            f"in {rel(CI_TEMPLATE)} set `version` of {action} to an exact release "
            f"matching {version}, got {pinned!r}; Renovate bumps it from there"
        )


def test_e2e_registry_image_is_pinned_by_digest_and_read_by_a_manager() -> None:
    found = extract(E2E_PATH)
    assert [d["depName"] for d in found] == ["docker.io/library/registry"]
    assert found[0]["datasource"] == "docker"
    assert re.fullmatch(r"\d+\.\d+\.\d+", found[0]["currentValue"])
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", found[0]["currentDigest"])


@pytest.mark.parametrize(
    ("tool", "repository"),
    [("betterleaks", "betterleaks/betterleaks"), ("prek", "j178/prek")],
)
def test_installer_pins_match_mise_and_are_read_by_a_manager(
    tool: str, repository: str
) -> None:
    found = [d for d in extract(INSTALL_TOOLS_PATH) if d["depName"] == repository]
    assert {d["datasource"] for d in found} == {"github-release-attachments"}
    pinned = {(d["currentValue"].removeprefix("v"), d["currentDigest"]) for d in found}

    lock = tomllib.loads((ROOT / "mise.lock").read_text())
    (entry,) = lock["tools"][tool]
    platforms = {k: v for k, v in entry.items() if k.startswith("platforms.")}
    expected = {
        (entry["version"].removeprefix("v"), v["checksum"].removeprefix("sha256:"))
        for v in platforms.values()
    }
    assert len(expected) == 3
    assert pinned == expected, (
        f"in {INSTALL_TOOLS_PATH} set the tag and SHA-256 of {tool} for each platform "
        f"to the version and `checksum` entries of {tool} in mise.lock"
    )


def test_every_copier_command_uses_the_same_version() -> None:
    files = [
        ROOT / "README.md",
        ROOT / "tools/toolkit-template/ARCHITECTURE.md",
        ROOT / E2E_PATH,
        TEMPLATE / "README.md.jinja",
    ]
    versions = {
        rel(file): set(re.findall(r"copier==([\w.]+)", file.read_text()))
        for file in files
    }
    assert all(versions.values()), f"no copier version in one of {versions}"
    assert len(set().union(*versions.values())) == 1, (
        f"use one copier version in all of these files: {versions}"
    )


# ---------------------------------------------------------------------------
# Reserved project slugs: the list in copier.yml must cover every name that a
# toolkit's module could shadow or collide with.
# ---------------------------------------------------------------------------

SLUG_PATTERN = re.compile(r"[a-z][a-z0-9]*(-[a-z0-9]+)*")
# Top-level packages the template imports or creates that no pin names.
IMPORTED_PACKAGES = {"nexusrpc", "mcp", "src", "tests"}


def reserved_slugs() -> set[str]:
    """The `reserved` list of the project_slug validator, as module names."""
    questions = yaml.safe_load(COPIER_CONFIG.read_text())
    validator = questions["project_slug"]["validator"]
    match = re.search(r"\{%\s*set reserved = \[(.*?)\]\s*%\}", validator, re.DOTALL)
    assert match, "the project_slug validator in copier.yml has no `reserved` list"
    names = ast.literal_eval(f"[{match.group(1)}]")
    assert isinstance(names, list)
    return set(names)


def test_reserved_slugs_cover_the_standard_library() -> None:
    def usable_as_slug(module: str) -> bool:
        slug = module.replace("_", "-")
        return not module.startswith("_") and bool(
            SLUG_PATTERN.fullmatch(slug) and 2 <= len(slug) <= 50
        )

    missing = sorted(
        module
        for module in sys.stdlib_module_names
        if usable_as_slug(module) and module not in reserved_slugs()
    )
    assert not missing, (
        "add these standard library modules to the `reserved` list of the "
        f"project_slug validator in copier.yml: {missing}"
    )


def test_reserved_slugs_cover_keywords_and_the_template_packages() -> None:
    expected = {word for word in keyword.kwlist if word.islower()}
    expected |= {name.replace("-", "_") for name in template_pyproject_pins()}
    expected |= IMPORTED_PACKAGES
    missing = sorted(expected - reserved_slugs())
    assert not missing, (
        "add these Python keywords and template packages, with hyphens written as "
        "underscores, to the `reserved` list of the project_slug validator in "
        f"copier.yml: {missing}"
    )


# ---------------------------------------------------------------------------
# The publish job's default-branch guard, run against scratch repositories that
# are fetched the way the checkout action fetches with `fetch-depth: 0`: every
# branch into refs/remotes/origin/*, every tag, no local branch, a detached HEAD.
# ---------------------------------------------------------------------------

GIT_ENV = {
    "PATH": os.environ["PATH"],
    "HOME": "/nonexistent",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@invalid",
}


def git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True)


def commit(cwd: Path, name: str) -> None:
    (cwd / name).write_text(name)
    git(cwd, "add", name)
    git(cwd, "commit", "-q", "-m", name)


def publish_guard_script() -> str:
    workflow = yaml.safe_load(CI_TEMPLATE.read_text())
    for step in workflow["jobs"]["publish"]["steps"]:
        if "default branch" in step.get("name", ""):
            script = step["run"]
            assert isinstance(script, str)
            # The runs below pass the branch name in themselves, so the step must take
            # it from the event and never paste an expression into the script.
            assert step["env"] == {
                "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}"
            }
            assert "${{" not in script
            return script
    raise AssertionError(f"{rel(CI_TEMPLATE)} has no default-branch step in publish")


@pytest.fixture
def origin(tmp_path: Path) -> Path:
    """A repository whose main holds two commits and whose feature branch holds one more."""
    repo = tmp_path / "origin"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    commit(repo, "one")
    git(repo, "tag", "v1.0.0")
    git(repo, "tag", "-a", "-m", "annotated", "v1.0.1")
    git(repo, "switch", "-q", "-c", "feature")
    commit(repo, "two")
    git(repo, "tag", "v2.0.0")
    git(repo, "tag", "-a", "-m", "annotated", "v2.0.1")
    git(repo, "switch", "-q", "main")
    return repo


def run_publish_guard(
    tmp_path: Path, origin: Path, tag: str, default_branch: str
) -> subprocess.CompletedProcess[str]:
    work = tmp_path / "work"
    work.mkdir()
    git(work, "init", "-q")
    git(work, "remote", "add", "origin", str(origin))
    git(
        work,
        "fetch",
        "-q",
        "--no-tags",
        "origin",
        "+refs/heads/*:refs/remotes/origin/*",
        "+refs/tags/*:refs/tags/*",
    )
    git(work, "-c", "advice.detachedHead=false", "checkout", "-q", f"refs/tags/{tag}")
    env = {**GIT_ENV, "DEFAULT_BRANCH": default_branch, "GITHUB_REF_NAME": tag}
    return subprocess.run(
        ["bash", "-e", "-c", publish_guard_script()],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("tag", ["v1.0.0", "v1.0.1"])
def test_publish_guard_accepts_a_tag_on_the_default_branch(
    tmp_path: Path, origin: Path, tag: str
) -> None:
    result = run_publish_guard(tmp_path, origin, tag, "main")
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tag", ["v2.0.0", "v2.0.1"])
def test_publish_guard_refuses_a_tag_off_the_default_branch(
    tmp_path: Path, origin: Path, tag: str
) -> None:
    result = run_publish_guard(tmp_path, origin, tag, "main")
    assert result.returncode != 0
    assert f"Tag {tag} points to" in result.stderr
    assert "is not on main" in result.stderr


def test_publish_guard_accepts_a_tag_once_its_commit_is_merged(
    tmp_path: Path, origin: Path
) -> None:
    git(origin, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    result = run_publish_guard(tmp_path, origin, "v2.0.1", "main")
    assert result.returncode == 0, result.stderr


def test_publish_guard_refuses_when_the_default_branch_was_not_fetched(
    tmp_path: Path, origin: Path
) -> None:
    result = run_publish_guard(tmp_path, origin, "v1.0.0", "trunk")
    assert result.returncode != 0
    assert "trunk was not fetched" in result.stderr


def test_publish_guard_does_not_run_the_branch_name_as_code(
    tmp_path: Path, origin: Path
) -> None:
    marker = tmp_path / "work" / "pwned"
    result = run_publish_guard(tmp_path, origin, "v1.0.0", f'x"; touch {marker} #')
    assert result.returncode != 0
    assert not marker.exists()
