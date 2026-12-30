import ast
import json
import keyword
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
import yaml

from contracts.definitions import IMAGE_REPOSITORY_PATTERN, MAX_IMAGE_REPOSITORY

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
    # The questions and validators the unit tests read live outside the template tree.
    assert "{workspaceRoot}/copier.yml" in inputs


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


def test_mise_and_installer_pins_of_betterleaks_and_prek_move_together() -> None:
    names = {"betterleaks", "betterleaks/betterleaks", "prek", "j178/prek"}
    installer = {d["depName"] for d in extract(INSTALL_TOOLS_PATH)}
    assert installer <= names, f"the installer reads {installer - names}, not grouped"
    groups = {
        rule["groupName"]
        for rule in renovate_config()["packageRules"]
        if "groupName" in rule and names <= set(rule.get("matchPackageNames", []))
    }
    assert len(groups) == 1, (
        "one packageRules entry of renovate.json must give a single groupName to "
        f"{sorted(names)}, so that mise.toml and the installer move in one pull request"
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
# Top-level packages the template imports or creates that no pin names. The last three
# are modules of the generated tests that sit on `sys.path` next to the package.
IMPORTED_PACKAGES = {
    "nexusrpc",
    "mcp",
    "src",
    "tests",
    "scenarios",
    "changed_workflows",
    "conftest",
}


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
# The kind manifest of the template and its driver script name objects of the
# platform chart by hand: the temporal-dev Service and pods, the port, the DNS
# namespace and the Temporal namespace. The chart is rendered with its kind profile
# and every one of those names is compared with what the chart produces.
# ---------------------------------------------------------------------------

KIND_MANIFEST = TEMPLATE / "deploy/kind/worker.yaml.jinja"
KIND_DRIVER = TEMPLATE / "scripts/e2e-kind.sh"


def driver_value(pattern: str) -> str:
    match = re.search(pattern, KIND_DRIVER.read_text(), re.MULTILINE)
    assert match, f"{rel(KIND_DRIVER)} no longer matches {pattern!r}"
    return match.group(1)


def kind_manifest() -> dict[str, dict[str, Any]]:
    """The documents of the worker manifest, keyed by `<kind>/<name>`."""
    text = KIND_MANIFEST.read_text()
    assert "{%" not in text, f"{rel(KIND_MANIFEST)} must use only {{{{ }}}} expressions"
    documents = yaml.safe_load_all(re.sub(r"\{\{[^}]*\}\}", "x", text))
    return {f"{d['kind']}/{d['metadata']['name']}": d for d in documents if d}


def rendered_kind_profile(chart_dir: str, release: str, namespace: str) -> list[Any]:
    chart = Path(chart_dir)
    result = subprocess.run(
        [
            "helm",
            "template",
            release,
            str(chart),
            "--namespace",
            namespace,
            "--values",
            str(chart / "values-kind.yaml"),
            "--values",
            str(chart / "ci" / "test-recipient-values.yaml"),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return [d for d in yaml.safe_load_all(result.stdout) if d]


def test_kind_manifest_names_match_the_platform_kind_profile(chart_dir: str) -> None:
    release = driver_value(r"^RELEASE=(\S+)$")
    namespace = driver_value(r"^NAMESPACE=\$\{NAMESPACE:-(\S+)\}$")
    service_name = driver_value(r"^TEMPORAL_SERVICE=(\S+)$")
    port = int(driver_value(r"^TEMPORAL_PORT=(\d+)$"))
    temporal_namespace = driver_value(r"^TEMPORAL_NAMESPACE_NAME=(\S+)$")
    documents = rendered_kind_profile(chart_dir, release, namespace)

    def find(kind: str, name: str) -> dict[str, Any]:
        found = [
            d for d in documents if d["kind"] == kind and d["metadata"]["name"] == name
        ]
        assert len(found) == 1, f"the kind profile renders no single {kind} {name}"
        return found[0]

    # The driver waits for this Deployment and reads the port of this Service.
    service = find("Service", service_name)
    deployment = find("Deployment", service_name)
    assert [p["port"] for p in service["spec"]["ports"]] == [port]
    pod_labels = deployment["spec"]["template"]["metadata"]["labels"]
    assert pod_labels == service["spec"]["selector"]
    assert pod_labels == {"app": "temporal-dev", "app.kubernetes.io/instance": release}

    # The platform's own policy admits only its workers to these pods and lets them
    # send nothing, so the worker manifest must select the same pods.
    platform_policies = [
        d
        for d in documents
        if d["kind"] == "NetworkPolicy"
        and d["spec"]["podSelector"]["matchLabels"] == pod_labels
    ]
    assert len(platform_policies) == 1
    assert platform_policies[0]["spec"]["egress"] == []

    manifest = kind_manifest()
    egress = next(d for key, d in manifest.items() if key.endswith("-egress"))
    ingress = next(
        d for key, d in manifest.items() if key.endswith("-temporal-ingress")
    )
    assert ingress["spec"]["podSelector"] == {"matchLabels": pod_labels}
    # Exactly the worker's own pods: without `from`, the rule would admit every source.
    worker_pods = egress["spec"]["podSelector"]
    worker = manifest[f"Deployment/{deployment_name(manifest)}"]
    assert worker_pods == worker["spec"]["selector"]
    assert ingress["spec"]["ingress"] == [
        {
            "from": [{"podSelector": worker_pods}],
            "ports": [{"protocol": "TCP", "port": port}],
        }
    ]
    to_temporal = egress["spec"]["egress"][0]
    assert to_temporal["to"] == [{"podSelector": {"matchLabels": pod_labels}}]
    assert [p["port"] for p in to_temporal["ports"]] == [port]

    # DNS: the namespace the worker may reach is one the chart's own DNS rule names.
    dns_peers = egress["spec"]["egress"][1]["to"]
    (dns_namespace,) = (
        peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
        for peer in dns_peers
    )
    chart_dns_namespaces = {
        peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"]
        for d in documents
        if d["kind"] == "NetworkPolicy"
        for rule in d["spec"].get("egress") or []
        if 53 in {p.get("port") for p in rule.get("ports", [])}
        for peer in rule.get("to", [])
        if "namespaceSelector" in peer
    }
    assert dns_namespace in chart_dns_namespaces

    # The worker connects with the address and namespace the platform's workers use.
    (container,) = manifest[f"Deployment/{deployment_name(manifest)}"]["spec"][
        "template"
    ]["spec"]["containers"]
    env = {item["name"]: item["value"] for item in container["env"]}
    assert env["TEMPORAL_ADDRESS"] == f"{service_name}:{port}"
    assert env["TEMPORAL_NAMESPACE"] == temporal_namespace
    workers = next(
        d
        for d in documents
        if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-workers")
    )
    worker_env = {
        item["name"]: item.get("value")
        for item in workers["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    assert worker_env["TEMPORAL_NAMESPACE"] == temporal_namespace


def deployment_name(manifest: dict[str, dict[str, Any]]) -> str:
    (name,) = [
        key.split("/", 1)[1] for key in manifest if key.startswith("Deployment/")
    ]
    return name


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


# ---------------------------------------------------------------------------
# The kind driver and the platform's image policy, run against fake tools. The fakes are the
# only tools on PATH, so no cluster, container or network is reached. Every run ends at the
# first `kubectl apply` of the worker manifest, after the steps under test.
# ---------------------------------------------------------------------------

FAKE_TOOL = r"""#!/bin/bash
name=${0##*/}
printf '%s %s\n' "$name" "$*" >> "$FAKE_LOG"
case "$name" in
  kind)
    [[ "$1 $2" != 'get clusters' ]] || printf '%s\n' "${FAKE_CLUSTERS:-}"
    ;;
  mise)
    printf 'unit\timages/unit/Dockerfile\t\n'
    ;;
  make)
    case " $* " in
      *' print-image-names '*) printf 'nexus-name=%s\n' "$FAKE_NEXUS_NAME" ;;
      *' cluster-up '*)
        mkdir -p "$FAKE_PLATFORM/.cache/clusters/$FAKE_CLUSTER"
        printf 'config' > "$FAKE_PLATFORM/.cache/clusters/$FAKE_CLUSTER/kubeconfig"
        ;;
      *' deploy '*)
        for argument in "$@"; do
          [[ "$argument" != IMAGE_POLICY_VALUES=* ]] || cp "${argument#*=}" "$FAKE_ROOT/seen-values.yaml"
        done
        ;;
    esac
    ;;
  kubectl)
    case " $* " in
      *' get service '*) printf '7233' ;;
      *' rollout status '*) ;;
      *' create '*)
        [[ "$*" != *' -f - '* ]] || cp /dev/stdin "$FAKE_ROOT/admission-pod.json"
        case "${FAKE_ADMISSION:-admitted}" in
          admitted) printf 'pod/worker\n' ;;
          refused)
            printf '%s\n' "Error from server (Invalid): ValidatingAdmissionPolicy 'image-policy-approved-images' with binding 'image-policy-approved-images' denied request: image not approved (list 0123456789ab): $FAKE_NEXUS_NAME:dev; see CONTRIBUTING.md" >&2
            exit 1
            ;;
          other)
            printf '%s\n' 'Error from server (Forbidden): the quota is used up' >&2
            exit 1
            ;;
        esac
        ;;
      *' get '*) ;;
      *' apply '*) printf '%s\n' 'STOP: the worker manifest is applied' >&2; exit 1 ;;
      *) exit 90 ;;
    esac
    ;;
  docker | helm | temporal) ;;
esac
"""
NEXUS_NAME = "ghcr.io/example/toolkit/worker-nexus"
CLUSTER = "e2e-unit"


class KindDriver:
    """The driver script in a scratch toolkit, next to a scratch platform checkout."""

    def __init__(self, directory: Path) -> None:
        self.root = directory.resolve()
        self.toolkit = self.root / "toolkit"
        self.platform = self.root / "platform"
        bin_dir = self.root / "bin"
        for path in (self.toolkit / "scripts", bin_dir):
            path.mkdir(parents=True)
        shutil.copy(KIND_DRIVER, self.toolkit / "scripts/e2e-kind.sh")
        for name in ("kind", "kubectl", "helm", "docker", "make", "mise", "temporal"):
            tool = bin_dir / name
            tool.write_text(FAKE_TOOL, encoding="utf-8")
            tool.chmod(0o755)
        for file, text in {
            "charts/platform/Chart.yaml": "name: platform\n",
            "charts/platform/values-kind.yaml": "",
            "charts/platform/templates/temporal-dev.yaml": "",
            "tools/scripts/deploy.sh": "",
            "Makefile": "cluster-up:\n",
            "images/unit/Dockerfile": "FROM scratch\n",
        }.items():
            (self.platform / file).parent.mkdir(parents=True, exist_ok=True)
            (self.platform / file).write_text(text, encoding="utf-8")
        self.env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(self.root),
            "PLATFORM_DIR": str(self.platform),
            "CLUSTER_NAME": CLUSTER,
            "FAKE_LOG": str(self.root / "commands.log"),
            "FAKE_ROOT": str(self.root),
            "FAKE_PLATFORM": str(self.platform),
            "FAKE_CLUSTER": CLUSTER,
            "FAKE_CLUSTERS": "",
            "FAKE_NEXUS_NAME": NEXUS_NAME,
        }
        self.write_manifest(f"{NEXUS_NAME}:dev")

    def write_manifest(self, image: str) -> None:
        manifest = self.toolkit / "deploy/kind/worker.yaml"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        name = image.split(":")[0].rsplit("/", 1)[-1]
        manifest.write_text(
            f"  name: {name}\n  name: {name}-egress\n  name: {name}-temporal-ingress\n"
            f"          image: {image}\n",
            encoding="utf-8",
        )

    def reuse_cluster(self) -> None:
        kubeconfig = self.platform / f".cache/clusters/{CLUSTER}/kubeconfig"
        kubeconfig.parent.mkdir(parents=True)
        kubeconfig.write_text("config", encoding="utf-8")
        self.env["FAKE_CLUSTERS"] = CLUSTER

    def run(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/bash", str(self.toolkit / "scripts/e2e-kind.sh")],
            cwd=self.toolkit,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )

    @property
    def commands(self) -> list[str]:
        log = self.root / "commands.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    @property
    def values(self) -> Path:
        return self.toolkit / ".cache/e2e/image-policy-values.yaml"


@pytest.fixture
def driver(tmp_path: Path) -> KindDriver:
    return KindDriver(tmp_path)


def admission_runs(driver: KindDriver) -> list[str]:
    return [
        line
        for line in driver.commands
        if line.startswith("kubectl") and " create " in line
    ]


def test_a_new_cluster_gets_a_platform_that_lists_the_worker_image(
    driver: KindDriver,
) -> None:
    result = driver.run()
    assert result.returncode == 1
    assert "STOP: the worker manifest is applied" in result.stderr
    assert yaml.safe_load(driver.values.read_text()) == {
        "additionalImages": [f"{NEXUS_NAME}:dev"]
    }
    # The platform's deploy reads the file that the script wrote, and the script keeps it.
    seen = driver.root / "seen-values.yaml"
    assert seen.read_text() == driver.values.read_text()
    (deploy,) = [
        line
        for line in driver.commands
        if line.startswith("make") and " deploy " in line
    ]
    assert f"IMAGE_POLICY_VALUES={driver.values}" in deploy.split()
    assert deploy.split()[1:4] == ["-C", str(driver.platform), "deploy"]
    # A platform that this run deployed needs no dry run to know that it admits the worker.
    assert admission_runs(driver) == []


def test_a_reused_cluster_that_admits_the_worker_image_goes_on(
    driver: KindDriver,
) -> None:
    driver.reuse_cluster()
    result = driver.run()
    assert "STOP: the worker manifest is applied" in result.stderr
    (run,) = admission_runs(driver)
    kubeconfig = driver.platform / f".cache/clusters/{CLUSTER}/kubeconfig"
    assert run == (
        f"kubectl --kubeconfig {kubeconfig} --context kind-{CLUSTER} --request-timeout=20s"
        " -n platform create --dry-run=server -f - -o name"
    )
    # The settings and resources of the worker, so that the dry run is refused only when the
    # worker would be.
    sent = json.loads((driver.root / "admission-pod.json").read_text())
    assert sent["kind"] == "Pod"
    assert sent["metadata"] == {"name": "worker-nexus-admission"}
    (container,) = sent["spec"].pop("containers")
    assert container["image"] == f"{NEXUS_NAME}:dev"
    assert sent["spec"] == {
        "automountServiceAccountToken": False,
        "securityContext": {
            "runAsNonRoot": True,
            "seccompProfile": {"type": "RuntimeDefault"},
        },
    }
    (deployment, *_) = yaml.safe_load_all(
        re.sub(r"\{\{.*?\}\}", "x", KIND_MANIFEST.read_text())
    )
    (worker,) = deployment["spec"]["template"]["spec"]["containers"]
    assert container["resources"] == worker["resources"]
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "capabilities": {"drop": ["ALL"]},
    }
    assert not [
        line
        for line in driver.commands
        if line.startswith("make") and " deploy " in line
    ]
    assert not driver.values.exists()


def test_a_reused_cluster_that_refuses_the_worker_image_gets_the_deploy_command(
    driver: KindDriver,
) -> None:
    driver.reuse_cluster()
    driver.env["FAKE_ADMISSION"] = "refused"
    result = driver.run()
    assert result.returncode == 1
    assert "image not approved" in result.stderr
    deploy = (
        f"make -C {driver.platform} deploy CLUSTER_NAME={CLUSTER}"
        f" KUBE_CONTEXT=kind-{CLUSTER} NAMESPACE=platform RELEASE_NAME=platform PROFILE=kind"
        f" IMAGE_TAG=local IMAGE_POLICY_VALUES={driver.values}"
    )
    assert deploy in result.stderr
    assert "replaces the additional images of an earlier deploy" in result.stderr
    assert f"add any other local image to {driver.values}" in result.stderr
    # The command works as printed: the file that it names exists.
    assert yaml.safe_load(driver.values.read_text()) == {
        "additionalImages": [f"{NEXUS_NAME}:dev"]
    }
    assert "STOP" not in result.stderr
    assert not [
        line
        for line in driver.commands
        if line.startswith((f"make -C {driver.toolkit} build-image", "kind load"))
        or " apply " in line
    ]


def test_a_reused_cluster_that_fails_for_another_reason_says_why_and_prints_no_command(
    driver: KindDriver,
) -> None:
    driver.reuse_cluster()
    driver.env["FAKE_ADMISSION"] = "other"
    result = driver.run()
    assert result.returncode == 1
    assert "the quota is used up" in result.stderr
    assert "IMAGE_POLICY_VALUES" not in result.stderr
    assert not driver.values.exists()
    assert not [line for line in driver.commands if " apply " in line]


@pytest.mark.parametrize(
    "name",
    [
        'ghcr.io/example/we"ird',
        "ghcr.io/example/we'ird",
        "ghcr.io/example/we\\ird",
        "ghcr.io/example/we ird",
        "ghcr.io/example/we$ird",
        "ghcr.io/example/we\tird",
        "ghcr.io/example/we\rird",
    ],
)
@pytest.mark.parametrize("cluster", ["new", "reused"])
def test_a_worker_image_that_could_break_the_values_file_is_refused_before_it_is_written(
    driver: KindDriver, name: str, cluster: str
) -> None:
    if cluster == "reused":
        driver.reuse_cluster()
        driver.env["FAKE_ADMISSION"] = "refused"
    driver.env["FAKE_NEXUS_NAME"] = name
    driver.write_manifest(f"{name}:dev")
    result = driver.run()
    assert result.returncode == 1
    assert "must not hold a quote, a backslash, a space or a newline" in result.stderr
    assert not (driver.toolkit / ".cache").exists()
    # Nothing was created, loaded or deployed for an image that could not be listed.
    assert not [
        line
        for line in driver.commands
        if " cluster-up" in line or " deploy " in line or line.startswith("kind load")
    ]


def test_the_driver_documents_the_policy_in_its_header() -> None:
    header = KIND_DRIVER.read_text().split("set -euo pipefail")[0]
    assert "IMAGE_POLICY_VALUES" in header
    assert "image-policy-values.yaml" in header


# ---------------------------------------------------------------------------
# The sample integration writes the image_registry answer into `transport.image`,
# so the answer must give a name that the contracts accept.
# ---------------------------------------------------------------------------


def registry_pattern() -> re.Pattern[str]:
    """The pattern of the image_registry validator, as a Python pattern."""
    questions = yaml.safe_load(COPIER_CONFIG.read_text())
    validator = questions["image_registry"]["validator"]
    match = re.search(r"regex_search\(('[^']*')\)", validator)
    assert match, "the image_registry validator in copier.yml has no regex_search"
    return re.compile(ast.literal_eval(match.group(1)))


@pytest.mark.parametrize(
    "registry",
    [
        "ghcr.io/example",
        "ghcr.io/a--b",
        "ghcr.io/a__b",
        "ghcr.io/a.b",
        "ghcr.io/octo_acme",
        "ghcr.io/" + "a" * 192,
    ],
)
def test_an_accepted_registry_gives_a_valid_image_name(registry: str) -> None:
    assert registry_pattern().search(registry)
    image = f"{registry}/{'a' * 50}-mcp"
    assert re.fullmatch(IMAGE_REPOSITORY_PATTERN, image)
    assert len(image) <= MAX_IMAGE_REPOSITORY


@pytest.mark.parametrize(
    "registry",
    [
        "ghcr.io/a-",
        "ghcr.io/a.",
        "ghcr.io/a_",
        "ghcr.io/a..b",
        "ghcr.io/a_.b",
        "ghcr.io/a___b",
        "ghcr.io/" + "a" * 193,
        "ghcr.io/a_-b",
        "ghcr.io/example\n",
        "docker.io/library",
    ],
)
def test_a_refused_registry_is_not_accepted(registry: str) -> None:
    assert registry_pattern().search(registry) is None


def test_the_samples_name_the_tool_and_the_image() -> None:
    agent = (TEMPLATE / "definitions/agents/example.yaml.jinja").read_text()
    integration = (TEMPLATE / "definitions/integrations/example.yaml.jinja").read_text()
    assert "- {{ project_slug }}-mcp/echo@1" in agent
    assert "image: {{ image_registry }}/{{ project_slug }}-mcp" in integration


def test_the_sample_tool_has_the_version_that_the_sample_agent_names() -> None:
    server = TEMPLATE / "src/{{ module_name }}/mcp/server.py.jinja"
    assert '@mcp.tool(version="1.0.0")\ndef echo(' in server.read_text()
    # A bare decorator would give a tool without a version, which check-tools refuses.
    assert re.search(r"^@mcp\.tool$", server.read_text(), re.MULTILINE) is None


def test_a_release_is_published_only_after_every_check() -> None:
    jobs = yaml.safe_load(CI_TEMPLATE.read_text())["jobs"]
    commands = [step["run"] for step in jobs["test"]["steps"] if "run" in step]
    assert "make check" in commands
    assert jobs["publish"]["needs"] == "test"
    makefile = (TEMPLATE / "Makefile.jinja").read_text()
    assert (
        "\ncheck: lock-check test validate-definitions"
        "{{ ' check-tools' if include_mcp else '' }}\n"
    ) in makefile
    # check-tools reads tools.json at the release tags.
    checkout = next(s for s in jobs["test"]["steps"] if "checkout" in s.get("uses", ""))
    assert checkout["with"]["fetch-depth"] == 0
