"""Fixture-only provider schema and CRD maintenance tests."""

import importlib.util
import json
import re
import shutil
import subprocess
import tomllib
from dataclasses import replace
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

from scripts.image_inventory import load_inventory, parse_inventory

ROOT = Path(__file__).absolute().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "update_crds", ROOT / "tools/scripts/update-crds.py"
)
assert SPEC is not None and SPEC.loader is not None
CRDS = cast(Any, importlib.util.module_from_spec(SPEC))
SPEC.loader.exec_module(CRDS)


def _crd(group: str = "acid.zalan.do", kind: str = "postgresql") -> bytes:
    return yaml.safe_dump(
        {
            "apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition",
            "metadata": {"name": f"{kind.lower()}s.{group}"},
            "spec": {
                "group": group,
                "names": {"kind": kind, "plural": kind.lower() + "s"},
                "versions": [
                    {
                        "name": "v1",
                        "served": True,
                        "storage": True,
                        "schema": {
                            "openAPIV3Schema": {
                                "type": "object",
                                "required": ["metadata", "spec"],
                                "properties": {"spec": {"type": "object"}},
                            }
                        },
                    }
                ],
            },
        },
    ).encode()


def _setup_deploy_script(root: Path, version: str = "2.0.3") -> Path:
    script = root / "tools/scripts/deploy.sh"
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(f"POSTGRES_OPERATOR_VERSION={version}\n")
    return script


def _chart(upstream_version: str) -> str:
    return (
        "name: agent-substrate\n"
        'appVersion: "0.0.0"\n'
        "annotations:\n"
        f'  agent-director.io/upstream-version: "{upstream_version}"\n'
    )


def _setup_substrate(
    root: Path, version: str = "v0.4.0", upstream_version: str = "0.3.0"
) -> Path:
    dockerfile = root / "images/agent-substrate/Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text(f"ARG AGENT_SUBSTRATE_VERSION={version}\n")
    chart = root / "charts/agent-substrate/Chart.yaml"
    chart.parent.mkdir(parents=True)
    chart.write_text(_chart(upstream_version))
    return chart


def test_to_json_schema_converts_nullable_nodes_only() -> None:
    raw = {
        "type": "object",
        "required": ["metadata", "spec"],
        "properties": {
            "nullable": {"type": "string", "nullable": True},
            "enumField": {"type": "string", "enum": ["nullable"]},
            "itemsField": {
                "type": "array",
                "items": {"type": "string", "nullable": True},
            },
        },
    }
    converted = CRDS.to_json_schema(raw)
    assert converted["required"] == ["metadata", "spec"]
    assert converted["properties"]["nullable"] == {
        "anyOf": [{"type": "null"}, {"type": "string"}]
    }
    assert converted["properties"]["enumField"] == {
        "type": "string",
        "enum": ["nullable"],
    }
    assert converted["properties"]["itemsField"]["items"] == {
        "anyOf": [{"type": "null"}, {"type": "string"}]
    }


@pytest.mark.parametrize("valid", [True, False])
def test_generated_postgres_schema_enforces_kubeconform_strict_contract(
    tmp_path: Path, valid: bool
) -> None:
    executable = shutil.which("kubeconform")
    assert executable is not None
    _setup_deploy_script(tmp_path)
    schemas = ROOT / ".schemas"
    resource = tmp_path / "db.yaml"
    manifest: dict[str, Any] = {
        "apiVersion": "acid.zalan.do/v1",
        "kind": "postgresql",
        "metadata": {"name": "platform-db"},
        "spec": {
            "teamId": "agent-director",
            "numberOfInstances": 1,
            "volume": {"size": "10Gi"},
            "postgresql": {"version": "18"},
            "additionalVolumes": [
                {
                    "name": "tls",
                    "mountPath": "/tls",
                    "targetContainers": None,
                    "volumeSource": {"secret": {"secretName": "db-tls"}},
                }
            ],
        },
    }
    if not valid:
        manifest["spec"]["postgresql"]["version"] = "99"
    resource.write_text(yaml.safe_dump(manifest))
    result = subprocess.run(
        [
            executable,
            "-strict",
            "-summary",
            "-schema-location",
            f"{schemas}/{{{{.Group}}}}/{{{{.ResourceKind}}}}_{{{{.ResourceAPIVersion}}}}.json",
            str(resource),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert (result.returncode == 0) is valid, result.stdout + result.stderr
    assert "1 resource" in result.stdout + result.stderr


def test_selected_update_prunes_obsolete_provider_outputs_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_deploy_script(tmp_path, "2.0.3")

    def read_url(_url: str) -> bytes:
        return _crd()

    monkeypatch.setattr(CRDS, "read_url", read_url)
    CRDS.update(tmp_path, "postgres")
    obsolete_schema = tmp_path / ".schemas/acid.zalan.do/postgresteam_v1.json"
    obsolete_schema.write_text("{}\n")
    substrate = tmp_path / ".schemas/ate.dev/existing_v1.json"
    substrate.parent.mkdir(parents=True)
    substrate.write_text("{}\n")
    outputs = CRDS.update(tmp_path, "postgres")
    assert obsolete_schema in outputs
    assert not obsolete_schema.exists()
    assert (tmp_path / ".schemas/acid.zalan.do/postgresql_v1.json").is_file()
    assert substrate.read_text() == "{}\n"


def test_substrate_operation_retains_dockerfile_version_and_scopes_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    chart = _setup_substrate(tmp_path)
    urls: list[str] = []

    def read_url(url: str) -> bytes:
        urls.append(url)
        if "api.github.com" in url:
            return json.dumps(
                [{"name": "ate.dev_sandboxes.yaml"}, {"name": "../../invalid.yaml"}]
            ).encode()
        return _crd("ate.dev", "Sandbox")

    monkeypatch.setattr(CRDS, "read_url", read_url)
    outputs = CRDS.update(tmp_path, "substrate")
    assert set(outputs) == {
        chart,
        tmp_path / "charts/agent-substrate/crds/ate.dev_sandboxes.yaml",
        tmp_path / ".schemas/ate.dev/sandbox_v1.json",
    }
    assert "?ref=v0.4.0" in urls[0]
    assert "/v0.4.0/" in urls[1]
    assert chart.read_text() == _chart("0.4.0")
    assert 'appVersion: "0.0.0"' in chart.read_text()
    assert not (tmp_path / ".schemas/acid.zalan.do").exists()


@pytest.mark.parametrize(
    "metadata",
    [
        'name: agent-substrate\nappVersion: "0.3.0"\n',
        _chart("0.3.0") + '  agent-director.io/upstream-version: "0.3.0"\n',
        "annotations:\n  agent-director.io/upstream-version: 0.3.0\n",
    ],
)
def test_substrate_operation_requires_single_quoted_upstream_annotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, metadata: str
) -> None:
    chart = _setup_substrate(tmp_path)
    chart.write_text(metadata)

    def read_url(_url: str) -> bytes:
        raise AssertionError("the annotation must be validated before network access")

    monkeypatch.setattr(CRDS, "read_url", read_url)
    with pytest.raises(
        ValueError,
        match="exactly one quoted agent-director.io/upstream-version annotation",
    ):
        CRDS.update(tmp_path, "substrate")
    assert chart.read_text() == metadata


def test_updater_callers_stage_selected_output_sets() -> None:
    assert CRDS.ROOT == ROOT
    makefile = (ROOT / "Makefile").read_text()
    assert "tools/scripts/update-crds.py all" in makefile
    renovate = json.loads((ROOT / "renovate.json").read_text())
    substrate_rules = [
        r
        for r in renovate["packageRules"]
        if "agent-substrate/substrate" in r.get("matchPackageNames", [])
    ]
    rule = next(
        r["postUpgradeTasks"] for r in substrate_rules if "postUpgradeTasks" in r
    )
    assert rule["commands"] == [
        "khepri-run-verified-script tools/scripts/update-crds.py all"
    ]
    assert "charts/agent-substrate/Chart.yaml" in rule["fileFilters"]
    assert "charts/agent-substrate/crds/*.yaml" in rule["fileFilters"]
    assert ".schemas/**/*.json" in rule["fileFilters"]
    assert rule["executionMode"] == "update"
    isolation = next(r for r in substrate_rules if "groupName" in r)
    assert isolation["matchPackageNames"] == ["agent-substrate/substrate"]
    assert isolation["groupName"] == "agent-substrate"
    assert isolation["automerge"] is False
    vikunja = next(
        r
        for r in renovate["packageRules"]
        if "go-vikunja/vikunja" in r.get("matchPackageNames", [])
    )
    assert vikunja["matchPackageNames"] == ["go-vikunja/vikunja"]
    assert vikunja["groupName"] == "vikunja"
    assert vikunja["automerge"] is False
    manager_patterns = renovate["customManagers"][0]["managerFilePatterns"]
    assert "/^tools/scripts/.*\\.(?:sh|py)$/" in manager_patterns
    assert not any(pattern.startswith("/^scripts/") for pattern in manager_patterns)
    match_regex = re.compile(
        renovate["customManagers"][0]["matchStrings"][0].replace("(?<", "(?P<")
    )
    for rel_path, expected_dep, expected_count in (
        ("Makefile", "checkov", 1),
        (".github/workflows/infra-ci.yml", "github/gh-actions-lock", 1),
        ("tools/scripts/deploy.sh", "zalando/postgres-operator", 1),
        ("images/agent-substrate/Dockerfile", "agent-substrate/substrate", 1),
        (
            "images/caddy-tailscale/Dockerfile",
            "github.com/tailscale/caddy-tailscale",
            1,
        ),
        (
            "images/caddy-tailscale/Dockerfile",
            "github.com/corazawaf/coraza-caddy/v2",
            1,
        ),
        (
            "images/caddy-tailscale/Dockerfile",
            "github.com/mholt/caddy-ratelimit",
            1,
        ),
        ("images/db-migrator/Dockerfile", "python", 1),
        ("images/vikunja/Dockerfile", "go-vikunja/vikunja", 1),
        ("images/mcp-server/Dockerfile", "python", 1),
        ("images/platform-worker/Dockerfile", "python", 1),
        ("images/relay/Dockerfile", "python", 1),
        ("images/sandbox/Dockerfile", "python", 2),
        ("images/unified-api/Dockerfile", "python", 1),
    ):
        matches = [
            m.group("depName")
            for m in match_regex.finditer((ROOT / rel_path).read_text())
        ]
        assert matches.count(expected_dep) == expected_count, rel_path
    verify_action_rule = next(
        r
        for r in renovate["packageRules"]
        if r.get("matchManagers") == ["github-actions"]
        and r.get("matchPackageNames") == ["github/gh-actions-lock"]
    )
    assert verify_action_rule["overrideDatasource"] == "github-tags"
    assert verify_action_rule["versioning"].startswith("regex:^verify/v")
    env_match = match_regex.search(
        "# renovate: datasource=python-version depName=python\nENV PYTHON_VERSION=3.14.8\n"
    )
    assert env_match is not None and env_match.group("depName") == "python"
    assert any(
        r.get("matchManagers") == ["custom.regex"]
        and r.get("matchPackageNames") == ["python"]
        and r.get("enabled") is True
        for r in renovate["packageRules"]
    )
    python_rule = next(
        r for r in renovate["packageRules"] if r.get("groupName") == "python"
    )
    assert python_rule.get("allowedVersions") == "<3.15"
    assert {"python", "python/cpython", "docker.io/library/python"} <= set(
        python_rule.get("matchPackageNames", [])
    )
    caddy_dockerfile = (ROOT / "images/caddy-tailscale/Dockerfile").read_text()
    caddy_versions = {
        m.group("depName"): m.group("currentValue")
        for m in match_regex.finditer(caddy_dockerfile)
    }
    for dep_name, allowed_sample, rejected_samples in (
        (
            "github.com/tailscale/caddy-tailscale",
            "v1.0.0",
            ("v2.0.0",),
        ),
        (
            "github.com/mholt/caddy-ratelimit",
            "v1.0.0",
            ("v2.0.0",),
        ),
        (
            "github.com/corazawaf/coraza-caddy/v2",
            "v2.8.0",
            ("v1.0.0", "v3.0.0"),
        ),
    ):
        plugin_rule = next(
            r
            for r in renovate["packageRules"]
            if r.get("matchManagers") == ["custom.regex"]
            and r.get("matchFileNames") == ["images/caddy-tailscale/Dockerfile"]
            and dep_name in r.get("matchPackageNames", [])
        )
        allowed_versions = plugin_rule["allowedVersions"]
        assert allowed_versions.startswith("/") and allowed_versions.endswith("/")
        allowed_regex = re.compile(allowed_versions[1:-1])
        assert allowed_regex.search(caddy_versions[dep_name]) is not None, dep_name
        assert allowed_regex.search(allowed_sample) is not None, dep_name
        for rejected in rejected_samples:
            assert allowed_regex.search(rejected) is None, (dep_name, rejected)
    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/update-schemas.yml").read_text()
    )
    runs = "\n".join(
        step.get("run", "")
        for job in workflow["jobs"].values()
        for step in job["steps"]
    )
    staging = [line for line in runs.splitlines() if "git add" in line]
    assert any(
        ".schemas/" in line
        and "charts/agent-substrate/crds/" in line
        and "charts/agent-substrate/Chart.yaml" in line
        for line in staging
    )


def test_all_operation_validates_all_inputs_before_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_deploy_script(tmp_path, "2.0.3")
    chart = _setup_substrate(tmp_path)

    def read_url(url: str) -> bytes:
        if "zalando/postgres-operator" in url:
            return _crd()
        return b"[]"

    monkeypatch.setattr(CRDS, "read_url", read_url)
    with pytest.raises(ValueError, match="No substrate CRDs"):
        CRDS.update(tmp_path, "all")
    assert not (tmp_path / ".schemas").exists()
    assert chart.read_text() == _chart("0.3.0")


def test_renovate_isolates_update_crds_pep723_deps() -> None:
    renovate = json.loads((ROOT / "renovate.json").read_text())
    pep723_patterns = renovate.get("pep723", {}).get("managerFilePatterns", [])
    assert any(
        re.search(pattern.strip("/"), "tools/scripts/update-crds.py") is not None
        for pattern in pep723_patterns
    )
    pep723_rule = next(
        r
        for r in renovate["packageRules"]
        if r.get("matchManagers") == ["pep723"]
        and "tools/scripts/update-crds.py" in r.get("matchFileNames", [])
    )
    assert pep723_rule["automerge"] is False
    assert pep723_rule["groupName"] == "update-crds-deps"
    assert "postUpgradeTasks" not in pep723_rule


OPERATOR_VALUES = "charts/postgres-operator-values.yaml"
OPERATOR_CHART = "zalando/postgres-operator"
OPERATOR_IMAGE = "ghcr.io/zalando/postgres-operator"


def _operator_images(text: str) -> dict[str, str]:
    """`name -> version@digest` of the images in the operator values, read as YAML."""
    values = yaml.safe_load(text)
    image = values["image"]
    name, tag = values["configGeneral"]["docker_image"].split(":", 1)
    return {f"{image['registry']}/{image['repository']}": image["tag"], name: tag}


def _renovate_operator_images(text: str) -> dict[str, re.Match[str]]:
    """What Renovate's custom manager for the operator values extracts, by name."""
    renovate = json.loads((ROOT / "renovate.json").read_text())
    (manager,) = [
        m
        for m in renovate["customManagers"]
        if any(re.search(p[1:-1], OPERATOR_VALUES) for p in m["managerFilePatterns"])
    ]
    assert manager["datasourceTemplate"] == "docker"
    assert manager["depNameTemplate"] == "{{{registry}}}/{{{repository}}}"
    assert "autoReplaceStringTemplate" not in manager
    matches = [
        match
        for pattern in manager["matchStrings"]
        for match in re.finditer(pattern.replace("(?<", "(?P<"), text)
    ]
    found = {f"{m['registry']}/{m['repository']}": m for m in matches}
    assert len(found) == len(matches)
    return found


def _renovate_settings(package: str) -> dict[str, Any]:
    """The merged settings of the rules that name a package."""
    settings: dict[str, Any] = {}
    for rule in json.loads((ROOT / "renovate.json").read_text())["packageRules"]:
        # As in Renovate, `*` does not match a slash.
        if any(
            package.count("/") == pattern.count("/") and fnmatchcase(package, pattern)
            for pattern in rule.get("matchPackageNames", [])
        ):
            matchers = {key for key in rule if key.startswith("match")}
            assert matchers == {"matchPackageNames"}, (
                f"this helper cannot tell whether {matchers} select {package}"
            )
            # Renovate joins the notes of all rules; other settings are replaced.
            notes = settings.get("prBodyNotes", []) + rule.get("prBodyNotes", [])
            settings |= rule | {"prBodyNotes": notes}
    return settings


def test_operator_image_version_equals_the_chart_version() -> None:
    chart = CRDS.POSTGRES_OPERATOR_VERSION.search(
        (ROOT / "tools/scripts/deploy.sh").read_text()
    )
    assert chart is not None
    tag = _operator_images((ROOT / OPERATOR_VALUES).read_text())[OPERATOR_IMAGE]
    assert tag.split("@")[0] == f"v{chart.group(1).removeprefix('v')}", (
        f"set image.tag in {OPERATOR_VALUES} and POSTGRES_OPERATOR_VERSION in "
        "tools/scripts/deploy.sh to the same release"
    )


def test_renovate_reads_and_replaces_the_operator_images() -> None:
    text = (ROOT / OPERATOR_VALUES).read_text()
    images = _operator_images(text)
    found = _renovate_operator_images(text)
    assert {
        name: f"{m['currentValue']}@{m['currentDigest']}" for name, m in found.items()
    } == images

    new_value, new_digest = "99.9-p9", f"sha256:{'0' * 64}"
    for name, match in found.items():
        assert text.count(match[0]) == 1
        # Renovate replaces the first occurrence of each inside the matched text.
        replacement = (
            match[0]
            .replace(match["currentValue"], new_value, 1)
            .replace(match["currentDigest"], new_digest, 1)
        )
        updated = text.replace(match[0], replacement)
        expected = f"{new_value}@{new_digest}"
        assert _operator_images(updated) == {**images, name: expected}
        again = _renovate_operator_images(updated)
        assert set(again) == set(found)
        assert again[name]["currentValue"] == new_value
        assert again[name]["currentDigest"] == new_digest


def test_renovate_moves_the_operator_chart_and_images_together() -> None:
    images = _operator_images((ROOT / OPERATOR_VALUES).read_text())
    settings = {name: _renovate_settings(name) for name in [OPERATOR_CHART, *images]}
    groups = {rule.get("groupName") for rule in settings.values()}
    assert len(groups) == 1 and None not in groups
    assert _renovate_settings("agent-substrate/substrate")["groupName"] not in groups
    assert all(rule["automerge"] is False for rule in settings.values())
    assert "postUpgradeTasks" in settings[OPERATOR_CHART]
    # The chart keeps the release-age check; GHCR gives no dates for the images.
    assert "minimumReleaseAgeBehaviour" not in settings[OPERATOR_CHART]
    for name in images:
        assert "postUpgradeTasks" not in settings[name]
        assert settings[name]["minimumReleaseAgeBehaviour"] == "timestamp-optional"


def test_renovate_orders_spilo_patch_levels() -> None:
    images = _operator_images((ROOT / OPERATOR_VALUES).read_text())
    (spilo,) = set(images) - {OPERATOR_IMAGE}
    versioning = _renovate_settings(spilo)["versioning"]
    assert versioning.startswith("regex:")
    pattern = re.compile(versioning.removeprefix("regex:").replace("(?<", "(?P<"))
    assert pattern.search(images[spilo].split("@")[0]) is not None

    def parse(tag: str) -> tuple[int, ...]:
        match = pattern.search(tag)
        assert match is not None, tag
        return tuple(int(match[part]) for part in ("major", "minor", "patch"))

    assert parse("4.1-p2") < parse("4.1-p10") < parse("4.2-p1") < parse("5.0-p1")
    assert pattern.search("latest") is None


def test_renovate_reads_the_postgresql_test_image() -> None:
    # The shared Renovate configuration ignores every tests directory.
    image_file = "libs/db/postgres-test-image.txt"
    renovate = json.loads((ROOT / "renovate.json").read_text())
    (manager,) = [
        m
        for m in renovate["customManagers"]
        if any(re.search(p.strip("/"), image_file) for p in m["managerFilePatterns"])
    ]
    (pattern,) = manager["matchStrings"]
    source = (ROOT / image_file).read_text()
    (found,) = re.finditer(pattern.replace("(?<", "(?P<"), source)

    assert found["currentValue"].startswith("18.")
    settings = _renovate_settings(found["depName"])
    assert settings["allowedVersions"] == "<19"
    binaries = _renovate_settings("theseus-rs/postgresql-binaries")
    assert settings["groupName"] == binaries["groupName"]


def test_renovate_offers_langfuse_updates_within_the_pinned_major() -> None:
    values = yaml.safe_load((ROOT / "charts/platform/values.yaml").read_text())
    settings = _renovate_settings(values["langfuse"]["image"]["repository"])
    assert settings["separateMajorMinor"] is True


def test_update_crds_pep723_metadata_and_lockfile_stay_in_sync() -> None:
    script_path = ROOT / "tools/scripts/update-crds.py"
    script = script_path.read_text()
    assert script.startswith("#!/usr/bin/env -S uv run --script\n")
    match = re.search(r"^# /// script\n((?:#(?: .*)?\n)*)# ///$", script, re.MULTILINE)
    assert match is not None, (
        "tools/scripts/update-crds.py must declare PEP 723 metadata"
    )
    metadata_toml = "\n".join(
        line[2:] if line.startswith("# ") else line[1:]
        for line in match.group(1).splitlines()
    )
    metadata = tomllib.loads(metadata_toml)
    assert metadata["requires-python"] == ">=3.11"
    dependencies = metadata.get("dependencies", [])
    assert isinstance(dependencies, list)
    assert len(dependencies) == 1
    assert re.fullmatch(r"pyyaml==\d+\.\d+\.\d+", str(dependencies[0])) is not None

    lockfile_path = ROOT / "tools/scripts/update-crds.py.lock"
    assert lockfile_path.is_file()
    lockdata = tomllib.loads(lockfile_path.read_text())
    packages = {pkg["name"]: pkg for pkg in lockdata["package"]}
    assert set(packages) == {"pyyaml"}
    for pkg in lockdata["package"]:
        assert pkg["wheels"]
        for artifact in (pkg["sdist"], *pkg["wheels"]):
            assert artifact["url"].startswith(
                "https://files.pythonhosted.org/packages/"
            )
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["hash"]) is not None

    uv_executable = shutil.which("uv")
    assert uv_executable is not None
    result = subprocess.run(
        [uv_executable, "lock", "--check", "--offline", "--script", str(script_path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_infra_ci_smoke_tests_locked_update_crds() -> None:
    infra_ci = yaml.safe_load((ROOT / ".github/workflows/infra-ci.yml").read_text())
    scan_commands = [
        step.get("run", "") for step in infra_ci["jobs"]["scan-and-lint"]["steps"]
    ]
    assert any(
        "uv run --locked tools/scripts/update-crds.py --help" in cmd
        for cmd in scan_commands
    )


INVENTORY_FILE = "charts/image-policy/files/third-party-images.yaml"


def _renovate_inventory_manager() -> dict[str, Any]:
    """Renovate's custom manager for the image inventory."""
    renovate = json.loads((ROOT / "renovate.json").read_text())
    (manager,) = [
        m
        for m in renovate["customManagers"]
        if any(re.search(p[1:-1], INVENTORY_FILE) for p in m["managerFilePatterns"])
    ]
    assert manager["datasourceTemplate"] == "docker"
    return manager


def _renovate_inventory_entries(text: str) -> list[re.Match[str]]:
    """What the manager extracts from the text of an inventory."""
    (pattern,) = _renovate_inventory_manager()["matchStrings"]
    return list(re.finditer(pattern.replace("(?<", "(?P<"), text))


def _renovate_update(text: str, match: re.Match[str], version: str, digest: str) -> str:
    """The text after Renovate moves one entry to another version and digest."""
    assert text.count(match[0]) == 1
    replacement = _renovate_inventory_manager()["autoReplaceStringTemplate"]
    for field, value in (
        ("depName", match["depName"]),
        ("newValue", version),
        ("newDigest", digest),
    ):
        replacement = replacement.replace(f"{{{{{{{field}}}}}}}", value)
    assert "{" not in replacement
    return text.replace(match[0], replacement)


def test_renovate_reads_and_replaces_every_inventory_entry() -> None:
    text = (ROOT / INVENTORY_FILE).read_text()
    images = parse_inventory(text, INVENTORY_FILE)
    matches = _renovate_inventory_entries(text)
    assert [(m["depName"], m["currentValue"], m["currentDigest"]) for m in matches] == [
        (image.repository, image.version, image.digest) for image in images
    ]

    new_value, new_digest = "99.9", f"sha256:{'0' * 64}"
    for match in matches:
        same = _renovate_update(
            text, match, match["currentValue"], match["currentDigest"]
        )
        assert same == text
        changed = _renovate_update(text, match, new_value, new_digest)
        assert parse_inventory(changed, INVENTORY_FILE) == [
            replace(image, version=new_value, digest=new_digest)
            if image.name == f"{match['depName']}@{match['currentDigest']}"
            else image
            for image in images
        ]


@pytest.mark.parametrize(
    ("repository", "version", "new_version"),
    [
        pytest.param("cgr.dev/example/client", "latest", "latest", id="floating-tag"),
        # The old tag also occurs in the repository and in the old digest.
        pytest.param("docker.io/example/redis7", "7", "8", id="short-tag"),
    ],
)
def test_renovate_changes_only_the_version_and_digest(
    repository: str, version: str, new_version: str
) -> None:
    old, new = f"sha256:{'7a' * 32}", f"sha256:{'b' * 64}"
    text = (
        "images:\n"
        f"  - repository: {repository}\n"
        f'    version: "{version}"\n'
        f"    digest: {old}\n"
        "    scope: platform\n"
        "    trust:\n"
        "      exception:\n"
        "        reason: The publisher does not sign this image.\n"
        "        upstream: null\n"
        "        probe_tag: null\n"
        "        review_by: 2027-06-30\n"
    )
    (match,) = _renovate_inventory_entries(text)
    assert (match["depName"], match["currentValue"], match["currentDigest"]) == (
        repository,
        version,
        old,
    )
    changed = _renovate_update(text, match, new_version, new)
    (image,) = parse_inventory(changed, INVENTORY_FILE)
    assert image.reference == f"{repository}:{new_version}@{new}"


def test_renovate_groups_every_inventory_image_and_does_not_merge_it() -> None:
    for image in load_inventory():
        settings = _renovate_settings(image.repository)
        assert settings.get("groupName"), (
            f"add {image.repository} to the 'third-party-images' rule in renovate.json"
        )
        assert settings.get("automerge") is False, image.repository
        assert "tag was pushed again" in " ".join(settings["prBodyNotes"])
        # Only Docker Hub reports release dates, and only for version tags.
        dated = image.repository.startswith("docker.io/") and re.match(
            r"v?\d", image.version
        )
        behaviour = settings.get("minimumReleaseAgeBehaviour")
        assert dated or behaviour == "timestamp-optional", (
            f"{image.repository}:{image.version} has no release date, so its updates "
            "stay pending: add it to a rule in renovate.json that sets "
            "minimumReleaseAgeBehaviour to timestamp-optional"
        )
        if image.scope == "test":
            assert settings["groupName"] != "third-party-images", (
                f"give {image.repository} its own group in renovate.json: Renovate does "
                "not read files below tests/, so its update fails until a person edits "
                "that file, and it must not hold up the other images"
            )


def test_renovate_offers_rustfs_only_releases_after_1_1_0() -> None:
    assert _renovate_settings("docker.io/rustfs/rustfs")["allowedVersions"] == ">1.1.0"
