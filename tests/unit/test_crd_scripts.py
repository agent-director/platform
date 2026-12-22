"""Fixture-only provider schema and CRD maintenance tests."""

import importlib.util
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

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
