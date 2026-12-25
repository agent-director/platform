"""The schema checks of lint: strict, and without downloads."""

import importlib.util
import itertools
import json
import os
import re
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest
import yaml

ROOT = Path(__file__).absolute().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "update_kubernetes_schemas", ROOT / "tools/scripts/update-kubernetes-schemas.py"
)
assert SPEC is not None and SPEC.loader is not None
SCHEMAS = cast(Any, importlib.util.module_from_spec(SPEC))
SPEC.loader.exec_module(SCHEMAS)

CONFIG_MAP: dict[str, Any] = {
    "apiVersion": "v1",
    "kind": "ConfigMap",
    "metadata": {"name": "example", "namespace": "example"},
    "data": {"key": "value"},
}
RESOURCES = {
    "valid": CONFIG_MAP,
    "unknown field": CONFIG_MAP | {"datas": {}},
    "kind without a schema": CONFIG_MAP | {"apiVersion": "example.com/v1"},
}


def _kubeconform_flags() -> list[str]:
    match = re.search(
        r"^KUBECONFORM_FLAGS := (.+)$", (ROOT / "Makefile").read_text(), re.MULTILINE
    )
    assert match is not None
    return shlex.split(match.group(1))


@pytest.mark.parametrize("case", RESOURCES)
@pytest.mark.parametrize("linter", ["kubeconform", "kube-linter"])
def test_lint_validates_strictly_without_network(
    tmp_path: Path, linter: str, case: str
) -> None:
    executable = shutil.which(linter)
    assert executable is not None
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml.safe_dump(RESOURCES[case]))
    arguments = {
        "kubeconform": [*_kubeconform_flags(), str(manifest)],
        "kube-linter": ["lint", str(manifest), "--config", ".kube-linter.yaml"],
    }[linter]
    # Nothing listens on the discard port, so a download fails.
    proxy = dict.fromkeys(("HTTP_PROXY", "HTTPS_PROXY"), "http://127.0.0.1:9")
    result = subprocess.run(
        [executable, *arguments],
        cwd=ROOT,
        env={**os.environ, **proxy, "NO_PROXY": "", "no_proxy": ""},
        capture_output=True,
        text=True,
        check=False,
    )
    output = result.stdout + result.stderr
    assert (result.returncode == 0) is (case == "valid"), output
    assert "127.0.0.1:9" not in output
    if case == "kind without a schema":
        assert "could not find schema" in output


def test_kube_linter_and_kubeconform_use_the_same_schema_rules() -> None:
    config = yaml.safe_load((ROOT / ".kube-linter.yaml").read_text())
    (check,) = [c for c in config["customChecks"] if c["template"] == "kubeconform"]
    flags = _kubeconform_flags()
    locations = [
        value for flag, value in itertools.pairwise(flags) if flag == "-schema-location"
    ]
    assert check["scope"] == {"objectKinds": ["Any"]}
    assert check["params"] == {
        "strict": "-strict" in flags,
        "skipKinds": flags[flags.index("-skip") + 1].split(","),
        "schemaLocations": locations,
    }


def test_the_schemas_are_those_of_the_kind_node_version() -> None:
    assert SCHEMAS.current(ROOT) == SCHEMAS.sources(ROOT), (
        "run make update-schemas; if a download fails, REVISION in "
        "update-kubernetes-schemas.py is older than the Kubernetes version"
    )


@pytest.fixture
def root(tmp_path: Path) -> Path:
    script = tmp_path / "tools/scripts/deploy.sh"
    script.parent.mkdir(parents=True)
    script.write_text(f'KIND_NODE_IMAGE="kindest/node:v9.8.7@sha256:{"0" * 64}"\n')
    return tmp_path


def test_update_replaces_only_its_own_schemas(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def write(name: str, source: str) -> Path:
        path = root / ".schemas" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"$comment": f"Source: {source}"}))
        return path

    obsolete = write("old.k8s.io/kind_v1.json", f"{SCHEMAS.REPOSITORY}abc/kind.json")
    other = write("example.com/kind_v1.json", "https://example.com/kind.json")

    def read_url(_url: str) -> bytes:
        return b'{"properties": {}}'

    monkeypatch.setattr(SCHEMAS, "read_url", read_url)
    paths = SCHEMAS.update(root)

    assert SCHEMAS.current(root) == SCHEMAS.sources(root)
    assert not obsolete.exists() and other.exists()
    names = {path.relative_to(root / ".schemas").as_posix() for path in paths}
    assert {"v1/service_v1.json", "networking.k8s.io/networkpolicy_v1.json"} <= names
    prefix = f"{SCHEMAS.REPOSITORY}{SCHEMAS.REVISION}/v9.8.7-standalone-strict/"
    urls = set(SCHEMAS.current(root).values())
    assert {
        f"{prefix}service-v1.json",
        f"{prefix}networkpolicy-networking-v1.json",
    } <= urls


def test_update_writes_nothing_after_a_bad_download(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    last = list(SCHEMAS.sources(root).values())[-1]

    def read_url(url: str) -> bytes:
        return b"[]" if url == last else b'{"properties": {}}'

    monkeypatch.setattr(SCHEMAS, "read_url", read_url)
    with pytest.raises(ValueError, match="Not an object schema"):
        SCHEMAS.update(root)
    assert not (root / ".schemas").exists()


def test_update_requires_an_exact_kind_node_version(root: Path) -> None:
    (root / "tools/scripts/deploy.sh").write_text(
        'KIND_NODE_IMAGE="kindest/node:latest"\n'
    )
    with pytest.raises(ValueError, match="KIND_NODE_IMAGE"):
        SCHEMAS.update(root)
