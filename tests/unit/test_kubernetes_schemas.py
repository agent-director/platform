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
    """After a new KIND_NODE_IMAGE or an entry in KINDS, run `make update-schemas`."""
    for path, url in SCHEMAS.sources(ROOT).items():
        assert path.is_file(), f"run make update-schemas: {path} is missing"
        assert json.loads(path.read_text())["$comment"] == f"Source: {url}", (
            f"run make update-schemas: {path} is from another version"
        )


def test_update_downloads_everything_before_it_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "tools/scripts/deploy.sh"
    script.parent.mkdir(parents=True)
    script.write_text(f'KIND_NODE_IMAGE="kindest/node:v9.8.7@sha256:{"0" * 64}"\n')
    requested: list[str] = []

    def read_url(url: str) -> bytes:
        requested.append(url)
        # The last one is not a schema.
        done = len(requested) == len(SCHEMAS.sources(tmp_path))
        return b"[]" if done else b'{"properties": {}}'

    monkeypatch.setattr(SCHEMAS, "read_url", read_url)
    with pytest.raises(ValueError, match="Not an object schema"):
        SCHEMAS.update(tmp_path)
    assert not (tmp_path / ".schemas").exists()
    prefix = f"/{SCHEMAS.REVISION}/v9.8.7-standalone-strict/"
    assert all(prefix in url for url in requested)
    names = {url.rpartition("/")[2] for url in requested}
    assert {"service-v1.json", "networkpolicy-networking-v1.json"} <= names
