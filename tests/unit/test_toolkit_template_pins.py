import json
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).absolute().parents[2]
TEMPLATE = ROOT / "tools/toolkit-template/template"
PYPROJECT_TEMPLATE = TEMPLATE / "pyproject.toml.jinja"
INSTALL_TOOLS = TEMPLATE / "scripts/install-tools.sh"


def temporalio_pin(text: str) -> str | None:
    """Return the version in a `temporalio==X` requirement, or None when absent."""
    match = re.search(r"temporalio==([^\s\"',;]+)", text)
    return match.group(1) if match else None


def shell_pin(text: str, name: str) -> str | None:
    """Return the value of a `NAME=value` shell assignment (optionally quoted)."""
    pattern = rf"^[ \t]*(?:export[ \t]+)?{re.escape(name)}=[\"']?([^\s\"']+)[\"']?"
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1) if match else None


def locked_version(package: str) -> str:
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    versions = [p["version"] for p in lock["package"] if p["name"] == package]
    assert len(versions) == 1, f"expected one {package} entry in uv.lock"
    return versions[0]


def test_temporalio_pin_reads_requirement() -> None:
    text = 'dependencies = [\n  "temporalio==1.38.0",\n  "pydantic>=2",\n]\n'
    assert temporalio_pin(text) == "1.38.0"
    assert temporalio_pin("temporalio==1.38.0; python_version >= '3.14'") == "1.38.0"


def test_temporalio_pin_ignores_unpinned_requirement() -> None:
    assert temporalio_pin('"temporalio>=1.38.0"') is None
    assert temporalio_pin('"pydantic==2.0"') is None


@pytest.mark.parametrize(
    "line",
    [
        "BETTERLEAKS_VERSION=1.9.0",
        'BETTERLEAKS_VERSION="1.9.0"',
        "BETTERLEAKS_VERSION='1.9.0'",
        "  export BETTERLEAKS_VERSION=1.9.0",
        "BETTERLEAKS_VERSION=1.9.0  # pinned",
    ],
)
def test_shell_pin_reads_assignment(line: str) -> None:
    text = f"#!/bin/sh\nPREK_VERSION=0.6.0\n{line}\n"
    assert shell_pin(text, "BETTERLEAKS_VERSION") == "1.9.0"
    assert shell_pin(text, "PREK_VERSION") == "0.6.0"


def test_shell_pin_ignores_missing_or_commented_assignment() -> None:
    assert shell_pin("PREK_VERSION=0.6.0\n", "BETTERLEAKS_VERSION") is None
    assert shell_pin("# BETTERLEAKS_VERSION=1.9.0\n", "BETTERLEAKS_VERSION") is None
    assert shell_pin("OLD_BETTERLEAKS_VERSION=1.9.0\n", "BETTERLEAKS_VERSION") is None


def test_template_pins_temporalio_to_locked_version() -> None:
    if not PYPROJECT_TEMPLATE.exists():
        pytest.skip(f"{PYPROJECT_TEMPLATE.relative_to(ROOT)} does not exist")
    pinned = temporalio_pin(PYPROJECT_TEMPLATE.read_text())
    assert pinned is not None, "template does not pin temporalio=="
    assert pinned == locked_version("temporalio")


def test_template_install_tools_match_mise_pins() -> None:
    if not INSTALL_TOOLS.exists():
        pytest.skip(f"{INSTALL_TOOLS.relative_to(ROOT)} does not exist")
    text = INSTALL_TOOLS.read_text()
    mise_tools = tomllib.loads((ROOT / "mise.toml").read_text())["tools"]
    for tool, variable in (
        ("betterleaks", "BETTERLEAKS_VERSION"),
        ("prek", "PREK_VERSION"),
    ):
        pinned = shell_pin(text, variable)
        assert pinned is not None, f"install-tools.sh does not set {variable}"
        assert pinned == mise_tools[tool]


def test_template_files_are_inputs_of_the_cached_test_target() -> None:
    project = json.loads((ROOT / "tests/project.json").read_text())
    inputs = project["targets"]["test"]["inputs"]
    assert "{workspaceRoot}/tools/toolkit-template/**/*" in inputs
