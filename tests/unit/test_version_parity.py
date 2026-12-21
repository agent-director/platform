"""Every version field in the repository carries the same platform version."""

import re
import tomllib
from pathlib import Path

from scripts.release import SEMVER, VersionField, WorkingTree, read_versions

ROOT = Path(__file__).absolute().parents[2]
ROOT_VERSION = VersionField("pyproject.toml", "pyproject", "project.version")


def _glob_dirs(entries: list[str]) -> list[str]:
    return [
        path.relative_to(ROOT).as_posix()
        for entry in entries
        for path in sorted(ROOT.glob(entry))
        if path.is_dir()
    ]


def _uv_members() -> list[str]:
    workspace = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["uv"][
        "workspace"
    ]
    return _glob_dirs(workspace["members"])


def _pnpm_packages() -> list[str]:
    # Deliberately not release.pnpm_packages: the expected set must not come from
    # the code under test.
    entries: list[str] = []
    in_block = False
    for line in (ROOT / "pnpm-workspace.yaml").read_text().splitlines():
        if line.startswith("packages:"):
            in_block = True
        elif in_block and (item := re.fullmatch(r"  - (\S+)", line)):
            entries.append(item[1])
        elif in_block and line and not line.startswith(("#", " ")):
            break
    return _glob_dirs(entries)


def test_every_version_field_has_one_semver_value() -> None:
    values = read_versions(WorkingTree(ROOT))
    distinct = {value for value in values.values()}
    # A string, because pytest abbreviates a long dict and would hide divergent files.
    listing = "\n".join(
        f"{field.path}:{field.key}={value}" for field, value in values.items()
    )
    assert len(distinct) == 1, f"versions differ:\n{listing}"
    [version] = distinct
    assert version is not None
    assert SEMVER.fullmatch(version)


def test_discovery_covers_every_versioned_file() -> None:
    discovered = {(field.path, field.key) for field in read_versions(WorkingTree(ROOT))}
    expected = {("pyproject.toml", "project.version"), ("package.json", "version")}
    expected |= {
        (f"{member}/pyproject.toml", "project.version") for member in _uv_members()
    }
    expected |= {(f"{package}/package.json", "version") for package in _pnpm_packages()}
    for chart in sorted(ROOT.glob("charts/*/Chart.yaml")):
        path = chart.relative_to(ROOT).as_posix()
        expected |= {(path, "version"), (path, "appVersion")}
    assert discovered == expected
    # Guards against both derivations silently coming back empty.
    assert _uv_members()
    assert _pnpm_packages()


def test_uv_lock_carries_the_version_of_every_workspace_package() -> None:
    version = read_versions(WorkingTree(ROOT))[ROOT_VERSION]
    names = {"agent-director"}
    for member in _uv_members():
        names.add(
            tomllib.loads((ROOT / member / "pyproject.toml").read_text())["project"][
                "name"
            ]
        )
    lock = tomllib.loads((ROOT / "uv.lock").read_text())
    locked = {package["name"]: package.get("version") for package in lock["package"]}
    assert {name: locked.get(name) for name in names} == {
        name: version for name in names
    }
