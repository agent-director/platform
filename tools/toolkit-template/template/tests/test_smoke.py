import tomllib
from importlib.metadata import entry_points
from pathlib import Path

PYPROJECT = Path(__file__).parents[1] / "pyproject.toml"
PROJECT = tomllib.loads(PYPROJECT.read_text())["project"]


def test_console_scripts_resolve_to_callables() -> None:
    """The image entrypoints name `main` functions that exist in the installed package."""
    expected = set(PROJECT["scripts"])
    assert expected, "pyproject.toml declares no console script"
    scripts = {
        entry.name: entry
        for entry in entry_points(group="console_scripts")
        if entry.dist is not None and entry.dist.name == PROJECT["name"]
    }
    assert expected <= set(scripts)
    for name in expected:
        assert callable(scripts[name].load())
