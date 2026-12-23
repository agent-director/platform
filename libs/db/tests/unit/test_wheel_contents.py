"""The built wheel ships the Alembic environment, config, template, and revisions."""

import subprocess
import zipfile
from pathlib import Path

import pytest

REQUIRED = (
    "agent_director_db/alembic.ini",
    "agent_director_db/SCHEMA_HEAD",
    "agent_director_db/migrations/env.py",
    "agent_director_db/migrations/script.py.mako",
)


def _shipped(package: Path, directory: str) -> list[str]:
    """Every module under ``directory`` of the source package, as a wheel path."""
    return [
        f"agent_director_db/{directory}/{path.name}"
        for path in sorted((package / directory).glob("*.py"))
    ]


def test_wheel_contains_the_migration_files(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    root = Path(__file__).resolve().parents[4]
    out = tmp_path_factory.mktemp("wheel")
    subprocess.run(
        [
            "uv",
            "build",
            "--package",
            "agent-director-db",
            "--wheel",
            "--out-dir",
            str(out),
        ],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
        timeout=100,
    )
    wheels = list(out.glob("agent_director_db-*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as archive:
        names = set(archive.namelist())
    package = Path(__file__).resolve().parents[2] / "agent_director_db"
    revisions = _shipped(package, "migrations/versions")
    assert revisions, "the source package holds no revision"
    assert "agent_director_db/yamlio/export.py" in _shipped(package, "yamlio")
    expected = [
        *REQUIRED,
        *revisions,
        *_shipped(package, "models"),
        *_shipped(package, "yamlio"),
    ]
    missing = [name for name in expected if name not in names]
    assert missing == []
