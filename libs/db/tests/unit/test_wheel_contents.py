"""The built wheel ships the Alembic environment, config, template, and revisions."""

import shutil
import subprocess
import uuid
import zipfile
from pathlib import Path

REQUIRED = (
    "agent_director_db/alembic.ini",
    "agent_director_db/SCHEMA_HEAD",
    "agent_director_db/migrations/env.py",
    "agent_director_db/migrations/script.py.mako",
    "agent_director_db/migrations/versions/0001_roles_and_privileges.py",
    "agent_director_db/migrations/versions/0002_identity.py",
)


def test_wheel_contains_the_migration_files(tmp_path_factory: object) -> None:
    root = Path(__file__).resolve().parents[4]
    out = root / ".cache" / "pytest" / "wheels" / uuid.uuid4().hex
    out.mkdir(parents=True)
    try:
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
        shipped = [
            f"agent_director_db/yamlio/{path.name}"
            for path in sorted((package / "yamlio").glob("*.py"))
        ]
        assert "agent_director_db/yamlio/export.py" in shipped
        missing = [name for name in (*REQUIRED, *shipped) if name not in names]
        assert missing == []
    finally:
        shutil.rmtree(out, ignore_errors=True)
