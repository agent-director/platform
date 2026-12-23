"""The base modules and the CLI import with every ``[ops]`` package unavailable."""

import subprocess
import sys

_BLOCKED = (
    "ruamel",
    "ruamel.yaml",
    "pyrage",
    "cryptography",
    "boto3",
    "botocore",
    "s3transfer",
)
_BASE_MODULES = (
    "agent_director_db.models",
    "agent_director_db.engine",
    "agent_director_db.migrate",
    "agent_director_db.locks",
    "agent_director_db.backup_types",
    "agent_director_db.yamlio",
    "agent_director_db.cli",
)

_PROGRAM = """
import importlib
import sys

for name in {blocked!r}:
    sys.modules[name] = None
for name in {modules!r}:
    importlib.import_module(name)
from agent_director_db import cli
try:
    cli.main(["--help"])
except SystemExit as exit_request:
    sys.exit(exit_request.code)
sys.exit(3)
"""


def _run(program: str) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(
        [sys.executable, "-I", "-c", program],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def test_base_modules_and_cli_help_need_no_ops_package() -> None:
    result = _run(_PROGRAM.format(blocked=_BLOCKED, modules=_BASE_MODULES))
    assert result.returncode == 0, result.stderr
    assert "director-db" in result.stdout


def test_the_blocking_really_blocks_the_ops_modules() -> None:
    program = _PROGRAM.format(
        blocked=_BLOCKED, modules=("agent_director_db.backup_crypto",)
    )
    result = _run(program)
    assert result.returncode != 0
    assert "ImportError" in result.stderr or "ModuleNotFoundError" in result.stderr


def test_the_yaml_engine_is_not_imported_by_the_cli_or_the_package() -> None:
    program = """
import sys
from agent_director_db import cli
import agent_director_db.yamlio
loaded = sorted(m for m in sys.modules if m.startswith("agent_director_db.yamlio"))
assert loaded == ["agent_director_db.yamlio", "agent_director_db.yamlio.errors"], loaded
for name in ("ruamel", "cryptography", "yaml"):
    assert name not in sys.modules, name
"""
    result = _run(program)
    assert result.returncode == 0, result.stderr


def test_the_backup_modules_are_not_imported_by_the_cli_or_the_hook_type() -> None:
    program = """
import sys
from agent_director_db import cli, backup_types, migrate
loaded = [m for m in sys.modules if m.startswith("agent_director_db.backup")]
assert sorted(loaded) == ["agent_director_db.backup_types"], loaded
for name in ("pyrage", "boto3", "botocore", "cryptography", "ruamel"):
    assert name not in sys.modules, name
"""
    result = _run(program)
    assert result.returncode == 0, result.stderr
