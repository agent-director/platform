"""The base modules and the CLI import with every ``[ops]`` package unavailable."""

import os
import subprocess
import sys
from pathlib import Path

from _import_support import Signer, app_engine, export_signed, owner_engine
from _migration_support import DbEnv
from fixtures.seed_records import seed_records

from agent_director_db.first_run import restore_if_empty
from agent_director_db.yamlio.export import pack_bundle
from agent_director_db.yamlio.import_ import read_records_plan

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
    "agent_director_db.vikunja",
    "agent_director_db.locks",
    "agent_director_db.backup_types",
    "agent_director_db.digests",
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


def test_the_package_alone_loads_no_import_module_until_a_name_is_used() -> None:
    program = """
import sys
import agent_director_db.yamlio as yamlio
assert "agent_director_db.yamlio.import_" not in sys.modules
assert "ruamel" not in sys.modules
assert yamlio.DatabaseUnavailable.__name__ == "DatabaseUnavailable"
try:
    yamlio.not_a_name
except AttributeError as error:
    assert str(error) == "module 'agent_director_db.yamlio' has no attribute 'not_a_name'"
else:
    raise SystemExit("an unknown name did not raise")
"""
    result = _run(program)
    assert result.returncode == 0, result.stderr


def test_import_bundle_is_importable_from_the_package_and_is_the_same_object() -> None:
    program = """
from agent_director_db.yamlio import (
    ImportReport,
    RoleGrantEntry,
    SignatureState,
    import_bundle,
)
from agent_director_db.yamlio import import_ as module
assert import_bundle is module.import_bundle
assert ImportReport is module.ImportReport
assert RoleGrantEntry is module.RoleGrantEntry
assert SignatureState is module.SignatureState
"""
    result = _run(program)
    assert result.returncode == 0, result.stderr


def test_a_skipped_first_run_restore_loads_no_ops_module(
    pair: tuple[DbEnv, DbEnv], tmp_path: Path
) -> None:
    source, target = pair
    seed_records(owner_engine(source.owner), 0)
    signer = Signer(tmp_path)
    bundle = export_signed(
        app_engine(source), signer, tmp_path / "bundle", include_records=True
    )
    archive = tmp_path / "bundle.tar.gz"
    pack_bundle(bundle, archive)
    plan = read_records_plan(archive, trusted_keys=signer.trusted)
    # Restore in this process, so that the subprocess meets a restored database.
    restored = restore_if_empty(
        target.app,
        archive,
        signer.trusted,
        plan.manifest_sha256,
        plan.report.role_grants_sha256,
    )
    assert restored.outcome.value == "APPLIED"
    program = f"""
import sys
for name in {_BLOCKED!r}:
    sys.modules[name] = None
from agent_director_db import cli
code = cli.main(
    ["first-run-restore", "--source", "/nonexistent/bundle.tar.gz",
     "--trusted-keys", "/nonexistent/trusted_keys",
     "--bundle-manifest-sha256", "{plan.manifest_sha256}"]
)
assert code == 0, code
loaded = sorted(m for m in sys.modules if m.startswith("agent_director_db.yamlio"))
assert "agent_director_db.yamlio.import_" not in loaded, loaded
for name in ("agent_director_db.backup", "agent_director_db.backup_crypto"):
    assert name not in sys.modules, name
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", program],
        env={"PATH": os.environ.get("PATH", ""), **target.app},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "outcome=SKIPPED" in result.stdout


def test_the_backup_modules_are_not_imported_by_the_cli_or_the_hook_type() -> None:
    program = """
import sys
from agent_director_db import cli, backup_types, migrate
loaded = [m for m in sys.modules if m.startswith("agent_director_db.backup")]
assert sorted(loaded) == ["agent_director_db.backup_types"], loaded
assert "agent_director_db.restore_load" not in sys.modules
assert "agent_director_db.offsite" not in sys.modules
for name in ("pyrage", "boto3", "botocore", "cryptography", "ruamel"):
    assert name not in sys.modules, name
"""
    result = _run(program)
    assert result.returncode == 0, result.stderr
