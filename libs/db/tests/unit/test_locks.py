"""The migration lock key and the base modules' independence from ops packages."""

import hashlib
import subprocess
import sys
import textwrap

from agent_director_db.locks import (
    MIGRATION_LOCK_KEY,
    VIKUNJA_PROVISION_LOCK_KEY,
    lock_halves,
)


def test_lock_key_is_the_documented_derivation() -> None:
    digest = hashlib.sha256(b"agent-director:schema-migrations").digest()
    assert MIGRATION_LOCK_KEY == int.from_bytes(digest[:8], "big", signed=True)
    assert -(2**63) <= MIGRATION_LOCK_KEY < 2**63


def test_vikunja_provision_lock_key_is_the_documented_derivation() -> None:
    digest = hashlib.sha256(b"agent-director:vikunja-provision").digest()
    assert VIKUNJA_PROVISION_LOCK_KEY == int.from_bytes(digest[:8], "big", signed=True)
    assert -(2**63) <= VIKUNJA_PROVISION_LOCK_KEY < 2**63
    assert VIKUNJA_PROVISION_LOCK_KEY != MIGRATION_LOCK_KEY


def test_lock_halves_are_the_unsigned_representation() -> None:
    classid, objid = lock_halves(-1)
    assert (classid, objid) == (0xFFFFFFFF, 0xFFFFFFFF)
    classid, objid = lock_halves(MIGRATION_LOCK_KEY)
    assert (classid << 32) | objid == MIGRATION_LOCK_KEY & 0xFFFFFFFFFFFFFFFF


def test_base_modules_import_with_ops_packages_blocked() -> None:
    program = textwrap.dedent(
        """
        import sys
        for name in ("ruamel", "ruamel.yaml", "boto3", "botocore", "pyrage", "cryptography"):
            sys.modules[name] = None
        import agent_director_db.models
        import agent_director_db.engine
        import agent_director_db.locks
        import agent_director_db.migrate
        import agent_director_db.backup_types
        import agent_director_db.cli
        import agent_director_db.vikunja
        """
    )
    result = subprocess.run(
        [sys.executable, "-I", "-c", program],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
