"""SCHEMA_HEAD names the head revision, one line, and the workers can read it."""

from alembic.script import ScriptDirectory

from agent_director_db import migrate


def test_schema_head_equals_the_script_directory_head() -> None:
    script = ScriptDirectory.from_config(migrate.alembic_config([]))
    assert (
        migrate.SCHEMA_HEAD_FILE.read_text(encoding="utf-8")
        == f"{script.get_current_head()}\n"
    )


def test_schema_head_fits_the_alembic_version_column() -> None:
    head = migrate.SCHEMA_HEAD_FILE.read_text(encoding="utf-8").strip()
    assert 0 < len(head) <= 32
