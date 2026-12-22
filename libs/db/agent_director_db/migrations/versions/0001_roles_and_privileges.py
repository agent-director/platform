"""roles and privileges

Revision ID: 0001_roles_and_privileges
Revises:
Create Date: 2026-12-22
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from agent_director_db.migrations import helpers

revision: str = "0001_roles_and_privileges"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    owner, database_owner, database = bind.execute(
        sa.text(
            "SELECT current_user, pg_get_userbyid(d.datdba), current_database() "
            "FROM pg_database AS d WHERE d.datname = current_database()"
        )
    ).one()
    if owner != database_owner:
        raise RuntimeError(
            f"the migrating role must own database {database!r}; "
            f"expected its owner {database_owner!r}, connected as {owner!r}"
        )
    version = bind.execute(sa.text("SHOW server_version_num")).scalar_one()
    if int(version) < 180000:
        raise RuntimeError("PostgreSQL 18+ required (uuidv7() is not available)")

    app = helpers.app_role()
    probe = helpers.probe_role()
    app_q = helpers.quote_identifier(app, "app role name")
    owner_q = helpers.quote_identifier(owner, "owner role name")

    # Function privileges first, so the trigger function below is born without
    # EXECUTE for PUBLIC.
    for statement in helpers.baseline_grant_statements(
        owner, app, probe, alembic_version_exists=True
    ):
        op.execute(sa.text(statement))
    op.execute(
        sa.text(
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public "
            f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {app_q}"
        )
    )
    op.execute(
        sa.text(
            f"ALTER DEFAULT PRIVILEGES FOR ROLE {owner_q} IN SCHEMA public "
            f"GRANT USAGE, SELECT ON SEQUENCES TO {app_q}"
        )
    )
    op.execute(sa.text(helpers.reject_mutation_function_sql(owner)))

    if bind.execute(sa.text("SELECT uuidv7()")).scalar_one() is None:
        raise RuntimeError("PostgreSQL 18+ required (uuidv7() returned NULL)")


def downgrade() -> None:
    raise RuntimeError("forward-only: restore from the pre-migration dump")
