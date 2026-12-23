"""Alembic environment: online only, over a synchronous psycopg connection."""

import os
from collections.abc import Mapping

from alembic import context
from sqlalchemy import Connection

import agent_director_db.models  # noqa: F401  (registers every model on Base.metadata)
from agent_director_db.base import Base
from agent_director_db.migrate import create_migration_engine

config = context.config
target_metadata = Base.metadata


def _include_object(
    obj: object, name: str | None, type_: str, reflected: bool, compare_to: object
) -> bool:
    # The version table is named in ``public`` explicitly, so autogenerate would
    # otherwise see the reflected default-schema table as unknown and drop it.
    return not (type_ == "table" and name == "alembic_version")


def _run(connection: Connection) -> None:
    # Alembic treats a connection that is already in a transaction as external:
    # it ignores transaction_per_migration and commits nothing, silently.
    if connection.in_transaction():
        raise RuntimeError(
            "the migration connection must not be in a transaction before "
            "Alembic runs: it would commit nothing"
        )
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
        transaction_per_migration=True,
        version_table_schema="public",
        include_object=_include_object,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    supplied = config.attributes.get("connection")
    if supplied is not None:
        _run(supplied)
        return
    environ: Mapping[str, str] = config.attributes.get("environ") or os.environ
    engine = create_migration_engine(environ)
    try:
        with engine.connect() as connection:
            _run(connection)
            if connection.in_transaction():
                connection.commit()
    finally:
        engine.dispose()


if context.is_offline_mode():
    raise RuntimeError(
        "offline migrations are not supported: apply revisions with "
        "`director-db upgrade` against a database"
    )
run_migrations_online()
