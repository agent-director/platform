# db

`agent-director-db`: the canonical PostgreSQL data model for Agent Director. This package holds the engine factory, the SQLAlchemy declarative base and shared mixins, and the test fixture that runs unit tests against a real PostgreSQL 18 server.

## Boundary

- Depends on `agent-director-contracts` only among first-party packages (`implicitDependencies: ["contracts"]` in `project.json`).
- Never imports `unified_api`, `orchestrator`, `director`, or `sandbox_exec`. `libs/contracts` and `apps/sandbox-exec` never import `agent_director_db`. Ruff `TID251` and `tests/unit/test_module_boundaries.py` enforce both directions.
- Base dependencies are what a runtime consumer needs (SQLAlchemy, Alembic, psycopg, Pydantic). Operational tooling lives in the `ops` extra, which the root workspace and CI install.
- Supports Python 3.11 and later. `agent_director_db.base.uuid7()` uses `uuid.uuid7` when the interpreter has it and otherwise a vendored RFC 9562 generator seeded from `os.urandom`.

## Layout

| Path | Purpose |
|---|---|
| `agent_director_db/base.py` | `Base`, the constraint naming convention, `uuid7`, and the `UUIDPrimaryKey`, `OwnerScoped`, `Timestamps`, `Versioned`, `Seeded`, and `ImportProvenance` mixins |
| `agent_director_db/enums.py` | `TextEnum`: one value set that yields a `StrEnum` and a named `CHECK` |
| `agent_director_db/engine.py` | `database_url`, `create_sync`, `create_async`, `require_head` |
| `agent_director_db/models/` | Model registry (tables are added by later schema work) |
| `agent_director_db/alembic.ini`, `migrations/` | Packaged Alembic config, `env.py`, revision template, privilege-safe `helpers.py`, and the linear `versions/` chain |
| `agent_director_db/migrate.py` | The advisory-lock runner (`upgrade`) and the head helpers |
| `agent_director_db/locks.py` | `MIGRATION_LOCK_KEY`, `acquire_migration_lock`, `LockTimeout` |
| `agent_director_db/backup_types.py` | Dependency-free `BackupReceipt`, `BackupHook`, `NoBackupConfigured` |
| `agent_director_db/cli.py` | The `director-db` console script |
| `agent_director_db/SCHEMA_HEAD` | One line: the head revision id, rewritten by `director-db revision` |
| `tests/unit/conftest.py` | PostgreSQL 18 session server, per-worker databases, and the function-scoped `fresh_db`, `migrated_db` and `scratch_db` fixtures |

## Engine contract

Connections are described only by libpq variables: `PGHOST` (a hostname or an absolute Unix-socket directory), `PGUSER`, and `PGDATABASE` are required; `PGPORT`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`, and `PGCONNECT_TIMEOUT` (default `10`) are optional. A network host with `PGSSLMODE` unset gets `verify-full`; socket and loopback hosts keep libpq's default. A `DATABASE_URL` variable is refused, so a password-bearing DSN cannot be reintroduced. The password is held as a URL field that SQLAlchemy masks, and engines hide statement parameters.

## Migrations and the `director-db` CLI

| Command | Behaviour |
|---|---|
| `director-db upgrade [--lock-timeout SECONDS]` | Wait for the database and the app and probe roles, take the migration lock, and apply pending revisions. Default timeout 120 s |
| `director-db current` | Print the stored revision, or `none` |
| `director-db check` | Exit 0 only when the schema is at head |
| `director-db heads` | Print the revision heads; opens no database connection |
| `director-db revision -m MSG [--autogenerate]` | Developer only: create `NNNN_<slug>` on a database at head and rewrite `SCHEMA_HEAD` |

Exit codes: `0` success, `1` error, `75` (`EX_TEMPFAIL`) when the database, a role or the migration lock did not become available within `--lock-timeout`. The kubelet's initContainer backoff retries a `75`. The connection comes from the `PG*` variables only; the URL and the environment are never logged.

`upgrade` takes a session-level `pg_try_advisory_lock` on a dedicated autocommit connection and polls it every 2 seconds. While it waits it logs the holder's pid, user name, application name and client address. The holder's backup and DDL time must fit inside the waiting migrator's `--lock-timeout` and the deploy wait budget. If the holder is a stuck session, an operator with the right to do so ends it with `SELECT pg_terminate_backend(<pid>)` (the pid is in the log line), after confirming it is not a migration in progress.

Under the lock it decides between three cases:

- **Fresh install** (no `alembic_version`, and `public` holds only extension members): no backup, apply the whole chain.
- **Up to date**: nothing to apply.
- **Pending revisions** on a managed schema: call the backup hook with `(from, to)` first, and abort if it raises. The default hook refuses.

An `alembic_version` table that is missing or empty beside objects that no revision created (a table, view, sequence, function or type that is not an extension member) is refused with `UnmanagedSchemaError` (exit 1) rather than migrated without a backup. Extension members are recognised through `pg_depend`, which covers Spilo's `pg_stat_statements`, `pg_stat_kcache` and `set_user`.

Alembic runs on a second connection that the runner hands over untouched, one transaction per revision, so a failing revision leaves the earlier ones committed. After the upgrade the runner confirms the lock is still held by its session, checks the stored revision on the lock connection, and, on every run including an up-to-date one, re-asserts the grants that a filtered restore or a recreated role loses: no `CREATE` on `public` for `PUBLIC`, `USAGE` for the app and probe roles, no default `EXECUTE` on new functions for `PUBLIC`, and `SELECT` on `alembic_version` for both roles.

Every revision is forward-only: `downgrade()` raises. The only rollback is restoring the pre-migration dump. The migrator must reach PostgreSQL directly, not through a transaction-mode pooler, because session-level advisory locks do not survive one.

Role names default to `platform_app` and `platform_probe` and can be set with `PLATFORM_APP_ROLE` and `PLATFORM_PROBE_ROLE`.

## Running the database tests

The tests need the PostgreSQL 18 binaries from `mise.toml` (`github:theseus-rs/postgresql-binaries`):

```sh
mise install --locked
mise exec -- uv run --locked --no-sync pytest libs/db/tests/unit -n 0 -q
```

The fixture starts a server on `127.0.0.1` at an ephemeral port with data under `.cache/pytest/pg18/<run-id>/`, resolves the binaries by absolute path with `mise where`, creates the `platform`, `platform_app`, and `platform_probe` roles, and removes everything when the run ends. Each xdist worker gets its own database, `test_<worker>`, and the `db_env` fixture yields `PG*` mappings for the owner, app, and probe roles. Runner, migration and CLI tests use the function-scoped `fresh_db` (an empty `platform`-owned database), `migrated_db` (a clone of a head-migrated template) and `scratch_db` (a second empty database) fixtures, which yield the same mappings.
