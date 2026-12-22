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
| `tests/unit/conftest.py` | PostgreSQL 18 session server and per-worker databases |

## Engine contract

Connections are described only by libpq variables: `PGHOST` (a hostname or an absolute Unix-socket directory), `PGUSER`, and `PGDATABASE` are required; `PGPORT`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`, and `PGCONNECT_TIMEOUT` (default `10`) are optional. A network host with `PGSSLMODE` unset gets `verify-full`; socket and loopback hosts keep libpq's default. A `DATABASE_URL` variable is refused, so a password-bearing DSN cannot be reintroduced. The password is held as a URL field that SQLAlchemy masks, and engines hide statement parameters.

## Running the database tests

The tests need the PostgreSQL 18 binaries from `mise.toml` (`github:theseus-rs/postgresql-binaries`):

```sh
mise install --locked
mise exec -- uv run --locked --no-sync pytest libs/db/tests/unit -n 0 -q
```

The fixture starts a server on `127.0.0.1` at an ephemeral port with data under `.cache/pytest/pg18/<run-id>/`, resolves the binaries by absolute path with `mise where`, creates the `platform`, `platform_app`, and `platform_probe` roles, and removes everything when the run ends. Each xdist worker gets its own database, `test_<worker>`, and the `db_env` fixture yields `PG*` mappings for the owner, app, and probe roles.
