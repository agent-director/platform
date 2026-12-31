# db

`agent-director-db`: the canonical PostgreSQL data model for Agent Director. This package holds the engine factory, the SQLAlchemy declarative base and shared mixins, and the test fixture that runs unit tests against a real PostgreSQL 18 server.

## Boundary

- Depends on `agent-director-contracts` only among first-party packages (`implicitDependencies: ["contracts"]` in `project.json`).
- Never imports `unified_api`, `orchestrator`, `director`, `git_remote`, `repo_scan`, `temporal_access`, or `sandbox_exec`. `libs/contracts` and `apps/sandbox-exec` never import `agent_director_db`. Ruff `TID251` and `tests/unit/test_module_boundaries.py` enforce both directions.
- Base dependencies are what a runtime consumer needs (SQLAlchemy, Alembic, psycopg, Pydantic). Operational tooling lives in the `ops` extra, which the root workspace and CI install.
- Besides the canonical data model, the package holds operations code for a backing service on the same cluster, the Vikunja task tracker (`agent_director_db/vikunja.py`, behind `director-db vikunja`; `director-db backup` dumps its database too). That code has no ORM models, and the tracker's database is separate from the `platform` database.
- Supports Python 3.11 and later. Ids are TEXT `<prefix>-<cuid2>` values generated client-side by `agent_director_db.ids.make_id` (`cuid2==3.1.0`); the prefixes and the id pattern come from `contracts.uids`, and no column has a database default for an id.

## Layout

| Path | Purpose |
|---|---|
| `agent_director_db/base.py` | `Base`, the constraint naming convention, `IdText` (the column type of every id and every column that holds one: `TEXT COLLATE "C"`), and the `PrefixedIdPrimaryKey` (the prefix is `prefix_for(__tablename__)`; an `id_prefix` override must match it for a mapped table), `OwnerScoped`, `Timestamps`, `Versioned`, `Seeded`, and `ImportProvenance` mixins |
| `agent_director_db/ids.py` | `make_id(prefix)`, the table-to-prefix mapping (`TABLE_ENTITY`, `entity_for(table)`, `prefix_for(table)`), `id_check_sql(column, prefix)` (the column is an id with that prefix), and `not_an_id_sql(column)` (the column matches no registered prefix, for logins and every column with the shape of a slug) |
| `agent_director_db/enums.py` | `TextEnum`: one value set that yields a `StrEnum` and a named `CHECK` |
| `agent_director_db/engine.py` | `AsyncEngine`, `database_url`, `create_sync`, `create_async`, `require_head`, `schema_versions`, `at_head` |
| `agent_director_db/models/` | Model registry: importing the package registers every table on `Base.metadata` |
| `agent_director_db/models/identity.py` | `users`, `user_identities`, `projects`, `project_areas`, `project_members`, `repo_bindings` |
| `agent_director_db/models/accounts.py` | `data_areas`, `outside_accounts` |
| `agent_director_db/models/catalogue.py` | The catalogue definitions, `credentials`, their join tables, `model_deployments`, `workflow_nodes` and `workflow_edges` |
| `agent_director_db/models/bindings.py` | `BindingMixin`, one `Project<Entity>Binding` class per `project_<entity>_bindings` table, and the `BINDING_ENTITIES` registry |
| `agent_director_db/models/spec.py` | `tasks`, `spec_artifacts`, `spec_artifact_phases`, `spec_artifact_approvals`, `phase_transitions` |
| `agent_director_db/models/runs.py` | `runs`, `run_events` |
| `agent_director_db/models/audit.py` | `decisions`, `audit_events` |
| `agent_director_db/models/policy.py` | `openappa_policies`, `openappa_batteries` and their revision tables |
| `agent_director_db/models/permissions.py` | `permission_grants`, `permission_grant_uses`, `permission_requests`, `outside_actions` |
| `agent_director_db/models/config_schemas.py` | `register_config_schema`, `register_row_schema`, `register_slug`, `register_login`, `register_text_rule`, `register_text_guard`, `register_text_list_guard`, `register_value_rule`, `validate_row`, `RowValidationError`, `ValidationPipeline`, `IntegrationBindingConfig`, `EmptyBindingConfig`, `DeploymentRow`, `RunEventRow`, `AuditDetails` |
| `agent_director_db/run_store.py` | `load_snapshot`, `ensure_run`, `append_events`, `close_run`, `interrupt_open_runs`, `get_run`, `list_runs`, `list_events` (see "Runs") |
| `agent_director_db/alembic.ini`, `migrations/` | Packaged Alembic config, `env.py`, revision template, privilege-safe `helpers.py` (with `RUNTIME_ROLES`), and `versions/`, which holds the single baseline revision `0001_baseline` |
| `agent_director_db/migrate.py` | The advisory-lock runner (`upgrade`), `SchemaAheadError` and the head helpers |
| `agent_director_db/database_mark.py` | Reads and writes the mark that tells a restored database from the original (see "The mark of a database") |
| `agent_director_db/runtime_grants.py` | The check of what each runtime role holds and of the triggers of every append-only and delete-guarded table, `RuntimeGrantsError`, `ProtectionTriggerError` and `repair_statements` |
| `agent_director_db/locks.py` | `MIGRATION_LOCK_KEY`, `VIKUNJA_PROVISION_LOCK_KEY`, `RESTORE_CHECK_LOCK_KEY`, the exclusive, transaction-level and shared acquire helpers, and the retryable `LockTimeout`, `LockConflict` and `DatabaseUnavailable` |
| `agent_director_db/termination.py` | Appends a line to the container's termination message (`/dev/termination-log`), and turns Ctrl-C, `SIGHUP`, `SIGQUIT` and `SIGTERM` into an exit that cleans up; importable without the `ops` extra |
| `agent_director_db/first_run.py` | The first-run records restore behind `director-db first-run-restore` (see "First-run records restore") |
| `agent_director_db/backup_types.py` | Dependency-free `BackupReceipt`, `BackupHook`, `LazyBackupHook`, `NoBackupConfigured` and the error classes of a backup |
| `agent_director_db/backup.py` | `BackupConfig`, `PgDumpBackup`, `S3ObjectWriter`, `run_backup_selftest`, and the dump steps that `backup_set` shares, such as `check_server`, `dump_database` and `verify_archive` (needs the `ops` extra) |
| `agent_director_db/backup_crypto.py` | Recipient validation, streaming age encryption and single-pass digests (needs the `ops` extra) |
| `agent_director_db/backup_set.py` | `dump_set` and `seal_set` behind `director-db backup`, and the strict models of `facts.json`, `set.json` and `upload.json` (needs the `ops` extra; see "Backup sets") |
| `agent_director_db/offsite.py` | `upload_set`, `probe_target`, `OffsiteProfile`, `B2_DEFAULT_PROFILE`, `OffsiteConfig`, `S3Credentials`, `Tier`, and `load_credentials` behind `director-db backup upload` and `backup probe-target` (needs the `ops` extra; see "Off-site copies") |
| `agent_director_db/restore_load.py` | `load` (the shared archive filter and `pg_restore` wrapper) and `check_set` behind `director-db backup check` (needs the `ops` extra; see "Restore check") |
| `agent_director_db/digests.py` | `snapshot_digests`: the row count and content hash of every table in one exported snapshot; `compare` |
| `agent_director_db/yamlio/` | The definitions export and import (needs the `ops` extra; see "Definitions export and import") |
| `agent_director_db/vikunja.py` | Pre-migration inspection, backup coordination, and service-account provisioning behind `director-db vikunja` (see "Vikunja database tooling") |
| `agent_director_db/cli.py` | The `director-db` console script |
| `agent_director_db/SCHEMA_HEAD` | One line: the head revision id, rewritten by `director-db revision` |
| `tests/pg_plugin.py` | PostgreSQL 18 session server (enabled by root `conftest.py` for `libs/db/tests` and `apps/core/tests`), per-worker databases, and the function-scoped `fresh_db`, `migrated_db` and `scratch_db` fixtures |

## Engine contract

Connections are described only by libpq variables: `PGHOST` (a hostname or an absolute Unix-socket directory), `PGUSER`, and `PGDATABASE` are required; `PGPORT`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`, and `PGCONNECT_TIMEOUT` (default `10`) are optional. A network host with `PGSSLMODE` unset gets `verify-full`; socket and loopback hosts keep libpq's default. `PGCHANNELBINDING` is also read by libpq, and the chart sets it to `require` for the migrator and the workers' schema gate, so a server without SCRAM channel binding is refused (see `charts/platform/README.md`). A `DATABASE_URL` variable is refused, so a password-bearing DSN cannot be reintroduced. The password is held as a URL field that SQLAlchemy masks, and engines hide statement parameters.

## Migrations and the `director-db` CLI

| Command | Behaviour |
|---|---|
| `director-db upgrade [--lock-timeout SECONDS] [--dump-timeout SECONDS]` | Wait for the database and every runtime and probe role, take the migration lock, back up, and apply pending revisions. Default lock timeout 120 s. Default dump budget 600 s; the chart sets 180 s (`dbMigrator.dumpBudgetSeconds`) |
| `director-db current` | Print the stored revision, or `none` |
| `director-db check` | Exit 0 only when the schema is at head |
| `director-db heads` | Print the revision heads; opens no database connection |
| `director-db revision -m MSG [--autogenerate]` | Developer only: create `NNNN_<slug>` on a database at head and rewrite `SCHEMA_HEAD` |
| `director-db export`, `pack`, `import`, `first-run-restore` | Move a catalogue or records between databases (see "Definitions export and import" and "First-run records restore") |
| `director-db backup dump`, `backup seal`, `backup check`, `backup upload`, `backup probe-target` | Dump both databases with a digest of every table, encrypt them as one set, test-restore the plain dumps into the scratch database, upload a sealed set off-site, and measure a throwaway S3 target bucket (see "Backup sets", "Restore check" and "Off-site copies") |
| `director-db vikunja prepare --expected-head ID --expected-count N [--lock-timeout SECONDS] [--dump-timeout SECONDS]` | Inspect `public.migration` in the Vikunja database, refuse unmanaged or ahead schemas, and take an encrypted backup before pending migrations (see "Vikunja database tooling") |
| `director-db vikunja provision --token-dir DIR [--lock-timeout SECONDS]` | Validate token files, check `public.users` and `public.api_tokens`, and reconcile the Vikunja owner and bot accounts and their token hashes in one transaction (see "Vikunja database tooling") |

Exit codes: `0` success, `1` error, `2` invalid arguments (argparse), `75` (`EX_TEMPFAIL`) for anything a retry can clear: the database, a role or the migration lock did not become available within `--lock-timeout`, a lock timed out (a DDL statement's included), a deadlock was detected, another `backup` command is using the folder, or the database refused or dropped the connection (`LockTimeout`, `LockConflict` and `DatabaseUnavailable`, see "Import refusals"). This holds for every command; the `backup` commands also exit `130`, `129`, `131` or `143` when Ctrl-C, `SIGHUP`, `SIGQUIT` or `SIGTERM` stops them. A log that cannot be written to stderr does not change the exit code of a `backup` command. A refused or broken connection carries no SQLSTATE, and neither does a wrong password or a database that does not exist, so both exit `75` too, although a retry does not help; the message carries the driver's reason. An error in a revision's own SQL exits `1`. The kubelet's initContainer backoff retries a `75`. `director db <args>` (the `director` CLI) exits `127` when `director-db` is not installed. The connection comes from the `PG*` variables only; the URL and the environment are never logged. Only `backup dump` needs a second login, Vikunja's, which it reads from files (`--vikunja-credentials`).

The `db-migrator` image has no console scripts. It ships `/usr/local/bin/director-db`, a wrapper that runs `python -P -m agent_director_db.cli`, so the commands in this file run in the image as written. Use `director-db` rather than `python -m agent_director_db.cli`: `-P` keeps the working directory off `sys.path`, so a bundle directory cannot shadow a module, and `PYTHONPATH=/app` names the source packages.

`upgrade` opens one connection for the whole run. It takes a session-level `pg_try_advisory_lock` on it and polls every 2 seconds, and the same session then runs the DDL, so losing the session rolls back the DDL together with the lock. While it waits it logs the holder's pid, user name, application name and client address (`client_addr=hidden` when the holder is a session of another role, whose address PostgreSQL does not show to this one). The wait is the first thing that happens, before any dump: a purge, an export, an import or a backup set in progress holds the same key, so the migrator waits for it (see "Interactions with deploys"). The holder's own run time must fit inside the waiting migrator's `--lock-timeout` and the deploy wait budget. If the holder is a stuck session, an operator with the right to do so ends it with `SELECT pg_terminate_backend(<pid>)` (the pid is in the log line), after confirming it is not a migration in progress. The session sets `lock_timeout=10s` (a DDL statement that waits on a table lock fails fast), `statement_timeout=0` (DDL is never time-boxed) and `client_connection_check_interval=10s` (a statement ends soon after its client closed the connection). A node that is lost closes nothing, so every `director-db` session that takes the lock, an import's and an export's included, also sets `tcp_keepalives_idle=30`, `tcp_keepalives_interval=10` and `tcp_keepalives_count=5`: the server then ends that session, and frees the lock, about 80 seconds after the node is gone, or, if it was just sending data, when the operating system gives up (usually after about 15 minutes). The `pg_dump` of the pre-migration backup and the second session of an export have no such probes: after the loss of a node they can keep their table locks for hours. End them with `pg_terminate_backend` when a migration keeps failing on a lock.

Under the lock it refuses a database whose mark forbids a migration (see "The mark of a database"), re-asserts the baseline grants and, on a database that already has a schema, checks that every append-only and delete-guarded table still has its triggers (see "A missing append-only trigger") and that every runtime role and the probe role hold the privileges the baseline gives them (see "A recreated runtime role"), judged by the revisions the database holds (see "Rules and revisions"), then decides between three cases:

- **Fresh install** (no `alembic_version`, and `public` holds only extension members): no backup, apply the whole chain.
- **Up to date**: nothing to apply.
- **Pending revisions** on a managed schema: call the backup hook with `(from, to)` first, and abort if it raises. `upgrade` passes a `LazyBackupHook` that builds the real backup (see below) only at this point; there is no flag to skip it.

An `alembic_version` table that is missing or empty beside objects that no revision created (a table, view, sequence, function or type that is not an extension member) is refused with `UnmanagedSchemaError` (exit 1) rather than migrated without a backup. Extension members are recognised through `pg_depend`, which covers Spilo's `pg_stat_statements`, `pg_stat_kcache` and `set_user`.

A database whose stored revision is not in this image's chain is refused with `SchemaAheadError` (exit 1) before anything changes: the image is older than the schema, and the message names the stored revision and this image's head. Roll forward to the release that wrote that revision, or restore. `director-db check` prints the same refusal. An id from a squashed or unknown history is refused the same way, so a kind or development database created before the baseline was edited in place must be recreated.

Alembic runs on the same connection, one transaction per revision, so a failing revision leaves the earlier ones committed. The grants that a filtered restore loses are re-asserted on every run, up-to-date runs included, both before Alembic starts and after it finishes, so a function that a revision creates is never born executable by `PUBLIC`. They are:

- `CONNECT` and `TEMPORARY` on the database are revoked from `PUBLIC`. `CONNECT` is granted to the owner, every runtime role and the probe role, and `TEMPORARY` to nobody but the owner, so a role of the cluster that the list does not name cannot connect or create temporary objects.
- `TEMPORARY` on the database is also revoked from every runtime role and the probe role by name, with `CASCADE`, so a grant to one of them does not survive a run and neither does what the role passed on. A role that does not exist is skipped.
- No `CREATE` on `public` for `PUBLIC` or, by name and with `CASCADE`, for any runtime role or the probe role, and `USAGE` on it for every runtime role and the probe role.
- No default `EXECUTE` on new functions for `PUBLIC`.
- `SELECT` on `alembic_version` for every runtime role and the probe role.

Each applied revision is checked before it commits (deferred to head when a later revision introduces a new runtime role): Alembic calls `on_version_apply` (`migrations/env.py`) after it wrote the version and inside the revision's transaction, and the callback re-asserts the grants and checks the triggers and the roles against the applied revisions (or every rule of the image at head). A refusal rolls that revision back with its DDL, so the stored revision stays at the one before and no worker starts against the new schema; the revisions before it stay applied. This holds for a direct `alembic upgrade` too. After the upgrade the runner also confirms the lock is still held by its session, checks the stored revision, re-asserts the grants and checks the roles once more.

**A recreated runtime role.** A runtime role that was dropped together with what it owns (`DROP OWNED BY`, `DROP ROLE`) and created again keeps its name and gets `CONNECT` back from the list above, but has lost everything else: its default privileges and every table, sequence, column and function privilege. The runner does not repair this, because a blanket `GRANT ... ON ALL TABLES` would undo the `REVOKE` of an append-only table and its column grants. It checks instead, on every run that finds a schema, before the backup and before any revision, and again before it reports success (`FRESH_INSTALL`, `UP_TO_DATE` or `UPGRADED`). For each role in `RUNTIME_ROLES` it compares what the role holds by name with what the baseline gives it, read from the constants in `migrations/helpers.py` that the baseline grants with. A narrowed role and the probe role are also held to what no grant by their name shows (see "What the check covers"). The list below is what a wide role (one listed without `tables`, today the app role) holds; a narrowed role is compared as described after it.

- the default privileges of the owner in `public`: `SELECT, INSERT, UPDATE, DELETE` on tables and `USAGE, SELECT` on sequences;
- the privileges on every table, view and sequence the owner owns: the table privileges above, minus `UPDATE, DELETE, TRUNCATE` on an append-only table and minus `DELETE, TRUNCATE` on a delete-guarded one (the tables in `APPEND_ONLY_TABLES` and `DELETE_GUARDED_TABLES` in `migrations/helpers.py`, whichever triggers they have, plus any table that carries the trigger a helper creates), `SELECT` only on a view and on `alembic_version`, and no other privilege on any of them;
- the column `UPDATE` privileges of an append-only table that allows one (`APPEND_ONLY_UPDATE_COLUMNS`);
- `EXECUTE` on the CHECK functions and on no other function the owner owns.

A narrowed role (the worker role, listed with `tables`) is compared with its own listing instead: no default privileges, and on each table, view and sequence of the owner exactly the privileges its `tables` entry names, on the whole table (a string) or on the columns a `ColumnPrivilege` names, or none for one it does not name, so a table the owner creates later is a difference as soon as the role holds anything on it, and so is a column that no entry names. It is held to `SELECT` on `alembic_version` and to `EXECUTE` on the CHECK functions and no other function like any runtime role. A table privilege that the listing gives for columns only is a difference on the whole table; `repair_statements` revokes it and then grants the listed column privileges again, because PostgreSQL takes them with the table privilege, as it does the column `UPDATE` of a wide role.

The baseline gives no privilege `WITH GRANT OPTION`, so a grant option on any of these is a difference too. The probe role is compared in the same way (no active workload holds its credential; it stays checked for migrator and least-privilege verification): it holds `SELECT` on `alembic_version` and no other table, view, sequence, column, function or default privilege.

**What the check covers.** For every runtime role and the probe role, the compared privileges are the default privileges of the owner in `public`, the privileges on tables, views and sequences, every column privilege (a system column such as `ctid` included), and `EXECUTE` on functions, procedures and aggregates, each granted to the role by name, and the grant option of each. A privilege counts whoever granted it. For the wide role that is all. A narrowed role, the probe role and a runtime role that no applied revision has introduced yet (the checked roles) are also refused for access that no grant by their name shows, each as a kind of difference of its own:

- `PUBLIC`, reported once under that name: a table, view, materialized view, foreign table, column, sequence or function privilege granted to `PUBLIC` on an object in `public`, whoever owns it, a default privilege of the owner granted to `PUBLIC`, any privilege on the database, any privilege on the schema `public` but `USAGE`, and a parameter it may set. A function with no ACL is executable by `PUBLIC` and counts. Members of an extension are left out here, because a Spilo database holds some in `public` that its superuser installed and granted to `PUBLIC` (`pg_stat_statements`, `pg_stat_kcache`, `set_user`). `PUBLIC` is not reported against the app role, but a grant to it still refuses the run, through the roles above;
- membership of the role in any role, with any inherit or set option;
- ownership by the role of any object in the database (tables, functions, schemas and types among them), or of the database. Large objects and default privilege entries are not counted: any login can create them without a privilege;
- the role attributes `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB` and `REPLICATION`; `NOLOGIN` is no extra access;
- a startup setting of `session_replication_role` other than `origin` that applies to the role in this database (for the role, for the database or for every role), because `replica` switches the triggers off;
- the database and the schema `public`: `CONNECT` and `USAGE` and nothing else, with no grant option. A role that a later revision introduces may lack these two. `PUBLIC` holds nothing on the database and at most `USAGE` on the schema, which it is not owed. The schema belongs to `pg_database_owner`, and the owner grants through that role;
- a privilege of the role on a relation, a column or a function in `public` that another role owns, an extension member included (so a grant by name on `set_user` is refused), and on a database that another role owns. The owner cannot revoke these, so a grant to `PUBLIC` on such an object is reported here too;
- a default privilege of the owner that is not limited to a schema, for tables, sequences or functions, granted to the role, and a default privilege on functions in `public` granted to the role. The owner's own global revoke of `EXECUTE` on functions from `PUBLIC` is not a grant and does not count;
- "privileges outside what is compared one by one": every other ACL that names the role, which `pg_shdepend` records for every class of object. These are objects in a schema other than `public` and the schema itself, `pg_catalog`, types, languages, foreign servers and wrappers, parameters, tablespaces, and default privileges of the owner for another schema or for other objects than tables, sequences and functions. Large objects and default privileges of a role other than the owner are left out for the reason above.

The owner's `REVOKE` removes only the grants the owner made. The check therefore reads the grantor of every privilege: what a role holds is the union over all grantors, and a privilege or grant option that the baseline does not give and that another role granted on an object of the owner is a kind of its own, "privileges that another role granted". That role may be a checked role that holds a grant option or a role that no check looks at.

A materialized view or foreign table of the owner is compared like a table, in the same kind ("table, view and sequence privileges", and "column privileges" for its columns); the wide role still skips materialized views, foreign tables and extension members. A kind never mixes what the owner can revoke with what it cannot: "privileges on objects that another role owns", "privileges that another role granted", "membership in another role", "ownership of objects", "role attributes", "settings that can switch off triggers", "privileges outside what is compared one by one" and "missing listed tables" never have a statement. Together with the append-only triggers (see "A missing append-only trigger") that is the whole check. Outside it are, for the wide role, all of the above and a privilege inherited through membership. Outside it for every role are:

- what only the owner or a superuser can set up on the platform's own objects (a table that inherits from a listed one, a changed trigger, a changed CHECK function), because the owner is trusted: whoever holds its credential can replace a trigger or a guard function and the check still passes. The trigger check confirms only that each protected trigger exists under its name and is enabled; it does not compare the trigger's events, timing or `WHEN` clause, or the body of its guard function;
- extension members granted to `PUBLIC`, and what `PUBLIC` may use in other schemas, because Spilo grants some;
- large objects of a role other than the owner, which any login creates;
- a foreign server, a tablespace, a type, a language, a large object or a default privilege on another kind of object that is granted to `PUBLIC` (a grant of these by name is refused, except for large objects and default privileges of a role other than the owner);
- `session_replication_role` in the server's own configuration, which only a superuser or the `postgresql` manifest sets;
- other roles of the cluster, and a table that is missing (except one a narrowed role's listing names, reported as "missing listed tables"), which gives nobody access.

Two non-default setups are refused on purpose: a `public` schema where the owner cannot grant `USAGE`, and a server that hides `pg_shdepend`.

The runner revokes the default `EXECUTE` on functions from `PUBLIC` before each check. `repair_statements` run on its own does not notice when that revoke is gone. `director-db check` compares only the revision, not the roles.

`TEMPORARY` on the database and `CREATE` on `public` are held against a checked role like any other privilege; the runner also revokes them from every runtime role and the probe role by name on every run, so only what another role granted is left. Where the check does not look, the append-only triggers still reject `UPDATE`, `DELETE` and `TRUNCATE` on the append-only tables, except for a superuser, who can switch them off, and for the rows of a table that inherits from a protected one, which the triggers do not see.

A difference, a missing privilege or an extra one, is refused with `RuntimeGrantsError` (exit 1, like `SchemaAheadError`). The message names the role and the kinds of difference with a count of objects, for example `role 'platform_app': default privileges on tables (1 differ), table, view and sequence privileges (<n> differ)`, and never a value. The `db-migrate` initContainer then exits non-zero and `unified-api` stays down. A refusal before the first revision changes nothing; a refusal while applying a revision rolls that revision back, and a fresh install leaves no table behind. If a restore into this database failed or was interrupted, do not repair it: start again at step 4 of "Restore (the only rollback)". Otherwise, to recover, print the statements that remove the differences, review them, run them as the owner, print them again until nothing is left, and let the next run confirm. `repair_statements` names only the objects that differ, so an append-only table never gets back a privilege it was not meant to have. It prints a `REVOKE` for what the owner granted on objects the owner owns, those granted to `PUBLIC` among them, a `GRANT` for `CONNECT` or `USAGE` that a checked role lacks, and an `ALTER DEFAULT PRIVILEGES ... REVOKE` for its default privileges. It prints nothing for the kinds above that have no statement, nor for a privilege on an object that another role owns (a grant to `PUBLIC` included): a superuser, the owning role or the granting role removes that (`REVOKE <role> FROM <checked role>`, `ALTER ROLE ... NOSUPERUSER`, `ALTER ROLE ... RESET session_replication_role`, `ALTER ... OWNER TO`, `REVOKE ... ON ...`) once someone has found out why it is there. When a kind has no statement at all, the refusal says so (`repair_statements prints no statement for <kind>`). So an empty or short `repair.sql` after a refusal is not "nothing is wrong": read the role and the kinds in the message, remove what they name and run the upgrade again. The statements it does print, run once and in order, remove what the owner granted: PostgreSQL applies `REVOKE UPDATE ON TABLE` to the column privileges as well, so the expected ones are granted again right after it, a privilege held with a grant option is revoked with `CASCADE`, which also takes it from whoever the role passed it on to, and column statements come before table statements, because PostgreSQL refuses a table `REVOKE` while the column grant option of the same privilege has been passed on. A routine is named with every type qualified (`pg_catalog` included) and `IN` on every argument of a function or aggregate, whatever the `search_path` or procedure overload of the session that runs the statement:

```sh
kubectl exec -n <ns> db-oneoff -- python -P -c '
import os
from agent_director_db.engine import create_sync
from agent_director_db.runtime_grants import repair_statements
engine = create_sync(os.environ)
with engine.connect() as connection:
    for statement in repair_statements(connection):
        print(statement + ";")
' > repair.sql
kubectl exec -i -n <ns> db-oneoff -- psql -v ON_ERROR_STOP=1 --single-transaction -f - < repair.sql
```

The pod is the owner's one-off pod of "Running commands in the cluster" (`PGUSER` is the owner). Read `repair.sql` before the second command. Then delete the pod and let the migrator run again, or run `director-db upgrade`: the runner re-asserts the baseline grants (`CONNECT`, schema `USAGE`, `alembic_version`) first and reports `UP_TO_DATE` once the check passes. A database restored with `pg_restore` keeps these privileges, because the dump carries them; the restore drill checks that.

The message gives only the role and the kind. For a kind without statements, these queries name the object and the grantor; the owner can run them. An extension member granted to `PUBLIC` also shows up in the first one and is not a difference:

```sql
-- Grants that the owner did not make, or on objects the owner does not own.
SELECT g.object, g.privilege_type, coalesce(r.rolname, 'PUBLIC') AS grantee,
       pg_get_userbyid(g.grantor) AS grantor, pg_get_userbyid(g.owner) AS object_owner
FROM (
  SELECT c.oid::regclass::text AS object, c.relowner AS owner, a.*
  FROM pg_class AS c CROSS JOIN LATERAL aclexplode(c.relacl) AS a
  WHERE c.relnamespace = 'public'::regnamespace
  UNION ALL
  SELECT c.oid::regclass || ' (' || quote_ident(t.attname) || ')', c.relowner, a.*
  FROM pg_class AS c JOIN pg_attribute AS t ON t.attrelid = c.oid
  CROSS JOIN LATERAL aclexplode(t.attacl) AS a
  WHERE c.relnamespace = 'public'::regnamespace
  UNION ALL
  SELECT p.oid::regprocedure::text, p.proowner, a.*
  FROM pg_proc AS p
  CROSS JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) AS a
  WHERE p.pronamespace = 'public'::regnamespace
  UNION ALL
  SELECT d.datname, d.datdba, a.*
  FROM pg_database AS d CROSS JOIN LATERAL aclexplode(d.datacl) AS a
  WHERE d.datname = current_database()
) AS g
LEFT JOIN pg_roles AS r ON r.oid = g.grantee
WHERE g.grantee <> g.owner
  AND (g.grantor <> g.owner OR g.owner <> current_user::regrole)
ORDER BY 1, 2, 3;

-- What a role is a member of, what it owns here and what names it in an ACL
-- ('a': any schema, tablespaces and parameters too), and its attributes and settings.
SELECT roleid::regrole FROM pg_auth_members WHERE member = 'platform_worker'::regrole;
SELECT deptype, pg_describe_object(classid, objid, objsubid) FROM pg_shdepend
WHERE refclassid = 'pg_authid'::regclass AND refobjid = 'platform_worker'::regrole
  AND deptype IN ('o', 'a')
  AND dbid IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()));
SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication
FROM pg_roles WHERE rolname = 'platform_worker';
SELECT setdatabase, setrole, setconfig FROM pg_db_role_setting
WHERE setrole IN (0, 'platform_worker'::regrole::oid);
```

A privilege that another role granted usually goes with the grant option it came from, so run any printed statements first. If it stays (the next run still refuses with "privileges that another role granted"), the owner has to take the grant option back from the grantor itself. This is seen when a grant option on a table was passed on for a column: it outlives the `REVOKE ... CASCADE` of the table privilege. As the owner, run `GRANT <privilege> (<column>) ON <table> TO <grantor> WITH GRANT OPTION`, then `REVOKE <privilege> (<column>) ON <table> FROM <grantor> CASCADE`, and print the statements again. When the grantor is a role that no check looks at, nothing is printed for it: run `REVOKE <privilege> ON <object> FROM <grantor> CASCADE` as the owner, and then the same two column statements if a column grant stays. If the grantor's own option came from a role other than the owner, that role or the grantor itself revokes it.

**A missing append-only trigger.** The privileges keep a runtime role from asking for an `UPDATE`, `DELETE` or `TRUNCATE` on an append-only table; the triggers refuse the rest, and they are the only guard against the owner role and against a privilege that comes through `PUBLIC` or membership. `APPEND_ONLY_TABLES` and `DELETE_GUARDED_TABLES` in `migrations/helpers.py` list every such table. On every run that finds a schema, before the backup and before any revision, and again before it reports success, the runner checks that each listed table has the row trigger and the `TRUNCATE` trigger the helper creates (`protection_triggers`) and that both fire in an ordinary session (enabled, or enabled always). A trigger that is missing, disabled, or enabled for replica sessions only is refused with `ProtectionTriggerError`, a `RuntimeGrantsError` (exit 1). The message names the table, the trigger and whether it is missing or disabled, never a value; the same run is refused even when no runtime role holds an extra privilege. A listed table is judged append-only whichever triggers it has, so the grants a runtime role holds on it are still compared with the append-only set, and a role that was granted `UPDATE` or `DELETE` after the trigger was dropped is reported too.

Only the owner or a superuser can drop or disable a trigger, so treat the refusal as a sign that something with that right changed the database, or that a restore stopped half-way. After a restore that failed or was interrupted, do not repair anything: start again at step 4 of "Restore (the only rollback)". Otherwise find out who did it and whether rows of the table were rewritten or deleted (compare with the last backup) before restoring the trigger. Then recover as for a recreated role. `repair_statements` prints a `CREATE TRIGGER` for each missing trigger (calling the table's own guard function when the table allows a column update) or an `ALTER TABLE ... ENABLE TRIGGER` for each disabled one, followed by the `GRANT` and `REVOKE` statements that remove any privilege difference. Run the same two `kubectl exec` commands as above, read `repair.sql` between them, and run the upgrade again; the run reports `UP_TO_DATE` once the check passes. A revision that makes a table append-only or delete-guarded adds it to the list in the same change (see `CONTRIBUTING.md`).

**Rules and revisions.** Every entry of `RUNTIME_ROLES` (and each per-revision listing in a narrowed role's `tables`), `APPEND_ONLY_TABLES`, `DELETE_GUARDED_TABLES` and `APPEND_ONLY_UPDATE_COLUMNS` names the revision that introduced it. Before the backup and the DDL the database is judged by the entries of the revisions it holds (the stored one and those before it), so a release may add a runtime role, grant or revoke a narrowed role's table or column privileges, make an existing table append-only or add an updatable column without being refused on every existing database, while a database that drifted from its own rules still is. Each applied revision is verified inside its own transaction (deferred to head when a later revision introduces a new runtime role), and after the DDL every entry applies. `repair_statements` prints for the revisions the database holds. A role that is new in a release must exist before the upgrade starts, as every role must: the runner waits for it and exits 75, and gives it `CONNECT`, schema `USAGE` and `SELECT` on `alembic_version` before its revision grants the rest. A narrowed role's grants and revokes for a revision are applied by calling `helpers.grant_narrowed_roles(op, revision)` at the end of that revision (or before dropping a column or table whose privileges it revokes in the same revision), which also grants `EXECUTE` on the CHECK functions that exist then when the revision introduces the role.

Every revision is forward-only: `downgrade()` raises. The only rollback is restoring the pre-migration dump. The migrator must reach PostgreSQL directly, not through a transaction-mode pooler, because session-level advisory locks do not survive one.

Role names default to `platform_app`, `platform_worker` and `platform_probe` and can be set with `PLATFORM_APP_ROLE`, `PLATFORM_WORKER_ROLE` and `PLATFORM_PROBE_ROLE`. The runtime roles are the `RUNTIME_ROLES` list in `migrations/helpers.py`: the app role and the worker role. A role listed without `tables` (the app role) is wide: it receives the default privileges, so every table and sequence the owner creates, `SELECT` on every view and the column `UPDATE` of every append-only table. A role listed with `tables` (the worker role) is narrowed: it receives no default privilege and no view privilege, only the net privileges its per-revision mapping names, on whole tables or on named columns (`ColumnPrivilege`, with `RevokePrivilege` to take rights back in a later revision), which `grant_narrowed_roles` applies at the end of each revision that adds entries for it. The worker role may `SELECT` the definitions a run reads (`projects`, `tasks`, the workflow, block, integration, agent, instruction profile, variant, logical model, and the six OpenAPPA policy/battery base tables and bindings — never the `openappa_*_current_revisions` views or permission tables), `SELECT` every column of `project_integration_bindings` but `account_id` and `credential_id`, `SELECT` `runs` and `run_events`, `INSERT` the columns of a run and of a run event but `tainted_at`, `origin`, `import_batch_id` and `imported_at` (imported rows are trusted differently, so the worker cannot label its own rows as imported or set taint directly; a `BEFORE INSERT` trigger inherits `parent.tainted_at` automatically for child runs), and `UPDATE` only `status`, `current_node_key`, `state_object_key`, `ended_at` and `updated_at` of a run. It holds nothing on `users`, `data_areas`, `outside_accounts`, `project_areas`, `credentials`, `model_deployments`, `audit_events`, `decisions`, `permission_grants`, `permission_grant_uses`, `permission_requests` or `outside_actions`, and a table added later is out of its reach until a revision lists it under its revision id and calls `grant_narrowed_roles(op, revision)`. A column added later to `runs` or `run_events` can be read (the worker holds `SELECT` on the whole table) but not written, and a column added later to `project_integration_bindings` can be neither read nor written, until a revision writes it into the listing under its revision id and calls `grant_narrowed_roles(op, revision)`. The column lists are written out, never computed as "every column but". Its writes to `runs` and `run_events` are not limited to a project or a run, because one worker process serves all of them; the engine checks the project and its bindings. The Temporal workers connect with this role. Both kinds receive schema `USAGE`, `SELECT` on `alembic_version`, `CONNECT` and `EXECUTE` on every CHECK function; every `REVOKE` and every CHECK function grant names every listed role, and the runner waits for each of them, re-asserts their database, schema and `alembic_version` grants and revokes `TEMPORARY` and schema `CREATE` from them on every run (which also covers a database restored from a dump) and refuses a role whose other privileges differ from the baseline's (see "A recreated runtime role"). It also refuses an append-only or delete-guarded table whose triggers are missing or disabled (see "A missing append-only trigger").

Code that runs as the worker names its columns: an ORM insert that names every column and sends `NULL` for the unset ones is refused by PostgreSQL for a column without `INSERT`, so no `INSERT` of the worker names `tainted_at` (on `runs`), `origin`, `import_batch_id` or `imported_at`, and `project_integration_bindings` is read with a column list, never with `SELECT *`.

**The baseline.** The schema is one revision, `0001_baseline`, built from one function per section (roles and privileges, identity, outside accounts and their areas, catalogue, spec, runs and audit, risk, OpenAPPA, unified permissions and outside actions, the limits of every timestamp and the purge functions); the section headings below follow it. Until the first release the baseline is edited in place, and a database built from an earlier edit must be recreated: if the edit changed a role's grants the runner refuses it with `RuntimeGrantsError`, otherwise it sees the same head and applies nothing. A bundle exported before such an edit names the same revision, so its import can fail on a missing or unknown field; export it again from a recreated database. From the first release every revision is forward-only (see `CONTRIBUTING.md`).

**Failed migration.** Each revision commits on its own, so a revision that fails halfway leaves the earlier ones applied and the failed one rolled back, and the `db-migrate` initContainer exits non-zero. The kubelet restarts it with backoff, and every restart retries the same revision. To recover:

1. Copy the backup line off-cluster first. The line `backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>` is printed on stdout right after the upload, before any DDL, and is also written to the container's termination message, so it survives the failure: `kubectl logs <pod> -c db-migrate`, or `kubectl describe pod <pod>` (the `db-migrate` state's message). It is the only record of the object key and both digests (the writer identity cannot list or read the bucket), and deleting the pod, which scaling the Deployment to 0 does, deletes the logs and the message with it. A pod reuses its first dump for every restart (see "Pre-migration backup"), so a stuck migration uploads one object per pod, and the earlier dump is the correct restore point after a partial apply.
2. Then scale `unified-api` to 0 to stop the retries (the workers keep their last state and report not ready if the head changed).
3. Prefer fixing forward: ship a corrected release whose revision applies cleanly from the state the failed one left, and deploy it. Nothing in the failed revision's transaction was kept, so the database is at the last revision that committed.
4. Restore only when a revision committed bad data or a bad schema that a corrected release cannot repair. Follow "Restore (the only rollback)".

**Workers and the schema gate.** The workers' gate applies at startup only. A worker builds one `agent_director_db.engine.create_async` engine (pool of 5) from its `PG*` variables and starts polling Temporal once `agent_director_db.engine.schema_versions` confirms `alembic_version` equals the head recorded in its image; after that, a head change only makes it report not ready (expand-only migrations keep it compatible, so a running worker is not broken by one). The gate compares only the revision: it does not check privileges, so when a deploy is refused for a role on a database that already is at head, workers still start, with the access their login has anyway. When the revision does not match, the worker logs `schema revision mismatch: the database is at <actual>, expected <expected>`, once per mismatch until either the stored or expected revision changes. Workers connect as the narrowed worker role (`database.workerUser`). The probe role (`database.probeUser`, which can read only `alembic_version`) has no active workload; it stays because the migrator checks it and the integration suite uses it to verify least privilege. Continuous gating or a worker scale-down around migrations, and gating the workers on a first-run restore having finished, remain open.

**Interactions with deploys.** A purge, an export, a backup set and an import all take the migration lock, so each one blocks a deploy while it runs and a deploy blocks each of them:

- `director-db import --apply` (a definitions or records import, and the first-run restore) holds the lock exclusively for its apply transaction.
- `director-db export` holds it in shared mode for its whole run, and each purge function takes it in shared mode as its first statement (`pg_advisory_xact_lock_shared`). Shared holders run together, and each excludes the migrator and an apply.
- `director-db backup dump` holds it in shared mode while it dumps and hashes the platform database.
- The migrator's exclusive try-lock polls for `--lock-timeout` seconds. If one of these is still running, `db-migrate` exits 75 and `unified-api` stays down until the kubelet's retry finds the lock free, so do not deploy during an export, an import, a purge or a backup.
- In the other direction an export or a `backup dump` waits for a running migration or import for `--lock-timeout` seconds and exits 75 on expiry, and a purge waits for them for as long as the caller's `lock_timeout` allows and then fails with `55P03`. A dry run takes no lock: it only needs the schema at head, which it checks.
- There is no probe for this in `deploy.sh`: it has no database credential, and a credential on the host would widen the trust boundary. A guard that refuses a deploy while one of these runs belongs to in-cluster admin import and export Jobs, which would be the first callers that run them in the cluster.

## Running commands in the cluster

Export, import, a purge, a restore and a backup set run from a one-off pod built from the `db-migrator` image, with the connection described only by `PG*` variables (a backup set also needs Vikunja's login, see below). The image's entrypoint is `python -P -m agent_director_db.cli`, so the pod overrides `command` with `sleep` and each step runs through `kubectl exec`, where `director-db`, `psql`, `pg_restore` and `python` are on the `PATH`. `<release>` is the Helm release, `<ns>` its namespace and `<fullname>` the chart's resource-name prefix (see the chart README). Take the image reference from the running migrator: `kubectl get deployment -n <ns> <unified-api deployment> -o jsonpath='{.spec.template.spec.initContainers[0].image}'`.

| Purpose | Secret (keys `username`, `password`) | `PGDATABASE` |
|---|---|---|
| Export and import (the application role, `database.appUser`) | `platform-app.<release>-db.credentials.postgresql.acid.zalan.do` | `platform` |
| Purge, restore and `backup dump` (the owner) | `platform.<release>-db.credentials.postgresql.acid.zalan.do` | `platform` |
| Restoring the Vikunja database, and the second login of `backup dump`, mounted as files (its owner, `vikunja`) | `vikunja.<release>-db.credentials.postgresql.acid.zalan.do` | `vikunja` (for `backup dump` it stays `platform`) |
| Dropping and creating the database (the cluster superuser) | `postgres.<release>-db.credentials.postgresql.acid.zalan.do` (the operator's own `postgres` user; confirm with `kubectl get secret -n <ns>`) | `postgres` |

The Secret name is `<role>.<release>-db.credentials.postgresql.acid.zalan.do` with underscores in the role name written as hyphens. Put `username` in `PGUSER` and `password` in `PGPASSWORD` with `secretKeyRef`, never in the manifest. The pod needs the release instance label, because the RustFS NetworkPolicy admits only pods of the release.

With custom role names (`database.appUser`, `database.workerUser`, `database.probeUser`), set `PLATFORM_APP_ROLE`, `PLATFORM_WORKER_ROLE` and `PLATFORM_PROBE_ROLE` in the pod to the same values as on `db-migrate`, because the commands that check the roles resolve their names from them.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: db-oneoff
  labels:
    app.kubernetes.io/instance: <release>
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: one-off
      image: <the db-migrator image reference>
      command: ["sleep", "3600"]
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities:
          drop: [ALL]
      env:
        - {name: PGHOST, value: "<release>-db.<ns>.svc.cluster.local"}
        - {name: PGPORT, value: "5432"}
        - {name: PGDATABASE, value: platform}
        - {name: PGSSLMODE, value: verify-full}
        - {name: PGCHANNELBINDING, value: require}
        - {name: PGSSLROOTCERT, value: /etc/db-trust/ca.crt}
        - name: PGUSER
          valueFrom: {secretKeyRef: {name: "<secret from the table>", key: username}}
        - name: PGPASSWORD
          valueFrom: {secretKeyRef: {name: "<secret from the table>", key: password}}
      volumeMounts:
        - {name: work, mountPath: /work}
        - {name: tmp, mountPath: /tmp}
        - {name: db-trust, mountPath: /etc/db-trust, readOnly: true}
  volumes:
    - {name: work, emptyDir: {}}
    - {name: tmp, emptyDir: {}}
    - name: db-trust
      configMap:
        name: <release>-db-trust
        items: [{key: ca.crt, path: ca.crt}]
```

The database host must be the Service name above: `verify-full` checks the server certificate against the host name, so a `kubectl port-forward` to `127.0.0.1` does not match the certificate and is not supported for these commands. The trust ConfigMap key is `ca.crt` (`service-ca.crt` with `global.tls.useOcpServingCert`). `PGPORT` is `database.port` (5432 by default).

For the RustFS root key (fetching a dump, see "Restore") add `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` from the `<fullname>-rustfs-auth` Secret (keys `accessKey` and `secretKey`), `AWS_CA_BUNDLE=/etc/rustfs-ca/ca.crt`, and a read-only mount of the `<fullname>-rustfs-trust` ConfigMap (key `ca.crt`, or `service-ca.crt` with `global.tls.useOcpServingCert`; path `ca.crt`) at `/etc/rustfs-ca`. The endpoint is the `DB_BACKUP_S3_ENDPOINT` value on the `db-migrate` initContainer.

If the chart sets `imagePullSecrets`, add the same list to the `spec` of the pod.

The examples name the pod `db-oneoff`; the restore steps use one pod per credential (`db-rustfs`, `db-super`, `db-owner`), so change `metadata.name` to match. Create the pod with `kubectl apply -n <ns> -f -`, wait for it to be Ready, and delete it when done (`kubectl delete pod -n <ns> db-oneoff`): it holds a credential. Move files with `kubectl exec`, which needs nothing but `sh` and `cat` in the image:

```sh
kubectl exec -i -n <ns> db-oneoff -- sh -c 'cat > /work/FILE' < FILE
kubectl exec -n <ns> db-oneoff -- cat /work/FILE > FILE
```

**Export and import.** Use the application role. The trusted-keys file is a regular file owned by the invoking user (the pod's user, since the `exec` creates it) with no group or other write bit.

```sh
kubectl exec -n <ns> db-oneoff -- director-db export --out /work/bundle
kubectl exec -n <ns> db-oneoff -- cat /work/bundle/manifest.yaml > manifest.yaml
ssh-keygen -Y sign -f KEY -n agent-director-export@v1 manifest.yaml
kubectl exec -i -n <ns> db-oneoff -- sh -c 'cat > /work/bundle/manifest.yaml.sig' < manifest.yaml.sig
kubectl exec -n <ns> db-oneoff -- director-db pack --dir /work/bundle --tar /work/bundle.tar.gz
kubectl exec -n <ns> db-oneoff -- cat /work/bundle.tar.gz > bundle.tar.gz
```

Add `--include-records --i-understand-records-contain-sensitive-data` to the export for a records bundle. To import into the same or another platform, copy `bundle.tar.gz` and a `trusted_keys` file (`authorized_keys` lines) into that platform's pod the same way, then run `director-db import --tar /work/bundle.tar.gz --trusted-keys /work/trusted_keys` for the dry run, and the same command with `--apply` (and `--allow-role-grants --role-grants-sha256 <hash>` when the dry run lists grants) to write. Both sides must run the same release. A records bundle can instead be read in the pod with `director-db import --offline` (no database).

**Backup set.** Nothing makes one on a schedule yet. Create the owner pod with these additions:

- `PLATFORM_RELEASE`: the release that is deployed now, which is the tag of its images. The pod must run the image of that same release. The tag `local`, the default of `make deploy`, names no release: give the version or the commit that you deployed instead. A build with uncommitted changes cannot be named or built again, so commit and deploy first;
- `DB_BACKUP_AGE_RECIPIENTS`: at least two recipients whose private keys you hold;
- the Secret of Vikunja's owner (see the table), mounted read-only at `/etc/vikunja`. If the task tracker has never run here, leave it out and use `--no-vikunja` in place of `--vikunja-credentials`;
- for a large database, a higher number in `sleep`: the pod ends after that time (one hour). A set that is still in it can then no longer be copied, but plain files stay on the node until you delete the pod.

`/work` itself belongs to root and is refused, so name folders below it (see "Backup sets"):

```sh
kubectl exec -it -n <ns> db-oneoff -- director-db backup dump --work /work/plain --installation NAME --vikunja-credentials /etc/vikunja &&
kubectl exec -it -n <ns> db-oneoff -- sh -c 'director-db backup seal --work /work/plain --out /work/sealed && sha256sum /work/sealed/upload.json'
```

Go on only when the last command has printed its value: after an error, `/work/sealed` can still hold an earlier set.

With `-it`, Ctrl-C reaches the command in the pod. If the connection breaks, the command may go on there: delete the pod, and with it the plain files, before you try again.

Copy all files of `/work/sealed` out of the pod into a new, empty folder: the files of every set have the same names. Your copy of `upload.json` must give the value of the last command, and `sha256sum *.age` (macOS: `shasum -a 256 *.age`) the `sha256` values in `upload.json`; copy a file again when it differs.

These values match whoever the set is encrypted for, so open the set once before you delete the pod. In a new folder that only you can read and that is neither synced nor backed up, run `age -d -i <path of the private key> -o set.json <path of the copy>/set.json.age`. It must end without an error, and `set.json` must show this installation and time. If your key does not open the set, correct the recipients and start again in a new pod. To check a key that is out of reach, compare its fingerprint with the `recipients=` line of `seal`: the first 16 characters of `printf %s <public key> | sha256sum` (macOS: `shasum -a 256`). Then delete the folder with the opened `set.json`, and the pod, which until now held the only complete set. Keep the copy of the set and the private key.

Keep the value of `upload.json`, which covers the whole set, and the `prefix` away from the set, for example with the backup key. Keep custom role names with the set, which does not record them: a restore needs them.

**Purge.** No operator entry point calls the purge functions today: they are granted to nobody but the owner, and the artifact reaper is the first intended caller. An owner can run one by hand, with the owner pod above and a caller-made audit id:

```sh
kubectl exec -n <ns> db-oneoff -- python -c 'from agent_director_db.ids import make_id; print(make_id("audit"))'
kubectl exec -n <ns> db-oneoff -- psql -v ON_ERROR_STOP=1 -c "SELECT agent_director_purge_project('<project id>', '<reason>', '<audit id>')"
```

The project must be archived. First stop everything that writes to the project (a purge and a writer can deadlock, and the purge is the likely victim). The call is one transaction: if it fails with `deadlock detected` (`40P01`), or `lock timeout` (`55P03`) while a migration or import holds the lock, nothing was deleted and the same command, with the same audit id, can be run again. Do not deploy while it runs.

## Pre-migration backup

Before pending revisions touch a managed schema, `upgrade` takes a verified dump, encrypts it on the node, and uploads it to a write-only bucket. The backup prints its receipt line, `backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`, to stdout and to the container's termination message as soon as the upload succeeds, before any DDL runs, so a failed migration still shows it (`kubectl logs`, `kubectl describe`). `upgrade` then prints the usual `outcome=` line and one summary line: `migrated <from> -> <to>; backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`, or `fresh install; no backup`, or `up to date`. Copy the line off-cluster: the restore procedure needs the object key and both digests.

| Variable | Meaning |
|---|---|
| `DB_BACKUP_S3_ENDPOINT` | `https://` endpoint of the object store, with no credentials, path, query or fragment |
| `AWS_CA_BUNDLE` | Absolute path of the mounted trust bundle; the client always verifies TLS against it |
| `DB_BACKUP_AGE_RECIPIENTS` | Comma- or newline-separated `age1…` X25519 recipients; at least one, and keep at least two (operator and recovery). `director-db backup seal` refuses fewer than two |
| `DB_BACKUP_BUCKET` | S3 bucket name (3 to 63 characters) |
| `DB_BACKUP_SCRATCH_DIR` | Absolute, existing, writable directory (the pod's `emptyDir`) |
| `DB_BACKUP_SCRATCH_LIMIT_BYTES` | Optional. The scratch volume's size limit in bytes, a positive integer; the chart sets it from `dbMigrator.scratchSizeLimit`. Without it the free space of the scratch directory is the limit |
| `DB_BACKUP_REUSE_POD_RECEIPT` | Optional, `1` to reuse this pod's earlier backup for the same target revision. The chart sets it on `db-migrate` and `vikunja-prepare`; the CLI never does |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` | The PutObject-only writer identity; region defaults to `us-east-1` |

A missing variable names itself and exits 1 before any DDL. The `PG*` variables reach `pg_dump` and `pg_restore` through an allowlist of `PATH` and `PG*` only, with the same `verify-full` default for non-local hosts as the engine; the password never appears in argv.

The budget clock starts when the backup starts. The first thing it does is to remove the `backup-<id>` directories that killed runs left in the scratch directory, so their plaintext dumps are gone even when this run is then refused, and do not count against its space. Next is the reuse check: if this pod already holds a receipt for the same target revision and reuse is on, the migrator logs `reusing backup taken at <time> key=<key>`, prints the receipt line again and migrates against that dump, and the preflight and the sequence below are skipped. Otherwise a preflight, inside the budget, checks the `pg_dump` version and sums the sizes of the `public` tables and materialized views; a total above the scratch limit refuses with `BackupPreflightError` (exit 1, before any DDL) and names `dbMigrator.scratchSizeLimit`.

The sequence is fixed:

1. Compare `pg_dump --version` with the server's major version; an older client refuses.
2. Create a fresh `0700` `backup-<id>` directory in the scratch directory.
3. `pg_dump --format=custom --schema=public --compress=zstd:3` (the file is `0600`), so Spilo's helper schemas never enter the dump. A test fails if any non-extension `platform` object exists outside `public` or any large object exists. The dump is snapshot-consistent and runs while the advisory lock is held and the API is stopped by `Recreate`.
4. `pg_restore --list` must exit 0 and list `public.alembic_version`; nothing that fails is ever encrypted or uploaded.
5. Encrypt with age, then unlink the plaintext at once. Plaintext exists on node disk only briefly.
6. Upload with a single `PutObject` of the open file (up to three attempts, all inside the budget): `ChecksumSHA256` and `Content-MD5` come from the same read pass, and success requires the server to echo the SHA-256 we sent. A bare 2xx is never trusted. Every backup uses a fresh key, `<database>/<from>_to_<to>/<UTC timestamp>-<cipher sha256[:12]>.dump.age`.
7. Print the receipt line (stdout and termination message) and write `receipt.json` (`0600`: revisions, key, digests, time) directly in the scratch directory, outside the `backup-<id>` directories that the stale cleanup removes. The scratch `emptyDir` survives container restarts and ends with the pod.
8. Remove the per-run directory, whatever happened.

**Budget and size.** `--dump-timeout` (the chart's `dbMigrator.dumpBudgetSeconds`) is one budget for the whole backup: the version check, `pg_dump`, `pg_restore --list`, encryption and the upload, retries included. Each subprocess and the upload get only the time that is left; encryption cannot be interrupted, so the budget is checked when it finishes. An upload attempt that is still sending when the budget ends is abandoned, and an attempt that makes no progress fails after an equal share of the time left (a third for the first of three attempts), so a retry still has time. An attempt that has already sent its whole body cannot be stopped: the server can still store that object after the backup has failed, which leaves an encrypted object that no receipt names (the writer cannot delete it; the bucket lifecycle rule expires it). An expired budget exits 1 before any DDL. The chart caps `lockTimeoutSeconds + dumpBudgetSeconds` at 420 so DDL keeps headroom under the deploy wait. The plain dump and its ciphertext sit on the scratch volume together, so the scratch limit (`dbMigrator.scratchSizeLimit`, 2Gi by default) must exceed twice the dump, plus what encryption adds (a header of a few KiB and 16 bytes for each 64 KiB): a default install supports a dump of just under 1 GiB. The preflight above and a second check before encryption refuse a larger one with a clear error instead of an evicted pod. A dump is also limited to 5 GiB (a single `PutObject`), so a database whose dump is larger is not supported by this backup. Dumps hold personal data and audit metadata; a bucket lifecycle rule expires them after `dbMigrator.backupRetentionDays` (default 30) on a best-effort basis (see the chart README).

**Receipt reuse.** A migration that keeps failing restarts the container, and each start would otherwise upload a new dump. With `DB_BACKUP_REUSE_POD_RECEIPT=1` (set by the chart on `db-migrate` and `vikunja-prepare` only) a restart in the same pod finds `receipt.json` for the same target revision, skips the dump and migrates against the dump that was already taken, which is also the right restore point after a partial apply. A new pod has an empty scratch volume and takes a new dump, so a stuck migration uploads one object per pod. A receipt whose key names another database is not reused, and `run_backup_selftest` always takes a new dump.

**Reuse by another database.** `PgDumpBackup` and `build_hook` accept a keyword-only `version_table` argument (default `"alembic_version"`), which must be 1 to 63 lowercase ASCII letters or underscores (`[a-z_]+`); any other value raises `ValueError`. `verify_archive` checks `pg_restore --list` for `TABLE public <version_table>` and names `public.<version_table>` in `BackupVerificationError` if it is missing. Backup object keys already use `PGDATABASE` as their prefix (`<database>/<from>_to_<to>/...`). `director-db vikunja prepare` passes `version_table="migration"`. A database that shares the platform runtime and probe grant model must also re-assert grants with `helpers.baseline_grant_statements(owner, runtime_roles, probe, *, alembic_version_exists)`.

### Keys

Generate each identity off-cluster with `age-keygen -pq=false` (the post-quantum `age1pq1…` form is rejected) and keep the private key out of the cluster. Rotating recipients affects only future dumps. If every identity is lost, existing dumps cannot be restored.

### Restore (the only rollback)

Never run `pg_restore --clean` over the live database: it removes only what the dump contains, leaves newer objects behind, and the next `upgrade` then fails with "already exists". Never `DROP SCHEMA public CASCADE`: that would drop Spilo's extension objects. Restore into a recreated database instead:

The steps use the one-off pod of "Running commands in the cluster" (`<ns>` is the platform namespace). `pg_restore` and `psql` run in that pod, because the `db-migrator` image carries PostgreSQL 18 clients and a workstation may not. The image has no `age` binary and the private identity stays off the cluster, so decryption runs on the operator's workstation.

1. Fetch the encrypted object by the key in the receipt line. The backup writer can only `PutObject`, so read it with the RustFS root key: start a one-off pod with the RustFS variant of the recipe (the root key from the `<fullname>-rustfs-auth` Secret, keys `accessKey` and `secretKey`, as `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`; the CA from the `<fullname>-rustfs-trust` ConfigMap as `AWS_CA_BUNDLE`), then download from the endpoint that the `db-migrate` initContainer uses (`DB_BACKUP_S3_ENDPOINT`) and copy the file out:

   ```sh
   kubectl exec -n <ns> db-rustfs -- python -c '
   import sys
   import boto3
   from botocore.config import Config
   endpoint, bucket, key = sys.argv[1:4]
   client = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                         config=Config(s3={"addressing_style": "path"}))
   client.download_file(bucket, key, "/work/restore.dump.age")
   ' <endpoint> <bucket> <key>
   kubectl exec -n <ns> db-rustfs -- cat /work/restore.dump.age > restore.dump.age
   kubectl delete pod -n <ns> db-rustfs
   ```

2. Make a new folder that only you can read and that is neither synced nor backed up, and change into it until step 5. Only `restore.dump`, the whole database in plain text, may be in it, because the folder is deleted at the end, also when you stop earlier. Everything else stays outside: the private key, the encrypted file, and any set that you take. Decrypt on the workstation to a file, never a pipe: `age -d -i <path of the private key> -o restore.dump <path of the encrypted file>`. Check the exit status, then check `sha256(restore.dump.age)` equals `sha256(cipher)` and `sha256(restore.dump)` equals `sha256(plain)` from the receipt line.
3. Stop writers: scale `unified-api` and the workers to 0.
4. As the cluster superuser run `DROP DATABASE platform WITH (FORCE); CREATE DATABASE platform OWNER platform;`, also when the database is empty, because it may already have a mark (see "The mark of a database"). The superuser credential is the Zalando `postgres` user's Secret, `postgres.<release>-db.credentials.postgresql.acid.zalan.do` (keys `username` and `password`; confirm the name with `kubectl get secret -n <ns>`). Start a one-off pod with that Secret and `PGDATABASE=postgres`, then run `kubectl exec -n <ns> db-super -- psql -v ON_ERROR_STOP=1 -c 'DROP DATABASE platform WITH (FORCE)' -c 'CREATE DATABASE platform OWNER platform'` and delete the pod. The new database comes from `template1`, so it carries Spilo's extensions. This is the only step that uses the superuser.
5. As the owner (Secret `platform.<release>-db.credentials.postgresql.acid.zalan.do`, `PGDATABASE=platform`, no `--role`), copy the dump into a one-off pod, filter the archive and restore it. Do not pass `--no-privileges`; the dump carries the table and schema grants. Do not pass `--create` either: `pg_restore` would then create the database itself, and a database made that way can carry the mark of the old one (see "The mark of a database").

   ```sh
   kubectl exec -i -n <ns> db-owner -- sh -c 'cat > /work/restore.dump && sha256sum /work/restore.dump' < restore.dump
   kubectl exec -n <ns> db-owner -- sh -c "pg_restore -l -f /work/all.list /work/restore.dump && grep -v -E '^[0-9]+;[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+(SCHEMA - public( |$)|COMMENT - SCHEMA public( |$)|ACL - SCHEMA public( |$)|EXTENSION - |COMMENT - EXTENSION )' /work/all.list > /work/restore.list && pg_restore -L /work/restore.list --no-owner --exit-on-error -d platform /work/restore.dump && echo restored"
   ```

   `kubectl exec` can exit `0` when it has lost the connection, so go by what the commands print and not by the exit code. The first must print the `sha256(plain)` of the receipt line, or the dump was cut off. The second lists, filters and loads in one go, because `pg_restore` reports no error for what is missing in the list. If it does not print `restored`, do not scale up: start again at step 4. A migrator that runs on such a half-filled database usually refuses it for a missing revision, trigger or privilege. Do not repair those with `repair_statements`: rows, constraints and indexes can be missing as well, and the migrator does not check them. If nothing was restored yet, the migrator takes the empty database for a new installation, and the platform starts without your data. Delete the pod and the folder of step 2 when `restored` has appeared, and also when you stop here: both hold the plain dump, and the pod holds the login of the owner.

6. Scale back up. The migrator re-asserts the baseline grants before it applies anything, so the recreated database gets back its `PUBLIC` revokes, the `CONNECT` grants of the owner, the runtime roles and the probe role, and the default `EXECUTE` revoke. The table and default privileges of the runtime roles come from the dump, and the runner checks them before it applies any revision newer than the dump. The recreated database has no mark, so the migrator logs that and marks it (see "The mark of a database").

`libs/db/tests/unit/test_backup_restore_drill.py` runs this procedure against the test server, restoring over a database that had been migrated one revision past the dump, and checks that a function the newer revision creates is executable by neither `PUBLIC` nor the probe role.

## The mark of a database

The migrator keeps a mark in the comment of the `platform` database (`COMMENT ON DATABASE`). The restore described under "Restore (the only rollback)" creates a new database and does not set that comment, so the restored database has no mark, whatever the age of the dump. **Never let a dump create the platform database itself** (`pg_restore --create`, `pg_dump --create`, `pg_dumpall`): the dump then sets the comment too, and the copy looks like the original. A rename keeps the mark, and a copy made with `CREATE DATABASE ... TEMPLATE` has none. Every role can read it, and only the owner or a superuser can change it. **Nobody may comment on this database by hand.**

| Comment | Meaning |
|---|---|
| `agent-director v1 state=open` | In use. A space and `restored=<time>` may follow: the time of a restore that has been confirmed. Without it, the data may still come from a restore |
| `agent-director v1 state=loading` | A restore is filling the database and has not finished |
| `agent-director v1 state=locked since=<time> cause=<word> backup=<time or unknown>` | The data came from a restore that nobody has confirmed |

Times are UTC with microseconds (`2026-12-27T11:44:03.000000Z`). `database_mark.read` accepts only text that `database_mark.write` produces. `director-db upgrade` itself writes only `state=open`, also after a restore.

`director-db upgrade` reads the mark under the migration lock, after it has refused a schema that is ahead of the image and before it changes anything:

- **No mark, empty database:** it writes `open` before the first revision, so an install that dies half-way is not taken for a restored database.
- **No mark, but a schema:** it writes `open` once the schema is at head and the roles are checked, and logs `the database had a schema and no mark; marked it as open`. That happens after a restore from a dump, once for a database from before the mark existed, after somebody removed the comment, and for a database that was copied with `CREATE DATABASE ... TEMPLATE` or made without `director-db upgrade`.
- **`open` or `locked`:** it migrates and leaves the mark as it is.
- **`loading`:** refused with `DatabaseMarkError` (exit 1), because the data is incomplete. Restore the backup into a new database.
- **Any other comment:** refused with `DatabaseMarkError` (exit 1). The message gives the statement that shows the comment; it never prints the text. If a newer release has run on this database, that release may have written it, so deploy it again. If none has, save the text elsewhere, remove it as the owner with `COMMENT ON DATABASE platform IS NULL`, and let the migrator run again. Both statements run with `psql` in the owner's one-off pod (see "Running commands in the cluster"). The migrator runs at every start of a `unified-api` pod, so such a comment keeps the API down from the next restart on, even when no revision is pending.

Only `director-db upgrade` handles the mark. A direct `alembic upgrade` neither checks nor sets it, and the Vikunja database has none. The mark does not notice a copy of the whole server (a volume snapshot, a disk image, a point-in-time recovery), nor a dump that is loaded into a database that already has a mark: one whose tables were dropped, or an empty one that a failed first install left behind. Nor does it notice records that `director-db import` or `first-run-restore` brings into a marked database. It also does not show that a restore by hand stopped half-way: only `loading` says that, and the steps above do not write it.

To see it: `SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()`.

## Backup sets

`director-db backup` backs up the platform and Vikunja databases together, as one *set*. The decisions behind it are in [ADR 013](../../docs/adr/013-backup-and-restore.md). A set is independent of the pre-migration backup above, which stays the restore point of one upgrade. Nothing runs these commands on a schedule or restores a set yet; "Off-site copies" describes uploading a sealed set, and "Restoring a set" below says what is known so far about restore.

The work is split into two commands so that no process needs both a database login and what comes after it. In two containers that share the work folder, only the one of `dump` gets a login. In the one-off pod of "Running commands in the cluster", `seal` inherits the login of the pod and does not use it.

```sh
director-db backup dump --work DIR --installation NAME (--vikunja-credentials DIR | --no-vikunja)
                        [--vikunja-database NAME] [--lock-timeout SECONDS] [--dump-timeout SECONDS]
director-db backup seal --work DIR --out DIR [--keep-plain]
```

| Setting | Meaning |
|---|---|
| `PG*` | Server, TLS settings and owner login of the platform database (`dump` only) |
| `--vikunja-credentials DIR` | Folder with the files `username` and `password` of Vikunja's owner, as its Secret is mounted. The database `--vikunja-database` (default `vikunja`) is on the same server; a set from two servers is refused |
| `--no-vikunja` | Backs up the platform only. For an installation where the task tracker has never run: its database exists but is empty, and `dump` refuses it. If the tracker ran and was switched off, its database still holds data, so keep `--vikunja-credentials` |
| `--installation NAME` | Names the installation in the set and in its upload prefix: 1 to 40 characters of `a-z`, `0-9` and `-` |
| `PLATFORM_RELEASE` | The release that is deployed when `dump` runs, in the form of an image tag (`dump` only). `dump` must run from the image of that release; it refuses a platform schema that its image does not know, but cannot tell two builds with the revision `0001_baseline` apart (see "Restoring a set") |
| `DB_BACKUP_AGE_RECIPIENTS` | As for the pre-migration backup, but at least **two** different recipients: with a single one, a lost key makes every backup worthless (`seal` only) |
| `DB_BACKUP_SCRATCH_LIMIT_BYTES` | Optional size limit of the folder that the command writes: both dumps for `dump`, the encrypted files for `seal`. It does not count other files on the volume: if both folders share one, give `seal` the size of the volume minus the plain dumps. Without this variable the free space is the limit |
| `--lock-timeout` | Default 300. How long `dump` waits for a running migration, and for a table lock |
| `--dump-timeout` | Default 600. One budget for both databases, from the moment the migration lock is held: `pg_dump`, the digests and `pg_restore --list`. Exits `1` when it is spent. The backup's own queries notice within about 80 seconds that a server has disappeared without closing the connection; a `pg_dump` in that situation ends with the budget. A server that hangs while its machine still answers can hold `dump` beyond the budget, with plain files in place: end it with Ctrl-C or `SIGTERM`, which cleans up, and give a run without an operator a deadline of its own |

**`dump`** writes `platform.dump`, `vikunja.dump` and `facts.json` into the work folder (`0600`; the folder is created with, or set to, `0700`). A folder that another user owns, such as the root of an `emptyDir`, is refused, and so is a link: name a folder below it. Every process that uses the folders must run as the same user, and nobody else may be able to rename or replace them or a folder above them. In the one-off pod only one user runs, so folders below `/work` are fine. While one `dump` or `seal` uses a folder, another one with the same folder exits `75` and deletes nothing. Do not move or delete a folder while a command uses it: the command then ends with an error, and removes only its own files. A folder on a file system that cannot lock it is refused, and so is a work folder on a mount that does not keep permissions, where others could read the dumps. For each database it

1. locks every ordinary table of `public` with `ACCESS SHARE`, before its transaction takes a snapshot, because a table that is rewritten between the two would look empty, and exports that snapshot. It starts again when the set of tables changed meanwhile;
2. reads every sequence, then runs `pg_dump --snapshot` with the arguments of the pre-migration backup;
3. counts and hashes every table in the same snapshot (`agent_director_db/digests.py`), with fixed settings for everything that changes the text of a row;
4. checks the archive with `pg_restore --list`.

A row written meanwhile is in neither the dump nor the digest, so a database restored from the dump gives the same digests. `digests.compare` reports a missing or unexpected table, a different row count, or `content differs`, and never a stored value. Sequences do not follow a snapshot, so a value that is equal or higher is accepted. A digest finds loss and damage. It does not protect against somebody who forges a dump.

**Locks.** Writes go on during a backup; changes of the structure wait, and reads and writes of a table queue behind a change that waits for it. The platform database is read under the shared migration lock, like an export: a migrator waits for its own `--lock-timeout`, and `dump` waits for a running migration and exits `75` on expiry. Vikunja has no such lock, so a migration of its own that meets a backup waits for the table locks. `pg_dump` would then queue behind that migration, which waits for the backup, so it gives up after 10 seconds; the backup lets the waiting statement pass and takes a new snapshot. After five attempts it exits `75`. The 10 seconds do not cover a change to a sequence alone (`DROP SEQUENCE`, a rename): it and the backup wait for each other until `--dump-timeout` ends the backup. Vikunja migrates in several steps that nothing holds together, so a set that is taken while it upgrades can hold a half-finished migration. Do not run `dump` during an upgrade of the task tracker, or take another set afterwards. If a backup and a migration each hold a table that the other needs, PostgreSQL cancels one of them, which has to run again.

**`seal`** needs no database. It encrypts both dumps and `set.json` for every recipient into the output folder, which it also creates with, or sets to, `0700` where the file system allows that, and deletes the plain files, also after an error. After a success, each dump goes only when its encrypted file is on the disk. The plain files stay when the command never started its work (exit `2`, or a missing package), when another run uses one of the folders (exit `75`), and when the work folder is refused: fix the cause and run `seal` again. They also stay when the process is killed (see "Interruptions" below), or when a file cannot be removed, which is logged: then delete the folder, and run `dump` again if there is no finished set. `--keep-plain` leaves the dumps and `facts.json` after a success, for a check that restores them; whoever runs it deletes them.

A finished set in the output folder is replaced only when `seal` has found usable recipients, complete dumps and enough space for a new one. An error before that leaves the earlier set as it is, so upload a set only after `seal` has exited `0`. After a later error the folder holds none of the files, and the earlier set is gone as well. In an output folder that the command refuses, such as one of another user, it deletes nothing.

**Interruptions.** Ctrl-C, a closed terminal (`SIGHUP`), Ctrl-\ (`SIGQUIT`) and `SIGTERM` end both commands with exit `130`, `129`, `131` and `143` after the same cleanup, which no second signal but `SIGKILL` cuts short; a signal that is already ignored, as under `nohup`, stays ignored. A signal in the last moment either still undoes everything or comes too late and undoes nothing: the finished files then stay, for `dump` the plain ones, whatever the exit code. A process that is killed (`SIGKILL`), or is stopped before it has begun its work, cannot clean up. After a `SIGKILL` of `dump` alone, a `pg_dump` that it started runs on: it writes the plain dump and keeps its table locks. End it, or delete the pod, before the next run. A frozen command (`SIGSTOP`, Ctrl-Z) keeps its folders, so other runs exit `75`, and the plain files stay: `kill -TERM` and then `kill -CONT` end it with the cleanup. When `dump` is frozen, the server ends its session, and with it its locks, at the latest a minute after the time budget; a `pg_dump` that is frozen too keeps its table locks until it is ended. When the node of the command disappears, the server ends its sessions after about 80 seconds, but one that was just sending rows to `pg_dump` only when the operating system gives up, usually after about 15 minutes; `pg_terminate_backend` ends it sooner. After a power loss, plain files that a command had already deleted can be back, even after exit `0`: delete the work folder, in the one-off pod the pod. The next `dump` with the same work folder removes what is left there before it reads a setting, and the next `seal` replaces what is left in the output folder as soon as it starts to encrypt. `upload.json` is removed first and written last, so a folder without it holds no finished set. A killed `seal --keep-plain` can be repeated. The work and output folders must not contain each other.

| File | Content |
|---|---|
| `platform.dump.age`, `vikunja.dump.age` | The encrypted dumps |
| `set.json.age` | Encrypted. Installation, the server's `system_identifier`, time, platform release, PostgreSQL version and, for each database, its schema revision or Vikunja's newest migration, sizes, SHA-256 of the plain and the encrypted dump, the count and digest of every table, and the sequences |
| `upload.json` | The only readable file: the object prefix `<installation>/<system_identifier>/<UTC time>-<8 hex>/`, the time, and the SHA-256 and MD5 of the other files in upload order, `set.json.age` last. A set without `set.json.age` is incomplete |

`taken_at` in all JSON files is the clock of the pod just after the snapshot of the platform database. Vikunja is dumped after the platform, within the same time budget; the time of its snapshot is not recorded. All three have `version: 1`, and `backup_set.parse_facts`, `parse_set` and `parse_upload` refuse an unknown field or version.

Other exit codes are those of "Migrations and the `director-db` CLI". An error that only `pg_dump` meets, such as a refused connection, exits `1`.

**Restoring a set.** There is no command and no tested procedure for a whole set yet. The dumps are ordinary `pg_dump` archives: `platform.dump` loads like the one in "Restore (the only rollback)", and `vikunja.dump` like the one in [the chart README](../../charts/platform/README.md#restoring-the-task-tracker-database), with the `plain_sha256` from `set.json` in place of the value from the receipt line. Those two procedures do not cover the following:

- They delete the database that is there. First save the `backup s3://` line of a failed upgrade, stop the writers of both databases (step 3 of each procedure) and wait until their pods are gone. Then take a set, keep it outside the folder of step 2, and open it with your private key, before step 4. Start both again at the end.
- Encryption for a public key does not show who made a set. Before you decrypt anything, compare `upload.json` with the value that you kept, and then the SHA-256 of every `.age` file with `upload.json`. The digests in `set.json` do not prove it: whoever forges a set writes them too.
- Everything written after `taken_at` is lost. What was taken away or deleted after it comes back without a message: roles, memberships, revoked credentials, purged projects and runs.
- The installation must run the release that `set.json` names, or a newer one, with the role names from the time of the set. A set from before the first `v*` release needs exactly the build that it names, because `0001_baseline` was edited in place until then.
- After an interrupted load a database can be half filled, and `dump` does not notice that.

### Restore check

```sh
director-db backup check --work DIR [--max-bytes BYTES] [--lock-timeout SECONDS] [--timeout SECONDS]
```

`director-db backup check` restores the plain dumps that `backup seal --keep-plain` left in `--work` into a dedicated scratch database (`restore_check`) one database after the other, compares every table and sequence against `facts.json` (`digests.compare`), empties the scratch database again, and deletes the plain files.

| Setting | Meaning |
|---|---|
| `PG*` | Server, TLS settings, scratch database (`restore_check` or `restore_check_<suffix>`) and its non-superuser owner role (`restore_check` or `restore_check_<suffix>`). Any live database name, live role, superuser/privileged role, or database carrying an `agent-director v1` mark is refused before any DDL runs |
| `--work DIR` | Private folder written by `backup dump` and kept by `backup seal --keep-plain`. Plain files are deleted on success, non-retryable error and signal interruption, and kept on retryable exit `75` failures |
| `--max-bytes BYTES` | Default `2147483648` (2 GiB). Refuses a database or dump above this size so the scratch copy does not fill the shared database volume |
| `--lock-timeout SECONDS` | Default `300`. How long to wait on the scratch database's session advisory lock (`RESTORE_CHECK_LOCK_KEY`); exits `75` on expiry |
| `--timeout SECONDS` | Default `1200`. One time budget for restoring and hashing every database in the set; exits `1` on expiry |

Before loading, the check revokes `PUBLIC` access on the scratch database (`REVOKE ALL ON DATABASE ... FROM PUBLIC`) and empties it with `DROP OWNED BY <scratch_role> CASCADE`, so leftovers from an earlier killed run do not disturb the next check. Each archive is loaded through `restore_load.load(..., privileges=False)` (`pg_restore --no-owner --no-privileges --exit-on-error` with the shared archive filter, never `--create`, `--clean` or `--role`), then hashed with `digests.snapshot_digests` and compared with `facts.json`. Size violations exit `1` before connecting to the scratch database (after deleting the plain files); differences and damaged or truncated archives exit `1` after emptying the scratch database and deleting the plain files. Retryable lock timeouts and transient database errors exit `75` and keep the plain files so the check can be retried.

On success, the check records its result in the scratch database's comment (`COMMENT ON DATABASE <scratch> IS 'agent-director restore-check v1 status=ok checked_at=<UTC> taken_at=<UTC> databases=<names>'`, readable cluster-wide from `pg_shdescription` without connecting to `restore_check`) and appends the same summary line to `/dev/termination-log`.

### Off-site copies

```sh
director-db backup upload --from DIR --tier {recent,daily} --credentials DIR
                          [--monthly-credentials DIR] [--endpoint URL] [--region REGION]
                          [--bucket NAME] [--monthly-bucket NAME] [--ca-bundle PATH]
                          [--proof {sha256-echo,etag-md5,content-md5-only}]
                          [--if-none-match | --no-if-none-match] [--storage-class CLASS]
                          [--timeout SECONDS]
director-db backup probe-target --credentials DIR --bucket NAME
                                [--read-credentials DIR] [--endpoint URL]
                                [--region REGION] [--ca-bundle PATH] [--timeout SECONDS]
```

Both commands need no database (`PG*` variables are neither read nor required) and import `agent_director_db/offsite.py` lazily so the other CLI commands do not load the `ops` extra. Both accept `--endpoint` (default `$DB_BACKUP_S3_ENDPOINT`, must be `https://`), `--region` (default `$AWS_REGION` or `us-east-1`), and `--ca-bundle` (default `$AWS_CA_BUNDLE`; when omitted, the system trust store is used). `upload` also reads `$DB_BACKUP_OFFSITE_IF_NONE_MATCH` (`true`/`false`/`1`/`0`/`yes`/`no`) when neither `--if-none-match` nor `--no-if-none-match` is passed.

**Object naming and tiers.** `upload` reads `upload.json` from `--from` and uploads every listed file in exact manifest order, with `set.json.age` last, under `<installation>/<system_identifier>/<UTC time>-<8 hex>/`.

- `--tier recent` uploads to `--bucket` (default `$DB_BACKUP_BUCKET`) only. Passing `--monthly-bucket` or `--monthly-credentials` is refused.
- `--tier daily` uploads to `--bucket` (default `$DB_BACKUP_BUCKET`) and requires both `--monthly-bucket` (default `$DB_BACKUP_MONTHLY_BUCKET`, which must differ from `--bucket`) and `--monthly-credentials` on every run, even on UTC days 4 through 31. When `taken_at` in `upload.json` (in UTC) falls on day 1, 2, or 3, a second copy is also uploaded to the monthly bucket.
- With `--if-none-match` enabled, the monthly prefix becomes `<installation>/<system_identifier>/<YYYY-MM>/` and `If-None-Match: *` is sent only on `set.json.age` (never on `recent`, `daily`, or dump files). An interrupted upload therefore never poisons a prefix; once all dumps are verified and uploaded, a `412 PreconditionFailed` on attempt 1 of monthly `set.json.age` skips overwriting the existing monthly commit (`skipped-existing`), while a `412` on any retry attempt (`>= 2`) always fails. Because days 2 and 3 still upload dump objects before `set.json.age` returns `412`, this mode requires versioning and Object Lock on the monthly bucket (so day 1's locked versions remain intact for version-aware restores) and does not save dump storage on days 2 and 3 under a write-only key.
- With `--if-none-match` disabled (the default until measured), the monthly copy uses the normal `<UTC time>-<8 hex>/` prefix, so up to 3 separate monthly copies are kept per month (UTC days 1, 2, and 3) — up to 3× monthly bucket storage over the 365-day lock window.

**Proof of success.** `--proof` (or `$DB_BACKUP_OFFSITE_PROOF`) controls how a `PutObject` 2xx response is verified:

- `sha256-echo`: requires the server to echo a `ChecksumSHA256` matching the SHA-256 sent.
- `etag-md5`: requires a single-part ETag (after stripping one optional pair of surrounding double quotes and lowercasing, containing no `-`) matching the MD5 of the uploaded bytes.
- `content-md5-only`: accepts a bare 2xx response without an echoed checksum or matching ETag. Use it only if a target offers nothing stronger and is proven (for example by `probe-target`) to refuse a wrong `Content-MD5`.

**Backblaze B2 profile.** Provider-specific S3 defaults live in `OffsiteProfile` / `B2_DEFAULT_PROFILE` in `agent_director_db/offsite.py`. Defaults marked *not measured yet* are conservative placeholders until measured against a real Backblaze B2 bucket with `probe-target`:

| Field | Default | Status |
|---|---|---|
| `proof` | `etag-md5` | not measured yet |
| `if_none_match` | `False` | not measured yet (avoids partial `<YYYY-MM>/` collisions across days 1–3) |
| `max_single_put_bytes` | `5 * 1024**3` (5 GiB) | S3 single-request `PutObject` limit |
| `part_size_bytes` | `100 * 1024 * 1024` (100 MiB) | not measured yet (intended multipart part size for future large sets; B2 and S3 allow at most 10,000 parts) |
| `timeout_s` | `600.0` | not measured yet (one deadline shared by all files and targets in a run) |
| `connect_timeout_s` | `10.0` | not measured yet (per-socket connect timeout) |
| `upload_attempts` / `upload_backoff_s` | `3` / `1.0` | shared with `agent_director_db/backup.py` |
| `storage_class` | `None` | optional override via `--storage-class` or `$DB_BACKUP_OFFSITE_STORAGE_CLASS` |
| `lock_days_recent` / `lock_days_daily` / `lock_days_monthly` | `2` / `30` / `365` | bucket retention lock period defaults |
| `required_write_capabilities` | `("writeFiles", "listAllBucketNames")` | documented upload key capabilities |

**Credentials and folder checks.** `--credentials`, `--monthly-credentials` and `--read-credentials` each name a directory holding two regular files: `accessKey` and `secretKey` (each one printable UTF-8 line, at most 1024 bytes). Symlinks are allowed inside credential directories so Kubernetes Secret mounts (via `..data`) work. Values are hidden from `repr` and never appear in logs, error messages or stdout.

`--from` may be mounted read-only. `upload` opens it with `O_DIRECTORY | O_NOFOLLOW`, requires it to belong to the invoking user, and holds a non-blocking exclusive `flock` on it for the run. Before uploading anything, it reads `upload.json` (at most 64 KiB) and refuses unexpected or missing files, non-regular files or symlinks, empty files, files larger than `max_single_put_bytes`, files that do not start with the `age` v1 header (`age-encryption.org/v1\n`), and SHA-256 or MD5 mismatches against `upload.json`. On success, it logs and appends a summary line (`offsite upload tier=<tier> <role>:s3://<bucket>/<prefix>(<count>|skipped-existing) ...`) to `/dev/termination-log`.

**Measuring a B2 target (`probe-target`).** Run this one command against a throwaway bucket (for example, one with a 1-day Object Lock) once a Backblaze B2 account exists to measure its S3 checksum, `If-None-Match`, write-key, and Object Lock behaviour:

```sh
director-db backup probe-target --endpoint https://<s3-endpoint> --bucket <throwaway-bucket> \
  --credentials <write-key-dir> [--read-credentials <read-key-dir>]
```

`--bucket` is required explicitly and never falls back to `$DB_BACKUP_BUCKET`. The probe writes under a unique `probe-<UTC>-<8 hex>/` prefix, scopes all list calls to that prefix with `MaxKeys=10`, and checks valid `Content-MD5` upload, versioning (`VersionId`), ETag-vs-MD5, wrong `Content-MD5` refusal, `ChecksumSHA256` echo, `If-None-Match: *` behaviour, write-key denial of list/get/delete-version, overwrite plus delete-by-name, and (with `--read-credentials`) whether the original `v1` version survived intact. It prints a sanitized JSON `ProbeReport` to stdout (no credentials, raw responses, `str(exc)`, or payload bytes) including `recommended_proof`, `recommended_if_none_match`, and `passed`.

**Exit codes.** `0` on success (`probe-target` exits `0` only when `passed` is true), `1` on error (configuration, verification, upload failure, timeout budget expiry, or `probe-target` reporting `passed: false`), `2` on invalid arguments (argparse), `75` (`EX_TEMPFAIL`) when another command holds the `flock` lock on `--from`, and `129` (`SIGHUP`), `130` (`SIGINT`), `131` (`SIGQUIT`) or `143` (`SIGTERM`) when interrupted by a signal.

## Identity schema

The baseline's identity section creates these tables. `project_areas`, whose model is also in `models/identity.py`, is created with the accounts and described under "Outside accounts and areas". Every id is a TEXT `<prefix>-<cuid2>` with a named `id_format` CHECK built from the registry.

| Table | Purpose |
|---|---|
| `users` | The owner principal: `login` (unique, lowercase, not empty, no whitespace at either end, no `/`, never id-shaped), `display_name`, `is_active`, `is_break_glass`, `platform_role` (`admin`, `operator` or `viewer`, default `viewer`) |
| `user_identities` | One external identity per `(surface, tailnet, external_id)`, mapped to a platform user. `owner_id` is the owning principal and `user_id` the mapped user, and the two are independent: several identities of different users can sit under one owner, so no CHECK ties them. A `tailscale` identity needs a `tailnet` in normal form (lowercase, non-empty, no whitespace, no trailing dot) and no other surface may have one. `cli` and `tailscale` external ids are lowercase |
| `projects` | Unique `slug` per owner; `state` and `archived_at` agree; `validation_pipeline` is a JSONB array of `{"command": str}` in execution order; four auto-advance flags and no publish flag |
| `project_members` | Composite key `(project_id, user_id)` and a `role` (`admin`, `member`, `observer`); no id |
| `repo_bindings` | An ordered set per project: unique `(project_id, slug)` and a deferred unique `(project_id, position)`, so positions can be swapped in one transaction |

**Owner scoping.** Every row carries `owner_id` (`NOT NULL`, references `users.id`) except `users`, which is the owner principal. A project reference is the composite foreign key `(owner_id, project_id)` to `projects (owner_id, id)`, so a row can never point at another tenant's project. Foreign keys to `projects` and `users` are `ON DELETE RESTRICT`.

**Id-shaped text is refused.** `users.login` and every column with the shape of a slug (`slug`, a `provider` of an integration or an outside account, the `name` of a tool binding or requirement, `workflow_nodes.node_key`) carry a CHECK that refuses `<registered prefix>-<24-character cuid2 body>`, so a human name can never be mistaken for an id. The CHECK is frozen as a literal in the baseline; registering a prefix later needs it rewritten (in place before the first release, in a forward revision after), and `test_catalog_matches_models` fails until it is.

**A login holds no slash.** `<owner login>/<slug>` names a project on the command line and in a bundle's manifest. The CHECK `ck_users_login_format`, the ORM rule (`register_login`) and the bundle model refuse the same values.

**Text rules do not depend on the locale.** "Whitespace" is what Python's `str.isspace` accepts, listed character by character in the CHECK, and "lowercase" uses the built-in `pg_unicode_fast` collation, so the database and Python give the same verdict on every server. A text that must not be blank needs a character that is not whitespace. The catalogue and OpenAPPA tables, `data_areas` and `outside_accounts` follow the contracts rule instead, where only space, tab, CR and LF count as blank.

**`repo_bindings.clone_url`** must start with `https://` or `ssh://`, may not carry an `https` userinfo or an `ssh` userinfo password, and may not contain `?`, `#`, a backslash, whitespace or a control character. Host and address checks (SSRF) are application validation.

## Outside accounts and areas

An outside account is who an agent acts as in another service. It is not a sign-in to the platform (`user_identities`), and it holds no secret: a credential names its account. The decision and the rejected designs are in `docs/adr/015-outside-accounts.md`. **Nothing uses an account yet**, because nothing calls a tool yet: the database stores who may use what, and the code that sends a credential has to check it again on every call.

| Table | Purpose |
|---|---|
| `data_areas` | A kind of data that is kept apart from others, such as work or personal: `slug` (unique per owner) and `name`. None is created automatically. `id` and `owner_id` are immutable |
| `outside_accounts` | `slug` (unique per owner), `name`, `provider` (the service, with the shape of a slug), `kind` (`person`, `bot`, `service_account`), `represents_user_id` (set exactly for a `person`) and `area_id`. Of these only `slug` and `name` can change: an account that moves to another area is a new account, so data that was read with the old one keeps its label |
| `project_areas` | The areas of a project, keyed by `(project_id, area_id)`; no id. A project without one can bind no account. A project with more than one is a **mixed project** |

**Who owns an account.** `owner_id` is the tenant that keeps the row, as everywhere. `represents_user_id` is the person a `person` account belongs to, who may be another user. The database stores whom an account represents and does not limit who binds it.

**Provider.** `integrations.provider` names the service whose account the tool signs in with. A tool without one takes no account. It is a claim of the tool's author, not a proof. Only a `platform_mcp` integration may have one, with either transport, so a tool in the sandbox never gets an account or a credential. It can be set once, because a toolkit may add it later, and then never changes; a tool with a wrong provider needs a new integration. An override may name another provider than the global that it overrides, or none: the rules below look at the integration that the project binds.

**What an integration binding may name.** Triggers hold these rules, also under concurrency:

- Without an `account_id` it has no credential.
- The account's `provider` is the integration's.
- The credential, if any, belongs to that account (`credentials.account_id`, immutable).
- The project has the account's area.

An account without a credential is allowed: such a binding waits for one and cannot be used. Nothing may pick another credential of the account for it. Rotation replaces the secret behind the same credential row, so bindings are not touched.

**Other rules.** A project credential needs an account, and the account's area on its project. A credential with an `integration_id` needs an account, and one of the integration's provider. No binding could use such a credential otherwise, and its columns are fixed, so nothing could repair it. The provider is therefore set before a credential is made for the tool. A model deployment refuses a credential that belongs to an account, because one person's credential would serve every project through the model, and so also one that was made for an integration, which always has an account. An area cannot be taken from a project while a binding or a project credential there uses an account of it.

**Where the rows come from.** Only a bundle import, or code that uses the models, creates accounts, areas and credentials; no route and no other command does so yet. The order that satisfies every rule is: area, project area, account, the tool's provider, credential, binding. A bundle or a dump holds no secret, so after an import or a restore into another cluster `credential_set` is true before the Secrets are back: store each again under its credential's id. A project purge deletes the project's credentials and project areas; its accounts and areas belong to the owner and stay, with whom they represent.

**Lock order for writers.** The triggers read the credential, the account, the integration and the project's area in that order, each `FOR KEY SHARE`. A binding of an override then locks the global that it overrides, `FOR NO KEY UPDATE`, and the foreign key checks lock the project and the owner's `users` row at the end. A session that removes an area locks the `project_areas` row `FOR UPDATE` first, so it waits for a binder that has not committed. The guarantee holds at `READ COMMITTED`, the default.

## Catalogue schema

The baseline's catalogue section creates the catalogue definitions and the per-entity project bindings (a definition is owned by a user and never carries a `project_id`; a binding row makes it available to a project).

| Table | Purpose |
|---|---|
| `integrations`, `logical_models`, `instruction_profiles`, `variants`, `agents`, `blocks`, `workflows` | Definitions: `slug` (unique per owner, never id-shaped), `name`, `description`, `is_global`, `overrides_id`, versioning, seed and import columns. An integration also has an optional `provider` (see "Outside accounts and areas"). The enums (`IntegrationKind`, `IntegrationAccess`, `InstructionCategory`, `BlockKind`, `WorkflowNodeKind`, `TransportKind`) are re-exported from `contracts.enums` |
| `credentials` | Metadata only, scoped `global` or `project` (`id`, `owner_id`, `scope`, `project_id`, `integration_id` and `account_id` are immutable). `integration_id`, when set, names the one integration the credential was made for. `account_id` names the outside account it signs in as. Only a global one can be without, for a secret that is nobody's account, such as the key of a model provider. `secret_name` is `GENERATED ALWAYS AS (id) STORED`, the name of the Kubernetes Secret, and cannot be written. No column holds secret bytes |
| `model_deployments` | The ordered deployments of a logical model: `provider`, `upstream_model`, an https `api_base`, `query_params` (only with `api_base`), `extra_body` and an optional global credential that belongs to no account and to no integration |
| `agent_instruction_profiles`, `agent_variants`, `block_integration_requirements`, `workflow_nodes`, `workflow_edges` | Ordered or required references. The first three are composite-key join tables with no id. A block's requirement is keyed by `(block_id, name)` and holds the integration and the `access` the block needs, so a block may require one integration under several names. An edge cannot join nodes of two workflows |
| `project_<entity>_bindings` (one per `BINDING_ENTITIES` entry) | One table per entity, each listed in `BINDING_ENTITIES` and importable as `Project<Entity>Binding` from `models/bindings.py`: `auto_created`, a guarded `config`, and `UNIQUE (project_id, <entity>_id)`. An integration binding has a required `name` with `UNIQUE (project_id, name)` in place of that rule, an `access`, an optional `account_id` and `credential_id`, and the generated `credential_set` |

**Override rule.** A definition may override a global definition of the same name (`overrides_id`). Triggers keep the rule true under concurrency: the target must be global with the same name, an overridden definition cannot change its `name` or `is_global`, and a project cannot bind two different overrides of one global. Each locks the target row before its dependants. A binding needs its definition to exist first (`23503`), and the `id` of a definition never changes, so neither the order of writes within a statement nor an exchange of ids gets around the rule.

**Named tool bindings.** A project may bind one integration several times, each time under another `name` and with its own `access`, config, account and credential. `name` has the shape of a slug, is never id-shaped and is never `platform`, which is reserved for tools the platform provides; the requirement of a block follows the same rules. When nobody chooses a name, a writer uses `default_binding_name` (`models/bindings.py`): the integration's slug, or for an override the slug of the global it overrides. `access` is `read` (the default) or `change`, as in `contracts.enums.IntegrationAccess`. It is stored and exported, but **nothing enforces it yet**, because nothing calls a tool yet.

**How a requirement finds its binding.** The code that starts a run follows these steps; the database does not check them.

1. Take the project's binding with exactly the requirement's name. Only if there is none, and the name is the required integration's own slug (the short form), take the binding named `default_binding_name` of that integration. The two differ only for an override, which is bound under its global's slug.
2. The binding's integration must be the required one or an override of it.
3. If it binds a global and the project also binds an override of that global, stop: the setup is ambiguous.
4. The binding's `access` must cover the requirement's: `change` covers both, `read` only `read`.
5. If the binding's integration has a `provider`, the binding must have an account and a credential. Its `credential_set` says both, because a binding without an account cannot have a credential. The worker role can read that column, but not which account or credential it is, nor whether the credential was revoked or its Secret exists: the code that sends it checks that.

Anything else stops the run before it starts and names every requirement that is not met. A binding is never chosen because it is the only one that fits.

**Credential scope.** An integration binding may use a global credential or a project credential of its own project, and only one that belongs to the binding's account; a model deployment may use only a global credential without an account (and so without an `integration_id`), because a logical model is shared across projects. The credential must exist first (`23503`), also when one statement writes both.

**Credential and integration.** A credential with an `integration_id` may be bound only to that integration; one without is not tied to an integration. The rules for scope and account hold for both. An override is a different integration here, in both directions: it has its own transport, so a credential made for the global definition would be sent to the address the override names. An override that needs a secret has a `provider` of its own and gets a credential of its own, or one without an integration, that belongs to the binding's account. Both sides are closed on `UPDATE`: the binding is checked again when its integration or credential changes, and a credential's `integration_id` is immutable.

**The slug of a logical model** cannot look like a generated key (`sk-` and 20 random characters, for example), because a slug is stored and exported in clear and the model catalog would show such a model only as `redacted-slug`. For that reason it cannot be `redacted-slug` either. The write path and the import refuse it with the rule of the API (`contracts.catalog.is_accepted_slug`); the database holds no CHECK for it, so a plain SQL write is not covered.

**Minimum children.** A logical model needs one deployment and a workflow one node. A CHECK cannot count rows, so deferred constraint triggers (`make_min_children`) check at commit: a parent inserted with its children, every child replaced in one transaction, and a parent deleted with its children all pass. The check finds the parent by its id at commit, which is one reason that id is immutable. Fixtures must insert a deployment or node with each parent.

**Limits.** Apart from most limits inside JSONB, every contracts cap, minimum and URL rule has a database counterpart: non-blank names and bodies, length caps (256, 2048, 4096 and 65536 characters), `blocks.command` through the `agent_director_command_ok(jsonb)` CHECK function (1 to 64 elements, a non-blank first element, 4096 characters each; `create_check_function` also grants it to every runtime role), endpoint URLs on `api_base` and `integrations.transport ->> 'url'`, and the slug and not-an-id CHECKs on every column with the shape of a slug (see "Id-shaped text is refused"). The other limits inside JSONB (tool references, `query_params`, a block contract's `required_inputs`, the transport's `command` and `image`) are enforced by `validate_row`. The reserved integration slug `platform`, a logical model's slug that looks like a generated key and an edge `condition` that does not parse are refused by the write path and have no CHECK. The URL patterns come from `contracts.definitions` and the other limits are literals, so the boundary test (`test_models_catalogue.py`), which runs each value through the database and the contracts model, is their drift guard. The baseline holds every pattern as a literal.

### Write-time validation

`models/config_schemas.py` registers a validator for each JSONB column (`register_config_schema`, `register_row_schema`) and a rule for text columns (`register_slug`, `register_login`, `register_text_rule`). `validate_row(model, values)` applies them and returns the row with each JSONB value in canonical form (`TypeAdapter.dump_python(value, mode="json", by_alias=True)`). A mapper listener calls it for ORM writes. A Core or bulk writer must call it before the first statement: only the ORM listener runs on its own.

- The `clone_url` and not-an-id rules also run in Python, so a rejected value never reaches PostgreSQL.
- **Catalogue validators.** `IntegrationTransport`, `BlockContract` and `ToolScope` come from `contracts.definitions` and also reject credential-shaped values. `workflow_nodes.parameter_overrides` is a `JsonPassthrough`. `model_deployments` is validated as a whole row (`DeploymentRow`, with `provider`, `upstream_model`, `api_base` and `cache_enabled` as inputs) so that `query_params` needs an `api_base`, and its `query_params` values are scanned for credential-shaped tokens; `extra_body` is not. Binding `config` is `IntegrationBindingConfig` for integrations and `EmptyBindingConfig` (only `{}`) elsewhere.
- **Text rule.** A text column of a catalogue table, the `name` of a data area or an outside account, and `blocks.command`, that is wholly a URL with userinfo is refused, so an exported bundle never fails to import because of one. A URL inside longer text and `git@host:path` are accepted. The error names the column, never the value.
- **Rows stored under an older rule.** Validation runs when a row is written, not when it is exported. A row that was written before a rule existed, or with raw SQL, can break it: for example an agent with a bare tool name such as `read_file`, an integration with the slug `platform`, a logical model whose slug looks like a generated key, or an edge whose `condition` is free text. The export does not check these rules: it writes such a row as it is, and the import then refuses the bundle and names the kind and position of the first such row, for example `agents[0]`. No migration rewrites it, because a bare name, for example, does not say which integration and major version it means, and free text does not say what it compares: correct the row in the source database and export again.
- `RowValidationError` carries the column, a location of indices and declared field names (`*` for any other key), and a fixed message. It never holds a value or an undeclared key, and its `__cause__` and `__context__` are `None`.
- A JSONB value nested deeper than 48 levels is refused before Pydantic sees it, so a saved row always fits the export's 64-level cap. The check is iterative. PostgreSQL has no counterpart: a writer that skips `validate_row` can store a deeper value, and the export then refuses it at its own cap.
- A JSONB value may hold only dicts with text keys, lists, tuples, text, finite numbers, booleans and null. Anything else (`nan`, an infinity, bytes, a set, a key that is not text, any other object) is refused, because Pydantic would convert it after the guard has looked at it. Text with a NUL or a lone surrogate is refused too, because PostgreSQL cannot store it.

### Rules for writers

- **`updated_at`.** The `Timestamps` mixin sets `created_at` and `updated_at` from the database on insert, and `updated_at` advances on an ORM `UPDATE` only (SQLAlchemy's `onupdate`). There is no trigger, so a raw SQL, Core or bulk `UPDATE` must set `updated_at` itself, or the row keeps its old time. An explicit value (an import) wins.
- **Allowed years.** Every table with a timestamp column has a CHECK `ck_<table>_times_representable`: each time lies in the years 2 to 9998 in UTC. PostgreSQL also stores `infinity` and years that a Python `datetime` cannot hold, and one such value makes every read of its row fail, the export included. The years at both ends are left out because a session time zone can move a time there out of Python's range. A bundle time has the same limits.
- **Ids are `COLLATE "C"`.** Every id column and every column that holds an id is `TEXT COLLATE "C"` (`base.IdText`), so ids order bytewise on every server locale and the primary-key and foreign-key indexes serve `ORDER BY id` as written. A new column that holds an id uses `IdText`, and a query that orders ids needs no `COLLATE` clause. A catalog test fails for an id column of another collation.
- **Foreign-key indexes.** Every foreign key into a table that a purge deletes from is covered by an index whose leading columns are the referencing columns, so a purge's `DELETE` does not scan the child table once per deleted row. A catalog test (`test_fk_indexes.py`) fails for one that is not, and an allowlist names the few foreign keys on tables that hold a handful of rows per project or owner, each with its reason.
- **Raw SQL inserts** pass `id` (there is no database default) and run the same checks the ORM would; see "Write-time validation".

## Running the database tests

The tests need the PostgreSQL 18 binaries from `mise.toml` (`github:theseus-rs/postgresql-binaries`):

```sh
mise install --locked
mise exec -- uv run --locked --no-sync pytest libs/db/tests/unit -n 0 -q
```

The plugin in `libs/db/tests/pg_plugin.py` (registered by the root `conftest.py`) starts one server in the controlling pytest process before collection whenever `libs/db/tests` or `apps/core/tests` is in the pytest arguments, listens on `127.0.0.1` at an ephemeral port, resolves the binaries by absolute path with `mise where`, creates the `platform`, `platform_app`, `platform_worker` and `platform_probe` roles, and removes everything when the run ends. Each xdist worker gets its own database, `test_<worker>_<random>`, and the `db_env` fixture yields `PG*` mappings for the owner, app, worker and probe roles, plus `superuser` (the `postgres` role). Runner, migration, CLI and worker tests use the function-scoped `fresh_db` (an empty `platform`-owned database), `migrated_db` (a clone of a head-migrated template) and `scratch_db` (a second empty database) fixtures, which yield the same mappings.

Where the server runs depends on the platform:

- **Linux, CI included:** on the host, with its data under `.cache/pytest/pg18/<run-id>/`.
- **macOS:** in a Docker container (the image in `libs/db/postgres-test-image.txt`) with its data on a tmpfs. A full run creates and deletes several hundred thousand database files, and on the host endpoint security and file-sync software process each one. The container is capped at 1.5 GB of memory, has no access to host files, and takes connections only through its port on `127.0.0.1`. It stops and removes itself when the pytest process that started it ends, also after `kill -9`. The first run pulls the image.
- **macOS without a usable Docker:** on the host, as on Linux. The `PostgreSQL test server` line at the end of the pytest output says why the container was not usable. Without `-q`, the pytest header says where the server runs on every platform.

A server in the container sees every client under the address of Docker's gateway, not `127.0.0.1`, so a test that checks an address compares it with `pg_server.client_addr`.

### Test data

`seed_definitions` and `seed_records` in `tests/unit/fixtures/` fill every table. The round-trip and restore tests compare those rows, so they prove nothing about a column that is NULL or has its default in every row, or about an allowed value that no row has. Both values of a boolean are allowed values. `test_seed_coverage.py` fails for both. Give a new column or value a row; the archived project `omega` holds the ones that the other projects have no use for. `fixtures/unseeded.toml` lists the values that no valid row can hold, each with its reason, and an entry fails the test when the seed has the value or the database would accept it. The import provenance columns are not checked, because only an import fills them.

## Specification ladder schema

The baseline's spec section creates the tables that carry a task up the specification ladder. Every row is owned by a project: `(owner_id, project_id)` references `projects (owner_id, id)`, and each child references its parent through `(project_id, <parent>_id)`, so a child can never point at a parent in another project.

| Table | Purpose |
|---|---|
| `tasks` | Id `task-<cuid2>`, generated client-side with no server default, so a root task sets `lineage_root_id` to its own id in one `INSERT` (a raw SQL insert must pass `id`). `task_origin` (`operator`, `external_event`, `schedule`, `supervisor`, `agent`) is separate from the `origin` import-provenance column. Only `operator`, `external_event` and `schedule` tasks may take a `workflow_profile` other than `full` (`supervisor` and `agent` tasks must use `full`), and a trigger blocks downgrading an `external_event` or `schedule` task from `full` to a lighter profile (a light task may still escalate to `full`). The database cannot see whether a workflow is read-only; enforcing that `external_event` and `schedule` tasks use a light profile only for read-only workflows is not implemented here and belongs to standing task intake. `parent_task_id` and `lineage_root_id` are composite foreign keys; the root reference is `DEFERRABLE INITIALLY DEFERRED` so a root can reference itself. `id`, `lineage_root_id`, `task_origin`, `project_id` and `parent_task_id` are immutable. Four nullable `auto_advance_*_override` booleans inherit the project flag when `NULL`, and `auto_advance_overridden_by_user_id` is set exactly when any is non-null. `workflow_profile_overridden_by_user_id` is an optional reference to the user who set the profile. There is no publish override |
| `spec_artifacts` | One revision of a rung (`questions`, `research`, `design`, `outline`, `plan`); a revision is a new `seq` (1 to 99, `UNIQUE (task_id, seq)`), never an update. Every row is `artifact_class = 'result'`. `shadow_repo_path` must equal `task_id/NN-kind-slug.md`. `content_sha256` is 64 lowercase hex characters. `auto_advanced` and `auto_advanced_actor_kind` are the only columns that may change, once, from false to true |
| `spec_artifact_phases` | Typed outline frontmatter (`change_class`, `door_class`), keyed by `(artifact_id, position)` with no id of its own. Indexed on `(project_id, artifact_id)` for the project purge |
| `spec_artifact_approvals` | A human or virtual developer approves an artifact, or revokes an approval, on a `ClientSurface` (`ui`, `cli`, `acp`, `slack`, `api`, `break_glass`). `action` is `approve` or `revoke` and has no default. A human row names its user (see "Approvals and revokes") |
| `phase_transitions` | `from_phase` to `to_phase` over `LadderPhase`, with the actor, the optional gated artifact and run, and the auto-advance basis. The gated artifact belongs to the transition's task (a composite foreign key). A transition to `publish` is auto-advanced only on the `graduation_6_7b` basis. `run_id` is a composite foreign key `(project_id, run_id)` to `runs (project_id, id)`, and a run that has a task must have this one (a trigger). A run without a task, an interactive one, may move any task of its project: the schema cannot tell which it worked on |

**Append-only.** `spec_artifacts`, `spec_artifact_phases`, `spec_artifact_approvals` and `phase_transitions` are append-only: the app role has no `UPDATE`, `DELETE` or `TRUNCATE`, and a trigger stops the owner role as well. The one exception is the artifact's auto-advance record, a column-level `UPDATE` grant whose trigger accepts only the false-to-true change of those two columns and nothing else in the row.

**Lineage.** A trigger on `INSERT` requires a child task's `lineage_root_id` to equal its parent's. It locks only the parent row, `FOR KEY SHARE`, the lock the foreign key check takes too: a concurrent delete of the parent makes the insert wait and then fail, and an update of other parent columns does not block it. A missing parent raises `23503` in the trigger itself, because the foreign key is checked only at the end of the statement and a multi-row `INSERT` listing a child first would otherwise skip the root comparison (a wrong root, or a two-row cycle). A multi-row `INSERT` must therefore list a parent before its children; a root mismatch raises `P0001`. Because the parent pointer and the root are immutable, the compared value cannot change under a stored child.

**Provenance.** Every table carries the import provenance columns. The `effective_spec_artifact_approvals` view (`security_invoker`, `SELECT` only for the app role) lists only `origin = 'native'` approvals that are in force, so an imported approval is never a fresh attestation.

**Approvals and revokes.** A revoke ends every approval the same approver made of that artifact up to and including its own `decided_at`; approving again later counts again. The approver of a human row is `user_id`. A virtual developer has no identity in this table, so all virtual developers are one approver: any of them revokes what any of them approved. A human's revoke never touches a virtual developer's approval, nor the other way round. At equal times the revoke wins, so a tie, such as both rows written in one transaction with the default time, reads as not approved. A native revoke without an approval by that approver at or before its time is refused (`P0001`). An imported approval satisfies that, so an approver can withdraw one: it was not in force anyway, and the row records the withdrawal. An imported revoke is not checked (a restore writes rows in id order) and withdraws nothing, in line with the rule that imported rows have no effect.

## Runs, decisions and the audit trail

The baseline's runs-and-audit section creates the execution records and adds the `(project_id, run_id)` foreign key to `phase_transitions`.

| Table | Purpose |
|---|---|
| `runs` | Id `run-<cuid2>`. One execution in a project: an optional task, an optional fork parent (`parent_run_id`, same project, never itself), an optional workflow with the `workflow_version` it had at dispatch (both set or both empty), the Temporal workflow and run ids (`UNIQUE` together), `status` (`RunStatus`), `current_node_key`, a `state_object_key` for offloaded state, `started_at` and `ended_at`. A terminal status (`succeeded`, `failed`, `cancelled`) and `ended_at` go together. A run is mutable, but `id`, `project_id`, `task_id`, `parent_run_id`, the Temporal ids, `workflow_id`, `workflow_version`, `workflow_profile` and `started_at` are immutable. A fork parent must be stored first: a trigger raises `23503` for one that is not, so a multi-row `INSERT` lists a parent before its children, and with the immutable pointer the parents of a run never form a cycle |
| `run_events` | Id `event-<cuid2>`. The ordered event stream of a run: `seq` (bigint, `UNIQUE (run_id, seq)`, allocated by the writer), `event_type` (`RunEventType`), `node_key` (a step path of 1 to 5 slash-separated slugs), a validated `payload` object (`RUN_EVENT_PAYLOADS[event_type]`, capped at 64 KiB of its text form: `octet_length(payload::text) <= 65536`, which does not depend on compression, so a restore accepts what was accepted once; a larger payload or the encrypted detail of a failure goes outside the database behind `payload_object_key`). Append-only. Indexed on `(project_id, run_id)` (`ix_run_events_project_id_run_id`) so a project purge and a project-scoped export read only that project's events, besides the primary key and the two unique constraints |
| `decisions` | Id `decision-<cuid2>`. A durable decision of a `DecisionKind` about a subject, with `outcome`, a required, non-blank `reason`, the actor (a human names a user), the `ClientSurface`, and an optional run of the same project. `project_id` is empty for a global decision, which can name no run. `subject_type` holds a table name and `subject_id` an id of any first-party prefix; the pair is a pointer, not a foreign key. Append-only |
| `audit_events` | Id `audit-<cuid2>`. The audit trail: event type, actor (a human names a user; an optional `actor_identity_id`), the `ClientSurface`, an optional subject, and a guarded `details` object. `project_id` (`project-…`), `run_id` (`run-…`) and `subject_id` (any first-party prefix) are format-checked text with no foreign key, so a row outlives the project or run it names. Indexed by `(project_id, occurred_at)`, `(event_type, occurred_at)` and `(actor_identity_id)`, the last for the delete of an identity. Append-only |

**Audit actor.** `audit_events.actor_identity_id` is a plain foreign key to `user_identities (id)`, an exception to the owner-consistent convention: an audit row's owner is the tenant of its subject, while the acting identity can belong to another owner (a platform admin, a break-glass session), and an audit write must never fail on an owner mismatch.

**Recorded times.** No row can be corrected later, so a time ahead of the clock is refused whatever the row's `origin` (`P0001`, `a time recorded in <table> cannot be in the future`; `infinity` too). It covers `occurred_at` of `audit_events`, `decisions`, `run_events` and `phase_transitions`, `spec_artifact_approvals.decided_at`, `pr_risk_evaluations.evaluated_at`, `pr_grade_outcomes.observed_at`, `module_review_checkpoints.reviewed_at`, `dormant_symbol_registry.cleared_at`, the attestation times of a risk profile and a zone, and `stratum_calibration_state.graduated_at`. The bound is the statement's time on the database's clock, so a writer leaves the column to its default or takes the time from the database. Two times are bounded for a native row only: `pr_operator_grades.graded_at` and `published_at` of a policy or battery revision. The times of a mutable row (`created_at`, `updated_at`, a run's `started_at` and `ended_at`, the breaker and honeypot times) are not checked.

**Guarded JSON.** `audit_events.details` is validated by `AuditDetails`, which accepts any field (`extra="allow"`) but rejects a key that names a credential, at any depth, and a URL with userinfo; values are not scanned for credential-shaped tokens, and a key named `credentials` is rejected so an audit row never holds an object keyed by table name. `run_events` rows are validated by `RunEventRow` against `RUN_EVENT_PAYLOADS[event_type]`: unknown fields and free text are refused, `node_key` must be a valid node path, and `payload_object_key` must be a valid object key belonging to the row's `run_id`.

### Runs

`agent_director_db.run_store` freezes workflow definitions for a run and writes and reads `runs` and `run_events` using synchronous SQLAlchemy `Connection` calls (async callers invoke them through `AsyncConnection.run_sync`).

- **Who writes:** the worker (`platform_worker`) and the API both call `ensure_run` with the same `RunIdentity` (`ON CONFLICT DO NOTHING` followed by an identity check raising `RunIdentityConflict` on mismatch). Only `run_store.py` and `yamlio/` write `run_events` (enforced by `tests/unit/test_module_boundaries.py`), and `append_events` validates every event through `validate_row` before executing SQL.
- **Event numbering:** callers assign positive `seq` numbers (`1, 2, ...`). `append_events` locks the `runs` row (`FOR UPDATE`), inserts with `ON CONFLICT (run_id, seq) DO NOTHING`, omits `occurred_at` so the database clock fills it, and updates `runs` (always setting `updated_at = now()`, and clearing `current_node_key` while setting `ended_at = now()` on a terminal status) in the same transaction.
- **Content lives in objects:** `load_snapshot` reads only the worker-visible definition and binding columns in a single `REPEATABLE READ, READ ONLY` transaction (never credentials, outside accounts, or model deployments). Step inputs, outputs, and failure details live in encrypted object storage referenced by `state_object_key` and `payload_object_key`, never in `run_events.payload`.
- **A closed row stops a run:** once a `runs` row is in a terminal status (`succeeded`, `failed`, `cancelled`) or missing, `append_events` writes nothing and returns `Closed`. `close_run` locks an open row, appends one `run.failed` event at `max(seq) + 1`, and marks it failed; `interrupt_open_runs` does this for every open run with `RunErrorCode.interrupted` after a database restore.

**Append-only and the reaper exemption.** `run_events`, `decisions` and `audit_events` are append-only: the app role has no `UPDATE`, `DELETE` or `TRUNCATE`, and a trigger stops the owner role as well. The one exception is a `DELETE` by the owner role while the transaction-local `agent_director.purge` setting is `on`, which only the two purge functions switch on.

**Purge functions.** Two `SECURITY DEFINER` functions, owned by the migration role, pin `search_path`, revoke `EXECUTE` from `PUBLIC`, and are granted to nobody: a reaper role is granted execution later, never the app or probe role. The caller passes `p_audit_id`, made with `make_id('audit')`; a guard before the first delete rejects a malformed or reused one with the error the `audit_events` `CHECK` and primary key would give, so a bad id deletes nothing. Both reject a blank reason (and the run purge a missing `p_before`), raise `project not found` for a project id that does not exist (and the project purge raises `project must be archived` for a project that is not archived), and write one audit row whose `details` hold `deleted` (a list of `{"table", "rows"}`), `reason`, `session_user` and `client_addr`.

- `agent_director_purge_project(p_project_id, p_reason, p_audit_id)` locks the project row `FOR UPDATE`, needs `state = 'archived'` (a concurrent un-archive waits and then fails the call), deletes every row the project owns (children before parents, ending with `projects`) and returns the `deleted` list. It leaves `audit_events` alone.
- `agent_director_purge_runs_before(p_project_id, p_before, p_reason, p_audit_id)` deletes the project's runs that ended before `p_before`, with their events, and returns `{"deleted": [...], "kept_runs": n}`. A run that a phase transition or a decision names, a run that has not ended, and a run with a retained fork child stay. `kept_runs` counts every run of the project that ended before `p_before` and still exists afterwards. The audit row's `details` also hold `kept_runs` and the cutoff (`before`). The candidates are locked `FOR UPDATE` while they are selected, so a run reopened concurrently is re-checked and kept. The list of tables whose `run_id` keeps a run is frozen in the baseline, and a test fails when a foreign key into `runs` is missing from it.

**Purge and the migration lock.** Each purge function takes the migration lock in shared mode (`pg_advisory_xact_lock_shared`) as its first statement, before the reason guard and the project row lock. A purge therefore waits for a running migration or import (for as long as the caller's `lock_timeout` allows, then `55P03`), and while it runs it holds off a deploy: the migrator polls for the lock before it dumps and exits 75 if the purge outlasts `--lock-timeout` (see "Interactions with deploys"). A purge takes the project row first and then the project's rows, while a writer of those rows locks a child and then inserts a row that takes `FOR KEY SHARE` on the project. A purge and such a writer can deadlock, and PostgreSQL may pick the purge as the victim: the call fails with `40P01`, everything it did is rolled back, and it is safe to retry. Stop the writers of a project before purging it; the artifact reaper, which runs purges, owns that quiescing step.

**Audit rows are permanent.** `audit_events` is append-only and a purge never deletes it, so nothing written into a row can be edited or removed afterwards. A `db.import` row therefore does not copy credential targets: in the stored grant list, a credential target's `provider`, `upstream_model`, `api_base`, `transport.kind`, `integration`, `access` and `account.id` stay in clear, and every other field (`query_params`, `extra_body`, `config`, and the transport's `url`, `command`, `image` and `query_params`) is stored as `<field>_sha256`, the SHA-256 of its canonical JSON. An account's `slug`, `provider`, `kind`, `represents` and `area` are not stored, and neither is a hash of each: they come from short lists, so such a hash is easily guessed. For the same reason only the number of a project's areas is stored (`areas_total`). `role_grants_sha256` (below) covers these values too, so whoever can read the row of an import with few grants can check a guess against it. An entry's `login` stays in clear, also the login that an account represents (scope `account`), and so does `break_glass`, which shows that an account represents the break-glass user (scopes `account` and `credential`). A row also belongs to one owner for good, so it lists only that owner's grants: those of the owner's projects, credentials and identity rows. A platform role belongs to no tenant and is listed in the row of the user who receives it. A login's memberships of other owners' projects are left out of the entry and counted in `other_memberships`. Every row of a batch carries `role_grants_total` and `role_grants_sha256`, the number and the hash of the whole batch's grants (the hash the apply was given, which binds every target in full), so a row that lists fewer says so. Rows written by this package's tooling (the purge functions and the import) carry `surface = 'cli'` and `actor_kind = 'system'`, which means database tooling, and attribute the work in `details` (`session_user` for both, `client_addr` for a purge, `actor` for an import). Other writers, such as an admin import or export Job and the artifact reaper, record their own attributed rows.

The purge list is frozen in the baseline and the purge functions are created once, over the final list. A change that adds a table with a `project_id` column adds the table to that list (before the first release) or re-creates `agent_director_purge_project` with the table added in a forward revision (`create_purge_project_function`), and adds a seeder to `SEEDERS` in `tests/unit/test_purge_completeness.py`, which fails with `unseeded project table: <name>` until it does. The purge list is `0001_baseline._PURGE_TABLES`. A change that adds such a table extends it in place in the baseline before the first release; after it, a new revision copies the list and re-creates the function, because changing the output of a helper fails the fingerprint test.

## Pull-request risk governance

The baseline's risk section creates the records the risk funnel and its calibration read. Every row is owned by a project: each child references its parents through `(project_id, <parent>_id)`, and a decision is cited through `(project_id, <decision>_id)` against `decisions (project_id, id)`, so a global decision (no project) can never back a project's record. Every foreign key is `ON DELETE RESTRICT`. The Git object names (`base_sha`, `head_sha`, `last_human_reviewed_sha`, `introduced_sha`) are lowercase hexadecimal of 40 (SHA-1) or 64 (SHA-256) characters; uppercase and any other length are refused.

| Table | Purpose |
|---|---|
| `project_risk_profiles` | Id `riskprof-<cuid2>`. One version of a project's profile (`UNIQUE (project_id, profile_version)`; a change is a new row). A new version is the project's highest plus one (`create_sequential_revision_trigger`), because the highest one is effective and a number that skipped ahead would pin the tier. The six operator answers (`audience`, `financial_compliance`, `fips199`, `safety_nets`, `verification_oracle`, `landing_posture`) and `inferred_floor_tier` are `NOT NULL` with no default, so a missing answer can never read as `T0`. `computed_tier` is a `STORED` generated column over the answers and cannot be written. A downward override of the floor (`override_tier < inferred_floor_tier`) carries a justification, the attesting user (`overridden_by_user_id`) and an expiry within 90 days of the attestation; its five columns are all set or all empty, and an attestation later than `now()` is refused by a trigger. `answered_by_user_id` is required and there is no actor-kind column, so only a human answers. Append-only |
| `path_zone_overrides` | Id `zone-<cuid2>`. The tier of a path glob in one repository, as part of one profile version; `UNIQUE (risk_profile_id, position)` is `DEFERRABLE INITIALLY DEFERRED`. A tier below the profile's `inferred_floor_tier` needs a sign-off, and a zone is written together with its profile (see "Zone sign-off"). Append-only |
| `pr_risk_evaluations` | Id `riskeval-<cuid2>`. One funnel evaluation of a pull request: `routing_mode`, a guarded `stage_facts` object (`stage0` is required, the later stages optional; facts only, never prose), `verdict` and the `verdict_rule_version` that produced it, and an optional lineage root task, which must be a root (a composite foreign key compares the column with the task's id and its `lineage_root_id`). Indexed by `(repo_binding_id, pr_number, evaluated_at)`. Append-only |
| `module_review_checkpoints` | Id `chkpt-<cuid2>`. A human's approval of a module's cumulative diff at one commit. `review_decision_id` must cite a human `module_review_approval` decision of the same project with `outcome` `accept`, made by `reviewed_by_user_id` (a trigger). Append-only history; `current_module_review_checkpoints` lists the latest row of each `(repo_binding_id, module_path)` |
| `dormant_symbol_registry` | Id `symbol-<cuid2>`. A symbol introduced without review, with the evaluation that introduced it, one of the same repository binding (a composite foreign key). At most one row is active (`cleared_at IS NULL`) per module symbol (a partial unique index). The one permitted update clears it, once, with a checkpoint of the same repository and module (a composite foreign key); `DELETE` is never allowed |
| `pr_operator_grades` | Id `grade-<cuid2>`. A human grader's verdict on an evaluation. `REVIEW_IN_FUTURE` carries a severity and a miss tag; the other verdicts carry neither. `grader_user_id` is required and there is no actor-kind column. A person has one native grade per evaluation and corrects it with a new row (see "Corrections"). Append-only |
| `pr_grade_outcomes` | Id `outcome-<cuid2>`. A revert or incident observed after a grade, with an `evidence_ref` (a text that is wholly a URL with userinfo is refused on write). The grade stays immutable. Append-only |
| `stratum_calibration_state` | Id `stratum-<cuid2>`. The mutable calibration state of one autonomy unit `(repo_binding, zone, change_stratum, author_family)`, which is unique and immutable together with the id. A graduation out of `SHADOW` needs `graduated_at`, an expiry within 90 days and `graduation_decision_id`, which must cite a human `stratum_graduation` decision whose `subject_type` is `stratum_calibration_state`, whose `subject_id` is the row and whose `outcome` is `accept` (a trigger). `e_process_state` is the engine's own object and accepts any field |

**Views.** All are `security_invoker` with `SELECT` only for the app role (the worker role has none).

- `effective_project_risk_tier`: per project, for the latest profile version, `GREATEST(computed_tier, override_tier)` while a native override has not expired, and `GREATEST(computed_tier, inferred_floor_tier)` otherwise. An imported or expired override is ignored, which fails toward the higher tier. The tiers compare as text (`T0` to `T3`).
- `matured_pr_operator_grades`: native grades made at least 60 days (1,440 hours, whatever the session's time zone) ago that no other grade replaces. An imported grade is never a fresh attestation.
- `pr_grade_losses`: the loss of each matured grade (`ALLOW_IN_FUTURE` 0.0, `tweak` 0.1, `reversible_bug` 0.5, `severe_or_security` 1.0, `ASK_AGAIN` 1.0); any `pr_grade_outcomes` row makes it 1.0, also one recorded against a grade it replaced.

**Zone sign-off.** A `path_zone_overrides` row whose `tier` is below its profile's `inferred_floor_tier` carries `justification`, `attested_by_user_id`, `attested_at` (not in the future) and `expires_at` (within 90 days), all set or all empty; a tier at or above the floor needs none. The floor is what the project-level override is measured against, and it is stored with the profile and never changes. The computed tier is not used because the project-level rule does not use it either, and the effective tier is not because it moves when an override lapses. No view reads zones yet: the first reader must ignore a sign-off that has expired or was imported, as `effective_project_risk_tier` does for a profile. A zone can be written only in the transaction that writes its profile (`P0001` otherwise), so nobody lowers a tier under a profile that was already answered and attested; a change is a new profile version with its zones. The trigger asks whether the transaction that wrote the profile row is still in progress: a visible row for which that is true was written by the current transaction or one of its savepoints.

**Corrections.** A native grade is unique per `(evaluation_id, grader_user_id)`. A correction is a new row whose `replaces_grade_id` names the grade it replaces, which must be of the same person, evaluation and `origin` (a composite foreign key), be stored first (a trigger, so no cycle) and be replaced only once (unique). To correct a correction, replace the latest row. A replaced grade leaves both views, and the new one matures 60 days after its own `graded_at`. Outcomes stay attached to the grade they were recorded against and still count for the replacement, so a correction cannot shed a revert or an incident. Imported grades are not limited to one per person.

**Decision attribution triggers.** `module_review_checkpoints` and `stratum_calibration_state` check the decision they cite when a row is inserted or its decision, project, id or user changes. A violation raises `P0001`; a missing decision raises `23503` in the trigger, because the foreign key is checked only at the end of the statement. The trigger reads the decision without a row lock: decisions are append-only, and the app role cannot lock a row it cannot update. The composite foreign key takes the `FOR KEY SHARE` lock, so a purge deleting the decision at the same time makes the insert wait and then fail with `23503`.

**One decision, one record.** A `module_review_approval` decision backs at most one checkpoint (`UNIQUE (review_decision_id)`), and a `stratum_graduation` decision at most one graduation (`UNIQUE (graduation_decision_id)`). The decision's `subject_id` is not bound for a checkpoint: the subject vocabulary belongs to the producers. A graduation decision names its row, so the unique constraint is a backstop there, and the trigger does the rest: when `graduated_at` moves to a new time (a renewal), the row must cite a different decision that was made after the previous `graduated_at` and at or before the new one, so no decision backs a second period (a renewal that cites the same decision, or an older one, raises `P0001`). Any `UPDATE` that cites another decision needs a native one, also on an imported row. `graduated_at` may not lie in the future, on insert or update, and nor may a checkpoint's `reviewed_at` (a trigger that compares with `now()`).

**Graduation freshness and deletion.** Only the `INSERT` of an imported `stratum_calibration_state` row keeps an older graduation. A native row's `graduated_at` on insert, and any row's `graduated_at` set or changed by an update, must be a time no more than five minutes before `now()` (`_GRADUATION_TOLERANCE_SECONDS`), and the decision it cites must have been made at or before `graduated_at` and no more than seven days before it (`_GRADUATION_DECISION_WINDOW`), so an old decision cannot back a new period whatever the row's history. An update cannot set `graduated_at` from a time to `NULL`: a graduation ends through `mode` or expiry. While `graduated_at` is unchanged, `graduation_expires_at` may move earlier but never later, so an expired graduation comes back only as a new one. The app role has no `DELETE` or `TRUNCATE` on the table, and the owner may delete only while the purge setting is on, so a row cannot be dropped and written again.

**Grade times.** A native `pr_operator_grades` row must carry a `graded_at` no later than the statement and no more than five minutes before the transaction's `now()` (the tolerance is `_GRADE_TOLERANCE_SECONDS` in the baseline), so a grade cannot be backdated to mature at once, and a default-time insert in a long transaction passes. A row with `origin = 'import'` keeps the time it carries and never matures.

**JSON schemas.** `prescan_facts` (`PrescanFacts`) and `stage_facts` (`StageFacts`) reject unknown fields. `PrescanFacts` declares only the top-level facts (`detected_surfaces`, `fan_in`, `ci_maturity`, `flag_maturity`, `otel_maturity`), none with a default, so an absent fact is `null`; `fan_in` and the maturity values are owned by the pre-scan (`fan_in` is an open object, the maturities are short text). `error_budget_policy` (`ErrorBudgetPolicy`) and `e_process_state` (`EProcessState`) accept any field. All are `GuardedModel`s, so a credential-named key and a URL with userinfo are refused at any depth.

**Breaker.** After a breaker trip sets `mode` back to `SHADOW`, `mode` can return to `GRADUATED_AUTO_MERGE` without a new decision. That is left for the breaker's owner.

**Purge.** `agent_director_purge_project` lists every risk table, children before parents (grade outcomes, grades, dormant symbols, checkpoints and calibration state, evaluations, zone overrides, profiles), before `decisions`, `tasks` and `repo_bindings`. No risk table references `runs`, so the run purge's list is unchanged. A test checks that the frozen list is foreign-key safe and covers every table with a `project_id`.

## OpenAPPA policies and batteries

The baseline's OpenAPPA section stores the inputs of the effective-policy compiler: hierarchical policies, reusable batteries, and a revision chain for each. The schema stores and versions the TOML; compiling it into an effective policy per project and agent context, validating it, publishing it and reloading it belong to the policy compiler and are not database behaviour.

| Table | Purpose |
|---|---|
| `openappa_policies` | A catalogue definition with a `layer` (`PolicyLayer`: `global_base`, `project_override`, `agent_override`). `global_base` is the only global layer (`(layer = 'global_base') = is_global`); an override is never global and reaches a project through a binding. An `agent_override` names its agent (`agent_id`, a composite foreign key to `agents`) and no other layer may. Composition order is `(layer, slug)`, owned by the compiler, so there is no `position` column |
| `openappa_batteries` | A catalogue definition with an optional `integration_id`. A global battery is one of the default read-only batteries shipped for a standard integration |
| `openappa_policy_revisions`, `openappa_battery_revisions` | Ids `polrev-<cuid2>` and `batrev-<cuid2>`. The append-only history of a definition: `revision` (from 1, `UNIQUE` with the parent), `toml_source` (not empty) and `toml_sha256`, which a CHECK ties to the source (`encode(sha256(convert_to(toml_source, 'UTF8')), 'hex')`). The revisions are definition content, so an export nests them under their definition |
| `project_openappa_policy_bindings`, `project_openappa_battery_bindings` | Bindings of the two definitions, listed in `BINDING_ENTITIES` as `ProjectOpenappaPolicyBinding` and `ProjectOpenappaBatteryBinding`. Their `config` is `EmptyBindingConfig` (only `{}`), registered by the registry iteration |

**Definition rules.** The override and single-override triggers of the catalogue apply to both definitions, with the same lock order (the global target `FOR NO KEY UPDATE`, a binder's definition `FOR KEY SHARE`, a retarget's own row `FOR UPDATE`): an override names a global definition of the same name, an overridden definition cannot change its `name` or `is_global`, and a project cannot bind two different overrides of one global.

**Revision numbers.** A trigger (`create_sequential_revision_trigger`) requires a new revision to be the parent's highest number plus one, so a gap or a repeat raises `P0001`. The read takes no lock: the unique constraint serializes writers. The app role can never delete a revision, and the owner can delete one only through a deliberate manual bypass of the purge setting, so a read can only be at or below the true maximum, and two writers of the same next number make the later one wait and fail with `23505`; a number that skips ahead never passes. The rows of one multi-row `INSERT` see each other, so list them in number order. Because a definition's revisions reference it with `ON DELETE RESTRICT`, a definition that has revisions cannot be deleted.

**Append-only and publishing.** A revision is never updated or deleted by the app role, and a trigger stops the owner role too (except a purge). The one change is the publish stamp: `published_by_user_id` and `published_at` are set together, once, on a revision that has neither (a second publish, an unpublish and any other changed column raise `P0001`). The app role holds a column-level `UPDATE` on those two columns only. Any `UPDATE` that sets `published_at`, whatever the row's `origin`, must set a time no more than five minutes before the transaction time and not after the statement, so a publish cannot be backdated or post-dated. On `INSERT` the same bound applies to a native row only: a row with `origin = 'import'` is inserted with the `published_at` it carries (or none, and is then published under the bound above). `origin` cannot be changed.

**Current revision.** `openappa_policy_current_revisions` and `openappa_battery_current_revisions` (`security_invoker`, `SELECT` only for the app role) list the highest published revision of each definition, so there is no mutable pointer.

**Purge.** `agent_director_purge_project` lists the two binding tables. The policies, batteries and their revisions are owned by a user and carry no `project_id`, so a project purge leaves them alone. None of these tables references `runs`, so the run purge's list does not include them.

## Unified permissions and outside actions

The baseline's permissions section enforces unified control over outside-changing actions ([ADR 018](../../docs/adr/018-unified-permissions.md)):

| Table / view | Purpose |
|---|---|
| `permission_grants` (`grant`) | Project-scoped ongoing grants with immutable scope columns, optional `expires_at` (including for `person` accounts), and at most one unrevoked native grant per `(project_id, binding_id, action_class, tool_ref)` (partial unique index excluding `origin = 'import'`). Append-only with `AllowedUpdate` limited to one-time revocation columns (`revoked_at`, `revoked_by_user_id`, `revoke_decision_id`, `revoke_reason`) on native rows only; native rows must be inserted unrevoked. |
| `permission_grant_uses` (`guse`) | Strictly append-only consumption log for ongoing grants (`UNIQUE (grant_id, idempotency_key)`). `BEFORE INSERT` locks `project_integration_bindings` then `permission_grants` `FOR SHARE` (matching binding-rotation lock order) and requires a native, unrevoked, unexpired grant on a matching `change` binding. |
| `permission_requests` (`permreq`) | Delete-guarded one-time approval prompts bound to `(project_id, run_id, idempotency_key)` and `envelope_sha256`. Scope columns are immutable and decision/consumption columns are set-once; native status transitions monotonically (`pending -> approved | denied | expired | cancelled`, `approved -> consumed | expired`), and imported rows cannot change status. Callers consuming an approved request should lock `project_integration_bindings` `FOR SHARE` before updating `permission_requests` to match binding-rotation lock order (`project_integration_bindings` -> `permission_grants` -> `permission_requests`) and avoid AB-BA deadlocks. |
| `outside_actions` (`outact`) | Append-only ledger of dispatched and refused outside actions (`AllowedUpdate` from `dispatched` to `succeeded | failed | outcome_unknown`). `BEFORE INSERT` verifies parity against the cited native row: owner, project, run, idempotency key, binding, account, credential, action class, tool ref, and envelope (`envelope_sha256`, `envelope_object_key`) for `permission_request_id`; owner, project, run, idempotency key, and parent grant binding, account, action class, and tool ref for `grant_use_id`. Holds format-checked pointer columns with no foreign keys to purged tables, so rows survive `purge_project` and `purge_runs_before`. |
| `active_permission_grants` | `security_invoker` view (`SELECT` for `platform_app` only) over unrevoked, unexpired native `permission_grants`. |

**Triggers and safety.** `runs.tainted_at` is monotonic (`BEFORE UPDATE` blocks clearing or changing it once set, and `BEFORE DELETE` blocks deleting a tainted run outside an owner-level purge even if a runtime role sets `agent_director.purge`) and inherited at fork time (`BEFORE INSERT` locks the parent row `FOR SHARE` and copies `parent.tainted_at` for non-import child runs, including those inserted by `platform_worker`). `create_permission_decision_trigger` verifies human `decisions` rows (`decision_kind = 'permission'`, `actor_kind = 'human'`, matching `project_id`/`actor_user_id`/`subject_type`/`subject_id`/outcome, native origin for native writes, and interactive `surface IN ('ui', 'cli', 'acp', 'slack')`, allowing `'break_glass'` strictly on `revoke_decision_id`). `AFTER UPDATE OF account_id, credential_id, access` on `project_integration_bindings` auto-revokes active native grants (`binding_account_changed`, `binding_credential_changed`, `binding_access_changed`; `pg_trigger_depth() > 1` prevents `platform_app` from spoofing them) and auto-expires pending/approved native `permission_requests`. The table owner may also revoke active native grants with `revoke_reason = 'restored'` during disaster recovery (blocked for `platform_app`). Imported rows (`origin = 'import'`) round-trip through `yamlio` (`RECORD_KINDS`) but are permanently non-executable and immutable.

**Purge.** `agent_director_purge_project` purges `permission_grant_uses`, `permission_requests`, and `permission_grants` before `decisions`, `runs`, and `project_integration_bindings`, while preserving `outside_actions` alongside `audit_events`. `agent_director_purge_runs_before` lists `permission_requests` in `_RUN_REFERENCES`.

## Definitions export and import

`director-db export`, `pack` and `import` move the catalogue between two databases at the same schema head. Every module is in `agent_director_db/yamlio/`; none is imported by `director-db --help` or by the base modules, and the engine needs the `ops` extra (`ruamel.yaml==0.19.1`, `cryptography`). The pin matters: the emitter's output is the file format, so a ruamel upgrade must keep the byte-identity tests green.

**Not a backup.** A definitions-only bundle is a format for sharing, diffing and seeding, not a disaster-recovery backup. Importing it generates new ids for every definition except credentials and outside accounts, so a surviving record that points at an old id would dangle. Recover from the pre-migration dump (see "Restore"), from a backup set (see "Backup sets"), or from a `--include-records` bundle imported into an empty database at the exact schema it was exported at (see "Exact release"). For a large database `pg_dump` is the disaster-recovery route.

**Bundle.** A directory (or a deterministic `.tar.gz`) with `manifest.yaml`, `manifest.yaml.sig` and one `<kind>.yaml` per registered kind (users, identities, data areas, outside accounts, projects, project areas, members, repo bindings, integrations, credentials, the catalogue definitions with their nested rows, OpenAPPA, risk profiles and the nine binding kinds). The manifest names the format version, the schema revision, the scope, the narrowing options and the SHA-256 of every file; the signature covers the manifest bytes only. Ids are written for credentials and outside accounts only (a secret is stored under the id of its credential, for one account); every other row is identified by its natural key, and references are written as logins and slugs.

**Registry.** `yamlio/registry.py` declares each kind's columns, how each is rendered and why every other column is left out (provenance, generated, list order, same as the parent). Tests derive the table set from `Base.metadata` and the column set from the ORM, so a new table or column fails until it is registered or excluded with a reason. The tables of run records are registered as record kinds (`RECORD_KINDS`) and are written only in the records scope; a test fails if a table has neither a kind nor an excluded reason.

**Byte identity.** Exporting, importing and exporting again writes the same bytes (the manifest and every file). Strings are double-quoted, mapping keys are sorted by their UTF-8 bytes (null first), floats are written with an explicit mantissa dot, and rows are ordered by natural key; imported rows get `origin = 'import'` and the importer never writes a native attestation, so `effective_project_risk_tier` and the approval views ignore an imported override.

**Numbers.** PostgreSQL stores a JSONB number as an exact decimal, and a bundle holds it as an integer or a 64-bit float, like the models that validate the column. An export that would have to round a number (`0.123456789012345678901234567890`), or that meets an integer of more than 4,300 digits, is refused with `<table>.<column> holds a number that a bundle cannot carry without rounding it`; use `pg_dump` for such a database. Only the rows the export writes are checked. A trailing zero is not kept (`1.50` comes back as `1.5`, the same value).

**What a bundle reveals.** It holds no secret, but it names every credential, and every outside account with its service, its area and the person it represents. Definitions bundles are meant for sharing. When the reader should not learn who uses which service, use `--kinds` to leave out `outside_accounts`, `credentials` and `project_integration_bindings`: a tool binding names its account and credential by slug. `integrations` still names each tool's provider, and in an export without `--project`, `user_identities` holds the sign-ins to the platform that are linked to each user, such as a Slack id: leave that kind out too. In a `--project` export the other files are still those of the whole project: `users` holds the people whom a left-out account represents, and `data_areas` and `project_areas` name the areas. Leave out these three as well.

**Options.** `--references-only-users` writes no users or identities, so the bundle's login references must resolve in the target. Without `--merge` only user logins resolve against the target; every other reference must be defined by the bundle. The exception is the tool references in an agent's tool list: they are text, and the bundle neither resolves nor follows them. `--kinds a,b` writes only those kinds and empties the rest; the manifest records both. `--project SLUG` (or `OWNER/SLUG`) and `--include-records` are described below. The output directory must not exist or must be empty, files are created exclusively with mode `0600` in a `0700` directory, and the connecting role must be an application role.

**Signing.** Sign `manifest.yaml` with `ssh-keygen -Y sign -f KEY -n agent-director-export@v1 manifest.yaml`, which writes `manifest.yaml.sig`; then `director-db pack --dir DIR --tar FILE`. Verification is pure Python on ed25519 keys; the hash is `sha256` or `sha512`. The trusted-keys file is an `authorized_keys`-style list (`--trusted-keys FILE` or `DB_IMPORT_TRUSTED_KEYS_FILE`) that must be a regular file owned by the invoking user or root with no group or other write bit. In Kubernetes mount the Secret with `defaultMode: 0440` and set `fsGroup`.

**Import.** The signature is checked first, before any connection: under `--apply` a missing or invalid signature, or no trusted keys, is refused. Then every file is hashed against the manifest, parsed once from those bytes (anchors, aliases, tags, merge keys, NUL and lone surrogates, depth and size bombs are refused) and validated by strict models that never echo a submitted value. The tar reader is a strict ustar parser (regular files only, no PAX or GNU headers, no links or directories, fixed names and order, size caps), so use `pack` to build the archive; a tar made by GNU tar defaults is refused.

| Mode | Behaviour |
|---|---|
| Dry run (default) | One `REPEATABLE READ READ ONLY` snapshot, no lock, no write. Reports counts, conflicts, the role grants and their hash. It cannot see rules only the write path enforces (the single-override trigger, the rules between accounts, tools and areas, CHECKs) |
| `--apply` | The principal must be an application role (not a superuser, not `BYPASSRLS`, not the owner, not a member of the owner role). It takes the migration advisory lock exclusively (so it blocks a deploy and a deploy blocks it), then row locks, checks everything again and inserts in one transaction with one `import_batch_id`; one `db.import` audit row for each owner of an inserted definition or record, and for each user who receives a platform role, records the batch, signer, actor, session user and that owner's grants (credential targets as digests, see "Audit rows are permanent"). When only users without a grant are inserted, the first of them gets the row |
| `--merge` | Adds rows to non-empty tables. Natural keys (a null part matches a null part), the ids of credentials and outside accounts, and repository positions must still be new |

**Role grants.** An import can create a platform role, a project admin, an identity another login could use, a credential reference with the place it is used, a tool that acts as an outside account, or a mixed project. A dry run lists each as a 14-key entry and prints `role_grants_sha256`. `--apply` refuses any grant unless `--allow-role-grants` is given, and the CLI requires `--role-grants-sha256` with it, so the apply refuses a grant list that changed since the operator read it. The entry for a credential used by a deployment or binding carries the target (provider, model, base URL, query parameters, `extra_body`, integration, transport, config, access, account), so changing where a credential is sent, what the binding may do, or who it acts as, changes the hash. The entry for the credential itself carries its `account`, if it has one. An integration binding is named `project_integration_bindings:<owner>/<project>/<name>`; the target's `integration` says which tool that name stands for. One without an account (and so without a credential) is not listed, whatever its `access`, and changing it does not change the hash, so review those bindings in `project_integration_bindings.yaml` yourself.

The scope `account` has two kinds of entry. A binding with an account and no credential shows the login that the account represents, if any, and the same target. A project that gets an area from the bundle and then has more than one is listed once, with the slugs of all its areas after the import (`target.areas`): from then on its tools may read in one area and write in another.

A binding of a logical model to a project (`project_logical_model_bindings`) lets the project use the credentials of the model's deployments, so it is listed too, with one entry for each deployment that has a credential, whether the model comes with the bundle or is already in the target. A model without a credential is no grant. A binding of an agent or a workflow is not listed, although the agent, or a block of the workflow, may name such a model: the list covers direct bindings only, so review those bindings yourself. The same holds for outside accounts: a block, agent or workflow that a bundle adds and binds to an existing project can ask for the tools that the project already binds, and so act as their accounts, and nothing is listed for it.

**Lock order.** Migration advisory lock, then `users` rows that receive an inserted identity (`FOR UPDATE`, id order), their `project_members` (`FOR SHARE`), the `users` rows that a listed account represents (`FOR SHARE`, so their logins stay and their audited writes do not wait), the target credentials, the target outside accounts, the data areas of every account that is used, also of one that the bundle adds, and those that a project which receives an area gets or has already, then the target integrations that an inserted binding with an account uses (all `FOR SHARE`, id order), then the target `logical_models` that an inserted binding gives to a project (`FOR UPDATE`, so no deployment can be added) with all their `model_deployments` (`FOR SHARE`), then, table by table, the target's definitions that an inserted binding binds (`FOR KEY SHARE`) and the globals that these or an inserted override refer to (`FOR NO KEY UPDATE`), the locks and the order of the override triggers, and last the target `projects` that receive an area (`FOR UPDATE`, so no other session can add one) with their `project_areas` (`FOR SHARE`, so none is taken away or exchanged), each after `SET LOCAL lock_timeout`. This order does not rule out every deadlock, because another session can take the same locks in another order. For example, a session that writes a binding or a deployment can lock a model, an overridden global or a project and then the owner's `users` row, which the import holds first if it gives that user an identity. A session that binds, renames or retargets an override locks it before its global, while an import that binds both locks them in id order. And a session that removes an area of a project and then adds one in the same transaction can meet an import that adds an area there; adding first, or changing `area_id` in place, is safe. Not every value in an entry is locked either: the login of the owner of a project, a credential or a model, the slug of a project that receives no area, and the login and the break-glass flag of a user who becomes a project admin. After a change of one during the apply, the report and the audit row show the old value, and the rows still go to the project and the user that were approved. The rows are read table by table, so a commit of another session between two reads can show a row whose owner was not read; the apply then reads everything again, at most five times, and ends in `LockConflict` after that. A wait that exceeds it or a deadlock raises `LockConflict` (exit 75, nothing written, retry). The `FOR UPDATE` on the users who receive an identity is held until the apply commits, `before_commit` included, so it stalls any insert that is owned by or names one of them: a `before_commit` hook must stay short. The `FOR UPDATE` on a project that receives an area likewise stalls every insert that references the project by a foreign key, such as a run or a run event. No application writer exists yet; the first change that adds one has to redesign this (a weaker row lock plus a per-user advisory lock), together with the membership writers. Owner-only users are not locked, so audited API writes continue. The emptiness and natural-key checks do not stop a concurrent API write; a same-key insert is caught by the unique constraint and reported as a conflict.

**Supported invocation.** Run the commands from the one-off pod of "Running commands in the cluster", which carries the application credential, the database trust CA and a work volume for the bundle. Credentials are never passed in argv: the connection is described only by the `PG*` variables (see "Engine contract"), and the commands read no other secret. The apply transaction runs at `READ COMMITTED` whatever the role's default isolation is.

**Known limitation: replay.** A bundle carries no timestamp or nonce, so a signed bundle can be applied again to another database that is at the same schema revision. Replay is bounded by the revision pin, the insert-only rules (an existing natural key is a conflict, and a merge adds only rows whose keys are new) and the role-grant hash a dry run prints; it is not prevented.

### Project closure (`--project`)

`--project <slug>` or `--project <owner login>/<slug>` writes one project and what it needs. A bare slug that more than one owner has is refused with the owners listed; a project id is refused (`--project takes a project slug, never a project id`); an unknown name is refused without echoing it. The manifest records the qualified form. The closure is a fixed point over the reference renderers: the project, its owner and members, its areas, repositories and integrations, its bindings, and everything a bound or referenced definition references (agents, models, credentials, workflows and nested workflows, blocks). The tool references in an agent's tool list are not followed: an integration they name is exported only when the project binds it or another row references it. The closure honours `--references-only-users` and `--kinds`. An outside account comes along when a binding or a project credential of the project uses it, with its area and the user it represents, so it is always of an area that the project has. A shared definition comes along with everything it references, even when only another project binds that. On import every row that has an owner must have the project's owner, and every row that names a project must name this one, so a signed bundle that carries another project's or another owner's row is refused (`manifest: a row of <kind> is outside the named project`). Linked accounts in an older bundle are exempt, because any user can own one. The check does not find a definition, data area or outside account of the same owner that the project does not use.

**Left out of a project export.** What a person may do on the platform, and which linked accounts (`user_identities`) they sign in to the platform with, belong to the platform and not to a project. So every user is written with `platform_role: viewer`, whatever the database holds, and `user_identities.yaml` is empty. The outside accounts that the project uses are carried, with the people they represent (see above). `is_active` and `is_break_glass` stay: an import must not turn a break-glass user into an ordinary one, so such a user is the only `platform` grant a dry run lists. After such a bundle is restored into an empty platform, everyone is a viewer without a linked account, and an administrator has to restore both. An export without `--project` carries both as stored.

### Records scope (`--include-records`)

`export --include-records --i-understand-records-contain-sensitive-data` adds the run records to the bundle (scope `definitions+records`) and prints a warning on stderr: the files hold personal data, the audit trail and whatever a run event's payload leaked. It cannot be combined with `--references-only-users` or `--kinds`. With `--project` it carries only that project's records; the audit rows of other projects, of no project and of a purged project are left out. So is a decision of no project, even when a record of the project points at it: it was not made for the project (the pointer to it stays as an id). Each audit row keeps its user and its surface, but `actor_identity_id`, the linked account the actor used, is null. Every row must also belong to the project's owner: an audit row names its project without a foreign key, so another owner's row can point into the project, and it is left out. An import refuses such a row in a project bundle (`<kind>: a row is outside the named project`), and accepts a project-less decision of the project's owner only when a record of the project points at it. `db.import` audit rows are never exported.

**Files.** Each record kind is written as `<kind>.0001.yaml`, `.0002.yaml`, ... without a gap (a kind with no rows has one file holding `[]`). A new file starts before a row that would take the file past `RECORD_FILE_BYTES` (32 MiB) or `RECORD_FILE_NODES` (500,000). A row larger than a file alone, or a kind that needs more files than the member cap allows, is refused with a pointer to `pg_dump`. Rows are read through a server-side cursor inside the export's `REPEATABLE READ READ ONLY` snapshot and ordered by id (`COLLATE "C"`; run events by run id and sequence), so memory stays bounded by one file. Every record row keeps its id, except deployments and workflow nodes and edges, which get new ones. `pack` streams the members and hashes them twice, so no file is held whole. An export or an archive that its own importer would refuse for its size is refused when it is made: an export counts its manifest and sets aside the largest signature a reader accepts (16 KiB), and `pack` counts each member's header and padding. Packed members have mode `0600`, like the files of an export. Rows of tasks or runs whose parents form a cycle are refused by name (`the parents of some rows of runs form a cycle ...`).

**Import.** A records bundle imports only into an empty database: `--merge` is refused, and the apply takes `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE` after the migration advisory lock (every table is owned by a user, so no row can arrive without a user insert, which the lock blocks), then checks every table is empty. A wait past `lock_timeout` is a `LockConflict`; a user committed meanwhile is refused with `target not empty: users`. The dry run reports tables that already hold rows as conflicts. Import reads in two passes with one file in memory at a time. Pass 1 (before any connection) hashes, parses and validates each file, checks that ids ascend strictly, counts rows and keeps a small `id -> parent` index for tasks, runs and grades. Pass 2 re-reads each file, hashes it again against the manifest (a file that changed in between is `hash_mismatch`) and inserts it. Tasks, runs and grades need a parent before its child, so a file is read once per *read*: each read inserts, in ascending file order, every row whose parent is already in (a file's rows level by level). Parents normally precede children and one read suffices; a chain running against the file order costs one more read per few links, but a read opens only the files that hold its rows. What is bounded is the bytes the reads open together: `LINEAGE_REREAD_FACTOR` (4) times the kind's size plus `LINEAGE_REREAD_FLOOR` (64 MiB). A deep chain that touches one file per read stays inside it; a bundle built so that every read opens most files is refused (`<kind>: the lineage needs too much re-reading of the files`), and export runs the same check and refuses with a pointer to `pg_dump` rather than write a bundle import would refuse. An archive can only be read forward, so each extra read of tasks or runs decompresses the whole archive to its end and starts again: for an archive every read after the first is counted at the archive's full decompressed size against the same bound, so an archive that needs one read is accepted at any size. A lineage a directory accepts can therefore be refused as an archive (`<kind>: the lineage needs too much re-reading of the archive; unpack it to a directory first`), and `pack` (and so `export --tar`) refuses it with `the lineage of <kind> would need too much re-reading to import from an archive; import the directory instead, or use pg_dump ...`. The same rows in fewer files (a lineage that needs one read) pass as an archive. A member whose tar header declares a size that would pass the remaining byte budget is refused before its body is read. A bundle gets the larger caps (2000 members, 20 GiB) only when its signature is valid; otherwise the definitions caps (200 members, 512 MiB) apply, the dry run included. In pass 1 all reads of the bundle, rescans included, count against one budget of those caps (a directory member counts its size once, an archive counts the furthest point of its decompressed stream, so a bundle exactly at the cap passes), and an archive must list its members in the order `pack` writes them (manifest, signature, definition files sorted, then each record kind's files in load order); any other order is refused with `bundle: the archive members are not in the order pack writes them`, so pass 1 opens an archive twice and never more. Pass 2 (signed bundles only) counts each open on its own. Per-file caps stay 64 MiB and 1,000,000 nodes. `pack` takes the caps from the manifest's scope alone, since it reads the operator's own directory. The order of the record kinds is part of the packed bytes: changing it needs a new `format_version`.

**Exact release.** A records bundle imports only at the schema it was exported at: the manifest's `alembic_revision` must equal the database's and this image's head, because the records are inserted with their ids and every trigger of that schema applies. The refusal is a `revision_mismatch` that names the bundle's revision and the database's, says that a records bundle imports only at the schema it was exported at, and tells the operator to restore the bundle with the release whose `SCHEMA_HEAD` is the bundle's revision into a scratch database and then upgrade that database forward, or to use the `pg_dump` route. `git log -- libs/db/agent_director_db/SCHEMA_HEAD` finds that release. The bundle carries no producer version, so the history of `SCHEMA_HEAD` is the only map from revision to release.

**Scale.** Records bundles are for project moves and small restores, and `pg_dump` is the disaster-recovery route for a large database. Measured on a loaded host, an export runs at about 2,600 rows per second and a dry-run import at about 1,500 rows per second. Extrapolated, one million run events take about 6.5 minutes to export and over 25 minutes to apply, with `users` locked for the whole apply. Tasks and runs keep an `id -> parent` and an `id -> file` map in memory while importing and exporting, linear in the row count (about 165 MB per million rows), unlike the per-file bound elsewhere, so raise the memory limit of the pod that runs a large restore. A faster deterministic record emitter belongs to the delete-time export work, the first caller that needs records at scale.

**Clock.** A time the database refuses to see in its future (see "Recorded times") fails the apply with `a record time is later than this database's clock (table <name>)`, naming no value, and the dry run (definitions bundles included) reports `<table>: a record time is later than this database's clock` as a conflict by comparing the bundle's latest such times with the target's `now()`.

**Triggers and provenance.** Every restored row gets `origin = 'import'` and the one import batch id, and the importer writes no native attestation.

| Rule | Effect on an imported row |
|---|---|
| Run and task lineage, and a grade that replaces another | The parent (or the replaced grade) must be visible, hence the level order |
| Human-decision checks (module-review checkpoints, stratum graduation) | The decision must exist and be inserted earlier; its subject must be the row's own id, so ids are kept |
| Native recency (`graded_at`, `graduated_at`) | Skipped for `origin = 'import'` on insert; a later graduation of a restored stratum is held to it |
| Not in the future (see "Recorded times") | Applies to every origin; a source clock ahead of the target's is refused |
| Approvals and revokes, grades, risk overrides | Loaded faithfully but excluded by the `effective_*` and `matured_*` views, so they never count as fresh attestations |
| Stratum graduations and module-review checkpoints | Keep their effect (the documented exception) |

Audit rows and other append-only rows are inserted as they are; the importer writes its own `db.import` row afterwards. The dry run cannot see rules only the write path enforces, such as these triggers.

**In-process API.** `import_bundle` does not compare the grant list with a hash the caller saw earlier. A caller that needs that check must compare `report.role_grants_sha256` inside `before_commit` and raise to roll the transaction back. An exception from the hook, a database error included, is re-raised unchanged.

**YAML.** The loader refuses any `%YAML` directive other than 1.2 and every tag directive, so a document cannot opt into YAML 1.1 resolution (`on` stays text), and refuses an integer too long to convert (`yaml: a number is too large`), an escape that names no character (`yaml: malformed document`) and an unquoted date, real or not (`yaml: a value of an unsupported type`). The listing of a bundle directory stops at 2,000 entries, the most any bundle may have. Archive header fields are plain octal digits.

**CLI.**

```
director-db export --out DIR [--tar FILE] [--references-only-users] [--kinds a,b]
    [--project SLUG] [--include-records --i-understand-records-contain-sensitive-data]
    [--lock-timeout SECONDS]
director-db pack --dir DIR --tar FILE
director-db import (--dir DIR | --tar FILE) [--trusted-keys FILE] [--apply] [--merge]
    [--allow-role-grants --role-grants-sha256 HEX] [--offline]
```

Import prints the report as JSON on stdout. A refusal is one line on stderr in the log format, `level=ERROR logger=agent_director_db.cli msg='ImportRejected[<code>]: <message>'`, where `<code>` is an `ImportRejectCode` value (a signature refusal reads `SignatureRejected[<code>]: ...`; the message names the rule and the place and never a submitted value). Exit codes: 0 success, 1 refused or failed, 2 invalid arguments (including `--offline` with `--apply` or `--merge`), 75 retryable. The in-process entry point is `agent_director_db.yamlio.import_.import_bundle` (also importable lazily from `agent_director_db.yamlio`), whose `before_commit(connection, report)` hook runs in the open transaction with a copy of the report and rolls everything back if it raises.

### Import refusals

Every `ImportRejected` carries exactly one code. Only the last three rows are transient (exit 75, nothing written); every other refusal is deterministic, so repeating the same import fails the same way until the bundle, the keys or the target change.

| Code or error | Meaning | Raised in | A retry can succeed |
|---|---|---|---|
| `signature_absent` | `manifest.yaml.sig` is missing from the bundle | Apply and first-run restore. A dry run reports the signature as `absent` | No |
| `signature_invalid` | The signature is malformed, was not made by a trusted key, or no trusted keys were supplied | Apply and first-run restore. A dry run reports the signature as `invalid` | No |
| `revision_mismatch` | The bundle's schema revision is not the database's, or the database is not at this image's head. A records bundle names its revision and the release to restore it with (see "Records scope") | Dry run, apply and first-run restore | No |
| `hash_mismatch` | A file, the manifest or (for a first-run restore) the pinned manifest digest does not match its recorded SHA-256, including the digest a restored database recorded; a file that changed between the two read passes also counts | Dry run, apply and first-run restore | No |
| `role_grants_refused` | The bundle holds role grants and `--allow-role-grants` was not given, or the grant list no longer matches `--role-grants-sha256` | Apply (the CLI also refuses `--allow-role-grants` without the hash before it connects) | No |
| `conflict` | A natural key, the id of a credential or outside account, or a repository position already exists, a records target is not empty (`target not empty: <kind>`), a unique constraint refused a row, or a first-run restore found a database that holds rows but was never restored from a bundle, or whose restore audit row records no manifest digest | Apply and first-run restore. A dry run lists conflicts in its report instead of raising | No |
| `invalid` | Anything else the bundle or the target breaks: malformed or oversized input, an unknown field, a rule a CHECK or trigger enforces (including a record time later than the database's clock), a refused principal such as the owner or a superuser | Dry run (what it can see), apply and first-run restore | No |
| `LockTimeout` | The migration lock stayed held by another session for the whole wait: an apply waits for a migration, an export, a purge, a backup set or another apply; an export or a backup set for a migration or an apply. For `backup dump` also: the set of tables or a waiting migration interrupted five snapshots in a row. For both `backup` commands also, without a wait: another run is using the folder | Apply, export, first-run restore, `backup dump`, `backup seal` | Yes, once the holder ends |
| `LockConflict` | A row or table lock timed out or a deadlock was detected; nothing was written | Apply, first-run restore, `backup dump` | Yes |
| `DatabaseUnavailable` | The connection was refused or dropped (no SQLSTATE, or class 08), or the server shut down, ran out of a resource or cancelled the statement (class 40, 53, 57 or 58); nothing was written, except that an error during `COMMIT` is ambiguous | Apply, dry run, first-run restore, `backup dump` | Yes. After a failure during `COMMIT`, run a dry run first: the work may have committed |

`LockTimeout`, `LockConflict` and `DatabaseUnavailable` are not `ImportRejected`; the CLI prints their message and exits 75, and `LockConflict` and `DatabaseUnavailable` are subclasses of `LockTimeout`, so one handler covers all three. The CLI maps the same database errors of every other command, `upgrade` and `export` included, to exit 75. `ExportRefused` (a bad request, an existing output path, a number a bundle cannot hold, a lineage that needs too much re-reading, a refused `pack`) is a separate error and exits 1.

## First-run records restore

`director-db first-run-restore --source PATH --trusted-keys FILE --bundle-manifest-sha256 HEX [--source-root DIR] [--role-grants-sha256 HEX]` imports a signed records bundle into a database that holds nothing yet, and does nothing otherwise. The chart runs it as the `db-first-run-restore` initContainer (see the chart README), after `db-migrate` and before the API starts.

**What it does.** It connects with the `PG*` variables as the application role and refuses the owner, a superuser and a database that is not at the schema head. Then it reads, in one read-only transaction, whether any platform table holds a row and which manifest digests the `db.import` audit rows of a records import record (`details.manifest_sha256`, the digest `--bundle-manifest-sha256` pins). If a table holds a row and the audit rows record exactly the pinned digest, it prints `first-run-restore outcome=SKIPPED reason=already_restored non_empty_tables=<n>` and exits 0 without opening the bundle, the trusted-keys file or the source path, so a deploy that follows a restore is a no-op and nothing is ever merged. If the audit rows record another digest, the command exits 1 with `the database was restored from a different bundle than the pinned manifest digest names; nothing was imported` (`hash_mismatch`). If a row records no digest, it exits 1 with `the database was restored by an import whose audit row records no bundle manifest digest, so the pinned digest cannot be checked; nothing was imported` (`conflict`). Neither message echoes a digest, and a green rollout therefore always means the pinned bundle is the one that was restored. If a table holds a row and there is no such audit row, the database was filled by something else (for example an API that seeded a first user before the restore was switched on): the command exits 1 with `the database is not empty (<n> tables hold rows) and was not restored from a bundle; nothing was imported and the bundle is kept`, so the rollout cannot go green without the records. The audit row is a marker that separates an operator's mistake from a restore; any role that may append audit rows can write one, so it does not stop a malicious application-role writer. If every table is empty it checks that the source exists and, when `--source-root` is given, that its real path (links followed) stays under that directory, then hands it to the records import with `first_run=True`, which refuses anything but a signed records bundle that holds users, and refuses a bundle whose manifest digest is not the one pinned with `--bundle-manifest-sha256`, before it touches the database. The import then takes the migration lock and `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`, checks emptiness again, inserts in one transaction and writes the `db.import` audit rows, one per owner. A failure or a kill before the commit leaves the database empty, and the next attempt retries; after the commit the audit row keeps the database from ever looking empty again. On success the command prints, and also writes to the container's termination message, one line: `first-run-restore outcome=APPLIED rows=<n> role_grants=<n> role_grants_sha256=<hex> manifest_sha256=<hex> signer=<fingerprint>`; the signer is the verified bundle's, not read back after the commit. It never prints the import report, because the role grants name credential targets, outside accounts and the people they represent.

**Source.** A packed archive (`director-db pack`) or a signed bundle directory. A symbolic link and anything that is not a regular file are refused: Secret and ConfigMap volumes expose every file through a `..data` link, and a Secret is capped at 1 MiB, so the chart reads the bundle from an operator-created PersistentVolumeClaim. The trusted keys are `ssh-ed25519` lines in a regular file that is not writable by group or others and is owned by the invoking user or root.

**Role grants.** A bundle that confers privilege (a privileged user, a project admin, a credential with its target, a tool that acts as an outside account, a project with several data areas) is refused unless `--role-grants-sha256` carries the hash of its grant list. Read the hash, and review the grants, without a database:

```
director-db import --tar bundle.tar.gz --trusted-keys trusted_keys --offline
```

`--offline` prints the report a dry run would (counts, `role_grants`, `role_grants_sha256`, `signature`, no conflicts, `applied` false) plus `manifest_sha256`, the digest of the manifest that the signature covers, and needs no `PG*` variable. The role-grant hash alone does not identify a bundle: another bundle signed by the same key can hold the same grants. `manifest_sha256` does, and `--bundle-manifest-sha256` (required) makes the restore refuse any other bundle with `hash_mismatch` before it touches the database, without echoing either digest. It reads only a records bundle, because the grants of a records bundle depend on the bundle alone: it goes into an empty database. A definitions bundle is refused, and `--offline` with `--apply` or `--merge` is an argument error (exit 2).

**Exit codes.**

| Exit | Cause | What to do |
|---|---|---|
| 0 | `APPLIED` or `SKIPPED` | Nothing |
| 1 | The signature is absent or not from a trusted key; a hash mismatch; the bundle is not a records bundle with users; the bundle's revision is not the database's; role grants without the matching hash; the manifest is not the pinned one; the database holds rows but was never restored from a bundle, or was restored from a bundle other than the pinned one, or by an import whose audit row records no manifest digest; the source is missing, a link, not a regular file or outside the claim mount; the trusted-keys file is unusable; the database is not at head; the connecting role is the owner or a superuser; another importer filled the database first (`conflict`) | Read the message (it names the rule, never a value), fix the cause and redeploy; the database is still empty |
| 2 | A required argument is missing or an argument is unknown (argparse) | Fix the container's arguments. A malformed hash is exit 1 |
| 75 | The migration lock stayed held, a row lock timed out, or the database was unavailable | Retry; the kubelet restarts the initContainer |

The causes in the exit 1 row are the codes of "Import refusals". The workers pass their schema gate as soon as `db-migrate` finishes, possibly while `db-first-run-restore` is still importing. They write nothing today; before workers write, they must also be gated on the restore having finished.

**Runbook.**

1. On the source platform, export the records with `director-db export --out DIR --include-records --i-understand-records-contain-sensitive-data` (see "Running commands in the cluster").
2. Sign `manifest.yaml` with `ssh-keygen -Y sign -f KEY -n agent-director-export@v1 manifest.yaml` and run `director-db pack --dir DIR --tar bundle.tar.gz`.
3. Check out the release whose `SCHEMA_HEAD` equals the bundle's `alembic_revision`; its chart and images are what step 6 deploys. This step deploys nothing: an API that starts on the empty database before the restore is configured can seed rows, and the restore then fails closed. A records bundle imports only at its own schema; `git log -- libs/db/agent_director_db/SCHEMA_HEAD` finds that release.
4. Run `director-db import --tar bundle.tar.gz --trusted-keys trusted_keys --offline`, review the grants and copy `role_grants_sha256` and `manifest_sha256`.
5. Create the PersistentVolumeClaim and copy the archive into it through a short-lived pod that mounts it, then delete that pod. The claim must exist before step 6 and be mountable by the `unified-api` pod: a `ReadWriteOnce` claim binds to one node, so the copy pod must be gone, and the claim's storage class must be able to place the `unified-api` pod.
6. Set `dbMigrator.firstRunRestore.*` (see the chart README) and deploy once with a long enough `MIGRATION_WAIT_TIMEOUT`: the restore adds to the wait. Budget over 25 minutes per million run events, and raise `dbMigrator.resources.limits.memory` for a database with many tasks or runs, whose lineage index is held in memory (about 165 MB per million rows).
7. Confirm `outcome=APPLIED` with `kubectl logs <pod> -c db-first-run-restore`, or in the container's termination message.
8. Only after `outcome=APPLIED` has been seen once, set `dbMigrator.firstRunRestore.enabled=false` and delete the claim. The bundle holds personal data, and a deleted claim blocks scheduling while the value stays on. Keep the claim if the log says `was not restored from a bundle`: the restore did not run. While `enabled` stays on, keep `bundleManifestSha256` at the restored bundle's digest: a deploy that pins another bundle exits 1 rather than reporting `SKIPPED`.

A stratum graduation and a module-review checkpoint keep their effect after a restore (the documented exception); every other restored approval, grade and override is excluded by the `effective_*` views.

## Vikunja database tooling

`agent_director_db/vikunja.py` holds the database operations for the Vikunja task tracker behind `director-db vikunja`. Both subcommands connect using only the `PG*` environment variables (see "Engine contract"), import neither `contracts` nor the `ops` extra at module load time, and never log token values or hashes.

### `director-db vikunja prepare`

```sh
director-db vikunja prepare --expected-head ID --expected-count N [--lock-timeout SECONDS] [--dump-timeout SECONDS]
```

Waits for PostgreSQL to become reachable (with no platform runtime or probe role checks), reads `public.migration`, classifies the database relative to the image's expected migration state, and triggers an encrypted pre-migration backup when migrations are pending.

| Argument | Meaning |
|---|---|
| `--expected-head ID` | Required. Exactly 14 digits (`[0-9]{14}`): the newest migration ID expected in the Vikunja image |
| `--expected-count N` | Required. Positive integer: the expected number of 14-digit migration IDs in the Vikunja image |
| `--lock-timeout SECONDS` | Optional (default `120`). Positive finite number of seconds to wait for PostgreSQL to become reachable; exits `75` on expiry |
| `--dump-timeout SECONDS` | Optional (default `600`). Positive finite time budget for the whole backup (version check, `pg_dump`, `pg_restore --list`, encryption and upload); exits `1` on expiry |

Only rows in `public.migration` whose `id` is exactly 14 digits count toward `db_head` (the maximum) and `db_count` (the count). The database is classified into one of five states:

- **`FRESH`**: `public.migration` does not exist and `public` holds no non-extension objects (recognized via `pg_depend`, as in `upgrade`). No backup is taken; the `ops` extra is not imported and no `DB_BACKUP_*` variable is read.
- **`UNMANAGED`**: `public.migration` does not exist and `public` holds non-extension objects. Refused with `UnmanagedSchemaError` (exit `1`), naming the objects, so Vikunja cannot initialize over unbacked-up data.
- **`CURRENT`**: `db_head == expected_head` and `db_count == expected_count`. No backup is taken; the `ops` extra is not imported and no `DB_BACKUP_*` variable is read.
- **`AHEAD`**: `db_head > expected_head`, or `db_head == expected_head` and `db_count > expected_count`. Refused with `VikunjaSchemaAheadError` (exit `1`) before any backup or write. The message states that the image is older than the database, that deploying the newer chart fixes it, and that going back requires the restore procedure in the chart README.
- **`BEHIND`**: any other managed state (including an older head with a higher count, or an empty `public.migration` table). Calls `backup.build_hook` lazily with `version_table="migration"`, so the dump is verified to contain `public.migration` in its table of contents and uploaded under `<PGDATABASE>/<db_head or "none">_to_<expected_head>/<UTC timestamp>-<cipher sha256[:12]>.dump.age`. If the backup fails or expires, `prepare` exits `1` so migrations do not run.

**Interrupted-installation hint.** When the database is `BEHIND`, `public.migration` contains a `SCHEMA_INIT` row or no numbered migration at all (the table exists but is empty, which is what a pod replaced while `vikunja migrate` creates the schema leaves), and every other table in `public` is empty (Vikunja writes no row to them before its first migration), `prepare` logs a warning that the first installation was probably interrupted, that the database holds no data, and that recreating it is the fix. It logs the warning before it tries the dump, and the status stays `BEHIND`, so the dump is still attempted. It never repairs or deletes anything. On a first installation the dump cannot succeed, because the bucket and the backup writer come from a hook that runs only after the pod is ready (see the chart README, "Interrupted first installation").

On success, stdout prints `status=<STATUS> db_head=<head|none> db_count=<N> expected_head=<ID> expected_count=<N>`. When a backup is taken, the backup hook prints the receipt line (`backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`) and writes it to the termination message as soon as the upload succeeds.

| Exit | Cause |
|---|---|
| `0` | `FRESH` or `CURRENT` (no backup), or `BEHIND` after the backup succeeded |
| `1` | `UNMANAGED` or `AHEAD` database, missing or invalid backup configuration while `BEHIND`, backup failure or `--dump-timeout` expiry, or any other non-transient error |
| `2` | Invalid arguments (argparse validation of `--expected-head`, `--expected-count`, `--lock-timeout`, or `--dump-timeout`) |
| `75` | Database did not become reachable within `--lock-timeout`, or a retryable lock or availability error (`LockTimeout`, `LockConflict`, `DatabaseUnavailable`) |

**Restoring a Vikunja dump.** The procedure is in [charts/platform/README.md](../../charts/platform/README.md#restoring-the-task-tracker-database). It follows "Restore (the only rollback)" above and uses the one-off pods of "Running commands in the cluster" with the Vikunja owner role.

### `director-db vikunja provision`

```sh
director-db vikunja provision --token-dir DIR [--lock-timeout SECONDS]
```

Reads and validates the managed API token files, verifies the Vikunja schema, and reconciles the three platform-owned accounts and their token hashes in a single locked transaction.

| Argument | Meaning |
|---|---|
| `--token-dir DIR` | Required. Directory holding the regular files `orchestrator` and `dashboard` |
| `--lock-timeout SECONDS` | Optional (default `120`). Positive finite number of seconds to wait for PostgreSQL readiness and the provision advisory lock; exits `75` on expiry |

**Token files.** `orchestrator` and `dashboard` are read and validated before waiting for the database, so a bad Secret fails immediately. Each file must be a regular file (opened non-blocking, at most 128 bytes of UTF-8) holding, after stripping at most one trailing newline, a 43-character Vikunja API token (the 3-character prefix plus 40 lowercase hex characters). The two files must hold distinct tokens. Only the lowercase hex SHA-256 of the full token text (prefix included) is stored. Error messages name the file path and reason, never a token value or hash; integrity errors report only the constraint name.

**Locking and schema preflight.** After readiness, `provision` opens one transaction, runs `SET LOCAL search_path = public`, and takes a transaction-level exclusive advisory lock on `VIKUNJA_PROVISION_LOCK_KEY` (derived from `agent-director:vikunja-provision`, separate from `MIGRATION_LOCK_KEY`). Any failure rolls back the entire transaction. Before writing, it queries `information_schema.columns` for `public.users` and `public.api_tokens` and refuses with `VikunjaSchemaError` (exit `1`, naming the columns and stating that Vikunja's schema changed) if any required column is missing or if either table has any other `NOT NULL` column without a default, identity, or generated expression:

- `public.users`: `id`, `username`, `password`, `status`, `issuer`, `bot_owner_id`, `is_admin`, `created`, `updated`
- `public.api_tokens`: `id`, `title`, `owner_id`, `token_sha256`, `token_salt`, `token_hash`, `token_last_eight`, `permissions`, `expires_at`, `created`

**Managed accounts and permissions.** All three accounts have `issuer = 'local'`, `status = 0` (active), `is_admin = FALSE`, and an empty password (`''`). Managed tokens expire at `2099-01-01 00:00:00` (naive UTC). Neither bot has delete permission on `projects` or `tasks`.

| Account | Role / owner | Token file / title | Permissions |
|---|---|---|---|
| `platform-owner` | Owning account (`bot_owner_id IS NULL`) | None | — |
| `bot-orchestrator` | Bot owned by `platform-owner` | `orchestrator` / `platform-managed:orchestrator` | `projects`: `read_all`, `read_one`, `create`, `update`; `projects_users`: `read_all`, `create`; `tasks`: `read_all`, `read_one`, `create`, `update`; `tasks_relations`: `create`, `delete`; `tasks_comments`: `read_all`, `create` |
| `bot-dashboard` | Bot owned by `platform-owner` | `dashboard` / `platform-managed:dashboard` | `projects`: `read_all`, `read_one`; `tasks`: `read_all`, `read_one`; `tasks_comments`: `read_all` |

An existing `platform-owner` with a non-null `bot_owner_id`, an existing bot whose `bot_owner_id` does not match `platform-owner`, or any managed account with an `issuer` other than `'local'` is refused with exit `1`. A managed account with a non-zero `status`, `is_admin = TRUE`, or a non-empty `password` is reset to `status = 0`, `is_admin = FALSE`, and `password = ''`.

**Token ownership, legacy columns, and idempotency.** `provision` owns every token of `platform-owner`, `bot-orchestrator`, and `bot-dashboard`:

- For each bot, it matches the managed row by `(owner_id, title)` (choosing the lowest `id` if duplicates exist), inserts it if absent, or updates it when any field differs.
- The legacy columns `token_salt`, `token_hash`, and `token_last_eight` are always kept `NULL` (an empty string would collide with the unique index on `token_hash`).
- Every other `public.api_tokens` row owned by any of the three managed accounts (extra, duplicate, or hand-made tokens) is deleted. Tokens owned by other users are untouched.
- Token hashes are compared with `hmac.compare_digest`, legacy columns are checked to be `NULL`, `permissions` is stored as a JSON object of string arrays and compared after parsing in Python (PostgreSQL `json` has no `=` operator), and `expires_at` is compared directly. Re-running with unchanged inputs performs no writes.

On success, stdout prints `users_created=<n> users_updated=<n> tokens_created=<n> tokens_updated=<n> tokens_deleted=<n>`. Exit codes: `0` success, `1` error (token file failure, schema preflight mismatch, account conflict, integrity error), `2` invalid arguments, `75` readiness timeout, provision lock timeout, or retryable database error.
