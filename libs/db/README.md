# db

`agent-director-db`: the canonical PostgreSQL data model for Agent Director. This package holds the engine factory, the SQLAlchemy declarative base and shared mixins, and the test fixture that runs unit tests against a real PostgreSQL 18 server.

## Boundary

- Depends on `agent-director-contracts` only among first-party packages (`implicitDependencies: ["contracts"]` in `project.json`).
- Never imports `unified_api`, `orchestrator`, `director`, or `sandbox_exec`. `libs/contracts` and `apps/sandbox-exec` never import `agent_director_db`. Ruff `TID251` and `tests/unit/test_module_boundaries.py` enforce both directions.
- Base dependencies are what a runtime consumer needs (SQLAlchemy, Alembic, psycopg, Pydantic). Operational tooling lives in the `ops` extra, which the root workspace and CI install.
- Supports Python 3.11 and later. Ids are TEXT `<prefix>-<cuid2>` values generated client-side by `agent_director_db.ids.make_id` (`cuid2==3.1.0`); the prefixes and the id pattern come from `contracts.uids`, and no column has a database default for an id.

## Layout

| Path | Purpose |
|---|---|
| `agent_director_db/base.py` | `Base`, the constraint naming convention, and the `PrefixedIdPrimaryKey` (the prefix is `prefix_for(__tablename__)`; an `id_prefix` override must match it for a mapped table), `OwnerScoped`, `Timestamps`, `Versioned`, `Seeded`, and `ImportProvenance` mixins |
| `agent_director_db/ids.py` | `make_id(prefix)`, the table-to-prefix mapping (`TABLE_ENTITY`, `entity_for(table)`, `prefix_for(table)`), `id_check_sql(column, prefix)` (the column is an id with that prefix), and `not_an_id_sql(column)` (the column matches no registered prefix, for slug and login columns) |
| `agent_director_db/enums.py` | `TextEnum`: one value set that yields a `StrEnum` and a named `CHECK` |
| `agent_director_db/engine.py` | `database_url`, `create_sync`, `create_async`, `require_head` |
| `agent_director_db/models/` | Model registry: importing the package registers every table on `Base.metadata` |
| `agent_director_db/models/identity.py` | `users`, `user_identities`, `projects`, `project_members`, `repo_bindings` |
| `agent_director_db/models/catalogue.py` | The catalogue definitions, `credentials`, their join tables, `model_deployments`, `workflow_nodes` and `workflow_edges` |
| `agent_director_db/models/bindings.py` | `BindingMixin`, one `Project<Entity>Binding` class per `project_<entity>_bindings` table, and the `BINDING_ENTITIES` registry |
| `agent_director_db/models/spec.py` | `tasks`, `spec_artifacts`, `spec_artifact_phases`, `spec_artifact_approvals`, `phase_transitions` |
| `agent_director_db/models/runs.py` | `runs`, `run_events` |
| `agent_director_db/models/audit.py` | `decisions`, `audit_events` |
| `agent_director_db/models/policy.py` | `openappa_policies`, `openappa_batteries` and their revision tables |
| `agent_director_db/models/config_schemas.py` | `register_config_schema`, `register_row_schema`, `register_slug`, `register_login`, `register_text_rule`, `register_text_guard`, `register_text_list_guard`, `register_value_rule`, `validate_row`, `RowValidationError`, `ValidationPipeline`, `IntegrationBindingConfig`, `EmptyBindingConfig`, `DeploymentRow`, `RunEventPayload`, `AuditDetails` |
| `agent_director_db/alembic.ini`, `migrations/` | Packaged Alembic config, `env.py`, revision template, privilege-safe `helpers.py`, and the linear `versions/` chain |
| `agent_director_db/migrate.py` | The advisory-lock runner (`upgrade`) and the head helpers |
| `agent_director_db/locks.py` | `MIGRATION_LOCK_KEY`, `acquire_migration_lock`, `LockTimeout` |
| `agent_director_db/backup_types.py` | Dependency-free `BackupReceipt`, `BackupHook`, `LazyBackupHook`, `NoBackupConfigured` and the `Backup*Error` classes |
| `agent_director_db/backup.py` | `BackupConfig`, `PgDumpBackup`, `S3ObjectWriter`, `run_backup_selftest` (needs the `ops` extra) |
| `agent_director_db/backup_crypto.py` | Recipient validation, streaming age encryption and single-pass digests (needs the `ops` extra) |
| `agent_director_db/yamlio/` | The definitions export and import (needs the `ops` extra; see "Definitions export and import") |
| `agent_director_db/cli.py` | The `director-db` console script |
| `agent_director_db/SCHEMA_HEAD` | One line: the head revision id, rewritten by `director-db revision` |
| `tests/unit/conftest.py` | PostgreSQL 18 session server, per-worker databases, and the function-scoped `fresh_db`, `migrated_db` and `scratch_db` fixtures |

## Engine contract

Connections are described only by libpq variables: `PGHOST` (a hostname or an absolute Unix-socket directory), `PGUSER`, and `PGDATABASE` are required; `PGPORT`, `PGPASSWORD`, `PGSSLMODE`, `PGSSLROOTCERT`, and `PGCONNECT_TIMEOUT` (default `10`) are optional. A network host with `PGSSLMODE` unset gets `verify-full`; socket and loopback hosts keep libpq's default. `PGCHANNELBINDING` is also read by libpq, and the chart sets it to `require` for the migrator and the workers' schema gate, so a server without SCRAM channel binding is refused (see `charts/platform/README.md`). A `DATABASE_URL` variable is refused, so a password-bearing DSN cannot be reintroduced. The password is held as a URL field that SQLAlchemy masks, and engines hide statement parameters.

## Migrations and the `director-db` CLI

| Command | Behaviour |
|---|---|
| `director-db upgrade [--lock-timeout SECONDS] [--dump-timeout SECONDS]` | Wait for the database and every runtime and probe role, take the migration lock, back up, and apply pending revisions. Default lock timeout 120 s, default dump budget 600 s |
| `director-db current` | Print the stored revision, or `none` |
| `director-db check` | Exit 0 only when the schema is at head |
| `director-db heads` | Print the revision heads; opens no database connection |
| `director-db revision -m MSG [--autogenerate]` | Developer only: create `NNNN_<slug>` on a database at head and rewrite `SCHEMA_HEAD` |

Exit codes: `0` success, `1` error, `75` (`EX_TEMPFAIL`) when the database, a role or the migration lock did not become available within `--lock-timeout`. The kubelet's initContainer backoff retries a `75`. The connection comes from the `PG*` variables only; the URL and the environment are never logged.

`upgrade` takes a session-level `pg_try_advisory_lock` on a dedicated autocommit connection and polls it every 2 seconds. While it waits it logs the holder's pid, user name, application name and client address. The holder's backup and DDL time must fit inside the waiting migrator's `--lock-timeout` and the deploy wait budget. If the holder is a stuck session, an operator with the right to do so ends it with `SELECT pg_terminate_backend(<pid>)` (the pid is in the log line), after confirming it is not a migration in progress.

Under the lock it decides between three cases:

- **Fresh install** (no `alembic_version`, and `public` holds only extension members): no backup, apply the whole chain.
- **Up to date**: nothing to apply.
- **Pending revisions** on a managed schema: call the backup hook with `(from, to)` first, and abort if it raises. `upgrade` passes a `LazyBackupHook` that builds the real backup (see below) only at this point; there is no flag to skip it.

An `alembic_version` table that is missing or empty beside objects that no revision created (a table, view, sequence, function or type that is not an extension member) is refused with `UnmanagedSchemaError` (exit 1) rather than migrated without a backup. Extension members are recognised through `pg_depend`, which covers Spilo's `pg_stat_statements`, `pg_stat_kcache` and `set_user`.

Alembic runs on a second connection that the runner hands over untouched, one transaction per revision, so a failing revision leaves the earlier ones committed. After the upgrade the runner confirms the lock is still held by its session, checks the stored revision on the lock connection, and, on every run including an up-to-date one, re-asserts the grants that a filtered restore or a recreated role loses: no `CREATE` on `public` for `PUBLIC`, `USAGE` for the app and probe roles, no default `EXECUTE` on new functions for `PUBLIC`, and `SELECT` on `alembic_version` for both roles.

Every revision is forward-only: `downgrade()` raises. The only rollback is restoring the pre-migration dump. The migrator must reach PostgreSQL directly, not through a transaction-mode pooler, because session-level advisory locks do not survive one.

Role names default to `platform_app` and `platform_probe` and can be set with `PLATFORM_APP_ROLE` and `PLATFORM_PROBE_ROLE`. The runtime roles are the `RUNTIME_ROLES` list in `migrations/helpers.py` (today only the app role). Every listed role receives what the app role receives, every `REVOKE` names every listed role, and the runner waits for each of them and re-asserts their baseline grants on every run.

## Pre-migration backup

Before pending revisions touch a managed schema, `upgrade` takes a verified dump, encrypts it on the node, and uploads it to a write-only bucket. `upgrade` prints the usual `outcome=` line and then one summary line: `migrated <from> -> <to>; backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`, or `fresh install; no backup`, or `up to date`. Copy the summary line off-cluster: the restore procedure needs the object key and both digests.

| Variable | Meaning |
|---|---|
| `DB_BACKUP_S3_ENDPOINT` | `https://` endpoint of the object store, with no credentials, path, query or fragment |
| `AWS_CA_BUNDLE` | Absolute path of the mounted trust bundle; the client always verifies TLS against it |
| `DB_BACKUP_AGE_RECIPIENTS` | Comma- or newline-separated `age1…` X25519 recipients; at least one, and keep at least two (operator and recovery) |
| `DB_BACKUP_BUCKET` | S3 bucket name (3 to 63 characters) |
| `DB_BACKUP_SCRATCH_DIR` | Absolute, existing, writable directory (the pod's `emptyDir`) |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_REGION` | The PutObject-only writer identity; region defaults to `us-east-1` |

A missing variable names itself and exits 1 before any DDL. The `PG*` variables reach `pg_dump` and `pg_restore` through an allowlist of `PATH` and `PG*` only, with the same `verify-full` default for non-local hosts as the engine; the password never appears in argv.

The sequence is fixed:

1. Compare `pg_dump --version` with the server's major version; an older client refuses.
2. Remove stale `backup-<id>` directories from the scratch directory, then create a fresh `0700` one.
3. `pg_dump --format=custom --schema=public --compress=zstd:3` (the file is `0600`), so Spilo's helper schemas never enter the dump. A test fails if any non-extension `platform` object exists outside `public` or any large object exists. The dump is snapshot-consistent and runs while the advisory lock is held and the API is stopped by `Recreate`.
4. `pg_restore --list` must exit 0 and list `public.alembic_version`; nothing that fails is ever encrypted or uploaded.
5. Encrypt with age, then unlink the plaintext at once. Plaintext exists on node disk only briefly.
6. Upload with a single `PutObject` of the open file: `ChecksumSHA256` and `Content-MD5` come from the same read pass, and success requires the server to echo the SHA-256 we sent. A bare 2xx is never trusted. Every attempt uses a fresh key, `<database>/<from>_to_<to>/<UTC timestamp>-<cipher sha256[:12]>.dump.age`.
7. Remove the per-run directory, whatever happened.

The dump budget (`--dump-timeout`) bounds `pg_dump` and `pg_restore --list`; on expiry the command exits 1 before any DDL. Dumps are limited to 5 GiB (a single request). Dumps hold personal data and audit metadata; retention is a bucket lifecycle rule owned by the retention work.

### Keys

Generate each identity off-cluster with `age-keygen -pq=false` (the post-quantum `age1pq1…` form is rejected) and keep the private key out of the cluster. Rotating recipients affects only future dumps. If every identity is lost, existing dumps cannot be restored.

### Restore (the only rollback)

Never run `pg_restore --clean` over the live database: it removes only what the dump contains, leaves newer objects behind, and the next `upgrade` then fails with "already exists". Never `DROP SCHEMA public CASCADE`: that would drop Spilo's extension objects. Restore into a recreated database instead:

1. Select the object by the key in the summary line. Decrypt to a file, never a pipe: `age -d -i key.txt -o restore.dump <object>.dump.age`. Check the exit status, then check `sha256(<object>.dump.age)` equals `sha256(cipher)` and `sha256(restore.dump)` equals `sha256(plain)` from the summary line.
2. Stop writers: scale unified-api and the workers to 0.
3. As the cluster superuser (an operator-only Secret) run `DROP DATABASE platform WITH (FORCE); CREATE DATABASE platform OWNER platform;`. The new database comes from `template1`, so it carries Spilo's extensions. This is the only step that uses the superuser.
4. Filter the archive: `pg_restore -l restore.dump | grep -v -E ' SCHEMA - public| COMMENT - SCHEMA public| ACL - SCHEMA public| EXTENSION - | COMMENT - EXTENSION ' > restore.list`.
5. As the owner, with `PGUSER=platform` and no `--role`: `pg_restore -L restore.list --no-owner --exit-on-error -d platform restore.dump`. Do not pass `--no-privileges`; the dump carries the table and schema grants.
6. Scale back up. The migrator re-asserts the baseline grants and applies any revision newer than the dump.

`libs/db/tests/unit/test_backup_restore_drill.py` runs this procedure against the test server, restoring over a database that had been migrated one revision past the dump.

## Identity schema

The baseline's identity section creates five tables. Every id is a TEXT `<prefix>-<cuid2>` with a named `id_format` CHECK built from the registry.

| Table | Purpose |
|---|---|
| `users` | The owner principal: `login` (unique, lowercase, never id-shaped), `display_name`, `is_active`, `is_break_glass`, `platform_role` (`admin`, `operator` or `viewer`, default `viewer`) |
| `user_identities` | One external identity per `(surface, tailnet, external_id)`, mapped to a platform user. A `tailscale` identity needs a `tailnet` in normal form (lowercase, non-empty, no whitespace, no trailing dot) and no other surface may have one. `cli` and `tailscale` external ids are lowercase |
| `projects` | Unique `slug` per owner; `state` and `archived_at` agree; `validation_pipeline` is a JSONB array of `{"command": str}` in execution order; four auto-advance flags and no publish flag |
| `project_members` | Composite key `(project_id, user_id)` and a `role` (`admin`, `member`, `observer`); no id |
| `repo_bindings` | An ordered set per project: unique `(project_id, slug)` and a deferred unique `(project_id, position)`, so positions can be swapped in one transaction |

**Owner scoping (I5).** Every row carries `owner_id` (`NOT NULL`, references `users.id`) except `users`, which is the owner principal. A project reference is the composite foreign key `(owner_id, project_id)` to `projects (owner_id, id)`, so a row can never point at another tenant's project. Foreign keys to `projects` and `users` are `ON DELETE RESTRICT`.

**Id-shaped text is refused.** `users.login` and every slug column carry a CHECK that refuses `<registered prefix>-<24-character cuid2 body>`, so a human name can never be mistaken for an id. The CHECK is frozen as a literal in the baseline; registering a prefix later needs it rewritten (in place before the first release, in a forward revision after), and `test_catalog_matches_models` fails until it is.

**`repo_bindings.clone_url`** must start with `https://` or `ssh://`, may not carry an `https` userinfo or an `ssh` userinfo password, and may not contain `?`, `#`, a backslash, whitespace or a control character. Host and address checks (SSRF) are application validation.

## Catalogue schema

The baseline's catalogue section creates the catalogue definitions and the per-entity project bindings (I5: a definition is owned by a user and never carries a `project_id`; a binding row makes it available to a project).

| Table | Purpose |
|---|---|
| `integrations`, `logical_models`, `instruction_profiles`, `variants`, `agents`, `blocks`, `workflows` | Definitions: `slug` (unique per owner, never id-shaped), `name`, `description`, `is_global`, `overrides_id`, versioning, seed and import columns. The enums (`IntegrationKind`, `InstructionCategory`, `BlockKind`, `WorkflowNodeKind`, `TransportKind`) are re-exported from `contracts.enums` |
| `credentials` | Metadata only, scoped `global` or `project` (`scope` and `project_id` are immutable). `secret_name` is `GENERATED ALWAYS AS (id) STORED`, the name of the Kubernetes Secret, and cannot be written. No column holds secret bytes |
| `model_deployments` | The ordered deployments of a logical model: `provider`, `upstream_model`, an https `api_base`, `query_params` (only with `api_base`), `extra_body` and an optional global credential |
| `agent_instruction_profiles`, `agent_variants`, `block_integration_requirements`, `workflow_nodes`, `workflow_edges` | Ordered or required references. The first three are composite-key join tables with no id; an edge cannot join nodes of two workflows |
| `project_<entity>_bindings` (one per `BINDING_ENTITIES` entry) | One table per entity, each listed in `BINDING_ENTITIES` and importable as `Project<Entity>Binding` from `models/bindings.py`: `auto_created`, a guarded `config`, and `UNIQUE (project_id, <entity>_id)`. An integration binding also carries an optional `credential_id` |

**Override rule.** A definition may override a global definition of the same name (`overrides_id`). Triggers keep the rule true under concurrency: the target must be global with the same name, an overridden definition cannot change its `name` or `is_global`, and a project cannot bind two different overrides of one global. Each locks the target row before its dependants.

**Credential scope.** An integration binding may use a global credential or a project credential of its own project; a model deployment may use only a global credential, because a logical model is shared across projects.

**Minimum children.** A logical model needs one deployment and a workflow one node. A CHECK cannot count rows, so deferred constraint triggers (`make_min_children`) check at commit: a parent inserted with its children, every child replaced in one transaction, and a parent deleted with its children all pass. Fixtures must insert a deployment or node with each parent.

**Limits.** Every contracts cap, minimum and URL rule has a database counterpart: non-blank names and bodies, length caps (256, 2048, 4096 and 65536 characters), `blocks.command` through the `agent_director_command_ok(jsonb)` CHECK function (1 to 64 elements, a non-blank first element, 4096 characters each; `create_check_function` also grants it to the app role), endpoint URLs on `api_base` and `integrations.transport ->> 'url'`, and the slug and not-an-id CHECKs on every slug column and on `workflow_nodes.node_key`. Limits inside JSONB (tool names, `query_params`, the transport's `command`) are enforced by `validate_row`. The URL patterns come from `contracts.definitions` and the other limits are literals, so the boundary test (`test_models_catalogue.py`), which runs each value through the database and the contracts model, is their drift guard. The revision holds every pattern as a literal.

### Write-time validation

`models/config_schemas.py` registers a validator for each JSONB column (`register_config_schema`, `register_row_schema`) and a rule for text columns (`register_slug`, `register_login`, `register_text_rule`). `validate_row(model, values)` applies them and returns the row with each JSONB value in canonical form (`TypeAdapter.dump_python(value, mode="json", by_alias=True)`). A mapper listener calls it for ORM writes. A Core or bulk writer must call it before the first statement: only the ORM listener runs on its own.

- The `clone_url` and not-an-id rules also run in Python, so a rejected value never reaches PostgreSQL.
- **Catalogue validators.** `IntegrationTransport`, `BlockContract` and `ToolScope` come from `contracts.definitions` and also reject credential-shaped values. `workflow_nodes.parameter_overrides` is a `JsonPassthrough`. `model_deployments` is validated as a whole row (`DeploymentRow`, with `provider`, `upstream_model`, `api_base` and `cache_enabled` as inputs) so that `query_params` needs an `api_base`, and its `query_params` values are scanned for credential-shaped tokens; `extra_body` is not. Binding `config` is `IntegrationBindingConfig` for integrations and `EmptyBindingConfig` (only `{}`) elsewhere.
- **Text rule.** A text column of a catalogue table, and `blocks.command`, that is wholly a URL with userinfo is refused, so an exported bundle never fails to import. A URL inside longer text and `git@host:path` are accepted. The error names the column, never the value.
- `RowValidationError` carries the column, a location of indices and declared field names (`*` for any other key), and a fixed message. It never holds a value or an undeclared key, and its `__cause__` and `__context__` are `None`.
- A JSONB value nested deeper than 48 levels is refused before Pydantic sees it, so a saved row always fits the export's 64-level cap. The check is iterative. PostgreSQL has no counterpart: a writer that skips `validate_row` can store a deeper value, and the export then refuses it at its own cap.

## Running the database tests

The tests need the PostgreSQL 18 binaries from `mise.toml` (`github:theseus-rs/postgresql-binaries`):

```sh
mise install --locked
mise exec -- uv run --locked --no-sync pytest libs/db/tests/unit -n 0 -q
```

The fixture starts a server on `127.0.0.1` at an ephemeral port with data under `.cache/pytest/pg18/<run-id>/`, resolves the binaries by absolute path with `mise where`, creates the `platform`, `platform_app`, and `platform_probe` roles, and removes everything when the run ends. Each xdist worker gets its own database, `test_<worker>`, and the `db_env` fixture yields `PG*` mappings for the owner, app, and probe roles, plus `superuser` (the `initdb` superuser), which only the restore drill uses to drop and create databases. Runner, migration and CLI tests use the function-scoped `fresh_db` (an empty `platform`-owned database), `migrated_db` (a clone of a head-migrated template) and `scratch_db` (a second empty database) fixtures, which yield the same mappings.

## Specification ladder schema

The baseline's spec section creates the tables that carry a task up the specification ladder. Every row is owned by a project: `(owner_id, project_id)` references `projects (owner_id, id)`, and each child references its parent through `(project_id, <parent>_id)`, so a child can never point at a parent in another project.

| Table | Purpose |
|---|---|
| `tasks` | Id `task-<cuid2>`, generated client-side with no server default, so a root task sets `lineage_root_id` to its own id in one `INSERT` (a raw SQL insert must pass `id`). `task_origin` (`operator`, `github_event`, `supervisor`, `agent`) is separate from the `origin` import-provenance column. Only an operator task may take a `workflow_profile` other than `full`. `parent_task_id` and `lineage_root_id` are composite foreign keys; the root reference is `DEFERRABLE INITIALLY DEFERRED` so a root can reference itself. `lineage_root_id`, `task_origin`, `project_id` and `parent_task_id` are immutable. Four nullable `auto_advance_*_override` booleans inherit the project flag when `NULL`, and `auto_advance_overridden_by` is set exactly when any is non-null. There is no publish override |
| `spec_artifacts` | One revision of a rung (`questions`, `research`, `design`, `outline`, `plan`); a revision is a new `seq` (1 to 99, `UNIQUE (task_id, seq)`), never an update. Every row is `artifact_class = 'result'`. `shadow_repo_path` must equal `task_id/NN-kind-slug.md`. `content_sha256` is 64 lowercase hex characters. `auto_advanced` and `auto_advanced_actor_kind` are the only columns that may change, once, from false to true |
| `spec_artifact_phases` | Typed outline frontmatter (`change_class`, `door_class`), keyed by `(artifact_id, position)` with no id of its own |
| `spec_artifact_approvals` | A human or virtual developer approves an artifact on a `ClientSurface` (`ui`, `cli`, `acp`, `slack`, `api`, `break_glass`). A human approval names its user. Revoking is a new row |
| `phase_transitions` | `from_phase` to `to_phase` over `LadderPhase`, with the actor, the optional gated artifact and run, and the auto-advance basis. A transition to `publish` is auto-advanced only on the `graduation_6_7b` basis. `run_id` is a composite foreign key `(project_id, run_id)` to `runs (project_id, id)` |

**Append-only.** `spec_artifacts`, `spec_artifact_phases`, `spec_artifact_approvals` and `phase_transitions` are append-only: the app role has no `UPDATE`, `DELETE` or `TRUNCATE`, and a trigger stops the owner role as well. The one exception is the artifact's auto-advance record, a column-level `UPDATE` grant whose trigger accepts only the false-to-true change of those two columns and nothing else in the row.

**Lineage.** A trigger on `INSERT` requires a child task's `lineage_root_id` to equal its parent's. It locks only the parent row, `FOR KEY SHARE`, the lock the foreign key check takes too: a concurrent delete of the parent makes the insert wait and then fail, and an update of other parent columns does not block it. A missing parent raises `23503` in the trigger itself, because the foreign key is checked only at the end of the statement and a multi-row `INSERT` listing a child first would otherwise skip the root comparison (a wrong root, or a two-row cycle). A multi-row `INSERT` must therefore list a parent before its children; a root mismatch raises `P0001`. Because the parent pointer and the root are immutable, the compared value cannot change under a stored child.

**Provenance.** Every table carries the import provenance columns. The `effective_spec_artifact_approvals` view (`security_invoker`, `SELECT` only for the app role) lists only `origin = 'native'` approvals, so an imported approval is never a fresh attestation.

## Runs, decisions and the audit trail

The baseline's runs-and-audit section creates the execution records and adds the `(project_id, run_id)` foreign key to `phase_transitions`.

| Table | Purpose |
|---|---|
| `runs` | Id `run-<cuid2>`. One execution in a project: an optional task, an optional fork parent (`parent_run_id`, same project, never itself), an optional workflow with the `workflow_version` it had at dispatch (both set or both empty), the Temporal workflow and run ids (`UNIQUE` together), `status` (`RunStatus`), `current_node_key`, a `state_object_key` for offloaded state, `started_at` and `ended_at`. A terminal status (`succeeded`, `failed`, `cancelled`) and `ended_at` go together. A run is mutable, but `id`, `project_id`, `task_id`, `parent_run_id`, the Temporal ids, `workflow_id`, `workflow_version`, `workflow_profile` and `started_at` are immutable. Two runs of one multi-row `INSERT` can name each other as parent; the foreign keys are checked at the end of the statement |
| `run_events` | Id `event-<cuid2>`. The ordered event stream of a run: `seq` (bigint, `UNIQUE (run_id, seq)`, allocated by the writer), `event_type` (free text, owned by the producer), `node_key`, a guarded `payload` object capped at 64 KiB (`pg_column_size(payload) <= 65536`; a larger payload goes outside the database behind `payload_object_key`). Append-only |
| `decisions` | Id `decision-<cuid2>`. A durable decision of a `DecisionKind` about a subject, with `outcome`, a required `reason`, the actor (a human names a user), the `ClientSurface`, and an optional run of the same project. `project_id` is empty for a global decision, which can name no run. `subject_type` holds a table name and `subject_id` an id of any first-party prefix; the pair is a pointer, not a foreign key. Append-only |
| `audit_events` | Id `audit-<cuid2>`. The audit trail: event type, actor (a human names a user; an optional `actor_identity_id`), the `ClientSurface`, an optional subject, and a guarded `details` object. `project_id` (`project-…`), `run_id` (`run-…`) and `subject_id` (any first-party prefix) are format-checked text with no foreign key, so a row outlives the project or run it names. Indexed by `(project_id, occurred_at)` and `(event_type, occurred_at)`. Append-only |

**Audit actor.** `audit_events.actor_identity_id` is a plain foreign key to `user_identities (id)`, an exception to the owner-consistent convention: an audit row's owner is the tenant of its subject, while the acting identity can belong to another owner (a platform admin, a break-glass session), and an audit write must never fail on an owner mismatch.

**Guarded JSON.** `run_events.payload` is validated by `RunEventPayload` and `audit_events.details` by `AuditDetails`. Both accept any field (`extra="allow"`) but reject a key that names a credential, at any depth, and a URL with userinfo. Values are not scanned for credential-shaped tokens. A key named `credentials` is rejected, so an audit row never holds an object keyed by table name.

**Append-only and the reaper exemption.** `run_events`, `decisions` and `audit_events` are append-only: the app role has no `UPDATE`, `DELETE` or `TRUNCATE`, and a trigger stops the owner role as well. The one exception is a `DELETE` by the owner role while the transaction-local `agent_director.purge` setting is `on`, which only the two purge functions switch on.

**Purge functions.** Two `SECURITY DEFINER` functions, owned by the migration role, pin `search_path`, revoke `EXECUTE` from `PUBLIC`, and are granted to nobody: a reaper role is granted execution later, never the app or probe role. The caller passes `p_audit_id`, made with `make_id('audit')`; a guard before the first delete rejects a malformed or reused one with the error the `audit_events` `CHECK` and primary key would give, so a bad id deletes nothing. Both reject a blank reason, raise `project not found` for a project id that does not exist (and the project purge raises `project must be archived` for a project that is not archived), and write one audit row whose `details` hold `deleted` (a list of `{"table", "rows"}`), `reason`, `session_user` and `client_addr`.

- `agent_director_purge_project(p_project_id, p_reason, p_audit_id)` locks the project row `FOR UPDATE`, needs `state = 'archived'` (a concurrent un-archive waits and then fails the call), deletes every row the project owns (children before parents, ending with `projects`) and returns the `deleted` list. It leaves `audit_events` alone.
- `agent_director_purge_runs_before(p_project_id, p_before, p_reason, p_audit_id)` deletes the project's runs that ended before `p_before`, with their events, and returns `{"deleted": [...], "kept_runs": n}`. A run that a phase transition or a decision names, a run that has not ended, and a run with a retained fork child stay. `kept_runs` counts every run of the project that ended before `p_before` and still exists afterwards. The candidates are locked `FOR UPDATE` while they are selected, so a run reopened concurrently is re-checked and kept. The list of tables whose `run_id` keeps a run is frozen in the revision, and a test fails when a foreign key into `runs` is missing from it.

The purge list is frozen in the baseline and the purge functions are created once, over the final list. A change that adds a table with a `project_id` column adds the table to that list (before the first release) or re-creates `agent_director_purge_project` with the table added in a forward revision (`create_purge_project_function`), and adds a seeder to `SEEDERS` in `tests/unit/test_purge_completeness.py`, which fails with `unseeded project table: <name>` until it does.

## Pull-request risk governance

The baseline's risk section creates the records the risk funnel and its calibration read. Every row is owned by a project: each child references its parents through `(project_id, <parent>_id)`, and a decision is cited through `(project_id, <decision>_id)` against `decisions (project_id, id)`, so a global decision (no project) can never back a project's record. Every foreign key is `ON DELETE RESTRICT`. The Git object names (`base_sha`, `head_sha`, `last_human_reviewed_sha`, `introduced_sha`) are lowercase hexadecimal of 40 (SHA-1) or 64 (SHA-256) characters; uppercase and any other length are refused.

| Table | Purpose |
|---|---|
| `project_risk_profiles` | Id `riskprof-<cuid2>`. One version of a project's profile (`UNIQUE (project_id, profile_version)`; a change is a new row). The six operator answers (`audience`, `financial_compliance`, `fips199`, `safety_nets`, `verification_oracle`, `landing_posture`) and `inferred_floor_tier` are `NOT NULL` with no default, so a missing answer can never read as `T0`. `computed_tier` is a `STORED` generated column over the answers and cannot be written. A downward override of the floor (`override_tier < inferred_floor_tier`) carries a justification, the attesting user and an expiry within 90 days of the attestation; its five columns are all set or all empty, and an attestation later than `now()` is refused by a trigger. `answered_by_user_id` is required and there is no actor-kind column, so only a human answers. Append-only |
| `path_zone_overrides` | Id `zone-<cuid2>`. The tier of a path glob in one repository, as part of one profile version; `UNIQUE (risk_profile_id, position)` is `DEFERRABLE INITIALLY DEFERRED`. Append-only |
| `pr_risk_evaluations` | Id `riskeval-<cuid2>`. One funnel evaluation of a pull request: `routing_mode`, a guarded `stage_facts` object (`stage0` is required, the later stages optional; facts only, never prose), `verdict` and the `verdict_rule_version` that produced it, and an optional lineage root task. Indexed by `(repo_binding_id, pr_number, evaluated_at)`. Append-only |
| `module_review_checkpoints` | Id `chkpt-<cuid2>`. A human's approval of a module's cumulative diff at one commit. `review_decision_id` must cite a human `module_review_approval` decision of the same project made by `reviewed_by_user_id` (a trigger). Append-only history; `current_module_review_checkpoints` lists the latest row of each `(repo_binding_id, module_path)` |
| `dormant_symbol_registry` | Id `symbol-<cuid2>`. A symbol introduced without review. At most one row is active (`cleared_at IS NULL`) per module symbol (a partial unique index). The one permitted update clears it, once, with a checkpoint of the same repository and module (a composite foreign key); `DELETE` is never allowed |
| `pr_operator_grades` | Id `grade-<cuid2>`. A human grader's verdict on an evaluation. `REVIEW_IN_FUTURE` carries a severity and a miss tag; the other verdicts carry neither. `grader_user_id` is required and there is no actor-kind column. Append-only |
| `pr_grade_outcomes` | Id `outcome-<cuid2>`. A revert or incident observed after a grade, with an `evidence_ref` (a text that is wholly a URL with userinfo is refused on write). The grade stays immutable. Append-only |
| `stratum_calibration_state` | Id `stratum-<cuid2>`. The mutable calibration state of one autonomy unit `(repo_binding, zone, change_stratum, author_family)`, which is unique and immutable together with the id. A graduation out of `SHADOW` needs `graduated_at`, an expiry within 90 days and `graduation_decision_id`, which must cite a human `stratum_graduation` decision whose `subject_type` is `stratum_calibration_state`, whose `subject_id` is the row and whose `outcome` is `accept` (a trigger). `e_process_state` is the engine's own object and accepts any field |

**Views.** All are `security_invoker` with `SELECT` only for the app role.

- `effective_project_risk_tier`: per project, for the latest profile version, `GREATEST(computed_tier, override_tier)` while a native override has not expired, and `GREATEST(computed_tier, inferred_floor_tier)` otherwise. An imported or expired override is ignored, which fails toward the higher tier. The tiers compare as text (`T0` to `T3`).
- `matured_pr_operator_grades`: native grades made at least 60 days ago. An imported grade is never a fresh attestation.
- `pr_grade_losses`: the loss of each matured grade (`ALLOW_IN_FUTURE` 0.0, `tweak` 0.1, `reversible_bug` 0.5, `severe_or_security` 1.0, `ASK_AGAIN` 1.0); any `pr_grade_outcomes` row makes it 1.0.

**Decision attribution triggers.** `module_review_checkpoints` and `stratum_calibration_state` check the decision they cite when a row is inserted or its decision, project, id or user changes. A violation raises `P0001`; a missing decision raises `23503` in the trigger, because the foreign key is checked only at the end of the statement. The trigger reads the decision without a row lock: decisions are append-only, and the app role cannot lock a row it cannot update. The composite foreign key takes the `FOR KEY SHARE` lock, so a purge deleting the decision at the same time makes the insert wait and then fail with `23503`.

**One decision, one record.** A `module_review_approval` decision backs at most one checkpoint (`UNIQUE (review_decision_id)`), and a `stratum_graduation` decision at most one graduation (`UNIQUE (graduation_decision_id)`). The decision's `subject_id` is not bound for a checkpoint: the subject vocabulary belongs to the producers. A graduation decision names its row, so the unique constraint is a backstop there, and the trigger does the rest: when `graduated_at` moves to a new time (a renewal), the row must cite a different decision that was made after the previous `graduated_at` and at or before the new one, so no decision backs a second period (a renewal that cites the same decision, or an older one, raises `P0001`). `graduated_at` may not lie in the future, on insert or update, and nor may a checkpoint's `reviewed_at` (a trigger that compares with `now()`).

**Graduation freshness and deletion.** A native `stratum_calibration_state` row whose `graduated_at` is set or changed (insert or update) must carry a time no more than five minutes before `now()` (`_GRADUATION_TOLERANCE_SECONDS`), and the decision it cites must have been made at or before `graduated_at` and no more than seven days before it (`_GRADUATION_DECISION_WINDOW`), so an old decision cannot back a new period whatever the row's history. An update cannot set `graduated_at` from a time to `NULL`: a graduation ends through `mode` or expiry. The app role has no `DELETE` or `TRUNCATE` on the table, and the owner may delete only while the purge setting is on, so a row cannot be dropped and written again.

**Grade times.** A native `pr_operator_grades` row must carry a `graded_at` no later than the statement and no more than five minutes before the transaction's `now()` (the tolerance is `_GRADE_TOLERANCE_SECONDS` in the revision), so a grade cannot be backdated to mature at once, and a default-time insert in a long transaction passes. A row with `origin = 'import'` keeps the time it carries and never matures.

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

## Definitions export and import

`director-db export`, `pack` and `import` move the catalogue between two databases at the same schema head. Every module is in `agent_director_db/yamlio/`; none is imported by `director-db --help` or by the base modules, and the engine needs the `ops` extra (`ruamel.yaml==0.19.1`, `cryptography`). The pin matters: the emitter's output is the file format, so a ruamel upgrade must keep the byte-identity tests green.

**Not a backup.** A definitions-only bundle is a format for sharing, diffing and seeding, not a disaster-recovery backup. Importing it generates new ids for every definition except credentials, so a surviving record that points at an old id would dangle. Recover from the pre-migration dump (see "Restore"), or from a `--include-records` bundle imported into an empty database.

**Bundle.** A directory (or a deterministic `.tar.gz`) with `manifest.yaml`, `manifest.yaml.sig` and one `<kind>.yaml` per registered kind (users, identities, projects, members, repo bindings, integrations, credentials, the catalogue definitions with their nested rows, OpenAPPA, risk profiles and the nine binding kinds). The manifest names the format version, the schema revision, the scope, the narrowing options and the SHA-256 of every file; the signature covers the manifest bytes only. Ids are written for credentials only (their rows are referenced by id in grants); every other row is identified by its natural key, and references are written as logins and slugs.

**Registry.** `yamlio/registry.py` declares each kind's columns, how each is rendered and why every other column is left out (provenance, generated, list order, same as the parent). Tests derive the table set from `Base.metadata` and the column set from the ORM, so a new table or column fails until it is registered or excluded with a reason. The tables of run records are registered as record kinds (`RECORD_KINDS`) and are written only in the records scope; a test fails if a table has neither a kind nor an excluded reason.

**Byte identity.** Exporting, importing and exporting again writes the same bytes (the manifest and every file). Strings are double-quoted, mapping keys are sorted by their UTF-8 bytes (null first), floats are written with an explicit mantissa dot, and rows are ordered by natural key; imported rows get `origin = 'import'` and the importer never writes a native attestation, so `effective_project_risk_tier` and the approval views ignore an imported override.

**Options.** `--references-only-users` writes no users or identities, so the bundle's login references must resolve in the target. Without `--merge` only user logins resolve against the target; every other reference must be defined by the bundle. `--kinds a,b` writes only those kinds and empties the rest; the manifest records both. `--project SLUG` (or `OWNER/SLUG`) and `--include-records` are described below. The output directory must not exist or must be empty, files are created exclusively with mode `0600` in a `0700` directory, and the connecting role must be an application role.

**Signing.** Sign `manifest.yaml` with `ssh-keygen -Y sign -f KEY -n agent-director-export@v1 manifest.yaml`, which writes `manifest.yaml.sig`; then `director-db pack --dir DIR --tar FILE`. Verification is pure Python on ed25519 keys; the hash is `sha256` or `sha512`. The trusted-keys file is an `authorized_keys`-style list (`--trusted-keys FILE` or `DB_IMPORT_TRUSTED_KEYS_FILE`) that must be a regular file owned by the invoking user or root with no group or other write bit. In Kubernetes mount the Secret with `defaultMode: 0440` and set `fsGroup`.

**Import.** The signature is checked first, before any connection: under `--apply` a missing or invalid signature, or no trusted keys, is refused. Then every file is hashed against the manifest, parsed once from those bytes (anchors, aliases, tags, merge keys, NUL and lone surrogates, depth and size bombs are refused) and validated by strict models that never echo a submitted value. The tar reader is a strict ustar parser (regular files only, no PAX or GNU headers, no links or directories, fixed names and order, size caps), so use `pack` to build the archive; a tar made by GNU tar defaults is refused.

| Mode | Behaviour |
|---|---|
| Dry run (default) | One `REPEATABLE READ READ ONLY` snapshot, no lock, no write. Reports counts, conflicts, the role grants and their hash. It cannot see rules only the write path enforces (the single-override trigger, CHECKs) |
| `--apply` | The principal must be an application role (not a superuser, not `BYPASSRLS`, not the owner, not a member of the owner role). It takes the migration advisory lock, then row locks, checks everything again and inserts in one transaction with one `import_batch_id`; one `db.import` audit row per owner records the batch, signer, actor, session user and grants |
| `--merge` | Adds rows to non-empty tables. Natural keys (a null part matches a null part), credential ids and repository positions must still be new |

**Role grants.** An import can create a platform role, a project admin, an identity another login could use, or a credential reference with the place it is used. A dry run lists each as a 14-key entry and prints `role_grants_sha256`. `--apply` refuses any grant unless `--allow-role-grants` is given, and the CLI requires `--role-grants-sha256` with it, so the apply refuses a grant list that changed since the operator read it. The entry for a credential used by a deployment or binding carries the target (provider, model, base URL, query parameters, `extra_body`, transport, config), so changing where a credential is sent changes the hash.

**Lock order.** Migration advisory lock, then `users` rows that receive an inserted identity (`FOR UPDATE`, id order), their `project_members` (`FOR SHARE`), the target credentials and then the target integrations that an inserted deployment or binding uses (`FOR SHARE`, id order), each after `SET LOCAL lock_timeout`. A wait that exceeds it or a deadlock raises `LockConflict` (exit 75, nothing written, retry). Owner-only users are not locked, so audited API writes continue. The emptiness and natural-key checks do not stop a concurrent API write; a same-key insert is caught by the unique constraint and reported as a conflict.

**Supported invocation.** Run the commands from an operator workstation with the `PG*` variables supplied by a password manager, or as a one-off `kubectl run` whose environment comes from the application Secret. Credentials are never passed in argv: the connection is described only by the `PG*` variables (see "Engine contract"), and the commands read no other secret. The apply transaction runs at `READ COMMITTED` whatever the role's default isolation is.

**Known limitation: replay.** A bundle carries no timestamp or nonce, so a signed bundle can be applied again to another database that is at the same schema revision. Replay is bounded by the revision pin, the insert-only rules (an existing natural key is a conflict, and a merge adds only rows whose keys are new) and the role-grant hash a dry run prints; it is not prevented.

### Project closure (`--project`)

`--project <slug>` or `--project <owner login>/<slug>` writes one project and what it needs. A bare slug that more than one owner has is refused with the owners listed; a project id is refused (`--project takes a project slug, never a project id`); an unknown name is refused without echoing it. The manifest records the qualified form. The closure is a fixed point over the reference renderers: the project, its owner and members, repositories and integrations, its bindings, and everything a bound or referenced definition references (agents, models, credentials, workflows and nested workflows, blocks), plus every identity of an included user. It honours `--references-only-users` and `--kinds`. On import every row of a named-project bundle is checked against the claim, so a signed bundle that carries another project's row is refused (`manifest: a row of <kind> is outside the named project`).

### Records scope (`--include-records`)

`export --include-records --i-understand-records-contain-sensitive-data` adds the run records to the bundle (scope `definitions+records`) and prints a warning on stderr: the files hold personal data, the audit trail and whatever a run event's payload leaked. It cannot be combined with `--references-only-users` or `--kinds`. With `--project` it carries only that project's records, plus the project-less decisions its records point at; the audit rows of other projects, of no project and of a purged project are left out. `db.import` audit rows are never exported.

**Files.** Each record kind is written as `<kind>.0001.yaml`, `.0002.yaml`, ... without a gap (a kind with no rows has one file holding `[]`). A new file starts before a row that would take the file past `RECORD_FILE_BYTES` (32 MiB) or `RECORD_FILE_NODES` (500,000). A row larger than a file alone, or a kind that needs more files than the member cap allows, is refused with a pointer to `pg_dump`. Rows are read through a server-side cursor inside the export's `REPEATABLE READ READ ONLY` snapshot and ordered by id (`COLLATE "C"`; run events by run id and sequence), so memory stays bounded by one file. Every record row keeps its id, except deployments and workflow nodes and edges, which get new ones. `pack` streams the members and hashes them twice, so no file is held whole.

**Import.** A records bundle imports only into an empty database: `--merge` is refused, and the apply takes `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE` after the migration advisory lock (every table is owned by a user, so no row can arrive without a user insert, which the lock blocks), then checks every table is empty. A wait past `lock_timeout` is a `LockConflict`; a user committed meanwhile is refused with `target not empty: users`. The dry run reports tables that already hold rows as conflicts. Import reads in two passes with one file in memory at a time. Pass 1 (before any connection) hashes, parses and validates each file, checks that ids ascend strictly, counts rows and keeps a small `id -> parent` index for tasks and runs. Pass 2 re-reads each file, hashes it again against the manifest (a file that changed in between is `hash_mismatch`) and inserts it. Tasks and runs need a parent before its child, so a file is read once per *read*: each read inserts, in ascending file order, every row whose parent is already in (a file's rows level by level). Parents normally precede children and one read suffices; a chain running against the file order costs one more read per few links, but a read opens only the files that hold its rows. What is bounded is the bytes the reads open together: `LINEAGE_REREAD_FACTOR` (4) times the kind's size plus `LINEAGE_REREAD_FLOOR` (64 MiB). A deep chain that touches one file per read stays inside it; a bundle built so that every read opens most files is refused (`<kind>: the lineage needs too much re-reading of the files`), and export runs the same check and refuses with a pointer to `pg_dump` rather than write a bundle import would refuse. An archive can only be read forward, so each extra read of tasks or runs decompresses the whole archive to its end and starts again: for an archive every read is counted at the archive's full decompressed size against the same bound. A lineage a directory accepts can therefore be refused as an archive (`<kind>: the lineage needs too much re-reading of the archive; unpack it to a directory first`), and `pack` (and so `export --tar`) refuses it with `the lineage of <kind> would need too much re-reading to import from an archive; import the directory instead, or use pg_dump ...`. The same rows in fewer files (a lineage that fits one read) pass as an archive. A member whose tar header declares a size that would pass the remaining byte budget is refused before its body is read. A bundle gets the larger caps (2000 members, 20 GiB) only when its signature is valid; otherwise the definitions caps (200 members, 512 MiB) apply, the dry run included. In pass 1 all reads of the bundle, rescans included, count against one budget of those caps (a directory member counts its size once, an archive counts the furthest point of its decompressed stream, so a bundle exactly at the cap passes), and an archive must list its members in the order `pack` writes them (manifest, signature, definition files sorted, then each record kind's files in load order); any other order is refused with `bundle: the archive members are not in the order pack writes them`, so pass 1 opens an archive twice and never more. Pass 2 (signed bundles only) counts each open on its own. Per-file caps stay 64 MiB and 1,000,000 nodes. `pack` takes the caps from the manifest's scope alone, since it reads the operator's own directory. The order of the record kinds is part of the packed bytes: changing it needs a new `format_version`.

**Clock.** A time the database refuses to see in its future (`reviewed_at`, `graduated_at`, `override_attested_at`) fails the apply with `a record time is later than this database's clock (table <name>)`, naming no value, and the dry run (definitions bundles included) reports `<table>: a record time is later than this database's clock` as a conflict by comparing the bundle's latest such times with the target's `now()`.

**Triggers and provenance.** Every restored row gets `origin = 'import'` and the one import batch id, and the importer writes no native attestation.

| Rule | Effect on an imported row |
|---|---|
| Run and task lineage | The parent must be visible, hence the level order |
| Human-decision checks (module-review checkpoints, stratum graduation) | The decision must exist and be inserted earlier; its subject must be the row's own id, so ids are kept |
| Native recency (`graded_at`, `graduated_at`) | Skipped for `origin = 'import'` |
| Not in the future (`reviewed_at`, `graduated_at`, `override_attested_at`) | Applies to every origin; a source clock ahead of the target's is refused |
| Approvals, grades, risk overrides | Loaded faithfully but excluded by the `effective_*` and `matured_*` views, so they never count as fresh attestations |
| Stratum graduations and module-review checkpoints | Keep their effect (the documented exception) |

Audit rows and other append-only rows are inserted as they are; the importer writes its own `db.import` row afterwards. The dry run cannot see rules only the write path enforces, such as these triggers.

**In-process API.** `import_bundle` does not compare the grant list with a hash the caller saw earlier. A caller that needs that check must compare `report.role_grants_sha256` inside `before_commit` and raise to roll the transaction back. An exception from the hook, a database error included, is re-raised unchanged.

**YAML.** The loader refuses any `%YAML` directive other than 1.2 and every tag directive, so a document cannot opt into YAML 1.1 resolution (`on` stays text), and refuses an integer too long to convert (`yaml: a number is too large`). Archive header fields are plain octal digits.

**CLI.** `export --out DIR [--tar FILE] [--references-only-users] [--kinds a,b]`, `pack --dir DIR --tar FILE`, `import (--dir DIR | --tar FILE) [--trusted-keys FILE] [--apply] [--merge] [--allow-role-grants --role-grants-sha256 HEX]`. Import prints the report as JSON; exit codes are 0, 1 (refused) and 75 (lock timeout or conflict). The in-process entry point is `agent_director_db.yamlio.import_.import_bundle`, whose `before_commit(connection, report)` hook runs in the open transaction with a copy of the report and rolls everything back if it raises.

## First-run records restore

`director-db first-run-restore --source PATH --trusted-keys FILE [--role-grants-sha256 HEX]` imports a signed records bundle into a database that holds nothing yet, and does nothing otherwise. The chart runs it as the `db-first-run-restore` initContainer (see the chart README), after `db-migrate` and before the API starts.

**What it does.** It connects with the `PG*` variables as the application role and refuses the owner, a superuser and a database that is not at the schema head. Then it reads, in one read-only transaction, whether any platform table holds a row and whether a records import wrote a `db.import` audit row. If a table holds a row and that audit row exists, it prints `first-run-restore outcome=SKIPPED reason=already_restored non_empty_tables=<n>` and exits 0 without opening the bundle, the trusted-keys file or the source path, so a deploy that follows a restore is a no-op and nothing is ever merged. If a table holds a row and there is no such audit row, the database was filled by something else (for example an API that seeded a first user before the restore was switched on): the command exits 1 with `the database is not empty (<n> tables hold rows) and was not restored from a bundle; nothing was imported and the bundle is kept`, so the rollout cannot go green without the records. The audit row is a marker that separates an operator's mistake from a restore; any role that may append audit rows can write one, so it does not stop a malicious application-role writer. If every table is empty it checks that the source exists and, when `--source-root` is given, that its real path (links followed) stays under that directory, then hands it to the records import with `first_run=True`, which refuses anything but a signed records bundle that holds users, and refuses a bundle whose manifest digest is not the one pinned with `--bundle-manifest-sha256`, before it touches the database. The import then takes the migration lock and `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`, checks emptiness again, inserts in one transaction and writes one `db.import` audit row. A failure or a kill before the commit leaves the database empty, and the next attempt retries; after the commit the audit row keeps the database from ever looking empty again. On success the command prints, and also writes to the container's termination message, one line: `first-run-restore outcome=APPLIED rows=<n> role_grants=<n> role_grants_sha256=<hex> manifest_sha256=<hex> signer=<fingerprint>`; the signer is the verified bundle's, not read back after the commit. It never prints the import report, because the role grants name credential targets.

**Source.** A packed archive (`director-db pack`) or a signed bundle directory. A symbolic link and anything that is not a regular file are refused: Secret and ConfigMap volumes expose every file through a `..data` link, and a Secret is capped at 1 MiB, so the chart reads the bundle from an operator-created PersistentVolumeClaim. The trusted keys are `ssh-ed25519` lines in a regular file that is not writable by group or others and is owned by the invoking user or root.

**Role grants.** A bundle that confers privilege (a privileged user, a project admin, a credential with its target) is refused unless `--role-grants-sha256` carries the hash of its grant list. Read the hash, and review the grants, without a database:

```
director-db import --tar bundle.tar.gz --trusted-keys trusted_keys --offline
```

`--offline` prints the report a dry run would (counts, `role_grants`, `role_grants_sha256`, `signature`, no conflicts, `applied` false) plus `manifest_sha256`, the digest of the manifest that the signature covers, and needs no `PG*` variable. The role-grant hash alone does not identify a bundle: another bundle signed by the same key can hold the same grants. `manifest_sha256` does, and `--bundle-manifest-sha256` (required) makes the restore refuse any other bundle with `hash_mismatch` before it touches the database, without echoing either digest. It reads only a records bundle, because the grants of a records bundle depend on the bundle alone: it goes into an empty database. A definitions bundle is refused, and `--offline` with `--apply` or `--merge` is an argument error (exit 2).

**Exit codes.**

| Exit | Cause | What to do |
|---|---|---|
| 0 | `APPLIED` or `SKIPPED` | Nothing |
| 1 | The signature is absent or not from a trusted key; a hash mismatch; the bundle is not a records bundle with users; the bundle's revision is not the database's; role grants without the matching hash; the manifest is not the pinned one; the database holds rows but was never restored from a bundle; the source is missing, a link, not a regular file or outside the claim mount; the trusted-keys file is unusable; the database is not at head; the connecting role is the owner or a superuser; another importer filled the database first (`conflict`) | Read the message (it names the rule, never a value), fix the cause and redeploy; the database is still empty |
| 75 | The migration lock stayed held, a row lock timed out, or the database was unavailable | Retry; the kubelet restarts the initContainer |

**Runbook.**

1. Export the records with `director-db export --out DIR --include-records --i-understand-records-contain-sensitive-data`.
2. Sign `manifest.yaml` with `ssh-keygen -Y sign -f KEY -n agent-director-export@v1 manifest.yaml` and run `director-db pack --dir DIR --tar bundle.tar.gz`.
3. Deploy the release whose `SCHEMA_HEAD` equals the bundle's `alembic_revision`. A records bundle imports only at its own schema; `git log -- libs/db/agent_director_db/SCHEMA_HEAD` finds that release.
4. Run `import --offline`, review the grants and copy `role_grants_sha256` and `manifest_sha256`.
5. Create the PersistentVolumeClaim and copy the archive into it through a short-lived pod.
6. Set `dbMigrator.firstRunRestore.*` (see the chart README) and deploy with a long enough `MIGRATION_WAIT_TIMEOUT`: the restore adds to the wait. Budget over 25 minutes per million run events, and raise `dbMigrator.resources.limits.memory` for a database with many tasks or runs, whose lineage index is held in memory (about 165 MB per million rows).
7. Confirm `outcome=APPLIED` with `kubectl logs <pod> -c db-first-run-restore`, or in the container's termination message.
8. Only after `outcome=APPLIED` has been seen once, set `dbMigrator.firstRunRestore.enabled=false` and delete the claim. The bundle holds personal data, and a deleted claim blocks scheduling while the value stays on. Keep the claim if the log says `was not restored from a bundle`: the restore did not run.

A stratum graduation and a module-review checkpoint keep their effect after a restore (the documented exception); every other restored approval, grade and override is excluded by the `effective_*` views.
