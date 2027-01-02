# Platform chart

This chart retains the current release ownership: PostgreSQL, RustFS, application
workloads, the headless task tracker (Vikunja) and Temporal (first-party templates, or the in-cluster CLI dev server
under `PROFILE=kind`) live in the **same platform release**. The
Zalando `postgres-operator` is installed directly as a standalone release from
its upstream Helm repository (`charts/postgres-operator-values.yaml`).
`charts/platform/values.schema.json` strictly validates all chart inputs before rendering, and Checkov scans both default and `values-kind.yaml` profiles with zero `skip-path` exclusions.

## Profiles and installation

```sh
make cluster-up
make deploy PROFILE=kind
```

`PROFILE=full` (the chart's default in `values.yaml`) deploys first-party
`charts/platform/templates/temporal.yaml` templates (`temporalio/server` with
`passwordCommand` and non-hook `temporalio/admin-tools` schema/namespace Jobs, both at the version pinned in `values.yaml`)
so single-pass Helm convergence succeeds alongside the `postgresql` CR.
`PROFILE=kind` (`values-kind.yaml`) switches to the lightweight in-cluster Temporal
CLI development server (`temporalDev.enabled: true`, `temporal.enabled: false`) while
keeping application workloads, workers, and Langfuse enabled by default.

**A plain `helm install` of this chart installs no image policy**, so nothing checks the images of its pods. `make deploy` installs [charts/image-policy](../image-policy/README.md) first; it is for kind clusters and approves tags. No command approves the images of a release by digest yet.

## Image tags

The six first-party images (`unifiedApi`, `frontend`, `workers`, `caddyTailscale`, `dbMigrator` and `vikunja`) default to `image.tag: ""`. The helper `platform.firstPartyImage` turns an empty tag into `.Chart.AppVersion`. At a release tag `vX.Y.Z` that is `X.Y.Z`, and the images are the ones that release promoted.

Install the chart from a checkout of a `vX.Y.Z` tag. A chart checked out from `main` needs an explicit tag, for example `--set unifiedApi.image.tag=<tag>` for each of the six images. On `main`, `appVersion` is the last prepared version, or `0.0.0` before the first release, and an image with that tag may not exist or may be older than the templates. `deploy.sh` and CI pass `IMAGE_TAG` for this reason.

The schema (`values.schema.json`, `definitions.firstPartyImage`) accepts these six images only from `ghcr.io/agent-director/`. Using a mirror or a fork needs a change to that definition. Third-party images keep their pinned tags and digests.

## Endpoint and credential contract

`platform.resourceName`, `serviceName`, `serviceDNS` and `port` helpers own
resource names, cluster DNS and listener/Service ports. Supported
`<component>.service.port` values drive listeners, Services, environment,
probes and applicable NetworkPolicies. Names are release-derived and honor
`fullnameOverride`; database identity remains `<release>-db`.

Full-profile Temporal objects are named `<base>-temporal-<role>` (capped at 45 characters so the longest headless Service name stays within 63). A base that already contains `temporal` is reused as is, so a release named `temporal` renders `temporal-frontend`, unless that would equal the UI fullname (a `fullnameOverride`, or a release that also contains `platform`), in which case `-temporal` is appended. `temporal.nameOverride` (truncated to 20 characters in resource names) and `temporal.fullnameOverride` are honored, and the chart fails to render when Temporal names would collide with platform names. Upgrading a release whose Temporal names change (releases of 37 or more characters, a `temporal.nameOverride` over 20 characters, or a release or `fullnameOverride` that contains `temporal` and equals the UI fullname, such as `temporal-platform`) recreates the Temporal Deployments and Services, causing a short Temporal outage with no data loss because state lives in PostgreSQL.

Names below that start with `<fullname>` use the chart's resource-name prefix: the release name when it already contains `platform` (release `platform` renders `platform-rustfs-trust`), otherwise `<release>-platform` (release `rel` renders `rel-platform-rustfs-trust`); `fullnameOverride` replaces it. The database cluster and its trust ConfigMap and certificate Secret are named after the release alone (`<release>-db`, `<release>-db-trust`, `<release>-db-tls`).

Application database users are separate owners with no superuser/createdb
flags. The roles `platform`, `langfuse` and `vikunja` each own the database of
the same name, and `temporal` owns `temporal` and `temporal_visibility`.
Substrate receives the `agent_substrate` role and database by default.
Only public database CA material in `<release>-db-trust` is mounted or copied to
consumers; `<release>-db-tls` and its private key remain in the platform
namespace.

With `vikunja.enabled=true` (the default), the workers and `unified-api` get two environment variables and one token file each. They are the only callers of the task tracker.

| Variable | Value |
|---|---|
| `VIKUNJA_URL` | `http://<fullname>-vikunja.<ns>.svc.cluster.local:3456`. The port is fixed by the chart and has no value |
| `VIKUNJA_TOKEN_FILE` | `/etc/vikunja/token` |

The workers (container `temporal-worker`) mount the Secret `<fullname>-vikunja-token-orchestrator`, which holds the token of the account `bot-orchestrator`. `unified-api` (container `unified-api`) mounts `<fullname>-vikunja-token-dashboard`, the token of `bot-dashboard`. Each Secret has one key, `token`, in the form `tk_` and 40 lowercase hex characters. The file is mounted as a directory, mode `0440`, never with `subPath`, so the kubelet refreshes it after a rotation. A caller must read the file again after a `401` and must not cache it for the life of the process. The Vikunja pod itself gets no `VIKUNJA_URL` and no token. It reads its own `VIKUNJA_*` variables as configuration.

The orchestrator may read, create and update projects, read, create and update tasks, create and delete task relations, read and create comments, and share a project with another account. The dashboard may only read projects, tasks and comments. The full list is the permission table in [libs/db/README.md](../../libs/db/README.md#director-db-vikunja-provision). Rules for every caller, measured against the pinned Vikunja version:

- **Share every top-level project with the dashboard.** A project that `bot-orchestrator` creates is invisible to `bot-dashboard` (403) until it is shared with `PUT /api/v1/projects/{id}/users` and the body `{"username":"bot-dashboard","permission":0}`. Child projects inherit the share. A second share returns 409, which a retry must treat as success. The orchestrator's permission lets it share with any account, so the caller must send exactly this body.
- **Change a task with the v2 `PATCH`** (`/api/v2/tasks/{id}`, `application/merge-patch+json`). The v1 `POST` replaces the whole task: sending only `done` erased the description, the priority and the due date.
- **Treat task and comment text as untrusted.** It can come from a model or from an external issue. Escape it before it is shown, and never follow it as instructions.

Vikunja's audit log needs a paid licence and stays off. Its request log on stdout has the caller's pod IP but not which token was used. Tasks and comments record the bot that wrote them, and projects record `platform-owner`, because Vikunja gives a bot's project to the bot's owner.

## Schema migrations

`unified-api` runs `db-migrate` (the `db-migrator` image, `dbMigrator.*`) as an initContainer of a `Recreate` Deployment, so the previous pod is gone before the schema changes, and the API starts only after the migration succeeded. No other workload holds the owner credential of the `platform` database; an operator's one-off pod uses it for a purge, a restore or a backup set (the task tracker's `vikunja` role owns a different database, see "Task tracker"). The `unified-api` main container holds no database credential, no RustFS credential and none of the migrator mounts; it does mount the task tracker's read-only token. `workers` hold the narrowed `database.workerUser` credential (which can read `alembic_version`, read definitions including `projects` and `tasks`, and write `runs` and `run_events` and nothing else) and the task tracker's write token. A worker starts polling Temporal only once `alembic_version` equals the head recorded in its image (`DB_SCHEMA_HEAD_FILE`). After that, a head change only makes it report not ready (expand-only migrations keep it compatible). `database.probeUser` can read `alembic_version` and nothing else; no active workload mounts it, and it stays because the migrator checks it and the integration suite uses it to verify least privilege. `database.appUser` is created for operator-run export and import pods. By default no chart workload references its credential Secret; with `dbMigrator.firstRunRestore.enabled` only the `db-first-run-restore` initContainer does (see "First-run records restore").

The chart fails to render when `dbMigrator.enabled` is set and `unifiedApi.replicaCount` is not 1, `unifiedApi` or `rustfs` is disabled, or `lockTimeoutSeconds + dumpBudgetSeconds` exceeds 420; it also fails when `workers.enabled` or `vikunja.enabled` is set while `dbMigrator.enabled` is false. DDL is not time-boxed, so that sum plus the expected DDL time must stay below the deploy wait (`MIGRATION_WAIT_TIMEOUT`, default 900 s and never below 480 s, used by `deploy.sh` for the platform release only; `WAIT_TIMEOUT` stays at 600 s for the other waits). `lockTimeoutSeconds` bounds the wait for the database, its roles and the migration lock; `dumpBudgetSeconds` is one budget for the whole backup (version check, dump, verification, encryption and upload).

**Do not deploy while a purge, export, import or `director-db backup dump` runs.** Each takes the migration lock (an import exclusively, the others in shared mode), so a `helm upgrade` during one leaves `unified-api` down while `db-migrate` waits, and exits 75 when `lockTimeoutSeconds` passes. The kubelet restarts it with backoff until the operation ends. The converse holds too: a running migration makes an export or a `backup dump` wait and exit 75, and an import or a purge wait. `deploy.sh` has no database credential, so it cannot probe for this. A guard in the cluster belongs to in-cluster admin import and export Jobs, which no chart workload provides yet. A purge that loses a deadlock with a writer fails with `40P01` and can be retried. See "Interactions with deploys" in `libs/db/README.md`.

**Failed migration.** A revision that fails leaves the earlier ones committed, and the kubelet keeps retrying the `db-migrate` initContainer with backoff. To recover:

1. Copy the backup line off-cluster first, from `kubectl logs <pod> -c db-migrate` or the container's termination message in `kubectl describe pod <pod>`: `backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`. It is the only record of the object key and both digests (the writer identity cannot list or read the bucket), and deleting the pod deletes its logs and termination message. The migrator prints it right after the upload, before any DDL, and a restarted container in the same pod reuses that dump instead of taking another (`DB_BACKUP_REUSE_POD_RECEIPT`).
2. Then scale the `unified-api` Deployment to 0 replicas to stop the retries.
3. Prefer fixing forward with a corrected release.
4. Restore the dump only when a revision committed bad data or schema. The procedure is in `libs/db/README.md` ("Restore (the only rollback)").

A database whose revision this image does not know (the image is older than the schema, for example after rolling the image back) is refused with `SchemaAheadError` before anything changes: roll forward to the release that wrote the schema, or restore. A database whose comment is not a mark that this release can migrate, for example because somebody wrote it by hand, is refused with `DatabaseMarkError` in the same way: "The mark of a database" in `libs/db/README.md` lists the causes and what to do.

A runtime role that was dropped and created again keeps its `CONNECT` grant but loses its default, table, column and function privileges. The migrator does not re-grant them: it refuses the run with `RuntimeGrantsError` (exit 1) before the backup and before any revision, names the role and the kind of difference, and `unified-api` stays down. The recovery, a reviewed set of `GRANT` and `REVOKE` statements printed by `repair_statements` and run as the owner, is in `libs/db/README.md` ("A recreated runtime role"). The migrator refuses the run in the same way (`ProtectionTriggerError`, a `RuntimeGrantsError`) when an append-only or delete-guarded table has lost a trigger or the trigger is disabled; `repair_statements` prints the `CREATE TRIGGER` or `ENABLE TRIGGER` statement, and the recovery is in `libs/db/README.md` ("A missing append-only trigger").

**Never use `--atomic` or `helm rollback` for this release.** A rollback after a migration runs old code against the new schema, and the workers would stay not ready. A rollback also brings back an earlier task tracker token (see "Rotating a task tracker token"). Recovery is a restore from the pre-migration dump. On a migration timeout, `deploy.sh` prints `kubectl logs -c db-migrate`; without `deploy.sh`, read that log yourself.

Before every migration with pending revisions the migrator takes a `pg_dump` (schema `public`), encrypts it to the age recipients in `dbMigrator.backupEncryption.recipients` and uploads it to `rustfs.dbBackupBucket`. A fresh install takes no dump. The whole backup runs inside `dbMigrator.dumpBudgetSeconds`. The plain dump and its ciphertext share the scratch `emptyDir`, so `dbMigrator.scratchSizeLimit` (2Gi by default, passed to the migrator as `DB_BACKUP_SCRATCH_LIMIT_BYTES`) must exceed twice the dump: the default supports a dump of at most 1 GiB, and a larger database is refused before the dump with an error that names this value, not evicted. A dump is limited to 5 GiB in any case. `recipients` has no default: the schema requires at least one `age1…` X25519 public key while the migrator is enabled, so an install without one fails up front. Keep two: `director-db backup seal` refuses fewer. Generate a key with `age-keygen -pq=false` and keep the identity off the cluster. `charts/platform/ci/test-recipient-values.yaml` holds a public test recipient for lint, render and scanner runs (`make lint-helm`, `check-schema`, `lint-kubernetes`, `lint-checkov`, `scan-iac`); pass it with `-f` to any `helm template` or `helm lint` of this chart. `deploy.sh` generates a throwaway identity under `.cache/clusters/<cluster>/` for kind and passes its recipient.

Database privileges: the migrator revokes `CONNECT` and `TEMPORARY` on the `platform` database from `PUBLIC` and grants `CONNECT` to the owner, to every runtime role and to the probe role, so another role of the cluster cannot connect, read the catalogue or create temporary objects. It also revokes `TEMPORARY` on the database and `CREATE` on schema `public` from every runtime role and the probe role by name. It re-asserts these grants and revokes before and after the migrations on every run, which also covers a database restored from a dump. A runtime role added later gets `CONNECT` by joining `RUNTIME_ROLES` in `libs/db`.

Accepted residual: the Spilo image installs the `set_user` extension with `public.reset_user()` and `public.reset_user(text)` executable by `PUBLIC`, and the `platform` owner cannot revoke them because the superuser owns them. The runtime and probe roles cannot run `set_user`, `set_user_u` or `set_session_auth`, so `reset_user` has no switch to undo for them and only returns `OK`. Removing it needs a superuser step after the cluster is initialised, which the chart does not take. The kind suite tolerates exactly those two functions and fails on any other session-switching function the app or probe role can execute.

The database trust ConfigMaps (`<release>-db-trust`, `<fullname>-rustfs-trust`) are public, but whoever can edit them can redirect a client to a server they control: treat edit rights on them as secret-sensitive. The migrator, the `vikunja-prepare` and `vikunja-provision` initContainers and the workers' schema gate set `PGCHANNELBINDING=require`, so a swapped CA plus a network position cannot relay a SCRAM exchange. The Vikunja server verifies the certificate (`verify-full`), but the chart sets no channel binding for it. This needs SCRAM-SHA-256-PLUS over TLS on the server (confirmed on Spilo PG 18.3); a database without it makes the four clients named first (the migrator, `vikunja-prepare`, `vikunja-provision` and the workers' schema gate) refuse to connect.

## First-run records restore

`dbMigrator.firstRunRestore.enabled=true` adds a second initContainer, `db-first-run-restore`, to `unified-api`. It runs after `db-migrate` succeeds and before the API starts, imports a signed records bundle only when every platform table is empty, and is a no-op on every later deploy that pins the same bundle, a pod restart included (a restored database whose audit row names another bundle, or none, makes it exit 1). The procedure, the exit codes and `director-db import --offline` are in `libs/db/README.md` ("First-run records restore").

| Value | Meaning |
|---|---|
| `dbMigrator.firstRunRestore.enabled` | `false` by default. Needs `dbMigrator.enabled` |
| `dbMigrator.firstRunRestore.bundle.existingClaim` | The name of an operator-created PersistentVolumeClaim that holds the bundle, mounted read-only at `/restore`. Required while enabled |
| `dbMigrator.firstRunRestore.bundle.path` | Path of the packed signed archive or signed bundle directory inside the claim; `bundle.tar.gz` by default. No `.` or `..` segment |
| `dbMigrator.firstRunRestore.trustedKeys` | `ssh-ed25519` `authorized_keys` lines whose signatures are accepted. Required while enabled. Rendered into the `<fullname>-db-restore-trust` ConfigMap (key `trusted_keys`, mode `0444`) |
| `dbMigrator.firstRunRestore.bundleManifestSha256` | The `manifest_sha256` that `director-db import --offline` printed for the bundle you reviewed: 64 lowercase hex characters, required while enabled. Any other bundle, even one signed by a trusted key, is refused, and so is a deploy whose pin differs from the digest the restore recorded |
| `dbMigrator.firstRunRestore.roleGrantsSha256` | The hash `director-db import --offline` printed. Needed when the bundle holds role grants; a bundle whose grants differ is refused |

**Credentials.** The restore container holds the application credential (`database.appUser`) in `PGUSER` and `PGPASSWORD` and nothing else: no owner credential, no RustFS or backup identity, no age identity. It is a separate container because the import refuses the owner role that `db-migrate` holds, and `db-migrate`'s credentials are unchanged. It uses the `dbMigrator` image, resources and `PG*` connection settings (`verify-full`, channel binding required), runs as non-root with a read-only root filesystem, no privilege escalation and every capability dropped, and writes only to its own `restore-tmp` emptyDir at `/tmp` (not shared with `db-migrate`) and its termination message. The bundle claim and the trusted keys are mounted read-only. With the value off, no workload references the application credential Secret.

**Trust.** The keys come from chart values only. An unsigned bundle, a signature from another key, a changed file and a grant list that does not match the hash are refused before any row is written; the container then exits non-zero, `unified-api` stays down and the kubelet retries with backoff.

**Workers.** The workers pass their schema gate as soon as `db-migrate` finishes, possibly while `db-first-run-restore` is still importing. They write nothing today; before workers write, they must also be gated on the restore having finished.

**Records bundles are release-exact.** A records bundle imports only on the release whose `SCHEMA_HEAD` equals the bundle's `alembic_revision`; any other release refuses it with a `revision_mismatch` that says so. Deploy the matching release (`git log -- libs/db/agent_director_db/SCHEMA_HEAD` finds it), or use the `pg_dump` route for a large database.

**Network.** The restore reaches only the database, which the pod's egress policy already allows, so no `NetworkPolicy` changes. The claim is storage, not network.

**Operation.** The restore adds to the deploy wait: raise `MIGRATION_WAIT_TIMEOUT` for the restore deploy. Delete the claim only after `outcome=APPLIED` has been seen once: set `enabled=false`, then delete it, because the bundle holds personal data and a deleted claim blocks scheduling while the value stays on. A database that holds rows but was never restored makes the container exit 1 (`was not restored from a bundle`), and the claim must stay. A restored database makes it exit 1 as well when `bundleManifestSha256` is not the digest the restore recorded (`restored from a different bundle than the pinned manifest digest names`) or when the restore's audit row records none. That check catches an operator's mistake, not a malicious writer with the application role, who could write the audit row that marks a database restored. Anything that seeds the first user at API start must skip when `users` holds any row, so that it runs only on installs that were not restored.

## Task tracker

`vikunja.enabled` (`true` by default) runs [Vikunja](https://vikunja.io/) as the headless task tracker, from the first-party `ghcr.io/agent-director/vikunja` image. The image has no web UI. The chart has no login, no registration and no ingress route, and the pod has no Kubernetes API access. Only the workers and `unified-api` can reach it (see "Network policies"), and the contract for them is under "Endpoint and credential contract". In this section `<ns>` is the platform namespace, and `<release>` and `<fullname>` are as above.

**Pod.** The `<fullname>-vikunja` Deployment always has one replica and the `Recreate` strategy, and no value changes that: Vikunja takes no lock around its migrations, so two pods that start together can break the schema. An upgrade is therefore a short outage. Three initContainers run in order before the server starts:

1. `vikunja-prepare` (the `db-migrator` image) compares the migrations in the `vikunja` database with the ones this chart expects. It refuses to start when the database is ahead of the image, which is the downgrade guard. When the database is behind, it takes an encrypted dump, as `db-migrate` does (same recipients, budgets, scratch limit, bucket and writer key), and stops the rollout if the dump fails. A fresh or current database takes no dump. After a dump it logs `backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`.
2. `vikunja-migrate` (the Vikunja image) runs `vikunja migrate`.
3. `vikunja-provision` (the `db-migrator` image) writes the accounts `platform-owner`, `bot-orchestrator` and `bot-dashboard` and the SHA-256 hash of each bot's token into the `vikunja` database with SQL, and removes every other token of those accounts. Password login is off, so this is the only way a token comes to exist.

The expected migrations are the helper `platform.vikunjaMigrations` (the newest migration ID and the number of migrations). The image build checks them against the Vikunja source, and a chart test compares them with the Dockerfile. Overriding `vikunja.image.tag` with another version voids the downgrade guard, and the comment in `values.yaml` says so. The chart reuses the token in each Secret that already exists and generates a token only when its Secret is missing. The pod template carries `checksum/tokens`, a hash of both tokens together, so a change of either token restarts Vikunja and runs `vikunja-provision` again.

Only `vikunja-prepare` holds the backup writer key, the RustFS trust and the backup scratch volume. In this pod only `vikunja-provision` mounts the token Secrets. The server and `vikunja-migrate` read the database password from a file, never from a variable. The two `db-migrator` containers share one `/tmp` volume, and the two Vikunja containers use another.

**Database.** The role `vikunja` owns the database `vikunja` on the same PostgreSQL cluster as `platform`. The role has no superuser, `createdb` or `createrole` flag. The platform migrator and its Alembic chain never touch this database. The role and the database are part of the `postgresql` resource whether or not `vikunja.enabled` is set, so `vikunja.enabled=false` removes the workload and keeps the database and what it holds.

**Values that go together.** `vikunja.enabled` needs `dbMigrator.enabled`, and that needs `unifiedApi.enabled`, `unifiedApi.replicaCount=1` and `rustfs.enabled`. A values file that switches the migrator, `unified-api` or RustFS off must set `vikunja.enabled=false` too, or the chart refuses to render. `vikunja-prepare` shares the limit of 420 seconds for `lockTimeoutSeconds + dumpBudgetSeconds`, and the deploy wait `MIGRATION_WAIT_TIMEOUT` covers the Vikunja Deployment as well.

**Upgrading an installation without the task tracker.** Two things can stop the upgrade, both before anything in the cluster changes:

- `helm upgrade --reuse-values` fails with `missing property 'vikunja'`, because it sends the old chart's default values. Use `--reset-then-reuse-values` (Helm 3.14 or later) or pass a values file. `deploy.sh` does not reuse values. With `--reuse-values` from a chart version whose `sandboxedContainers.checkNodeEligibility` default was `false`, the node eligibility check is now switched off, because that value was ignored before and is honoured now.
- The name `vikunja` is reserved for the tracker's role and database, also with `vikunja.enabled=false`, because the chart creates both anyway. If `database.substrateUser`, `database.substrateDatabase`, `database.appUser`, `database.workerUser` or `database.probeUser` is `vikunja`, the schema refuses it with `'not' failed` at that key. Choose another name while you are still on the old chart. The operator then creates the new role or database, but it moves no data and removes nothing. Before you upgrade, finish the change as the cluster superuser. For a new `database.substrateUser`, run `REASSIGN OWNED BY vikunja TO <new user>` in the substrate database, because its tables still belong to `vikunja`, the name that becomes the tracker's role. For a new `database.substrateDatabase`, move the data and then rename or drop the old `vikunja` database. Otherwise the tracker gets that database, and `vikunja-prepare` refuses to start on objects that it does not know. A new `database.appUser` or `database.workerUser` also starts without its grants, and the migrator refuses it until you repair them (see "A recreated runtime role" in [libs/db/README.md](../../libs/db/README.md)). After a change of `database.appUser`, `database.workerUser` or `database.probeUser`, once the new role works, run `DROP OWNED BY vikunja` in the `platform` database. Until then the old role keeps its grants there, and the tracker's role would get them with the name. Run it only in that database, where these roles own nothing: the statement also drops whatever the role owns in the database where it runs.

**After an upgrade that took a dump.** The `backup s3://` line exists only in the log of the pod, and it is gone when the pod is. Once the rollout has succeeded, `deploy.sh` prints "Keep this line off the cluster: a restore of the task tracker database needs it." and then the line that contains `backup s3://` from the `vikunja-prepare` log, whether the dump is new or the pod reused its own. If it cannot read the whole log, it warns on standard error and tells you to save the line yourself. Copy the line off the cluster. It holds the object key and both digests, and a restore needs both. When no dump was taken, `deploy.sh` prints no such line. Without `deploy.sh`, read it before the pod is deleted:

```sh
kubectl logs -n <ns> -l app=vikunja,app.kubernetes.io/instance=<release> -c vikunja-prepare --tail=-1 | grep 'backup s3://'
```

`--tail=-1` is needed because a selector returns only ten lines by default. When a rollout fails, `deploy.sh` prints the end of the `db-migrate` log and of the logs of the three Vikunja initContainers (never the server's), and the same line is in the `vikunja-prepare` container's termination message in `kubectl describe pod`. The chart makes backups only before upgrades. There is no scheduled backup.

**Interrupted first installation.** If the pod was replaced during the first start, while `vikunja-migrate` was creating the schema, one of two things shows. `vikunja-migrate` keeps failing on an old migration, or `vikunja-prepare` fails on the backup upload. The second happens when the new pod finds a `migration` table with no rows or only `SCHEMA_INIT`: it sees a database that is behind and tries to take a dump. The bucket and the backup writer user do not exist yet, because the `rustfs-bucket-init` hook creates them only after the release has become ready, and this pod is what the release waits for. The upload therefore cannot succeed until the database is recreated and the hook has run. Delete the pod, so that `vikunja-prepare` runs again, and read its log:

```sh
kubectl delete pod -n <ns> -l app=vikunja,app.kubernetes.io/instance=<release>
kubectl logs -n <ns> -l app=vikunja,app.kubernetes.io/instance=<release> -c vikunja-prepare --tail=-1
```

If the log says the first installation was probably interrupted and the database holds no data, recreate the database: scale Vikunja to zero, run step 4 of the restore below, and scale it back to one with `kubectl scale`. Then deploy again, so that the hook runs: the new pod finds an empty database and takes no dump. Without that deploy the hook has still not run, and the next upgrade that needs a dump fails on the upload.

`vikunja-prepare` logs that only when every table except `migration` is empty. If it does not log it, the database can hold data: do not drop it.

### Rotating a task tracker token

Tokens do not expire on their own (they are valid until 2099-01-01), so rotation is an operator action. The tokens are in `<fullname>-vikunja-token-orchestrator` and `<fullname>-vikunja-token-dashboard`. Changing a Secret revokes nothing by itself: the database accepts only the hashes that `vikunja-provision` has written, so the old token stays valid until that initContainer has run.

Either delete the Secret and deploy again. The chart then generates a new token, restarts Vikunja, and `vikunja-provision` replaces the hash:

```sh
kubectl delete secret -n <ns> <fullname>-vikunja-token-orchestrator
```

Or patch the Secret with a new token and restart the Vikunja rollout yourself. The patch file holds the token, so it is created readable by you only (`umask 077`) and removed as soon as the patch has succeeded, or when the subshell ends on an error. The token is in no command line and no shell history (`printf` is a shell builtin), and a merge patch of `data.token` replaces only that key. The subshell stops at the first failing command, and the restart runs only after a successful patch. Keep the restart inside the subshell: `set -e` has no effect in a subshell that is the left side of `&&`.

```sh
(
  set -eu
  umask 077
  token=$(openssl rand -hex 20)
  [ -n "$token" ]
  encoded=$(printf 'tk_%s' "$token" | base64)
  patch=$(mktemp)
  trap 'rm -f "$patch"' EXIT
  printf '{"data":{"token":"%s"}}' "$encoded" > "$patch"
  kubectl patch secret -n <ns> <fullname>-vikunja-token-orchestrator --type=merge --patch-file="$patch" \
    && rm -f "$patch" \
    && kubectl rollout restart -n <ns> deployment/<fullname>-vikunja \
    && kubectl rollout status -n <ns> deployment/<fullname>-vikunja --timeout=900s
)
```

If the block exits with an error, read it, fix it and run the block again. Vikunja is restarted only when the patch succeeded.

- Callers may get `401` for up to about two minutes after Vikunja is back, while the kubelet refreshes the mounted file.
- After a patch, the next deploy restarts Vikunja once more, because `checksum/tokens` on the live Deployment still holds the old value until Helm renders again.
- `helm rollback`, or an atomic upgrade that fails, can put the old Secret and checksum back. `vikunja-provision` then stores the old hash, and a leaked token works again. After any rollback, rotate again.
- A Secret that does not hold a token (`^tk_[0-9a-f]{40}$` under the key `token`), or two Secrets with the same token, stop the render before the working pod is touched. The message names the Secret and never the value. Delete the Secret and deploy again.
- A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot read the existing Secrets, so it generates new tokens every time, as with the RustFS key. Each sync then restarts Vikunja.

To check a token after a rotation, read it from its file inside the pod. This sends it nowhere but to Vikunja:

```sh
kubectl exec -n <ns> deployment/<fullname>-workers -- python -c '
import os, urllib.request
token = open(os.environ["VIKUNJA_TOKEN_FILE"]).read().strip()
request = urllib.request.Request(os.environ["VIKUNJA_URL"] + "/api/v1/projects", headers={"Authorization": "Bearer " + token})
print(urllib.request.urlopen(request, timeout=10).status)
'
```

It prints `200`. For the dashboard token, run the same command in `deployment/<fullname>-unified-api`.

### Restoring the task tracker database

This follows the pattern of the platform database's restore in [libs/db/README.md](../../libs/db/README.md#restore-the-only-rollback): decrypt off the cluster, check the digests, use the superuser only to drop and create the database, restore a filtered list as the owner, and use one-off pods. Never run `pg_restore --clean` over the live database and never `DROP SCHEMA public CASCADE`. The restore discards everything written since the dump.

The one-off pods are the manifest in "Running commands in the cluster" in [libs/db/README.md](../../libs/db/README.md#running-commands-in-the-cluster). Change these values in it. Give the pod only the label `app.kubernetes.io/instance: <release>`, never `app`, because `app: vikunja` would put it under Vikunja's NetworkPolicy and Service.

| Pod | Secret | `PGDATABASE` |
|---|---|---|
| `db-rustfs` (the RustFS variant, with no `PG*` variables) | none; the root key from `<fullname>-rustfs-auth` | not set |
| `db-super` | `postgres.<release>-db.credentials.postgresql.acid.zalan.do` | `postgres` |
| `db-vikunja` | `vikunja.<release>-db.credentials.postgresql.acid.zalan.do` | `vikunja` |

The image reference is the one of the running initContainer: `kubectl get deployment -n <ns> <fullname>-vikunja -o jsonpath='{.spec.template.spec.initContainers[0].image}'`. Delete each pod when its step is done, because it holds a credential.

1. Take the object key from the `backup s3://` line that you saved, never the newest object in the bucket. The backup writer key covers the migration prefix, so someone who has it can upload a forged dump, and the line is what ties the key to its two digests. The key starts with `migration-backups/vikunja/`; a key that starts with `migration-backups/platform/` is the platform database's dump. The backup writer can only write, so fetch the object with the RustFS root key. The endpoint is the `DB_BACKUP_S3_ENDPOINT` of `vikunja-prepare`:

   ```sh
   kubectl get deployment -n <ns> <fullname>-vikunja -o jsonpath='{.spec.template.spec.initContainers[0].env[?(@.name=="DB_BACKUP_S3_ENDPOINT")].value}'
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

2. Make a new folder that only you can read and that is neither synced nor backed up, and change into it until step 5. Only `restore.dump`, the whole database in plain text, may be in it, because the folder is deleted at the end, also when you stop earlier. Everything else stays outside: the private key, the encrypted file, and any set that you take. Decrypt on your workstation to a file, never a pipe, with the identity that matches a recipient: `age -d -i <path of the private key> -o restore.dump <path of the encrypted file>`. Check the exit status. Then check that `sha256sum <path of the encrypted file> restore.dump` (on macOS `shasum -a 256` with the same files) prints the `sha256(cipher)` and the `sha256(plain)` of the saved line, in that order. Stop if either differs.
3. Scale Vikunja to zero and wait until its pod is gone:

   ```sh
   kubectl scale -n <ns> deployment/<fullname>-vikunja --replicas=0
   kubectl wait -n <ns> --for=delete pod -l app=vikunja,app.kubernetes.io/instance=<release> --timeout=120s
   ```

4. As the cluster superuser, drop and recreate the database with the owner `vikunja`. The owner role cannot create databases, and dropping the `public` schema instead would remove Spilo's extension objects. This is the only step that uses the superuser.

   ```sh
   kubectl exec -n <ns> db-super -- psql -v ON_ERROR_STOP=1 -c 'DROP DATABASE vikunja WITH (FORCE)' -c 'CREATE DATABASE vikunja OWNER vikunja'
   kubectl delete pod -n <ns> db-super
   ```

5. As the owner, copy the dump in, filter its table of contents, and restore it without `--role` and without `--no-privileges`:

   ```sh
   kubectl exec -i -n <ns> db-vikunja -- sh -c 'cat > /work/restore.dump && sha256sum /work/restore.dump' < restore.dump
   kubectl exec -n <ns> db-vikunja -- sh -c "pg_restore -l -f /work/all.list /work/restore.dump && grep -v -E '^[0-9]+;[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+(SCHEMA - public( |$)|COMMENT - SCHEMA public( |$)|ACL - SCHEMA public( |$)|EXTENSION - |COMMENT - EXTENSION )' /work/all.list > /work/restore.list && pg_restore -L /work/restore.list --no-owner --exit-on-error -d vikunja /work/restore.dump && echo restored"
   ```

   `kubectl exec` can exit `0` when it has lost the connection, so go by what the commands print and not by the exit code. The first must print the `sha256(plain)` of the receipt line, or the dump was cut off. If the second does not print `restored`, start again at step 4: the tracker would start on a half-filled database without an error. Delete the pod and the folder of step 2 when `restored` has appeared, and also when you stop here: both hold the plain dump, and the pod holds the login of the owner.

6. Scale Vikunja back to one with `kubectl scale`, so that nothing but the tracker changes during the restore. A deploy also sets the replica count back to one, but it applies the whole release.

   ```sh
   kubectl scale -n <ns> deployment/<fullname>-vikunja --replicas=1
   kubectl rollout status -n <ns> deployment/<fullname>-vikunja --timeout=900s
   ```

   The new pod's `vikunja-prepare` sees the restored schema. A dump from an upgrade holds the older schema, so it takes another dump and the current image migrates it forward. This is the normal case. `vikunja-provision` then writes the hashes of the tokens in the two Secrets, so the tokens in the dump do not matter.

After the restore, Vikunja is ready, the projects created before the dump are there, and the orchestrator token works (the check under "Rotating a task tracker token" prints `200`).

### When the new Vikunja release is broken

First save the `backup s3://` line of the broken upgrade, if there is one (see above), because it is gone when the pod is. A restore needs that line, not one that a later pod prints, which may name a half-migrated dump.

The way back depends on whether the release added migrations. A missing line does not tell you, because a dump can fail and a line can be lost. Compare the two releases in a checkout of this repository. The release added migrations when this prints a changed `VIKUNJA_MIGRATION_HEAD` or `VIKUNJA_MIGRATION_COUNT`:

```sh
git diff <previous release> <broken release> -- images/vikunja/Dockerfile
```

**It added no migrations.** Deploy with the previous release's image, as shown below. Nothing is lost.

**It added migrations, and you have the line.** Do not start the old image before the restore: it would accept new work, and the restore would then discard it.

1. Stop Vikunja at once (step 3 of the restore) and keep it stopped. The restore discards everything written since the dump, so every minute that it runs adds to the loss.
2. Do steps 1, 2, 4 and 5 of the restore.
3. Instead of step 6, deploy with the previous release's image, as shown below. This deploy also sets the replica count back to one, so the old image starts on the restored database. While the override is set, the old image cannot bring that database up to the schema this chart expects, so every new pod takes another dump.

**It added migrations, and you have no line.** Do not start the old image. Read the log of `vikunja-prepare`. It shows the state of the database as `db_head` and `db_count`:

- There is no log, because the container never ran (an image that cannot be pulled, for example). Fix the cause and deploy again.
- Both values are those of the previous release (the old lines of the diff above). Nothing was migrated, and the log says why the dump failed. Fix that and deploy again. The old image does not help, because `vikunja-prepare` would try the same dump.
- Anything else means that an earlier pod took a dump and started to migrate. Its line is lost with that pod. Look for it in the saved output of the deploy, and keep Vikunja stopped until you have it or a corrected release.

Pass the override after `--`. `<previous-release-tag>` is the tag of the first-party `ghcr.io/agent-director/vikunja` image that the previous platform release was deployed with (its `IMAGE_TAG`), not an upstream Vikunja version. `deploy.sh` sets the first-party tags itself, so a tag in a `DEPLOY_VALUES` file is ignored. Use the same environment variables (`CLUSTER_NAME`, `PROFILE` and the rest) as the deploy that broke. The image policy lists the platform's own images with the tag of this deploy only, so list the old image too. This holds also after a deploy that did not finish, when the live policy still approves the old image: `deploy.sh` first checks the images of the charts against the list that will be left at its end, and stops when one is missing. If that deploy already used an `IMAGE_POLICY_VALUES` file, add the image to that file instead of writing a new one (see [When a pod is refused for its image](../../CONTRIBUTING.md#when-a-pod-is-refused-for-its-image)):

```sh
printf 'additionalImages:\n  - ghcr.io/agent-director/vikunja:<previous-release-tag>\n' > "$PWD/.cache/vikunja-policy.yaml"
IMAGE_POLICY_VALUES="$PWD/.cache/vikunja-policy.yaml" \
  tools/scripts/deploy.sh deploy -- --set vikunja.image.tag=<previous-release-tag>
```

The downgrade guard does not stop this, because the chart still expects the newer schema. For the same reason nothing stops you from starting the old image too early. Remove the override with the next good release.

To check which build answers, ask `/api/v1/info`, which needs no token. It reports the version of the upstream Vikunja build inside the image (the `VIKUNJA_VERSION` of `images/vikunja/Dockerfile`), not the platform release tag, so compare it with the upstream version that the previous release built, and read the image of the running pod for the tag (`kubectl get deployment -n <ns> <fullname>-vikunja -o jsonpath='{.spec.template.spec.containers[0].image}'`):

```sh
kubectl exec -n <ns> deployment/<fullname>-workers -- python -c '
import os, urllib.request
print(urllib.request.urlopen(os.environ["VIKUNJA_URL"] + "/api/v1/info", timeout=10).read().decode())
'
```

This works only while `vikunja-provision`, which stays on the current `db-migrator` image, still accepts the older `users` and `api_tokens` tables. If it does not, the pod stops with "Vikunja's schema changed" and only a corrected release helps. Never deploy an older platform chart instead: its other components would meet a newer `platform` schema.

### Moving PostgreSQL or RustFS to another namespace

Every name of a database object in the Vikunja templates goes through `platform.databaseDNS`, `platform.databaseCredential` and `platform.databaseTrust`, so a move changes names in one place. That covers names only. The move must also:

- replicate into the Vikunja namespace what the Vikunja pod mounts: the credential Secret `vikunja.<release>-db.credentials.postgresql.acid.zalan.do`, the database trust ConfigMap `<release>-db-trust`, the RustFS trust ConfigMap `<fullname>-rustfs-trust` and the backup writer Secret `<fullname>-db-backup-writer`;
- add a `namespaceSelector` to the Postgres and RustFS egress rules, which every component's policy writes inline today (see "Network policies").

## RustFS buckets, backup identity and TLS

When `rustfs.enabled` is `true`, a `post-install,post-upgrade` Helm hook Job
(`rustfs-bucket-init`, using `rustfs.bucketInit.image` and `rustfs.bucketInit.region`)
idempotently ensures `rustfs.snapshotBucket` (`substrate-snapshots` by default) and `rustfs.dbBackupBucket` (`platform-db-backups`) exist
via `rc bucket create --ignore-existing`. `rustfs.bucketInit.region` is currently
constrained to `us-east-1` (matching RustFS and `objectstore-plugin`), and both bucket names must be valid 3–63 character S3 bucket names (`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`) and differ from each other.
`charts/agent-substrate` `ateapi.snapshotLocation` must reference the snapshot bucket name.

On each run the Job removes lifecycle rules from both buckets and verifies their absence before provisioning the writer. With the migrator enabled, it then applies retention only under `migration-backups/` in the backup bucket (`Expiration.Days = dbMigrator.backupRetentionDays`, incomplete multipart uploads aborted after one day). RustFS's background scanner enforces expiry on a best-effort basis; it was verified only by reading the configuration back, and reclaiming disk space may lag. Retention policy proper is a later item.

When upgrading an existing install, copy only verified pre-migration dumps into `migration-backups/`, keeping the rest of each key unchanged. Record the new key with the saved digests and verify the copy before removing the original. Old dumps, probes and manually uploaded files outside that prefix no longer expire automatically.

The backup writer is a separate RustFS user. Its generated-once-and-reused key (`<fullname>-db-backup-writer`) is the only RustFS credential that `db-migrate` and `vikunja-prepare` receive, and its policy grants `s3:PutObject` on `arn:aws:s3:::<dbBackupBucket>/migration-backups/*` and nothing else: it cannot read, list or delete, and cannot abort a multipart upload (the lifecycle rule cleans those up). `rustfs.bucketInit.adminImage` (`docker.io/rustfs/rc`, pinned by multi-arch index digest, Apache-2.0; re-resolve and Trivy-scan the digest on every bump; any custom override must support `RC_HOST_rfs` and `--secret-from-env`, e.g. `v0.1.40+`, and be approved in `charts/image-policy`) provisions the user, policy and attachment, one initContainer per step without a shell, and every run resets the user's secret to the current Secret value. The RustFS root key reaches `rc` only through `RC_HOST_rfs`, and the writer secret reaches `rc admin user add` only through `--secret-from-env`, so neither secret appears in arguments. The root key and the writer key must be letters and digits only (the schema requires at least 32 for an explicit `rustfs.secretKey`); an existing root Secret with other characters breaks `RC_HOST_rfs`, so the chart refuses to render until you regenerate it (see "Rotating the RustFS root key or certificate").

Residual risk: the writer key covers the migration prefix, so a holder can upload a forged dump for either database. A restore must therefore take the object key from the saved `backup s3://` line and check both digests in it, never pick the newest object. A holder can also still overwrite an existing key and fill the shared RustFS volume. RustFS 1.0.7 documents bucket versioning and `If-None-Match` conditional writes (checked in its source and issues, not exercised on a cluster), but neither is enabled here and no quota is set. Backup keys are unique per attempt, so an overwrite needs a guessed key. The `ateapi` objectstore plugin holds the root key and can read every object in the backup bucket, so dumps are readable only as age ciphertext.

Ordering: the bucket-init hook runs after install and upgrade, while the migrator and `vikunja-prepare` run at pod start. On a fresh install the writer user does not exist yet, which is safe because a fresh install takes no dump. The exception is a first installation that was interrupted while the schema was created: the next pod sees a database that is behind and tries a dump that cannot succeed (see "Interrupted first installation" under "Task tracker"). On a later upgrade with pending revisions they use the user the previous release's hook created; if that hook never succeeded, the upload fails and the migration aborts. Rerun the upgrade after the hook succeeds.

`rustfs.enabled=false` and `helm uninstall` keep the data volume claim `<fullname>-rustfs-data`, with the snapshots and database backups; delete it yourself. Helm reads the `helm.sh/resource-policy: keep` annotation from the live claim, so upgrade once with RustFS enabled before disabling it.

RustFS serves TLS only (`RUSTFS_TLS_PATH=/opt/tls`; probes use `scheme: HTTPS`; plain HTTP on port 9000 is refused). The certificate comes from `<fullname>-rustfs-tls`: a Helm-generated CA and server certificate reused on upgrade (SANs: the Service name, `.<ns>`, `.svc` and `.svc.cluster.local`), or, with `global.tls.useOcpServingCert`, the OpenShift service CA through the Service annotation. Clients mount the public CA from the `<fullname>-rustfs-trust` ConfigMap (key `ca.crt`, or `service-ca.crt` on OpenShift, mounted as `ca.crt`) at `/etc/rustfs-ca` and set `AWS_CA_BUNDLE` (aws-cli, migrator, substrate `objectstore-plugin`) or `SSL_CERT_FILE` (`rc`). Every client must use `https://<service>.<namespace>.svc[.cluster.local]:<port>`.

`charts/agent-substrate` takes the CA from `rustfs.trustConfigMap` and `rustfs.trustKey`. `deploy.sh` waits for the platform's trust ConfigMap to be populated, copies it into the substrate namespace and passes both values. When RustFS moves to TLS, substrate snapshots fail until the substrate release follows, because its endpoint changes to `https://`. `deploy.sh` upgrades the substrate release even when the platform upgrade fails after that point. Operators who upgrade the platform release without `deploy.sh` should expect snapshot failures for as long as the platform release's wait takes, and must upgrade the substrate release afterwards.

### Moving buckets

`deploy.sh` refuses changes to either installed bucket name before upgrading. A rename would leave the old bucket's expiry in place, and pending migrations need a working backup destination before the post-upgrade hook runs. For a planned move, use a maintenance window.

1. Pause writers. Remove lifecycle rules from the old buckets and verify that no expiry remains.
2. Create the new buckets without expiry. Copy and verify snapshots and dumps, preserving keys and saved digests. Keep the originals until recovery is verified.
3. Grant the backup writer access to the new `migration-backups/` prefix before starting any migration. Manually upgrade the platform release with the new names and update the substrate snapshot location. Verify the hook, writer and snapshot access before resuming writes. Use the same names on subsequent deploys.

### Rotating the RustFS root key or certificate

RustFS reads both only at start. The `checksum/secrets` annotation on its Deployment covers the two Secrets, so an upgrade that generates new values restarts RustFS, and an unchanged upgrade does not. The first upgrade to a chart version with this annotation restarts it once.

1. Delete `<fullname>-rustfs-auth` (root key), `<fullname>-rustfs-tls` (CA and certificate) or both. With `global.tls.useOcpServingCert` the service CA owns `<fullname>-rustfs-tls` and Helm does not see its content: after deleting it, wait until it exists again and restart RustFS yourself as described below.
2. Upgrade the platform release. The chart generates new values and the bucket-init Job uses them. RustFS keeps its buckets, the backup writer and its policy, because the chart sets no `RUSTFS_IAM_MASTER_KEY` and RustFS then stores them unencrypted.
3. Upgrade the substrate release, after copying the new Secret and the trust ConfigMap into its namespace. `deploy.sh` does both. Snapshots fail between the two upgrades.

An explicit `rustfs.accessKey` or `rustfs.secretKey` is also used only when `<fullname>-rustfs-auth` does not exist, so changing one needs step 1 too.

Two cases need `kubectl rollout restart deployment/<fullname>-rustfs`: with `global.tls.useOcpServingCert` the service CA renews the certificate without a Helm upgrade, and a Secret edited by hand restarts RustFS only at the next upgrade. A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot read the existing Secrets, so it generates new values every time.

### Rotating the LiteLLM or Langfuse secrets

Both read their secrets only at start. The `checksum/secrets` annotation restarts LiteLLM when `secrets.litellmMasterKey` changed, and Langfuse when `secrets.langfuseNextauthSecret` or `secrets.langfuseSalt` changed, at the next upgrade. The first upgrade to a chart version with this annotation restarts each once. A key that you add to `<fullname>-secrets` yourself, such as `OPENAI_API_KEY`, does not count: after changing one, restart the Deployment that reads it with `kubectl rollout restart` (`<fullname>-litellm` for a provider key such as this one, `<fullname>-unified-api` for `GITHUB_TOKEN`).

## Network policies

Each enabled workload has a pod-label-scoped `NetworkPolicy` (`templates/networkpolicies.yaml`, plus `workers.yaml`, `rustfs.yaml` and `rustfs-bucket-init.yaml`) selecting it through `platform.selectorLabels` (in the full profile, `platform.temporalServerSelector` selects Temporal's four servers, and its frontend, schema Job and namespace Job are selected by their component labels `frontend`, `database` and `namespace`), with both `Ingress` and `Egress` policy types. No policy uses a namespace-wide `podSelector`, so the `postgres-operator` and Spilo database pods are not selected by any chart policy; they appear only as egress destinations (`cluster-name: <release>-db`).

Every one of these policies needs a cluster network that enforces NetworkPolicies. On a cluster whose network plugin ignores them, none of the ingress, egress and internet limits below exist. No policy limits `kubectl port-forward`.

`litellm` is off by default (`litellm.enabled: false`), so its policy and the rules that name it below exist only when it is enabled. Its pinned release parses request bodies with an `orjson` in which a crafted key can change how later requests are read (CVE-2026-111182), and `orjson` has no fixed release. While it is off, `/v1/chat/completions` returns a 500. An upgrade from a chart version that ran it by default removes it, unless your values set `litellm.enabled: true` or you pass `--reuse-values`, which keeps the old default. Use `--reset-then-reuse-values` instead.

- Ingress: `frontend` accepts only `caddy-tailscale`; `unified-api` accepts only `caddy-tailscale`; `litellm` accepts `unified-api` and `workers`; `langfuse` accepts `litellm`, `workers` and `unified-api`; `vikunja` accepts only `workers` (when enabled) and `unified-api`, on its port; the `PROFILE=kind` Temporal dev server accepts only `workers`; the full-profile Temporal servers accept only each other on the frontend, history, matching and membership ports, and the frontend also accepts `workers` and Temporal's namespace Job on the frontend port. `workers`, `caddy-tailscale`, `rustfs-bucket-init` and Temporal's Jobs accept no ingress, and `rustfs` accepts same-release pods and substrate `ateapi`.
- Egress: configurable DNS peers (`networkPolicy.dnsEgress`, defaulting to `kube-system:53` and `openshift-dns:5353`) plus named peers only. `caddy-tailscale` reaches `frontend` and `unified-api`; `unified-api` reaches `litellm`, `langfuse`, `vikunja`, the database and, with the migrator enabled, `rustfs` on its service port (pod-wide: only the `db-migrate` initContainer uses it); `litellm` reaches `langfuse`; `langfuse` reaches the database; `vikunja` reaches the database and `rustfs` on its service port (pod-wide: only the `vikunja-prepare` initContainer uses it); Temporal's servers (full profile) reach the database and each other (and the frontend pod also reaches `networkPolicy.kubeApiServer.cidrs` on `networkPolicy.kubeApiServer.port`, default TCP 6443, via `<fullname>-temporal-guard-netpol` for its `token-guard` sidecar), its schema Job reaches the database, and its namespace Job (when `temporal.server.config.namespaces.create` is true) reaches the frontend port; `workers` reach Temporal, `litellm`, `langfuse`, `vikunja`, substrate `ateapi` and the database (worker credential); `rustfs-bucket-init` reaches `rustfs` (including its `rc` initContainers) and DNS only; `frontend`, the Temporal dev server and `rustfs` have no egress.
- Internet: only `caddy-tailscale`, `unified-api` and `litellm` may reach it (TCP 443; `caddy-tailscale` also UDP 443/3478 and direct-peer UDP), and every such rule excludes RFC 1918 and link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`).

Temporal's history and matching servers check no permissions. These policies limit who reaches their ports, and the certificates under "Temporal certificates" limit who can use them. The frontend asks for no certificate: whoever reaches it can start, signal and stop every workflow. The policies select the servers by labels from their Deployments' immutable selectors, so during an upgrade they cover the old pods as well as the new ones. The exception is a changed `temporal.nameOverride`, which changes those labels: no policy covers the old pods until they are gone.

The Temporal Deployments and Jobs accept `nodeSelector`, `tolerations`, `affinity` and `podAnnotations` under `temporal.server` and `temporal.schema`.

## Temporal configuration changes

Temporal's servers read their configuration file only at start. The two ConfigMaps `<temporal>-config-<hash>` and `<temporal>-dynamic-config-<hash>` are immutable and named after their content, so a deploy that changes a setting restarts the four servers, and a new pod never starts with an outdated copy that its node still holds. While the servers restart, Temporal is interrupted (see "Interruption" under "Temporal certificates"). Workflows wait and then continue, because their state is in PostgreSQL. A step whose result could not be delivered in that time can run again.

A new PostgreSQL password or CA is not such a setting. After either is rotated, neither the rotation nor a deploy restarts Temporal by itself. The servers get the password as an environment variable at start, so they keep the old one, and new database connections fail. Restart them once PostgreSQL uses the new password or certificate (with `temporal.nameOverride`, use that name instead of `temporal`):

```sh
kubectl rollout restart -n <ns> deployment \
  -l app.kubernetes.io/name=temporal,app.kubernetes.io/instance=<release>
```

## Temporal certificates

Temporal's four servers accept only each other on their internal gRPC ports (history 7234, matching 7235) and on the membership ports (6933, 6934, 6935, 6939). These ports are encrypted and require a certificate from a private CA. [ADR 012](../../docs/adr/012-temporal-access.md) gives the reasons.

The chart makes the CA and one certificate for all four servers, also with `global.tls.useOcpServingCert: true`. They are in the Secret `<temporal>-internode-tls-<hash>` (`ca.crt`, `tls.crt`, `tls.key`), where `<temporal>` is the base name of the Temporal objects, for example `platform-temporal`, and the hash stands for `temporal.tls.revision` and the name in the certificate. The CA's private key is stored nowhere. A deploy keeps an existing certificate. **Whoever can read this Secret and reach these ports, also with `kubectl port-forward`, controls Temporal completely.** Never give both rights to a role that is not an administrator. **Helm's release history contains the servers' private key too:** each release is a Secret `sh.helm.release.v1.<release>.v<number>` with everything the chart rendered, and Helm keeps the last ten. Treat these Secrets, `helm get manifest` and an unredacted dry run like the key itself.

**What is not protected yet.** The frontend's ports, 7233 (gRPC) and 7243 (HTTP), are not encrypted and ask for no certificate. The workers, Temporal's namespace Job and Temporal's own worker server call the frontend over them. Whoever reaches the frontend, also with `kubectl port-forward`, can do everything in Temporal, including its admin calls, without the Secret. The metrics port (9090) is not encrypted either, and the profiling port (7936) listens only inside the pod, where `kubectl port-forward` still reaches it.

**Expiry.** Certificate and CA are valid for 10 years and are not renewed by themselves. Temporal's servers log a warning from 90 days and an error from 30 days before. To read the date, look up the Secret's name with the first command and put it into the second:

```sh
kubectl get secret -n <ns> -o name | grep -- -internode-tls-
kubectl get -n <ns> <name from above> -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -enddate
```

**Renewal.** Raise `temporal.tls.revision` in your values and deploy. Do the same when the key may have leaked: the servers trust only the new CA after the restart. Keep the new number in your values, and always raise it to a number that you have never used. This also repairs a Secret whose contents were damaged by hand, which a deploy does not notice by itself. Do not delete the Secret to renew it: the new one would have the same name, and a node may still hand a new pod the old copy.

**After a failed deploy.** Helm deletes the old Secret and ConfigMaps once it has applied all new objects, even if the deploy then times out. Later deploys do not know the ones that a failed deploy created. After the next successful deploy, list them with `kubectl get secrets,configmaps -n <ns> -l app.kubernetes.io/instance=<release> -o name | grep -E -- '-(internode-tls|config|dynamic-config)-[0-9a-f]{10}$'`. The four server Deployments name the three that are in use, or none after the way back; delete the others. A leftover Secret still holds its key, and a deploy with its revision number would use that certificate again. Do not go back to the earlier revision number either: Helm has already deleted its Secret, so a new certificate would get the old name.

**Interruption.** Every deploy that changes the server pods interrupts Temporal: the first one with these certificates and every renewal, but also a new image or setting. Each old pod is told to stop before its successor starts (`maxSurge: 0`). With one replica per server, expect one to three minutes without Temporal. Servers with different certificates cannot reach each other. With `temporal.server.replicaCount` above 1, the first deploy and a renewal therefore split old and new pods into two separate groups until the last old pod is gone, so calls can fail in between. A new server can first try the addresses of servers that have just stopped, so it is normal that one or two of them restart once. The readiness check only sees an open port, so a deploy can report success up to a minute before Temporal works again. Workflows wait during that time and then continue. A step whose result could not be delivered can run again.

**If the new servers cannot start.** This applies to every deploy that changes the server pods, for example to an image that cannot be pulled. With one replica per server the old pods have already stopped, so Temporal stays down until a deploy succeeds. Correct the values and deploy again. Workflows wait until then.

**Way back.** Write down `temporal.tls.revision` and remove `temporal.tls` and `temporal.access` from your values, because a chart from before these certificates refuses both. Then deploy that chart with its images. This works only while both charts have the same database schema; otherwise the older image refuses to start (see "Schema migrations"). Deploying the old chart restarts the servers without encryption, with a similar interruption, and removes the Secret, unless the deploy that created it had failed (see "After a failed deploy"). When you return to a chart with certificates, set a revision above the one you wrote down, and see "Changing the generation". Do not use `helm rollback`: besides the reasons under "Schema migrations", it would bring back a certificate that a renewal has replaced. `kubectl rollout undo` does not work either, because the old pods need ConfigMaps and a Secret that Helm has deleted.

A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot read the existing Secret, so it makes a new certificate under the same name every time. A node may then still hand a new pod the old copy. That server cannot join the others, although Kubernetes shows it as ready. Restart all four server Deployments, with the command under "Temporal configuration changes", to repair it.

## Tokens for Temporal

**Temporal does not check tokens yet, and no pod uses one.** Whoever reaches the frontend still controls Temporal, as "Temporal certificates" says. The full profile already decides who can get a token, so that such tokens are worth something when Temporal starts to ask for them. [ADR 016](../../docs/adr/016-service-tokens.md) gives the reasons.

Kubernetes signs tokens for ServiceAccounts, for any purpose (*audience*) that the requester names. A permission in Temporal is written into that audience:

```text
<temporal>-frontend.<ns>.svc/g1-<32 random digits>/default:write
 address                     generation            Temporal namespace and role
```

An admission rule refuses every request for such a token unless account, permission and requester are on its lists. The rule is a `ValidatingAdmissionPolicy` with a binding of the same name, `<temporal>-tokens-<hash>`, called `<rule>` below. Both belong to the whole cluster, so whoever installs the chart needs the right to create these two kinds. Find the name with:

```sh
kubectl get validatingadmissionpolicy \
  -l app.kubernetes.io/component=token-rule,app.kubernetes.io/instance=<release>
```

If a release in another namespace has the same name, this lists both rules. The one with your namespace in its annotation `agent-director.io/temporal-audience-prefix` is yours.

**Who may have which permission.** All three are for the Temporal namespace in `workers.temporalNamespace`, and a token lives at most one hour.

| ServiceAccount | Role | Who gets the token |
|---|---|---|
| `<fullname>-workers`, if `workers.enabled` | `write` | The kubelet, for a pod that runs with this account |
| `<temporal>-namespace`, if `temporal.server.config.namespaces.create` | `admin` | The kubelet, for a pod that runs with this account |
| `<temporal>-operator` | `admin` | People who may create tokens for this account. No ServiceAccount, so no install pipeline that runs as one, unless it may impersonate a person |

`<fullname>-workers` also exists in the kind profile, which has no rule. Some rights are as powerful as the permissions themselves. Whoever may create or change pods or workloads in the platform's namespace, run commands in its pods, or replace the ConfigMaps and Secrets that they read, can use its accounts, so never run a sandbox there. A person who may create tokens there, for example with Kubernetes' role `edit`, can get the operator's. Whoever may impersonate a person or a node counts as that person or node.

**Get the operator's token.** This prints it. Put your `workers.temporalNamespace` in place of `default`:

```sh
kubectl create token <temporal>-operator -n <ns> --duration 1h --audience "$(kubectl get \
  validatingadmissionpolicy <rule> \
  -o jsonpath='{.metadata.annotations.agent-director\.io/temporal-audience-prefix}')/default:admin"
```

A refusal names the rule: `… is forbidden: ValidatingAdmissionPolicy '<rule>' with binding '<rule>' denied request: …`. A pod whose token is refused stays in `ContainerCreating`, and its events show the same text.

**Audiences that nobody in the cluster can get any more.** The rule refuses everything that starts with `<temporal>-frontend.<ns>.svc/` and is not on its lists. It also refuses every audience of the form `<name>:read`, `<name>:write`, `<name>:admin` or `<name>:worker`, in upper or lower case, when `<name>` has no `/` or `:`. Temporal would read such a text as a permission if its settings were ever incomplete. This also affects other programs, for example one that uses `repo:read`. Only `sandbox:read`, `sandbox:write`, `workspace:read` and `workspace:write` are let through, for OpenShell's logins. That is why `workers.temporalNamespace` must not be `sandbox` or `workspace`. It must not be `temporal-system` either, which is Temporal's own.

**Changing `workers.temporalNamespace`.** The old namespace stays in Temporal with its workflows, but nobody can get a permission for it any more. Delete it in Temporal first if you do not need it.

### Changing the generation

A token cannot be withdrawn: not by deleting its pod, and not by deleting its account. The generation is the way to end all of them at once. Set `temporal.access.generation` to a number that you have never used and deploy. The chart then makes new random digits, and no older token fits any more. It keeps number and digits in the Secret `<temporal>-token-generation`, so a deploy with the same number changes nothing. Keep the new number in your values: a deploy that goes back to the old one makes new digits again.

| Change the number after | Because |
|---|---|
| The first deploy with this rule, also after `temporal.enabled` was off or an older chart was installed | Helm creates the policy before its binding, and the binding needs about a second to work. The policy shows the generation. In that moment whoever may create tokens or pods, in any namespace, could get a token that is valid for years |
| Someone changed or deleted the policy or its binding, even for a moment | The same |
| A change of the frontend Service's name or namespace (`temporal.nameOverride`, `temporal.fullnameOverride`, `nameOverride`, `fullnameOverride`, the release) | No rule protected the new address before |
| `helm rollback` (do not use it) or a restore of the cluster's state | Both bring back an older Secret with older digits. A number that equals the restored one changes nothing, so compare the policy's annotation before and after |
| A token was stolen | It works for up to an hour otherwise |

**Always use two deploys: first make sure that the rule is whole, then change the number.** In a single deploy someone could read the new generation and use it before the rule is back. Only a throw-away test cluster may skip this.

Whoever may write Secrets in the platform's namespace could put digits of their choice into the Secret before the number changes. The Postgres operator has this right and needs it. It can also run commands in every pod there, so treat it like an administrator of this namespace. If you suspect someone who has or had the right, first make sure that they can write no more. Then delete the Secret `<temporal>-token-generation` right before the deploy that changes the number, because without it the chart always makes new digits.

A changed number does not end a token with an audience like `temporal-system:admin` that was made while the rule was missing, because it contains no generation. Only a new signing key of the cluster does, once the old public key is no longer published.

A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot read the Secret, so every deploy makes a new generation and ends every token.

### Is the rule whole?

A successful Helm deploy does not prove it. Helm leaves in place what someone added to the rule by hand. What someone removed comes back without a word. A field that someone changed can make the deploy fail with an error that names the policy or its binding. The script compares the `spec` of both objects with the installed release and changes nothing:

```sh
tools/scripts/check-token-rule.sh <context> <release> <ns> <rule>
```

| Answer | Exit status | Meaning |
|---|---|---|
| `same` | 0 | Policy and binding are those of the installed release. After failed upgrades, those of the last successful one and of every failed one since then count too. So this does not show that a new number is active: compare the policy's annotation |
| `different` | 10 | It names the object that is missing or changed, or says that policy and binding come from different revisions. Follow "Restoring the rule" |
| `cannot read` | 11 | Not known, for example because the API server did not answer or the release holds no such rule. After a failed `helm rollback`, Helm may no longer record which revision is installed. Then deploy again before you run the script |

Any other status means that the script itself failed. It sees only the present, not a change that was undone by hand or by a deploy. So run it **before** a deploy as well as after (`tools/scripts/deploy.sh` runs both automatically in the full profile; other installers must run it by hand). The cluster's audit log shows a change that was undone, if the cluster keeps one. The script needs the rights of the installer, because the API server fills in default values in a dry run. It also needs a Helm release. Where a tool applies the output of `helm template`, it can only say `cannot read`. There, compare the `spec` of both live objects with the manifest that the tool applied, here and under "Restoring the rule", and skip step 1 there. In the policy the API server adds `matchPolicy: Equivalent`, an empty `namespaceSelector` and `objectSelector`, and `scope: "*"`; these are no change. If you render the chart anew for this, the 32 digits differ as well. Any other difference counts as `different`.

### Restoring the rule

Use one cluster for every command: `--context <context>` for `kubectl` and `--kube-context <context>` for `helm`. "Deploy" means the newest chart that you have deployed or tried to deploy, with its values, also when that deploy was cut off or failed, or when a `helm rollback` failed after it. Do not go back to an older chart here: the database schema may already be newer (see "Schema migrations").

"Delete both" means `kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy <rule>`. Do it only where a step says so, and deploy right after it: until then the rule is missing. Step 6 ends the tokens with a generation that someone got in that time, so never leave it out.

1. Look at `helm history <release> -n <ns>`. If the last revision is `pending-…` and no deploy is running, a deploy was cut off, and Helm refuses every further one. Remove Helm's record of this one revision with `kubectl delete secret -n <ns> sh.helm.release.v1.<release>.v<number>`, and deploy, with `helm upgrade --install` if it was the only revision. If this deploy fails because of the rule, go on with step 2. Do not use `helm rollback` or `helm uninstall` for it.
2. Run the script. If it says `different` and names more than missing objects, delete both. If it says `cannot read`, remove the reason first; after a failed `helm rollback`, go on with step 3.
3. Deploy. If this fails because of the policy or its binding, with a conflict or `is invalid`, delete both and deploy again. That can happen even after `same`, when someone had undone a change by hand. After any other error, delete nothing and remove its cause first.
4. Run the script again. It must say `same`. If not, go back to step 2.
5. Ask for an audience that is on no list. The answer must be a refusal that names the rule, and the frontend `token-guard` must report ready again:

   ```sh
   kubectl create token <temporal>-operator -n <ns> --audience <temporal>-frontend.<ns>.svc/rule-check
   kubectl rollout status deployment/<temporal>-frontend -n <ns>
   ```

6. Change the number in a second deploy. If this one fails with such an error, delete both, deploy again, and then use another new number in one more deploy, because the rule was missing for a moment.

### Frontend token guard

In the full profile (`temporal.enabled: true`), Temporal's frontend pod runs a native sidecar container (`token-guard`, using the `platform-worker` image) alongside `temporal-frontend`. It runs under its own ServiceAccount (`<temporal>-guard`), bound to a namespace-scoped Role allowing `create` on `serviceaccounts/token` for `<temporal>-guard` only. Only `token-guard` mounts the projected Kubernetes API token and cluster CA (and uses its own isolated `/tmp` volume); `temporal-frontend` mounts only the shared `emptyDir` (`/run/temporal-token-keys`, 1 MiB) read-only.

The guard fails closed:
- **Startup (`/started` on port 8086, probed every 5 s for up to 1 hour):** `temporal-frontend` does not start until the guard sees an HTTP 403 refusal naming both the expected policy and binding for `<temporal>-frontend.<ns>.svc/rule-check` **and** writes a validated JWKS file (`/run/temporal-token-keys/jwks.json`) containing at least one RSA or P-256 signing key with a `kid`. The namespace Job's `activeDeadlineSeconds` is set to at least this 1-hour startup window (`max(temporal.schema.activeDeadlineSeconds, 3600)`), so the Job does not time out before the guard's startup budget expires.
- **Readiness (`/ready` on port 8086):** returns 503 before startup and whenever a probe receives HTTP 201 (the rule is missing, unbound, or warn-only). Transient API server errors or outages keep the last known state (persisted beside `jwks.json` in the `emptyDir`) so an API server outage never takes a running Temporal frontend down. While the guard container restarts after a crash, Kubernetes marks the pod not ready until the guard starts again.
- **Liveness (`/alive` on port 8086):** returns 503 if no probe round has completed for 5 minutes.
- **Audit log and key withdrawal:** the guard's probe is refused once a minute and appears as a denied `TokenRequest` for `<temporal>-guard` in Kubernetes audit logs. A withdrawn signing key counts as withdrawn only after the guard's next successful JWKS download.

**Resources for the extra container.** `token-guard` defaults to `temporal.access.guard.resources` of **25m CPU / 64Mi RAM requested** and **200m CPU / 128Mi RAM limit** (measured ~50–55 MiB RSS), with `temporal.access.guard.pullPolicy: IfNotPresent` so a registry outage does not block Temporal.

**API server endpoint CIDRs (`networkPolicy.kubeApiServer.cidrs`).** Required whenever `temporal.enabled` is `true` (breaking change for existing installations). NetworkPolicies match the API server's post-DNAT endpoint addresses on `networkPolicy.kubeApiServer.port` (default TCP 6443; set `networkPolicy.kubeApiServer.port` if your API endpoints listen on another port such as 443), not the `kubernetes` Service ClusterIP. Find the addresses on your cluster:

```sh
kubectl get endpointslice -n default -l kubernetes.io/service-name=kubernetes \
  -o jsonpath='{.items[*].endpoints[*].addresses[*]}'
```

Pass each address as a `/32` (IPv4) or `/128` (IPv6) CIDR under `networkPolicy.kubeApiServer.cidrs` (for example `["10.0.0.10/32"]`). `tools/scripts/deploy.sh` discovers them automatically on full-profile deploys. If the API server's address changes, a running frontend keeps its keys; a new frontend waits on `/started` and logs `networkPolicy.kubeApiServer.cidrs` until you update the value and deploy again.

**Upgrading an existing installation.**
1. Discover your cluster's API server endpoint CIDRs with the command above and add `networkPolicy.kubeApiServer.cidrs` to your values file.
2. Run `tools/scripts/check-token-rule.sh <context> <release> <ns> <rule>` before upgrading (automatic when using `deploy.sh`).
3. Upgrade the chart using your values file or `--reset-then-reuse-values` (never `--reuse-values`, which omits new defaults). Expect a brief frontend restart (~1 minute).
4. After the first deploy with the rule (or if the pre-upgrade check reported a gap), change `temporal.access.generation` in a second deploy. Until Temporal enforces tokens, restart the frontend (`kubectl rollout restart deployment/<temporal>-frontend -n <ns>`) after changing `temporal.access.generation` if you need to clear a persisted "change N" error log from the guard.

**Troubleshooting a waiting or unready frontend.** Inspect `kubectl logs -n <ns> deployment/<temporal>-frontend -c token-guard`:
- Connection or timeout error naming `networkPolicy.kubeApiServer.cidrs`: verify the endpoint CIDRs above and redeploy.
- HTTP 201 or `Restoring the rule`: the policy or binding is missing or warn-only; follow "Restoring the rule" above.
- Refusal by another policy: the log names that policy; fix or narrow it so this guard's probe reaches this release's rule.

**In an emergency.** Almost every new pod in the cluster needs a token, and the rule looks at each request. If it ever keeps unrelated pods from starting, delete the binding with `kubectl delete validatingadmissionpolicybinding <rule>`. **This takes Temporal's frontend out of Service:** the guard receives HTTP 201 and marks the frontend not ready until the binding is restored (the ClusterIP Service stops routing new callers immediately; existing connections remain open for roughly 6–7 minutes, and the headless Service with `publishNotReadyAddresses: true` or direct pod-IP dialing still reaches the pod). From then on whoever may create tokens or pods, in any namespace, can get any of them. The next deploy brings the binding back, and the problem with it. Restore the rule once the cause is gone.

**Way back.** Never use `helm rollback`. Remove only the values that the target chart does not know:
- Going back to a chart with the rule but without the guard: remove `networkPolicy.kubeApiServer` and `temporal.access.guard` from your values (keep `temporal.access.generation`), then deploy that chart.
- Going back to a chart from before the rule: remove `networkPolicy.kubeApiServer` and all of `temporal.access` from your values, then deploy that chart. It removes the rule, the Secret, the guard Role/RoleBinding and the accounts, unless they are left over from a failed deploy. For an upgrade to a chart with the rule, do not use `--reuse-values`, which leaves the new settings out. Pass your values file or use `--reset-then-reuse-values`.

**After a failed deploy.** After a failure Helm compares the next deploy with the last revision that it records as deployed, or with the failed one if there is none. So if a deploy that created a rule failed after an earlier one had succeeded, and you then go back to a chart or a name without that rule, Helm does not know it any more. The rule stays, with its Secret and accounts, and goes on refusing audiences in the whole cluster. A later uninstall does not remove it either, and deleting the namespace never removes a rule. The command at the top of this section lists the rules of every release with this name. Without the `instance` label it lists all of them. **Delete a leftover only after a deploy or an uninstall has succeeded.** Until then `helm get manifest` shows the failed release, and the rule that it does not name can be the one that still protects Temporal. After a successful deploy, the rule to keep is the one that `helm get manifest <release> -n <ns>` contains. Delete another one of this installation with:

```sh
kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy <rule>
```

After going back to a chart from before the rule, also delete the rest. No pod of that chart uses these accounts:

```sh
kubectl delete -n <ns> --ignore-not-found secret/<temporal>-token-generation serviceaccount/<temporal>-namespace \
  serviceaccount/<temporal>-operator serviceaccount/<temporal>-guard serviceaccount/<fullname>-workers \
  role/<temporal>-guard rolebinding/<temporal>-guard networkpolicy/<fullname>-temporal-guard-netpol
```

## Ingress

Caddy authenticates through its Tailscale plugin and **overwrites**
`Tailscale-User-Login` and `Tailscale-Tailnet` from authenticated plugin identity,
matching the API's identity header and RFC 6648 naming conventions. `/api`, `/api/*`,
`/v1` and `/v1/*` are routed to the API without stripping their paths; remaining
requests go to the frontend.

Two optional values change how the ingress joins its tailnet and serves it:

- `caddyTailscale.controlUrl` (default empty, which uses Tailscale's own control server)
  adds `control_url <url>` to the `tailscale` block. Use it to point the ingress at another
  control server such as Headscale. The value must be an `http://` or `https://` URL with a
  host, an optional port and an optional path; `http://` is for tests only. The shipped
  `tailscale-egress` policy allows TCP only to public addresses on port 443, so a control
  server on a private address or on another port needs its own egress NetworkPolicy. With an
  `http://` URL that contains a host name, the ingress does not reconnect after the control
  server restarts; use `https://`, or a private IP address for tests.
- `caddyTailscale.tls.secretName` (default empty, which keeps the automatic certificate)
  mounts that Secret read-only at `/etc/caddy/tls` and adds
  `tls /etc/caddy/tls/tls.crt /etc/caddy/tls/tls.key` as the first directive of the site
  block. The Secret needs the keys `tls.crt` and `tls.key`. Caddy reads the files at
  start-up, so a renewed certificate needs a pod restart.

`caddyConfig` is itself a value. Rendering fails when either setting is used and the
rendered `caddyConfig` lacks its directive or carries a different one. Every mention of
`control_url` must be the line `control_url <controlUrl>`, so a quoted name or a one-line
block fails. A line that ends in `\` is joined with the next one first. The exact `tls`
line above must be present and no other `tls` token followed by an argument may appear; a
bare `tls` (as in `transport http { tls }`) is allowed. Comment lines do not count and a
trailing comment after the directive is accepted.

The ingress pod is Ready only once its tailnet listener serves. The startup and readiness
probes request `/ready` on port 8080, which calls the site through the pod's own tailnet
node; the liveness probe requests `/health`, so losing the tailnet does not restart a
running pod. `helm upgrade --wait` therefore fails when the ingress cannot join its
tailnet, for example because its auth key has expired. A pod gets five minutes to join
before Kubernetes restarts it, so give `--timeout` at least that long.

Know these limits and requirements when you rely on `/ready` or override `caddyConfig`:

- `/ready` proves that the ingress node joined its tailnet, not that other devices can
  still reach it. A pod stays Ready when the control server goes away later.
- `/ready` calls the ingress by its DNS name, so the node must get exactly the name it asks
  for. While another node of the tailnet has that name, Tailscale gives the new node another
  one, such as `<name>-1`. The pod then never becomes Ready, or is Ready although the other
  node answered. `helm uninstall` deletes the volume with the node's state, but by default the
  node stays in the tailnet: delete it there before you install again. Give each cluster its
  own `caddyTailscale.hostname`, because the generated name depends only on the namespace and
  the release.
- `/ready` does not cover certificates: the ingress is Ready even when it cannot get one
  or serves one that has expired.
- `caddyTailscale.tailnet` is required. With an empty value Caddy rejects the site address
  (`subject does not qualify for certificate`) and exits, so the pod never becomes Ready.
- An overridden `caddyConfig` must contain the shipped `handle /ready` block, unchanged,
  inside its `:8080` listener, and must not mention the path `/ready` anywhere else, or
  rendering fails. Copy the block from `values.yaml`; only white space and whole comment
  lines may differ. In that listener, put every other `{…}`, a block or a placeholder,
  after it. The check is this strict because, for example, `respond /ready 200` would make
  the pod Ready without a tailnet. It finds mistakes, not every bypass: do not let a
  wildcard, such as `redir https://…` or `rewrite * /health`, answer for `/ready` in that
  listener.
- An overridden `caddyConfig` must also contain the line `bind tailscale/<node>` for this
  pod's node name (`caddyTailscale.hostname`, or the generated name), or rendering fails:
  a site that binds another node is never served where `/ready` calls it.
- An override with `auto_https disable_redirects` closes port 80, which `/ready` calls, so
  the pod never becomes Ready.

Upgrade note: an installation that sets its own `caddyConfig` fails to upgrade with one of
the errors above until the override has the `/ready` block and the `bind` line; add them,
then upgrade again. `helm upgrade --reuse-values` from an earlier chart version fails the
schema check for every installation, because it uses that version's default values, which
lack the required `caddyTailscale.controlUrl` and `caddyTailscale.tls`. Use
`--reset-then-reuse-values` (Helm 3.14 or later) or pass a values file instead.

A change to `adminAllowlist` restarts the `unified-api` pods through the
`checksum/admin-allowlist` annotation, because a running API otherwise picks up the new
list only after the volume sync and its 300 s cache.

The Coraza WAF enforces the OWASP Core Rule Set using the upstream recommended
configuration, with these differences:

- Message text sent to `/v1/chat/completions` is exempt, because prompts contain code,
  shell and SQL. Other fields are inspected, so inline base64 images are rejected.
- Three rules skip the `config_yaml` field of `/api/config`, because they reject valid
  LiteLLM settings.
- Requests may carry 2500 arguments instead of 1000. Every JSON leaf counts as one, so a
  chat can hold about 1250 plain-text messages, or fewer with content parts or tool calls.
- Response bodies are not inspected.

Rate limiting (100 requests per 10 seconds per client) and body limits (10 MB for chat,
1 MB elsewhere) apply before the WAF. Oversized requests get 413, or 500 when sent with
chunked encoding.

## Sandboxed Containers (Kata)

`sandboxedContainers.enabled` is `false` by default: enabling or removing OpenShift
Sandboxed Containers (`KataConfig`) reboots a single-node server, and no sandbox uses it.

When `sandboxedContainers.enabled` is set to `true`, the chart renders the
`openshift-sandboxed-containers-operator` `Namespace`, `OperatorGroup`, `Subscription`,
and cluster-scoped `KataConfig` (`cluster-kataconfig`), each annotated with
`helm.sh/resource-policy: keep` so a later upgrade with `sandboxedContainers.enabled=false`
does not delete them or reboot the server.

**Upgrading an existing installation that already has Kata.** On `helm upgrade`, Helm
reads `helm.sh/resource-policy: keep` from the live object, not from the new chart
(`helm uninstall` reads the stored release manifest, so `kubectl annotate` protects
upgrades only). If this release owns any of the four live objects without that annotation
and you upgrade with `sandboxedContainers.enabled=false`, template validation refuses the
upgrade and prints the `kubectl annotate` commands to mark all four objects first:

```sh
kubectl annotate --overwrite namespace/openshift-sandboxed-containers-operator kataconfig.kataconfiguration.openshift.io/cluster-kataconfig helm.sh/resource-policy=keep
kubectl annotate --overwrite -n openshift-sandboxed-containers-operator operatorgroup.operators.coreos.com/openshift-sandboxed-containers-operator subscription.operators.coreos.com/sandboxed-containers-operator helm.sh/resource-policy=keep
```

After annotating, re-run the upgrade; the four objects leave the release and Kata stays in
place.

**Removing a kept Kata installation.** Removing `KataConfig` reboots a single-node server;
schedule a maintenance window first, then delete the objects in order and wait for
`KataConfig` deletion to finish before removing the operator:

```sh
kubectl delete kataconfig.kataconfiguration.openshift.io/cluster-kataconfig
kubectl wait --for=delete kataconfig.kataconfiguration.openshift.io/cluster-kataconfig --timeout=30m
kubectl delete -n openshift-sandboxed-containers-operator subscription.operators.coreos.com/sandboxed-containers-operator operatorgroup.operators.coreos.com/openshift-sandboxed-containers-operator
kubectl delete namespace/openshift-sandboxed-containers-operator
```
