# Platform chart

This chart retains the current release ownership: PostgreSQL, RustFS, application
workloads and Temporal (first-party templates, or the in-cluster CLI dev server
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
`charts/platform/templates/temporal.yaml` templates (`temporalio/server:1.32.0` with
`passwordCommand` and non-hook `temporalio/admin-tools:1.32.0` schema/namespace Jobs)
so single-pass Helm convergence succeeds alongside the `postgresql` CR.
`PROFILE=kind` (`values-kind.yaml`) switches to the lightweight in-cluster Temporal
CLI development server (`temporalDev.enabled: true`, `temporal.enabled: false`) while
keeping application workloads, workers, and Langfuse enabled by default.

## Image tags

The five first-party images (`unifiedApi`, `frontend`, `workers`, `caddyTailscale` and `dbMigrator`) default to `image.tag: ""`. The helper `platform.firstPartyImage` turns an empty tag into `.Chart.AppVersion`. At a release tag `vX.Y.Z` that is `X.Y.Z`, and the images are the ones that release promoted.

Install the chart from a checkout of a `vX.Y.Z` tag. A chart checked out from `main` needs an explicit tag, for example `--set unifiedApi.image.tag=<tag>` for each of the five images. On `main`, `appVersion` is the last prepared version, or `0.0.0` before the first release, and an image with that tag may not exist or may be older than the templates. `deploy.sh` and CI pass `IMAGE_TAG` for this reason.

The schema (`values.schema.json`, `definitions.firstPartyImage`) accepts these five images only from `ghcr.io/agent-director/`. Using a mirror or a fork needs a change to that definition. Third-party images keep their pinned tags and digests.

## Endpoint and credential contract

`platform.resourceName`, `serviceName`, `serviceDNS` and `port` helpers own
resource names, cluster DNS and listener/Service ports. Supported
`<component>.service.port` values drive listeners, Services, environment,
probes and applicable NetworkPolicies. Names are release-derived and honor
`fullnameOverride`; database identity remains `<release>-db`.

Full-profile Temporal objects are named `<base>-temporal-<role>` (capped at 45 characters so the longest headless Service name stays within 63). A base that already contains `temporal` is reused as is, so a release named `temporal` renders `temporal-frontend`, unless that would equal the UI fullname (a `fullnameOverride`, or a release that also contains `platform`), in which case `-temporal` is appended. `temporal.nameOverride` (truncated to 20 characters in resource names) and `temporal.fullnameOverride` are honored, and the chart fails to render when Temporal names would collide with platform names. Upgrading a release whose Temporal names change (releases of 37 or more characters, a `temporal.nameOverride` over 20 characters, or a release or `fullnameOverride` that contains `temporal` and equals the UI fullname, such as `temporal-platform`) recreates the Temporal Deployments and Services, causing a short Temporal outage with no data loss because state lives in PostgreSQL.

Names below that start with `<fullname>` use the chart's resource-name prefix: the release name when it already contains `platform` (release `platform` renders `platform-rustfs-trust`), otherwise `<release>-platform` (release `rel` renders `rel-platform-rustfs-trust`); `fullnameOverride` replaces it. The database cluster and its trust ConfigMap and certificate Secret are named after the release alone (`<release>-db`, `<release>-db-trust`, `<release>-db-tls`).

Application database users are separate owners with no superuser/createdb
flags. Substrate receives the `agent_substrate` role and database by default.
Only public database CA material in `<release>-db-trust` is mounted or copied to
consumers; `<release>-db-tls` and its private key remain in the platform
namespace.

## Schema migrations

`unified-api` runs `db-migrate` (the `db-migrator` image, `dbMigrator.*`) as an initContainer of a `Recreate` Deployment, so the previous pod is gone before the schema changes, and the API starts only after the migration succeeded. Only this initContainer holds the database owner credential. The `unified-api` main container holds no database credential, no RustFS credential and none of the migrator mounts. `workers` hold only the `database.probeUser` credential, which can read `alembic_version` and nothing else; it is the only worker credential today. A worker starts polling Temporal only once `alembic_version` equals the head recorded in its image (`DB_SCHEMA_HEAD_FILE`). After that, a head change only makes it report not ready (expand-only migrations keep it compatible). Workers write nothing today, so the identity they will write with and continuous gating are not decided. `database.appUser` is created for operator-run export and import pods. By default no chart workload references its credential Secret; with `dbMigrator.firstRunRestore.enabled` only the `db-first-run-restore` initContainer does (see "First-run records restore").

The chart fails to render when `dbMigrator.enabled` is set and `unifiedApi.replicaCount` is not 1, `unifiedApi` or `rustfs` is disabled, or `lockTimeoutSeconds + dumpBudgetSeconds` exceeds 420. DDL is not time-boxed, so that sum plus the expected DDL time must stay below the deploy wait (`MIGRATION_WAIT_TIMEOUT`, default 900 s and never below 480 s, used by `deploy.sh` for the platform release only; `WAIT_TIMEOUT` stays at 600 s for the other waits). `lockTimeoutSeconds` bounds the wait for the database, its roles and the migration lock; `dumpBudgetSeconds` is one budget for the whole backup (version check, dump, verification, encryption and upload).

**Do not deploy while a purge, export or import runs.** Each takes the migration lock (an import exclusively, an export and a purge in shared mode), so a `helm upgrade` during one leaves `unified-api` down while `db-migrate` waits, and exits 75 when `lockTimeoutSeconds` passes. The kubelet restarts it with backoff until the operation ends. The converse holds too: a running migration makes an export wait and exit 75, and an import or a purge wait. `deploy.sh` has no database credential, so it cannot probe for this. A guard in the cluster belongs to in-cluster admin import and export Jobs, which no chart workload provides yet. A purge that loses a deadlock with a writer fails with `40P01` and can be retried. See "Interactions with deploys" in `libs/db/README.md`.

**Failed migration.** A revision that fails leaves the earlier ones committed, and the kubelet keeps retrying the `db-migrate` initContainer with backoff. To recover:

1. Copy the backup line off-cluster first, from `kubectl logs <pod> -c db-migrate` or the container's termination message in `kubectl describe pod <pod>`: `backup s3://<bucket>/<key> sha256(cipher)=<hex> sha256(plain)=<hex>`. It is the only record of the object key and both digests (the writer identity cannot list or read the bucket), and deleting the pod deletes its logs and termination message. The migrator prints it right after the upload, before any DDL, and a restarted container in the same pod reuses that dump instead of taking another (`DB_BACKUP_REUSE_POD_RECEIPT`).
2. Then scale the `unified-api` Deployment to 0 replicas to stop the retries.
3. Prefer fixing forward with a corrected release.
4. Restore the dump only when a revision committed bad data or schema. The procedure is in `libs/db/README.md` ("Restore (the only rollback)").

A database whose revision this image does not know (the image is older than the schema, for example after rolling the image back) is refused with `SchemaAheadError` before anything changes: roll forward to the release that wrote the schema, or restore.

A runtime role that was dropped and created again keeps its `CONNECT` grant but loses its default, table, column and function privileges. The migrator does not re-grant them: it refuses the run with `RuntimeGrantsError` (exit 1) before the backup and before any revision, names the role and the kind of difference, and `unified-api` stays down. The recovery, a reviewed set of `GRANT` and `REVOKE` statements printed by `repair_statements` and run as the owner, is in `libs/db/README.md` ("A recreated runtime role"). The migrator refuses the run in the same way (`ProtectionTriggerError`, a `RuntimeGrantsError`) when an append-only or delete-guarded table has lost a trigger or the trigger is disabled; `repair_statements` prints the `CREATE TRIGGER` or `ENABLE TRIGGER` statement, and the recovery is in `libs/db/README.md` ("A missing append-only trigger").

**Never use `--atomic` or `helm rollback` for this release.** A rollback after a migration runs old code against the new schema, and the workers would stay not ready. Recovery is a restore from the pre-migration dump. On a migration timeout, `deploy.sh` prints `kubectl logs -c db-migrate`; without `deploy.sh`, read that log yourself.

Before every migration with pending revisions the migrator takes a `pg_dump` (schema `public`), encrypts it to the age recipients in `dbMigrator.backupEncryption.recipients` and uploads it to `rustfs.dbBackupBucket`. A fresh install takes no dump. The whole backup runs inside `dbMigrator.dumpBudgetSeconds`. The plain dump and its ciphertext share the scratch `emptyDir`, so `dbMigrator.scratchSizeLimit` (2Gi by default, passed to the migrator as `DB_BACKUP_SCRATCH_LIMIT_BYTES`) must exceed twice the dump: the default supports a dump of at most 1 GiB, and a larger database is refused before the dump with an error that names this value, not evicted. A dump is limited to 5 GiB in any case. `recipients` has no default: the schema requires at least one `age1…` X25519 public key while the migrator is enabled, so an install without one fails up front. Generate a key with `age-keygen -pq=false` and keep the identity off the cluster. `charts/platform/ci/test-recipient-values.yaml` holds a public test recipient for lint, render and scanner runs (`make lint-helm`, `check-schema`, `lint-kubernetes`, `lint-checkov`, `scan-iac`); pass it with `-f` to any `helm template` or `helm lint` of this chart. `deploy.sh` generates a throwaway identity under `.cache/clusters/<cluster>/` for kind and passes its recipient.

Database privileges: the migrator revokes `CONNECT` and `TEMPORARY` on the `platform` database from `PUBLIC` and grants `CONNECT` to the owner, to every runtime role and to the probe role, so another role of the cluster cannot connect, read the catalogue or create temporary objects. It also revokes `TEMPORARY` on the database and `CREATE` on schema `public` from every runtime role and the probe role by name. It re-asserts these grants and revokes before and after the migrations on every run, which also covers a database restored from a dump. A runtime role added later gets `CONNECT` by joining `RUNTIME_ROLES` in `libs/db`.

Accepted residual: the Spilo image installs the `set_user` extension with `public.reset_user()` and `public.reset_user(text)` executable by `PUBLIC`, and the `platform` owner cannot revoke them because the superuser owns them. The app and probe roles cannot run `set_user`, `set_user_u` or `set_session_auth`, so `reset_user` has no switch to undo for them and only returns `OK`. Removing it needs a superuser step after the cluster is initialised, which the chart does not take. The kind suite tolerates exactly those two functions and fails on any other session-switching function a role can execute.

The database trust ConfigMaps (`<release>-db-trust`, `<fullname>-rustfs-trust`) are public, but whoever can edit them can redirect a client to a server they control: treat edit rights on them as secret-sensitive. The migrator and the workers' schema gate set `PGCHANNELBINDING=require`, so a swapped CA plus a network position cannot relay a SCRAM exchange. This needs SCRAM-SHA-256-PLUS over TLS on the server (confirmed on Spilo PG 18.3); a database without it makes both clients refuse to connect.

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

## RustFS buckets, backup identity and TLS

When `rustfs.enabled` is `true`, a `post-install,post-upgrade` Helm hook Job
(`rustfs-bucket-init`, using `rustfs.bucketInit.image` and `rustfs.bucketInit.region`)
idempotently ensures `rustfs.snapshotBucket` (`substrate-snapshots` by default) and, with the migrator enabled, `rustfs.dbBackupBucket` (`platform-db-backups`) exist
via `head-bucket` / `create-bucket`. `rustfs.bucketInit.region` is currently
constrained to `us-east-1` (matching RustFS and `objectstore-plugin`), and both bucket names must be valid 3–63 character S3 bucket names (`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`) and differ from each other.
`charts/agent-substrate` `ateapi.snapshotLocation` must reference the snapshot bucket name.

The same Job applies a lifecycle rule to the backup bucket (`Expiration.Days = dbMigrator.backupRetentionDays`, incomplete multipart uploads aborted after one day). RustFS's background scanner enforces expiry on a best-effort basis; it was verified only by reading the configuration back, and reclaiming disk space may lag. Retention policy proper is a later item.

The backup writer is a separate RustFS user. Its generated-once-and-reused key (`<fullname>-db-backup-writer`) is the only RustFS credential the migrator receives, and its policy grants `s3:PutObject` on `arn:aws:s3:::<dbBackupBucket>/*` and nothing else: it cannot read, list or delete, and cannot abort a multipart upload (the lifecycle rule cleans those up). The distroless `rustfs.bucketInit.adminImage` (`mc`, pinned by index digest, AGPL-licensed; re-resolve and Trivy-scan the digest on every bump) provisions the user, policy and attachment, one initContainer per step, and every run resets the user's secret to the current Secret value. The RustFS root key reaches `mc` only through `MC_HOST_rfs`. The writer key does appear in `mc admin user add`'s arguments, which is accepted because the key is PutObject-only. The root key and the writer key must be letters and digits only (the schema requires at least 32 for an explicit `rustfs.secretKey`); an existing root Secret with other characters breaks `MC_HOST_rfs`, so the chart refuses to render until you regenerate it (see "Rotating the RustFS root key or certificate").

Residual risk: a holder of the writer key can still overwrite an existing key and fill the shared RustFS volume. RustFS 1.0.7 documents bucket versioning and `If-None-Match` conditional writes (checked in its source and issues, not exercised on a cluster), but neither is enabled here and no quota is set. Backup keys are unique per attempt, so an overwrite needs a guessed key. The `ateapi` objectstore plugin holds the root key and can read every object in the backup bucket, so dumps are readable only as age ciphertext.

Ordering: the bucket-init hook runs after install and upgrade, while the migrator runs at pod start. On a fresh install the writer user does not exist yet, which is safe because a fresh install takes no dump. On a later upgrade with pending revisions the migrator uses the user the previous release's hook created; if that hook never succeeded, the upload fails and the migration aborts. Rerun the upgrade after the hook succeeds.

RustFS serves TLS only (`RUSTFS_TLS_PATH=/opt/tls`; probes use `scheme: HTTPS`; plain HTTP on port 9000 is refused). The certificate comes from `<fullname>-rustfs-tls`: a Helm-generated CA and server certificate reused on upgrade (SANs: the Service name, `.<ns>`, `.svc` and `.svc.cluster.local`), or, with `global.tls.useOcpServingCert`, the OpenShift service CA through the Service annotation. Clients mount the public CA from the `<fullname>-rustfs-trust` ConfigMap (key `ca.crt`, or `service-ca.crt` on OpenShift, mounted as `ca.crt`) at `/etc/rustfs-ca` and set `AWS_CA_BUNDLE` (aws-cli, migrator, substrate `objectstore-plugin`) or `SSL_CERT_FILE` (`mc`). Every client must use `https://<service>.<namespace>.svc[.cluster.local]:<port>`.

`charts/agent-substrate` takes the CA from `rustfs.trustConfigMap` and `rustfs.trustKey`. `deploy.sh` waits for the platform's trust ConfigMap to be populated, copies it into the substrate namespace and passes both values. When RustFS moves to TLS, substrate snapshots fail until the substrate release follows, because its endpoint changes to `https://`. `deploy.sh` upgrades the substrate release even when the platform upgrade fails after that point. Operators who upgrade the platform release without `deploy.sh` should expect snapshot failures for as long as the platform release's wait takes, and must upgrade the substrate release afterwards.

### Rotating the RustFS root key or certificate

RustFS reads both only at start. The `checksum/secrets` annotation on its Deployment covers the two Secrets, so an upgrade that generates new values restarts RustFS, and an unchanged upgrade does not. The first upgrade to a chart version with this annotation restarts it once.

1. Delete `<fullname>-rustfs-auth` (root key), `<fullname>-rustfs-tls` (CA and certificate) or both. With `global.tls.useOcpServingCert` the service CA owns `<fullname>-rustfs-tls` and Helm does not see its content: after deleting it, wait until it exists again and restart RustFS yourself as described below.
2. Upgrade the platform release. The chart generates new values and the bucket-init Job uses them. RustFS keeps its buckets, the backup writer and its policy, because the chart sets no `RUSTFS_IAM_MASTER_KEY` and RustFS then stores them unencrypted.
3. Upgrade the substrate release, after copying the new Secret and the trust ConfigMap into its namespace. `deploy.sh` does both. Snapshots fail between the two upgrades.

An explicit `rustfs.accessKey` or `rustfs.secretKey` is also used only when `<fullname>-rustfs-auth` does not exist, so changing one needs step 1 too.

Two cases need `kubectl rollout restart deployment/<fullname>-rustfs`: with `global.tls.useOcpServingCert` the service CA renews the certificate without a Helm upgrade, and a Secret edited by hand restarts RustFS only at the next upgrade. A render without cluster access (`helm template`, or a GitOps tool that uses it) cannot read the existing Secrets, so it generates new values every time.

## Network policies

Each enabled workload has a pod-label-scoped `NetworkPolicy` (`templates/networkpolicies.yaml`, plus `workers.yaml`, `rustfs.yaml` and `rustfs-bucket-init.yaml`) selecting it through `platform.selectorLabels` (full-profile Temporal pods, including its schema and namespace Jobs, use `platform.temporalSelectorLabels`), with both `Ingress` and `Egress` policy types. No policy uses a namespace-wide `podSelector`, so the `postgres-operator` and Spilo database pods are not selected by any chart policy; they appear only as egress destinations (`cluster-name: <release>-db`).

- Ingress: `frontend` accepts only `caddy-tailscale`; `unified-api` accepts only `caddy-tailscale` and `workers`; `litellm` accepts `unified-api` and `workers`; `langfuse` accepts `litellm`, `workers` and `unified-api`; Temporal (the `PROFILE=kind` dev server or the full-profile server) accepts `workers` and `unified-api`, plus intra-Temporal service ports in the full profile. `workers`, `caddy-tailscale` and `rustfs-bucket-init` accept no ingress, and `rustfs` accepts same-release pods and substrate `ateapi`.
- Egress: configurable DNS peers (`networkPolicy.dnsEgress`, defaulting to `kube-system:53` and `openshift-dns:5353`) plus named peers only. `caddy-tailscale` reaches `frontend` and `unified-api`; `unified-api` reaches `litellm`, `langfuse`, Temporal, the database and, with the migrator enabled, `rustfs` on its service port (pod-wide: only the `db-migrate` initContainer uses it); `litellm` reaches `langfuse`; `langfuse` reaches the database; Temporal (full profile) reaches the database and its own peers; `workers` reach Temporal, `unified-api`, `litellm`, `langfuse`, substrate `ateapi` and, with the migrator enabled, the database (probe credential); `rustfs-bucket-init` reaches `rustfs` (including its `mc` initContainers) and DNS only; `frontend`, the Temporal dev server and `rustfs` have no egress.
- Internet: only `caddy-tailscale`, `unified-api` and `litellm` may reach it (TCP 443; `caddy-tailscale` also UDP 443/3478 and direct-peer UDP), and every such rule excludes RFC 1918 and link-local ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`).

The Temporal Deployments and Jobs accept `nodeSelector`, `tolerations`, `affinity` and `podAnnotations` under `temporal.server` and `temporal.schema`.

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
