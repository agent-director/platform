# Agent Director

Agent Director is a Kubernetes-hosted control-plane prototype with a FastAPI Unified API, Temporal workers, a Next.js frontend, an optional LiteLLM proxy, a headless Vikunja task tracker and Agent Substrate integration.

The API currently proxies model requests and manages its existing configuration surface. Workflow HTTP endpoints still return prototype responses; the integration suite separately exercises a real workflow through the Temporal SDK and deployed worker. Neither those stubs nor chart rendering establishes a completed orchestration product or production authentication rollout.

## Repository layout

| Path | Responsibility |
|---|---|
| `apps/core/` | Control-plane Python package (`agent-director-core`): FastAPI `unified_api` (`unified_api.main:app`), Temporal `orchestrator` workflows/activities/worker, `director` CLI, `git_remote` (git connections kept away from private addresses), `repo_scan` (the lowest risk tier that a repository's files allow), `temporal_access` (TLS settings for Temporal clients), and unit tests (`apps/core/tests/unit/`). |
| `apps/ui/` | Next.js 16 application (`platform-ui` in the root `pnpm` workspace), Biome (`lint/security`) configuration, MSW contract mocks & tests (`apps/ui/src/mocks/`), the contract recorded from them (`apps/ui/pacts/`), and types generated from the API contracts. See [apps/ui/README.md](apps/ui/README.md). |
| `apps/sandbox-exec/` | Standard-library-only in-sandbox command helper (`agent-director-sandbox-exec`) that runs a command once, streams its output and cancels its process tree, with unit tests in `apps/sandbox-exec/tests/unit/`. See [apps/sandbox-exec/README.md](apps/sandbox-exec/README.md). |
| `libs/contracts/` | Shared Pydantic v2 contract schemas (`agent-director-contracts`) and unit tests (`libs/contracts/tests/unit/`). |
| `libs/db/` | Canonical PostgreSQL data model package (`agent-director-db`): the SQLAlchemy models, the forward-only Alembic chain and its advisory-lock runner, the pre-migration backup, backup sets, the definitions and records export and import, and the `director-db` CLI; unit tests in `libs/db/tests/unit/` run against a PostgreSQL 18 server. See [libs/db/README.md](libs/db/README.md). |
| `tools/scripts/` | Repository operational scripts, CRD/schema maintenance (`update-crds.py`), image discovery (`images.py`), the release CLI (`release.py`), breaking-change entries (`upgrade_entries.py`), container vulnerability scanning (`scan-images.sh`), the lists, activity proof, status and release approval of the image policy (`image_policy.py`), the third-party image inventory and publisher checks (`image_inventory.py`), the check that the live rule for Temporal's tokens is the installed one (`check-token-rule.sh`), and guarded local kind lifecycle (`deploy.sh`, `teardown.sh`, `test-integration.sh`) with a disposable tailnet for the ingress (`mock_tailnet.py`). |
| `tools/contracts-codegen/` | The TypeScript type generator (`openapi-typescript`) with its own TypeScript 5, run by `make contracts-export`. |
| `tools/toolkit-template/` | Copier template for toolkit repositories (see [Toolkit template](#toolkit-template)), its Nx `e2e` target and its negative definition samples. Not a workspace member. |
| `charts/` | `charts/platform/` (application and backing-service chart with full and kind Temporal profiles), `charts/agent-substrate/` (Agent Substrate `v1.0.1` deployment with `objectstore-plugin` sidecar and connection contracts) and `charts/image-policy/` (the native admission policy that admits only approved images, see its [README](charts/image-policy/README.md)). |
| `images/` | Multi-stage runtime Dockerfiles isolated per `uv`/`pnpm` workspace member or upstream project, and the Go suite for the ingress plugin (`images/caddy-tailscale/identitytest/`). |
| `tests/` | Cross-cutting repository contract unit tests (`tests/unit/`) and live kind integration suite (`tests/integration/`). |

See [architecture.md](architecture.md) for workspace boundaries, import enforcement, and current runtime limitations.

## Toolchain and dependencies

`mise.toml` and `mise.lock` select the toolchain (including `biome`, `go`, and `ripwire` via `github:redhat-et/ripwire`, and the PostgreSQL 18 server and client binaries that the `libs/db` tests use via `github:theseus-rs/postgresql-binaries`) and `.cache` environment paths (`NX_NO_CLOUD=true`, `NX_DAEMON=false`, `RIPWIRE_CACHE_DIR` writing to `.cache/ripwire/`). `uv` owns Python workspace resolution (`apps/core`, `apps/sandbox-exec`, `libs/contracts`, `libs/db`) in `pyproject.toml` and `uv.lock`; `pnpm` owns the root workspace (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`), `apps/ui/` and `tools/contracts-codegen/`; Nx (`nx.json` and 10 `project.json` descriptors) orchestrates polyglot task caching; and Ripwire provides AST code-intelligence mapping, quality-gate scoring, and test-impact analysis.

From the checkout root:

```sh
make setup
make typecheck
make build-frontend
make format
make test
make pytest-unit
make lint
make nx-graph
make nx-affected
make nx-ci
make ci
make map
make quality-delta
make quality-panel
make test-gate
make dev-temporal
make replay-fixtures
```

`make format` invokes the pinned Prek formatter only. `prek.toml` defines 8 `pre-commit-hooks` and 15 `local` hooks (23 configured hooks total: 20 on the default `pre-commit` stage and 3 — `trivy-fs`, `trivy-ci-parity`, and `pytest` — on the `pre-push`/`manual` stage); `make lint` runs all 20 default-stage hooks in parallel priority tiers (`0` and `1`), and its formatting/fixer hooks may modify files. `make nx-graph` prints the Nx project graph JSON, `make nx-affected` runs affected `lint,format-check,typecheck,test,build,pact-check` targets of the Nx projects that have them, `make nx-ci` runs every one of those targets with exact-input caching (the CI path; `make typecheck`, `make test`, `make pytest-unit` and `make build-frontend` also run through Nx), `make lint-residual` runs the Prek hooks Nx does not own, `make ci` runs both, `make map` prints the top-25 Ripwire codebase symbol map (caching its index under `.cache/ripwire/`), `make quality-delta` compares working-tree changes against `HEAD` (or a `HEAD`-pinned `.ripwire_quality_baseline`; pass `--quality-delta=<base>..<head>` directly to `ripwire` for a branch range), `make quality-panel` runs the quality panel, `make test-gate` checks test obligations (propagating non-zero failures — GNU Make exits `2` when Ripwire exits `4`; invoke `mise exec -- ripwire . --test-gate --legend=dict` directly if raw exit code `4` is needed), `make dev-temporal` launches a host-local Temporal CLI dev server (`127.0.0.1:7233`, UI `8233`), and `make replay-fixtures` regenerates committed Temporal `Replayer` history fixtures after intentional workflow changes. Setup installs pre-commit and pre-push hooks locally, and skips hook installation when `CI=true`.

For direct commands, use `mise exec --` so tool selection and cache settings match Make, and CI except for the [shared local caches](#validation-and-caches) (note that direct `mise exec -- ripwire` invocations require `.cache/` to exist—run `make setup`, `make map`, or `mkdir -p .cache` after clearing `.cache/`):

```sh
mise exec -- uv run --locked director --help
mise exec -- pnpm run typecheck
mise exec -- pnpm run test
mise exec -- pnpm run build
mise exec -- biome check --config-path apps/ui/biome.json apps/ui/src apps/ui/scripts tools/contracts-codegen/generate.mjs
```

## Local kind validation

`CLUSTER_NAME` defaults to `platform-dev` and binds the local kind API server strictly to `127.0.0.1`:

```sh
make cluster-up
make test-integration
make teardown
```

You can also pass an explicit `CLUSTER_NAME=<unique-name>` when running multiple clusters concurrently. Integration runs in one checkout share `.cache/integration` and pytest's directory, so run them one after the other. Creation uses a worktree-local kubeconfig under `.cache/clusters/<name>/kubeconfig`. Integration builds and loads the exported images, deploys the selected profile, and uses fixture-owned loopback forwards with dynamically selected ports. The default `PROFILE=kind` runs the Temporal CLI dev server **inside kind** behind a Service. CI runs `PROFILE=full`, with the full Temporal server.

The suite also deploys the Tailscale ingress and connects it to a disposable tailnet in the same cluster, so it needs no Tailscale account. `make deploy MOCK_TAILNET=true` does the same without the tests. See [CONTRIBUTING.md](CONTRIBUTING.md#using-the-ingress-locally).

`make deploy` installs the `image-policy` release before anything else and waits until the API server refuses an image that is not on its list. A pod in a covered namespace then starts only with an approved image. `IMAGE_POLICY_VALUES=<absolute yaml>` adds the images that you built yourself, and `IMAGE_POLICY_ALLOW_TAGS=true` is needed when `CLUSTER_NAME` is empty. A plain `helm install` of the charts installs no image policy. See [CONTRIBUTING.md](CONTRIBUTING.md#when-a-pod-is-refused-for-its-image).

`make test-integration` builds the images from the working tree by default. `IMAGE_SOURCE=local` reuses images that are already in the local Docker store. `IMAGE_SOURCE=registry` runs the images of a release instead: it pulls `ghcr.io/agent-director/<name>@<digest>` for every `name<TAB>digest` line of `IMAGE_DIGESTS_FILE`, and it needs `IMAGE_TAG=X.Y.Z`. It pulls for `IMAGE_PLATFORM` (`linux/amd64` by default, or `linux/arm64`), loads the images into kind, and never reads `GH_PAT` or `GITHUB_TOKEN`. The release workflow uses this mode. See [tests/README.md](tests/README.md).

Teardown destroys only a cluster with verified creation ownership for this worktree. Explicit reuse (`REUSE_CLUSTER=true`) does not create new destruction ownership. Do not delete `.cache` while an owned cluster is still needed: it contains its isolated kubeconfig and ownership record.

Deploy notes for any cluster:

- **Backup recipient.** `dbMigrator.backupEncryption.recipients` has no default. An install needs at least one age X25519 public key (`age-keygen -pq=false`; keep the identity off the cluster), or the chart refuses to render. Keep two: with a single one, a lost key makes every backup worthless, and `director-db backup seal` refuses it. `deploy.sh` supplies a throwaway key on kind, and `charts/platform/ci/test-recipient-values.yaml` serves lint and render checks.
- **Kubernetes API server endpoints (`networkPolicy.kubeApiServer.cidrs`).** Required whenever `temporal.enabled` is `true` (the full profile), so Temporal's frontend `token-guard` sidecar can reach the Kubernetes API server on `networkPolicy.kubeApiServer.port` (default TCP 6443). Find the endpoint addresses with `kubectl get endpointslice -n default -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}'` and pass them as `/32` (IPv4) or `/128` (IPv6) CIDRs (and set `networkPolicy.kubeApiServer.port` if your API endpoints listen on another port such as 443). `deploy.sh` discovers both automatically, and `charts/platform/ci/test-recipient-values.yaml` holds a documentation CIDR for lint and render checks.
- **Never `--atomic` and never `helm rollback`.** The schema migrator runs inside the `unified-api` pod, and a rollback after a migration runs old code on the new schema. Restore from the pre-migration dump instead. `deploy.sh` waits up to `MIGRATION_WAIT_TIMEOUT` (default `900s`) for the platform release only; other waits keep `WAIT_TIMEOUT` (`600s`).
- **RustFS speaks TLS only.** Clients trust the CA in the `<fullname>-rustfs-trust` ConfigMap (`<fullname>` is the chart's resource-name prefix, see the chart README) (Helm-generated CA, or the OpenShift service CA) and use `https://` endpoints. Until the substrate release follows the platform upgrade, snapshots fail; `deploy.sh` handles the order, including after a failed platform upgrade, but operators who upgrade without it must upgrade the substrate release right after the platform release.

See [tests/README.md](tests/README.md) and [charts/platform/README.md](charts/platform/README.md) for test and deployment profiles.

## Repository addresses

`director repo check` tells whether a repository address leads into a private network. No service applies this check yet.

```sh
mise exec -- uv run --locked director repo check https://github.com/agent-director/platform
mise exec -- uv run --locked director repo check --connect https://github.com/agent-director/platform
```

The command resolves the host, prints the form to store and `ok`, and exits 0. It refuses an address with exit code 1 and prints the reason. One private address in the DNS answer refuses the host, even when others are public. `--connect` also connects over `https`, without credentials, and prints the default branch. It needs git 2.37 or later.

Set `GIT_EXTRA_BLOCKED_CIDRS` to networks that look public but lead inside, separated by commas, such as the public address of your own site. Private git hosts are not supported, and there is no exception.

## Repository scan

`director repo scan` reads the files of a local repository and prints, as JSON, what it found and the lowest risk tier (`T0` to `T3`) that follows from it. It writes nothing to the platform.

```sh
mise exec -- uv run --locked director repo scan .
mise exec -- uv run --locked director repo scan --commit HEAD ~/mirrors/platform.git
```

A git checkout is scanned as it is on disk, tracked files only. A tracked file that is missing there, for example in a sparse checkout, makes the scan incomplete if a rule would read it. The scan is also incomplete if the checkout has a sparse index that folds a folder. On a disk that ignores case, as on most Macs, files whose names differ only in case are one file. Use `--commit` in these cases. With `--commit`, the files of that commit are read from the history instead; a bare repository needs it. Any other directory, also one inside a checkout, is walked, past folders such as `node_modules` and `dist`. A name that `--commit` gets can mean a tag as well as a branch; for a repository that you don't trust, give the full commit id. `commit` in the output names the commit that was read, or is `null` for files on disk.

The scan runs nothing from the repository and follows no link or submodule among its files. Only `.git` itself may lead to another folder, as in a linked worktree. It reads at most 200,000 paths, the first 256 KiB of a file (4 MiB of a `pnpm-lock.yaml`) and 64 MiB in all, reads files on disk at most 100 folders deep, and takes about 60 seconds at most. If it had to leave something out, `incomplete` is true, `gaps` says why and the tier is `T3`. A checkout with no tracked file counts as incomplete too.

The rules go by names of files, folders, dependencies and fields. They are hints, not proof: a repository can hide what it does. [`apps/core/repo_scan/rules.py`](apps/core/repo_scan/rules.py) holds all of them, except the list of skipped folders in `tree.py`. The scan of a git repository needs git 2.45 or later, and that of a checkout also a writable temporary folder.

## Database

PostgreSQL is the canonical store for projects, users, the model and agent catalogue, specification artifacts, runs, decisions, the audit trail and the pull-request risk records. [libs/db/README.md](libs/db/README.md) describes every table, the privilege model and the export format; this section covers what an operator needs.

**Local prerequisite.** The database tests start their own PostgreSQL 18 server from the binaries that `mise.toml` pins (`github:theseus-rs/postgresql-binaries`). `make setup` runs `mise install --locked`, which installs them. Docker and a host PostgreSQL are not needed, and a host server on port 5432 is never touched. On macOS, when Docker is running, the server runs in a container instead (see [`libs/db/README.md`](libs/db/README.md#running-the-database-tests)).

**The CLI.** `director-db` is the console script of `libs/db`, and `director db <args>` replaces the `director` process with `director-db <args>`. If `director-db` is not installed, `director db` prints `director-db not found; install agent-director-db (uv sync --all-packages)` and exits 127. `apps/core` depends on `libs/db` base dependencies only (never `[ops]`), so the worker image ships `agent_director_db` without backup or YAML ops tooling.

```sh
mise exec -- uv run --locked director-db heads
mise exec -- uv run --locked director db heads
```

| Command | Purpose |
|---|---|
| `upgrade` | Take the migration lock, back up, and apply pending revisions. The `db-migrate` initContainer of `unified-api` runs it |
| `current`, `check`, `heads` | Print the stored revision, exit 0 only at head, print the revision heads (no connection) |
| `revision` | Developer only: create a revision on a database at head |
| `export`, `pack`, `import` | Move definitions, and with `--include-records` run records, between two databases at the same schema revision, as a signed YAML bundle |
| `first-run-restore` | Import a signed records bundle only into an empty database. The optional `db-first-run-restore` initContainer runs it (see the chart README) |
| `backup dump`, `backup seal` | Dump the platform and task tracker databases with a digest of every table, and encrypt them as one set. Nothing runs them on a schedule yet |
| `backup check` | Restore the plain dumps into a scratch database, compare every table with its digest, and delete the plain files. It belongs between `dump` and `seal` |
| `backup upload`, `backup probe-target` | Upload an encrypted set to off-site storage, and measure whether a throwaway bucket there protects what a write-only key uploads. Both need no database |
| `vikunja prepare`, `vikunja provision` | Guard and back up the task tracker's own database before its migrations, and write its service accounts and token hashes. The `vikunja-prepare` and `vikunja-provision` initContainers of the `vikunja` Deployment run them (see the chart README) |

The connection comes from the libpq `PG*` variables only. Only `backup dump` needs a second login, Vikunja's, which it reads from files (`--vikunja-credentials`). `backup upload` and `backup probe-target` read their storage keys from files as well (`--credentials`). A `DATABASE_URL` is refused, and no command takes a credential in argv. Exit codes: `0` success, `1` error, `2` invalid arguments, `75` for a lock timeout, a row or table lock conflict or an unavailable database (a retry can help), `130`, `129`, `131` or `143` when Ctrl-C, `SIGHUP`, `SIGQUIT` or `SIGTERM` stops a `backup` command, and `127` from `director db` when `director-db` is not installed. An import refusal prints `ImportRejected[<code>]: <message>`; the codes are listed in [libs/db/README.md](libs/db/README.md#import-refusals). The `db-migrator` image ships `director-db` as a wrapper script.

**Rollback.** Revisions are forward-only and `helm rollback` does not undo a migration. Never use `helm rollback` or `--atomic` for this release. Before every migration with pending revisions the migrator uploads an age-encrypted `pg_dump` to a write-only bucket, and prints a line that names the object and both digests (`sha256(cipher)` and `sha256(plain)`) right after the upload, before any DDL, so a failed migration still shows it: copy that line off-cluster. One time budget covers the whole backup, upload included, and the scratch volume must hold twice the dump. If a revision fails partway, first copy that line off-cluster from `kubectl logs <pod> -c db-migrate` or `kubectl describe pod <pod>` (it is lost once the pod is deleted), then scale `unified-api` to 0 to stop the retries, and prefer fixing forward with a corrected release; restore only when a revision committed bad data (see "Failed migration" in [libs/db/README.md](libs/db/README.md)). Restoring is a recreated database, never `pg_restore --clean` over the live one. The full procedure is in [libs/db/README.md](libs/db/README.md#restore-the-only-rollback):

1. Fetch the encrypted object by its key with the RustFS root key (the Secret `<fullname>-rustfs-auth`), because the backup writer can only write. Decrypt it to a file with `age -d` on your workstation (the `db-migrator` image has no `age`), and check the digests of the encrypted object and of the decrypted file against the summary line.
2. Stop the writers (scale `unified-api` and the workers to 0).
3. As the cluster superuser (Secret `postgres.<release>-db.credentials.postgresql.acid.zalan.do`), `DROP DATABASE platform WITH (FORCE)` and `CREATE DATABASE platform OWNER platform`. This is the only step that needs the superuser.
4. Copy the dump into a pod and check its digest there.
5. As `platform` (Secret `platform.<release>-db.credentials.postgresql.acid.zalan.do`), filter the archive's table of contents (`pg_restore -l`, without the `public` schema and extension entries) and load it (`pg_restore -L <list> --no-owner --exit-on-error`, without `--role` and without `--create`), in the one command of the linked procedure. If it does not print `restored`, do not scale up: start again at step 3. Steps 1, 3, 4 and 5 run `kubectl exec` in one-off pods of the `db-migrator` image, which carries `psql` and `pg_restore` for PostgreSQL 18. The exact manifests and commands are in [libs/db/README.md](libs/db/README.md#running-commands-in-the-cluster) and its restore section.
6. Scale back up. The migrator re-asserts the baseline grants first (the `PUBLIC` revokes, `CONNECT` for the owner, the runtime roles and the probe, the default `EXECUTE` revoke, and the revoke of `TEMPORARY` and schema `CREATE` from the runtime roles and the probe), checks that the append-only tables still have their triggers and that the runtime roles still hold the privileges the dump carried, then applies any newer revision.

**Task tracker database.** Vikunja keeps its data in its own database, `vikunja`, on the same PostgreSQL cluster, owned by the role `vikunja`. The platform migrator and Alembic never touch it. The `vikunja-prepare` initContainer takes the same kind of pre-migration dump, with the same keys and the same bucket. Its restore, token rotation and the override for a broken Vikunja release are in [charts/platform/README.md](charts/platform/README.md#task-tracker).

**Keys.** Generate each backup identity off-cluster with `age-keygen -pq=false` (the post-quantum `age1pq1` form is rejected), keep the private key off the cluster, and configure at least two recipients. If every identity is lost, the dumps cannot be restored.

**Migration lock.** A migrator that cannot take the lock logs the holder's pid, user, application and client address and exits 75, which the kubelet retries. If the holder is a stuck session, an operator may end it with `SELECT pg_terminate_backend(<pid>)` after confirming it is not a migration in progress. A purge, an export, a backup set and an import take the same lock, so each blocks a deploy while it runs (the API stays down and `db-migrate` exits 75 until it ends) and a deploy blocks each of them: do not deploy during one. A purge that loses a deadlock to a writer fails with `40P01` and can be retried.

**Signed bundles.** Export and import run in a one-off pod of the `db-migrator` image with the application credential, the database trust CA and a work volume; [libs/db/README.md](libs/db/README.md#running-commands-in-the-cluster) has the manifest and the commands. `import --apply` needs an OpenSSH signature over `manifest.yaml`, made with `ssh-keygen -Y sign -n agent-director-export@v1`, and a trusted-keys file (`--trusted-keys` or `DB_IMPORT_TRUSTED_KEYS_FILE`, `authorized_keys` format, ed25519). An unsigned import is a dry run: it reports the counts, the conflicts and `role_grants_sha256`, but it cannot see the rules that only the write path enforces. A bundle that would create a platform role, a project admin, a login for an existing user, a credential reference, a tool that acts as an outside account or a project with several data areas is applied only with `--allow-role-grants --role-grants-sha256 <hash>`, where the hash is the one the dry run printed. To merge definitions into a running platform, export with `--references-only-users` or `--kinds`.

**A definitions-only bundle is not a disaster-recovery backup.** Importing it generates new ids for the definitions, except credentials and outside accounts, so a surviving record that points at an old id would dangle. Recover from the pre-migration dump, from a backup set, or from an `--include-records` bundle imported into an empty database on the exact release that wrote it (the refusal names the revision, and the history of `libs/db/agent_director_db/SCHEMA_HEAD` finds the release). For a large database `pg_dump` is the disaster-recovery route. Audit rows are permanent; [ADR 005](docs/adr/005-db-canonical-data-model.md) lists which fields of a credential target they keep in clear, as a digest or not at all. A records restore keeps stratum graduations and module-review checkpoints as they were, which is a deliberate exception to the rule that an imported attestation never counts as a fresh one.

## Releases and images

A release has one version, `X.Y.Z`. The git tag `vX.Y.Z`, the chart `version` and `appVersion`, every package version and the tag of every released image all carry it. [CONTRIBUTING.md](CONTRIBUTING.md#cutting-a-release) describes how a release is cut, [Approving images for a cluster](CONTRIBUTING.md#approving-images-for-a-cluster) describes how a release is verified and approved for a cluster, and [ADR 009](docs/adr/009-release-and-promotion.md) and [ADR 010](docs/adr/010-image-admission.md) explain the decisions.

- **Images.** Every image that `tools/scripts/images.py` discovers under `images/` is released as `ghcr.io/agent-director/<name>`. One Dockerfile can export several images, as `images/agent-substrate` does. Run `mise exec -- uv run --no-project tools/scripts/images.py --format tsv` to list them. The packages are private until the maintainers make them public after the first release. The `db-migrator` package is no exception: after its first release a maintainer must switch it to public by hand in the package settings, and it needs no secret to be public, because the image holds none (keys, recipients and credentials reach it through environment variables and mounts at run time). The Release notes list every image and digest, and flag images that the integration suite did not exercise.
- **Tags.** Pull `ghcr.io/agent-director/<name>:X.Y.Z`, or better, pull by digest: `ghcr.io/agent-director/<name>@sha256:<digest>`. The substrate images (`ateapi`, `atecontroller` and `objectstore-plugin`) also carry `<upstream>-platform.X.Y.Z`, for example `1.0.1-platform.0.0.1`. There are no floating tags such as `latest`, `X.Y` or `X`. CONTRIBUTING.md shows how to verify an image's attestation and revision label.
- **Vikunja.** `images/vikunja` builds the API of [Vikunja](https://vikunja.io/), the task tracker, from an upstream release tag. The image is an unmodified build of that tag under the AGPL-3.0-or-later, without the web UI. Its source is the upstream tag named by the `io.agent-director.upstream-source` label, for example `https://github.com/go-vikunja/vikunja/tree/v2.9.1`. The licence text is at `/licenses/vikunja/LICENSE` in the image. Mount a directory that user 10001 can write to, and name it in `VIKUNJA_SERVICE_ROOTPATH`. The root file system can then be read-only. It exits at start unless `VIKUNJA_SERVICE_PUBLICURL` is set or `VIKUNJA_CORS_ENABLE` is `false`. Probe `/health`: paths outside the API, such as `/`, return 500 because there is no web UI. The platform chart runs it as the task tracker, with one replica, no ingress route and its own database; see [charts/platform/README.md](charts/platform/README.md#task-tracker).
- **Charts.** Charts are not published to a registry. Install them from a checkout of the tag `vX.Y.Z`. In the first-party images of both charts, an empty `image.tag` means the chart's `appVersion`, which at a release tag is the release version. A chart checked out from `main` needs an explicit image tag (`unifiedApi.image.tag`, `frontend.image.tag`, `workers.image.tag`, `caddyTailscale.image.tag`, `dbMigrator.image.tag`, `vikunja.image.tag`, and `global.image.tag` for the substrate chart), because the default tag may not exist. `deploy.sh` and CI pass `IMAGE_TAG` for this reason.
- **Mirrors and forks.** The platform chart's `values.schema.json` accepts its six first-party images only from `ghcr.io/agent-director/`. Using a mirror or a fork needs a change to `definitions.firstPartyImage` in that schema.

## Toolkit template

A toolkit is a separate repository that extends the platform with definitions (integrations, logical models, instruction profiles, variants, agents, blocks and workflows), a Temporal Nexus worker image and an MCP server image. This repository is also the source of the Copier template that creates one. `copier.yml` at the root points Copier at `tools/toolkit-template/template`; rendering from the repository root, not from that subdirectory, is what lets Copier record the commit it rendered from and diff against it later.

```sh
uvx copier==9.19.1 copy --vcs-ref <commit> git+ssh://git@github.com/agent-director/platform.git <destination>
uvx copier==9.19.1 update --vcs-ref <commit>    # later, inside <destination>
```

Use `gh:agent-director/platform` instead of the SSH URL for anonymous access, and always pass `--vcs-ref`. A toolkit can leave out the sample definitions (`include_examples=false`) or one of the two images (`include_nexus=false` or `include_mcp=false`). [tools/toolkit-template/ARCHITECTURE.md](tools/toolkit-template/ARCHITECTURE.md) describes the questions, the first run, which files an update changes, the validation layers and the generated CI.

`mise exec -- pnpm exec nx run toolkit-template:e2e` renders the template, runs the rendered tests, checks tool versions over several releases, checks the update path (including files a user renamed or deleted), rejects hostile answers and malformed definitions, audits the rendered files and scans them for references to private material. It also renders Nexus-only and MCP-only toolkits. Nx never caches it, because it also depends on what PyPI, GitHub and the registries serve today. Set `TOOLKIT_E2E_IMAGES=1` to also build, scan and smoke-test both images, check that planted secret files stay out of them and publish them to a throwaway local registry (needs Docker). Set `TOOLKIT_E2E_REMOTE_CONTRACTS=1` to add one validation run that fetches the validator and the JSON Schemas from GitHub at this repository's HEAD, which must be a public commit. The target stays outside `make nx-ci`; `.github/workflows/toolkit-template.yml` runs it with images for changes to the template, `libs/contracts`, `copier.yml`, `uv.lock` or the root workspace and tool-version files, once a week, and by hand. It sets the remote check for every run except pull requests. `tests/unit/test_toolkit_template.py` keeps the template's pins of `temporalio` and `nexus-rpc`, its tool versions and its reserved project names in step with the platform.

## Validation and caches

Local worktrees share the `uv` cache, `pnpm` store/cache/state, Go caches, and Trivy's vulnerability database under `~/.cache/agent-director-platform/` (`$XDG_CACHE_HOME` replaces `~/.cache`), and Nx's native per-user task cache and database under `~/.nx/`, all of which you can delete while no install, scan, build, or Nx task runs; CI keeps the `uv`, `pnpm`, Go, Trivy, and Nx caches in `.cache/`. To trim the `uv` and `pnpm` caches instead, run `mise exec -- uv cache prune` and, while no install runs, `mise exec -- pnpm store prune`. Other project-local tool caches, Ripwire cache (`.cache/ripwire/`), and cluster state live under `.cache/`; `.venv` and `apps/ui/.next` remain separate. Tracked `.schemas/` and CRDs are versioned validation inputs.

Security gates include Betterleaks secret detection (`make scan-secrets`), Trivy misconfiguration and vulnerability scanning (`make scan-iac`, `make scan-local`, and `make scan-mock-images` for the mock tailnet's images), KubeLinter (`make lint-kubernetes`), Kubeconform schema validation (`make check-schema`), and Checkov (`make lint-checkov`). Both charts enforce strict `values.schema.json` input contracts, and Checkov evaluates `charts/platform` (default and `values-kind.yaml` profiles) and `charts/agent-substrate` with zero `skip-path` exclusions.
