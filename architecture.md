# Architecture: Agent Control Plane

## Current state versus planned product

This checkout is a control-plane prototype structured as a **SOTA Hybrid Nx Modular Monorepo** (`apps/core`, `apps/ui`, `apps/sandbox-exec`, `libs/contracts`, `tools/scripts`, and root `charts/`, `images/`, `tests/`), not a completed agent orchestration product. Runtime components share Kubernetes while preserving workload, credential, dependency, and network boundaries. Durable platform data models, richer workflow APIs, authenticated local runners, and production Temporal authorization remain planned roadmap work.

The deployed Python API is `unified_api.main:app` (in `apps/core/unified_api/`); LiteLLM is a separate model-proxy workload. Temporal workflows (`apps/core/orchestrator/`) remain deterministic and non-deterministic work belongs in activities. Existing example workflows/HTTP workflow endpoints include stub behavior, which tests must not describe as proof of a complete task execution engine.

## Runtime components

- **Unified API (`apps/core/unified_api/`):** FastAPI request/configuration surface with validated injected settings (`agent-director-core`). Its health endpoint reports process availability, not proof that every backing service is healthy.
- **Temporal worker (`apps/core/orchestrator/`):** polls the configured namespace/task queue, supervises startup/shutdown, and exposes process health plus SDK-backed readiness. Integration tests execute a real SDK workflow against this worker.
- **Sandbox Execution Daemon (`apps/sandbox-exec/`):** isolated Robyn (`robyn==0.88.0`) package (`agent-director-sandbox-exec`) sharing typed Pydantic schemas via `libs/contracts` (`agent-director-contracts`) and enforcing constant-time Bearer token authentication (`SANDBOX_AUTH_TOKEN`, `hmac.compare_digest`, fail-closed when unset/empty) on `POST /hydrate`, while `/readyz` serves as the unauthenticated readiness probe. Its container image (`images/sandbox/Dockerfile`) remains on a non-listening stub entrypoint until Tier 2.2 runtime secret injection is wired.
- **Frontend (`apps/ui/`):** Next.js 16 application (`platform-ui`) in the root `pnpm` workspace (`strictDepBuilds: true`, `minimumReleaseAge: 2880`, `allowBuilds: { nx: false, msw: false }`), checked by `mise`-pinned Biome (`2.5.15`, `lint/security`) and equipped with MSW contract mocks and tests (`apps/ui/src/mocks/`) verified against the Unified API OpenAPI schema. Browser requests use same-origin `/api` and `/v1` routes rather than a runtime `NEXT_PUBLIC_API_URL` that would already have been frozen at build time.
- **LiteLLM:** separately deployed model proxy; the API receives its actual Service URL from chart configuration.
- **Agent Substrate:** separately deployed `v1.0.1` API/controller (`ateapi` with its `objectstore-plugin` native sidecar isolating S3 credentials, and `atecontroller`) with scoped database credentials, explicit TLS/SPIFFE bundle inputs, matching Service/SAN/server-name wiring, `:9091` `/healthz`+`/readyz` probes on `ateapi`, HTTP `/metrics` probes on `:8080` for `atecontroller`, `ate.dev/v1` CRDs, a `ValidatingAdmissionPolicy` for `SandboxConfig` validation, and scoped RBAC.

## Toolchain and artifact ownership

Root `mise.toml` and `mise.lock` select the CLI and runtime toolchain (including `biome=2.5.15`, `go` and `ripwire`) and set `NX_NO_CLOUD=true`, `NX_DAEMON=false`, `NX_CACHE_DIRECTORY`, `RIPWIRE_CACHE_DIR` (writing to `.cache/ripwire/`), and `NEXT_TELEMETRY_DISABLED=1`. `uv` owns Python workspace packaging (`[tool.uv.workspace]` members `apps/core`, `apps/sandbox-exec`, `libs/contracts`, and `libs/db`), lock resolution (`uv.lock`), and `.venv`; `pnpm` owns root workspace tooling (`nx`), `apps/ui/` dependencies, and root `pnpm-lock.yaml`; and Nx (`nx.json`, `.nxignore`, and 10 `project.json` files) orchestrates build-graph target caching. Static import boundaries, per-package `pyproject.toml` dependency hermeticity, and OpenAPI ↔ MSW contract alignment are enforced by Ruff `TID251` (`flake8-tidy-imports.banned-api`) and `tests/unit/test_module_boundaries.py`. Container Dockerfiles pin their own `FROM <repo>:<tag>@sha256:<digest>` images directly and install only their target workspace package (`uv sync --locked --package <member> --no-install-workspace --no-dev` or `pnpm install --frozen-lockfile --filter platform-ui...`) so standalone builds and Renovate's `dockerfile` manager work without wrapper scripts. `images/db-migrator` is a `debian:trixie-slim` runtime rather than distroless because it needs the PGDG `postgresql-client-18` and `libpq5` 18.7 packages, pinned separately; it carries only the `agent-director-db` `[ops]` venv plus the `agent_director_db` and `contracts` source packages, runs `python -m agent_director_db.cli` as 65532, and is public and secret-free, so keys, recipients and signers arrive through env and mounts.

Helm owns cluster names, namespaces, Services and port configuration. Runtime code consumes validated environment settings rather than deriving Helm names. Test fixtures discover the deployed lifecycle contract and own their temporary host access endpoints.

Shared image discovery (`tools/scripts/images.py`) identifies exported Docker targets for CI, kind loading and scans. The API/worker/sandbox Dockerfiles use their own per-package runtime builds; no common Python dependency-filled base is introduced. Frontend containers copy the distroless Node runtime into the `pnpm` builder stage so both build and runtime execute the same hardened Node binary.

## CI/CD and release

Images are built once and promoted by digest. [ADR 009](docs/adr/009-release-and-promotion.md) records the decisions. [CONTRIBUTING.md](CONTRIBUTING.md#cutting-a-release) is the operator guide.

**Build.** Pull request and merge-queue runs (`build-push.yml` calling `_build-scan.yml`) build, load and scan each image with no write permission. A push to `main` builds differently, because a merge-queue batch can land several commits in one push. `release.py build-matrix` lists every first-parent commit in `before..after` for every image, and `_build-scan-push.yml` builds each pair once. That workflow is the attestation signer. It checks out the commit and pushes `:<commit>` with SBOM, max-mode provenance and the label `org.opencontainers.image.revision=<commit>`. It then scans the pushed digest. Only a digest that passed the scan reaches the `attest` job, which runs `actions/attest` without a checkout and with `create-storage-record: false`. The attested build restores no cache, because a poisoned cache entry would be signed. The build of the head of the push still writes the BuildKit cache, so pull request builds stay warm. The push `setup` job also saves the vulnerability database cache for pull requests, and restores nothing.

**Binding an image to a commit.** An attestation's source digest is the head of the batch, not the commit the image was built from. So the label ties the image to its commit, and the attestation must name the image's subject, come from `_build-scan-push.yml` on `main` for a `push` event, and have a source commit that is the release commit or a later first-parent commit of `main`.

**Lockstep version.** The platform version is the only version in the repository. Both charts (`version` and `appVersion`), every Python and pnpm package, `uv.lock`, the git tag and every released image tag carry it. `tests/unit/test_version_parity.py` discovers the version files and fails CI when one differs. The baseline is `0.0.0`. `director --version` reads package metadata.

**Release.** `release-prepare.yml` opens a draft pull request whose one commit, signed by GitHub, bumps the version files. After it merges and its images are built, `release-promote.yml` runs three jobs. `resolve` finds the first-parent commit of `main` that set every version to `X.Y.Z` and verifies the attested digests. `verify` rescans the digests with a fresh vulnerability database, then runs the kind integration suite with the full profile against those exact digests, pulled by digest and loaded with `kind load`. `promote` waits for approval of the `release` environment, which needs a scan no older than 24 hours. It retags the digests with `crane tag`, so the manifests keep their bytes and attestations. It then creates the tag and the GitHub Release with the release App's token, which is the only credential that may create `v*` tags.

**Trust split.** Release logic and the scan policy come from the workflow ref, checked out as `tool/`. The release commit is data, except in `verify`, which runs its setup, cluster and integration scripts because they are part of what is released. It does so only after the last scan. Jobs that can mint an App token or write packages run no code from a release checkout. Each downloaded artifact is unpacked into its own directory outside every checkout, and only the named file is read, as a regular file.

**Vulnerabilities.** The pull request gate blocks library HIGH and CRITICAL findings and OS CRITICAL findings. Promote applies the same thresholds to a fresh scan of each release digest. `image-security-scan.yml` runs daily on the head of `main` and on the newest release, uploads SARIF to code scanning, and keeps one `release-vulnerability` issue for fixable findings in the release.

Some of these paths cannot run until the workflows are on `main`: the attested push build, App federation, the App-signed commit, tag creation through the ruleset, a merge-queue batch of two commits, and the SARIF upload. Each fails closed.

## Backing-service lifecycle

This change preserves the current chart layout. The upstream Zalando `postgres-operator` (`2.0.3`) is installed directly from its Helm repository using `charts/postgres-operator-values.yaml`. The platform chart owns PostgreSQL/RustFS, application workloads, Langfuse, and the selected Temporal profile. Planned infrastructure extraction is not performed here.

Provider versions, packaged CRDs and cached validation schemas must agree (`make update-schemas`). Dependency updates are deliberate maintenance operations, not automatic setup side effects.

Both `PROFILE=kind` and `PROFILE=full` converge in a single Helm pass:

1. Install the upstream `postgres-operator` release and wait for the `postgresqls.acid.zalan.do` CRD.
2. Install `charts/platform` (`temporal.enabled: true`, `workers.enabled: true`, and `langfuse.enabled: true` by default in `values.yaml`, with first-party non-hook schema/namespace Jobs in `charts/platform/templates/temporal.yaml`; or `temporalDev.enabled: true` in `values-kind.yaml`).
3. Verify required credentials, trust material, authenticated SQL readiness, and platform Deployment rollouts (bounded by `MIGRATION_WAIT_TIMEOUT`, because the schema migrator runs in this release).
4. Copy scoped database/RustFS secrets and the database and RustFS CA trust into `agent-substrate` and install `charts/agent-substrate`. If the platform release fails after RustFS moved to TLS, the EXIT trap still upgrades the substrate release so snapshots keep working.

Schema migrations run in the `db-migrate` initContainer of `unified-api`, a `Recreate` Deployment with one replica. The initContainer alone holds the database owner credential and a PutObject-only RustFS identity; before a migration with pending revisions it uploads an age-encrypted `pg_dump` to the `platform-db-backups` bucket (write-only, with a lifecycle expiry). The Zalando roles are split three ways: `platform` (owner, migrator only), `platform_app` (operator-run export/import pods only) and `platform_probe` (workers; it can read only `alembic_version`). Workers report not ready, and do not poll Temporal, until `alembic_version` equals the head shipped in their image. RustFS serves TLS only, and every client trusts its CA through a ConfigMap. `helm rollback` does not undo a migration; recovery is a restore from the pre-migration dump.

Production deployment or data migration is not implied by local validation.

## Temporal execution profiles

- SDK time-skipping tests and `temporalio.worker.Replayer` history replay verification (`apps/core/tests/unit/fixtures/`) exercise workflow logic and determinism without kind, and `make dev-temporal` runs a host-local Temporal CLI dev server (`127.0.0.1:7233`, UI `8233`).
- The kind profile runs a pinned Temporal CLI dev server as a Kubernetes Deployment/Service with scratch storage, health checks and restricted peers.
- The full profile uses first-party Temporal templates (`charts/platform/templates/temporal.yaml`) with `temporalio/server:1.32.0` (`passwordCommand` Secret-backed credential loading), non-hook `temporalio/admin-tools:1.32.0` schema/namespace Jobs, and PostgreSQL persistence, replacing the upstream Temporal subchart.

The CLI dev server is not production-safe and does not establish authentication, persistence or full-server behavior. CI therefore deploys the full profile on a new kind cluster and runs the integration suite against it: for pull requests that are ready for review, in the merge queue, and before a release is promoted. Local runs default to the kind profile. The CI run proves that the full server deploys and executes a real workflow on one node. It does not prove high availability, an upgrade of an existing installation, or Temporal authorization.

## Ingress and security boundaries

The Tailscale-enabled Caddy ingress authenticates tailnet identity and routes API/model paths to the API without stripping their prefixes; remaining traffic goes to the frontend. NetworkPolicies scope peers/ports and prevent treating arbitrary network reachability as authorization. The ingress pod is Ready only once its own tailnet listener serves.

The kind values leave the ingress off. With `MOCK_TAILNET=true`, which every integration run sets, `deploy.sh` turns on the shipped ingress and connects it to a disposable Headscale control server in the same cluster, so the integration tests send requests through real tailnet nodes. The mock is test tooling and not part of a chart. It does not replace a check on a real tailnet; [tests/README.md](tests/README.md#what-the-mock-does-not-prove) lists what it leaves open.

Workload hardening, real probes/resources, namespace-scoped credential delivery and public CA projection are separate from application authorization. Database consumers do not receive the server private key or a substrate superuser credential. An OpenShift serving-certificate Secret alone is not the upstream substrate credential-bundle contract; that mode requires an explicitly prepared bundle.

The unused standalone filesystem-worker prototype and Tailscale Serve JSON are removed. A future host runner still requires its own authentication, namespace/consent and visibility boundaries; no such host-control feature is shipped here.

## Verification boundaries

Unit tests cover Python logic, local tooling/script contracts, Helm profiles and native scanner positive controls without a live Kubernetes cluster. A Go suite does the same for the ingress plugin and the chart's identity directives. Integration tests separately prove backing-service access and runtime wiring through owned loopback forwards. They must fail on failed discovery rather than reduce coverage silently. A [coverage guard](tests/README.md#coverage-guard) fails when a chart deploys something by default that the integration run does not deploy, or deploys in another form.

Complementary gates do not substitute for one another. KubeLinter enables all built-in checks (`addAllBuiltIn: true`) with an explicit opt-out list in `.kube-linter.yaml`. Betterleaks (`.betterleaks.toml`) runs in `git` mode (`--pre-commit --staged` for pre-commit and `--log-opts="HEAD"` for branch history). Trivy enforces vulnerability, misconfiguration, and secret scanning via `trivy.yaml`. Checkov scans both `charts/platform` (default and `values-kind.yaml` profiles) and `charts/agent-substrate` with zero `skip-path` exclusions, and `values.schema.json` validates chart inputs before rendering.

Local teardown deletes only an explicitly named, verified owned kind cluster. It is not an application uninstall, production purge or operator-removal process.
