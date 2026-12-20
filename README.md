# Agent Director

Agent Director is a Kubernetes-hosted control-plane prototype with a FastAPI Unified API, Temporal workers, a Next.js frontend, a LiteLLM proxy and Agent Substrate integration.

The API currently proxies model requests and manages its existing configuration surface. Workflow HTTP endpoints still return prototype responses; the integration suite separately exercises a real workflow through the Temporal SDK and deployed worker. Neither those stubs nor chart rendering establishes a completed orchestration product or production authentication rollout.

## Repository layout

| Path | Responsibility |
|---|---|
| `apps/core/` | Control-plane Python package (`agent-director-core`): FastAPI `unified_api` (`unified_api.main:app`), Temporal `orchestrator` workflows/activities/worker, `director` CLI, and unit tests (`apps/core/tests/unit/`). |
| `apps/ui/` | Next.js 16 application (`platform-ui` in the root `pnpm` workspace), Biome (`lint/security`) configuration, and MSW contract mocks & tests (`apps/ui/src/mocks/`). |
| `apps/sandbox-exec/` | Isolated Robyn (`robyn==0.88.0`) in-sandbox execution daemon (`agent-director-sandbox-exec`) with constant-time Bearer token authentication (`SANDBOX_AUTH_TOKEN`) and unit tests (`apps/sandbox-exec/tests/unit/`). |
| `libs/contracts/` | Shared Pydantic v2 contract schemas (`agent-director-contracts`) and unit tests (`libs/contracts/tests/unit/`). |
| `tools/scripts/` | Repository operational scripts, CRD/schema maintenance (`update-crds.py`), image discovery (`images.py`), container vulnerability scanning (`scan-images.sh`), and guarded local kind lifecycle (`deploy.sh`, `teardown.sh`, `test-integration.sh`). |
| `charts/` | `charts/platform/` (application and backing-service chart with full and kind Temporal profiles) and `charts/agent-substrate/` (Agent Substrate `v1.0.1` deployment with `objectstore-plugin` sidecar and connection contracts). |
| `images/` | Multi-stage runtime Dockerfiles isolated per `uv`/`pnpm` workspace member. |
| `tests/` | Cross-cutting repository contract unit tests (`tests/unit/`) and live kind integration suite (`tests/integration/`). |

See [architecture.md](architecture.md) for workspace boundaries, import enforcement, and current runtime limitations.

## Toolchain and dependencies

`mise.toml` and `mise.lock` select the toolchain (including `biome` and `ripwire` via `github:redhat-et/ripwire`) and `.cache` environment paths (`NX_NO_CLOUD=true`, `NX_DAEMON=false`, `RIPWIRE_CACHE_DIR` writing to `.cache/ripwire/`). `uv` owns Python workspace resolution (`apps/core`, `apps/sandbox-exec`, `libs/contracts`) in `pyproject.toml` and `uv.lock`; `pnpm` owns the root workspace (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`) and `apps/ui/`; Nx (`nx.json` and 7 `project.json` descriptors) orchestrates polyglot task caching; and Ripwire provides AST code-intelligence mapping, quality-gate scoring, and test-impact analysis.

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

`make format` invokes the pinned Prek formatter only. `prek.toml` defines 8 `pre-commit-hooks` and 15 `local` hooks (23 configured hooks total: 21 on the default `pre-commit` stage and 2 on the `pre-push`/`manual` stage); `make lint` runs all 21 default-stage hooks in parallel priority tiers (`0` and `1`), and its formatting/fixer hooks may modify files. `make nx-graph` prints the Nx project graph JSON, `make nx-affected` runs affected `lint,format-check,typecheck,test,build` targets across the 7 workspace projects, `make nx-ci` runs every one of those targets with exact-input caching (the CI path; `make typecheck`, `make test`, `make pytest-unit` and `make build-frontend` also run through Nx), `make lint-residual` runs the Prek hooks Nx does not own, `make ci` runs both, `make map` prints the top-25 Ripwire codebase symbol map (caching its index under `.cache/ripwire/`), `make quality-delta` compares working-tree changes against `HEAD` (or a `HEAD`-pinned `.ripwire_quality_baseline`; pass `--quality-delta=<base>..<head>` directly to `ripwire` for a branch range), `make quality-panel` runs the quality panel, `make test-gate` checks test obligations (propagating non-zero failures — GNU Make exits `2` when Ripwire exits `4`; invoke `mise exec -- ripwire . --test-gate --legend=dict` directly if raw exit code `4` is needed), `make dev-temporal` launches a host-local Temporal CLI dev server (`127.0.0.1:7233`, UI `8233`), and `make replay-fixtures` regenerates committed Temporal `Replayer` history fixtures after intentional workflow changes. Setup installs pre-commit and pre-push hooks locally, and skips hook installation when `CI=true`.

For direct commands, use `mise exec --` so tool selection and cache settings match Make and CI (note that direct `mise exec -- ripwire` invocations require `.cache/` to exist—run `make setup`, `make map`, or `mkdir -p .cache` after clearing `.cache/`):

```sh
mise exec -- uv run --locked director --help
mise exec -- pnpm run typecheck
mise exec -- pnpm run test
mise exec -- pnpm run build
mise exec -- biome check --config-path apps/ui/biome.json apps/ui/src
```

## Local kind validation

`CLUSTER_NAME` defaults to `platform-dev` and binds the local kind API server strictly to `127.0.0.1`:

```sh
make cluster-up
make test-integration
make teardown
```

You can also pass an explicit `CLUSTER_NAME=<unique-name>` when running multiple clusters concurrently. Creation uses a worktree-local kubeconfig under `.cache/clusters/<name>/kubeconfig`. Integration builds and loads the exported images, deploys the selected profile, and uses fixture-owned loopback forwards with dynamically selected ports. The Temporal CLI dev server runs **inside kind** behind a Service.

Teardown destroys only a cluster with verified creation ownership for this worktree. Explicit reuse (`REUSE_CLUSTER=true`) does not create new destruction ownership. Do not delete `.cache` while an owned cluster is still needed: it contains its isolated kubeconfig and ownership record.

See [tests/README.md](tests/README.md) and [charts/platform/README.md](charts/platform/README.md) for test and deployment profiles.

## Validation and caches

Project-local tool caches, Nx task cache (`.cache/nx`), Ripwire cache (`.cache/ripwire/`), and cluster state live under `.cache/`; `.venv` and `apps/ui/.next` remain separate. Tracked `.schemas/` and CRDs are versioned validation inputs.

Security gates include Betterleaks secret detection (`make scan-secrets`), Trivy misconfiguration and vulnerability scanning (`make scan-iac` and `make scan-local`), KubeLinter (`make lint-kubernetes`), Kubeconform schema validation (`make check-schema`), and Checkov (`make lint-checkov`). Both charts enforce strict `values.schema.json` input contracts, and Checkov evaluates `charts/platform` (default and `values-kind.yaml` profiles) and `charts/agent-substrate` with zero `skip-path` exclusions.
