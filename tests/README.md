# Testing Contract

The suite separates local logic/tooling contracts from live Kubernetes integration. Passing a static render or a stub API response is not proof of deployed workflow execution.

## Local unit and tooling tests

```sh
make setup
make typecheck
make pytest-unit
```

Unit tests are organized across four workspace test roots configured in root `pyproject.toml` (`testpaths`) and inherit git-hook sanitization (`_GIT_HOOK_VARS`) and `ROBYN_CLI=true` from root `conftest.py`:
- `apps/core/tests/unit/`: Unified API (`test_unified_api.py`), Temporal worker/workflows (`test_orchestrator.py`) and `temporalio.worker.Replayer` determinism history fixtures (`apps/core/tests/unit/fixtures/`), and `director` CLI (`test_cli.py`).
- `apps/sandbox-exec/tests/unit/`: Robyn in-sandbox execution daemon and constant-time Bearer token auth boundary (`test_daemon.py`).
- `libs/contracts/tests/unit/`: Shared Pydantic v2 contract schemas and round-trip JSON schema serialization (`test_contracts.py`), toolkit definition models, secret guard and endpoint URL rules (`test_definitions.py`), the definition validator CLI over good and bad fixture trees (`test_validate.py`), JSON Schema export and the committed schemas (`test_schema_export.py`), the route manifest's invariants, the error conventions and the validation detail text (`test_manifest.py`), the assembled OpenAPI document, its committed snapshot and the self-contained schema files (`test_openapi_export.py`), and a pinned table of every exported field and of the refused credential names, which fails when a field's type, limits, enum values or required status, or one of those names, changes (`test_schema_stability.py`).
- `tests/unit/`: Cross-cutting repository contracts including static AST import boundaries, per-package `pyproject.toml` dependency hermeticity, Nx project-graph layering, and route manifest ↔ MSW handler alignment and the served OpenAPI paths (`test_module_boundaries.py`), lifecycle script safety/failure cleanup (`test_scripts.py`, `test_crd_scripts.py`), Helm chart rendering/profiles, `values.schema.json` contract tests (`test_chart_contracts.py`), ingress, and OLM/substrate schemas (`test_images.py`, `test_ingress.py`, `test_olm_schemas.py`, `test_database_fixtures.py`, `test_substrate_log_safety.py`), Checkov/Betterleaks/scanner/hook/Nx positive controls (`test_security_gates.py`), the third-party image inventory's format and its parity with the charts (`test_image_inventory.py`), and the Renovate rules that update it (`test_crd_scripts.py`), the toolkit template's pins against `uv.lock` and `mise.lock`, the Renovate managers that read them, its reserved project names and its publish guard (`test_toolkit_template.py`), and the schema publishing workflow's concurrency group and main-only deploy (`test_publish_definition_schemas_workflow.py`).
- Release tests in `tests/unit/`: `release.py` over fixture trees and throwaway git repositories (`test_release.py`), the lockstep version of every discovered version file (`test_version_parity.py`), and contracts for first-party image tags and labels, the integration registry mode, the release, build and scan workflows, and the commands in CONTRIBUTING.md (`test_release_contracts.py`). The workflow tests run the steps that hold an App token under stubs and assert that the token reaches no output, log, file or argument. They use stubs and fake runners in place of GitHub and the registry.

### Regenerating Replayer history fixtures

`apps/core/tests/unit/fixtures/*_history.json` are recorded Temporal histories that `temporalio.worker.Replayer` replays against the current workflow code. When a workflow legitimately changes (new activities, timers, signals or ordering), replay fails with `NondeterminismError`; refresh the histories and review the diff before committing:

```sh
make replay-fixtures
```

The generator (`apps/core/tests/regenerate_replay_fixtures.py`) runs each workflow against the SDK time-skipping test server, including the `AgentWorkflow` signal-path history (`update_status`). Regenerate a single history with `make replay-fixtures REPLAY_ARGS="--only agent_workflow_signal_history.json"`. Output is normalized (worker identity, run IDs, event times and per-run server metadata), so a fixture only changes when its recorded history content changes (workflow commands, activity inputs or results, retry policies, or an SDK version bump). Add new histories to the generator and to `EXPECTED_HISTORY_FIXTURES` in `test_orchestrator.py`. Never regenerate fixtures to silence an unintended replay failure.

Frontend MSW contract handlers are also exercised directly via Node's native test runner in `apps/ui/src/mocks/handlers.test.ts` (`make test` or `mise exec -- pnpm --filter platform-ui run test`).

The unit suite does not create a live Kubernetes cluster or build/pull Docker images. You can also run per-project targets with isolated `--basetemp` directories via Nx (`make nx-affected` or `mise exec -- pnpm exec nx run-many -t test --parallel=3`).

## Kind integration

`CLUSTER_NAME` defaults to `platform-dev` (or pass an explicit `CLUSTER_NAME=<name>`):

```sh
make cluster-up
make test-integration
make teardown
```

Integration consumes an existing selected cluster; it does not create or destroy one itself. Creation/deletion use a dedicated `.cache/clusters/<name>/kubeconfig`, bind the API server strictly to `127.0.0.1`, and verify worktree ownership.

`IMAGE_SOURCE` chooses where the images come from:

- `build` (the default) builds every discovered image from the working tree.
- `local` reuses images that are already in the local Docker store. `BUILD_IMAGES=false` means the same.
- `registry` runs released images. It needs `IMAGE_DIGESTS_FILE`, a file of `name<TAB>sha256:<digest>` lines that names every discovered image exactly once, and `IMAGE_TAG=X.Y.Z`. It pulls `$IMAGE_REGISTRY/<name>@<digest>` for `IMAGE_PLATFORM` (`IMAGE_REGISTRY` defaults to `ghcr.io/agent-director`, and `IMAGE_PLATFORM` to `linux/amd64`; `linux/arm64` is the other value). It reads the expected config digest from the registry with `crane manifest`, tags the pulled image locally, and loads it into kind. It never reads `GH_PAT` or `GITHUB_TOKEN`, so no in-cluster pull secret is created. Every input is checked before any cluster work starts.

After the suite passes, the script writes `.cache/integration/exercised-images.tsv`, one `name<TAB>exercised|not-exercised` line per discovered image. `release.py exercised` builds it from the pods that ran, the node image lists and the `CADDY_IMAGE` used by the tests. In registry mode it also requires every running image's config digest to match the expected one. An image whose pods are gone when the snapshot is taken reads as not exercised. The release notes list those images.

The default `kind` profile runs the pinned Temporal CLI dev server **inside Kubernetes**. Session fixtures own random loopback forwards, wait for functional readiness and clean only their own children on success, failure and interruption.

The successful read-only database readiness connection is retained until session teardown. Each SQL test gets its own scoped forward within the shared signal-aware session registry: libpq TLS connection closure can terminate a shared kubectl tunnel ([upstream issue](https://github.com/kubernetes/kubectl/issues/1746)).

Coverage includes authenticated database queries, real Temporal SDK execution against the deployed worker, API health, standalone frontend rendering/static assets, deployment discovery, validated substrate TLS identity, `objectstore-plugin` native sidecar status, `ateapi` `:9091` `/healthz`+`/readyz` probes, `ate.dev/v1` CRD serving and `ValidatingAdmissionPolicy` enforcement (invalid/valid `gvisor` and `microvm`), live `helm template --dry-run=server` lookup contracts (positive `v1` CRD check, retained chart-managed TLS Secret reuse, and `tls.existingBundleSecret` checksum/missing-key/obsolete-`actorIdentityJWTProvider` guards), `rustfs-bucket-init` snapshot bucket creation, `ateapi` PostgreSQL pool-cap compliance (`poolMaxConns + 6`), and `atecontroller` readiness without panics or restarts (accepting `ListWorkers` retry warnings under chart-managed TLS).

Unit contract coverage in `tests/unit/test_chart_contracts.py` also verifies the `objectstore-plugin` sidecar, `:9091` probes, `v1`-only CRDs, `ValidatingAdmissionPolicy` toggle, snapshot-bucket parity, `poolMaxConns` cap/validation, opt-in `otel.egress` NetworkPolicy guards, and OpenShift SNO portability.

## Enforcement and positive controls

- `make typecheck`: locked Pyrefly over Python code and TypeScript typechecking for the frontend.
- `make format`: pinned Prek formatting only.
- `make lint`: all pre-commit hooks running in two parallel priority tiers (`0` autofixers/materializers, `1` formatters, linters, and parallel unit tests).
- `make lint-kubernetes`, `make check-schema`, `make lint-checkov`: rendered profile validation against KubeLinter, Kubeconform (`.schemas/`), and Checkov.
- `make scan-secrets`, `make scan-iac`, `make scan-local`: Betterleaks (`git` mode) and Trivy IaC/image enforcement.
