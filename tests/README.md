# Testing Contract

The suite separates local logic/tooling contracts from live Kubernetes integration. Passing a static render or a stub API response is not proof of deployed workflow execution.

## Local unit and tooling tests

```sh
make setup
make typecheck
make pytest-unit
```

Unit tests are organized across five workspace test roots configured in root `pyproject.toml` (`testpaths`) and inherit git-hook sanitization (`_GIT_HOOK_VARS`) from root `conftest.py`:
- `apps/core/tests/unit/`: Unified API (`test_unified_api.py`), TLS settings for Temporal (`test_temporal_access.py`), Temporal's token guard and admission-answer classifier (`test_token_guard.py`), Temporal worker/workflows and database schema gate (`test_orchestrator.py`) and `temporalio.worker.Replayer` determinism history fixtures (`apps/core/tests/unit/fixtures/`), the rule that the text of a failure stays inside the worker, against Temporal's time-skipping test server (`test_failures.py`), `director` CLI (`test_cli.py`), the guard that keeps git away from private addresses, against listeners on `127.0.0.1` (`test_git_remote.py`; one test needs `sshd`), and the repository scan, also against hostile repositories (`test_repo_scan.py`).
- `apps/sandbox-exec/tests/unit/`: In-sandbox command helper runner and CLI (`test_runner.py`, `test_cli.py`) covering atomic run claims, tar upload validation, output streaming/truncation, single-PID cancellation, and lost-runner detection.
- `libs/contracts/tests/unit/`: Shared Pydantic v2 contract schemas and round-trip JSON schema serialization (`test_contracts.py`), the repository address parser (`test_remotes.py`), toolkit definition models, secret guard and endpoint URL rules (`test_definitions.py`), the conditions on workflow edges (`test_conditions.py`), the definition validator CLI over good and bad fixture trees (`test_validate.py`), the tools of an MCP server with their fingerprints, version rules and lock (`test_tools.py`), the client that lists them from a fake server (`test_discover.py`), the command that writes and checks a tool list (`test_tool_list.py`), JSON Schema export and the committed schemas (`test_schema_export.py`), the route manifest's invariants, the rules a route must state, the error conventions and the validation detail text (`test_manifest.py`), the assembled OpenAPI document, its committed snapshot, the self-contained schema files, the example index and the generated 422 examples (`test_openapi_export.py`), the example payloads (`test_examples.py`), the identity models and the permission matrix (`test_identity_contracts.py`), the export and import jobs (`test_admin_job_contracts.py`), costs, budgets and quotas (`test_usage_contracts.py`), entity id prefixes (`test_uids.py`), and a pinned table of every exported field and of the refused credential names, which fails when a field's type, limits, enum values or required status, or one of those names, changes (`test_schema_stability.py`).
- `libs/db/tests/unit/`: Engine factory credential redaction and the `PG*` contract (`test_engine.py`), base metadata, naming convention, mixins and the prefixed-id generator (`test_base.py`, `test_ids.py`), the Alembic chain with its `alembic check` and CHECK, index and generated-column comparison (`test_migrations.py`), the advisory-lock runner and CLI (`test_migrate_runner.py`, `test_locks.py`, `test_director_db_cli.py`), the privilege model (`test_db_privileges.py`), the table tests of each schema section (`test_models_*.py`), the hash of what each revision adds to the catalog (`test_revision_fingerprints.py`), id collation and foreign-key index coverage (`test_id_collation.py`, `test_fk_indexes.py`), purge completeness (`test_purge_completeness.py`), the first-run records restore (`test_first_run_restore.py`), the pre-migration backup and its restore drill, and backup sets with their table digests (`test_backup*.py`, `test_digests.py`), the orderly stop on a signal (`test_termination.py`), and the YAML export and import: byte identity, import hardening, signing and records (`test_export_import_*.py`, `test_import_*.py`, `test_signing.py`). These run against a real PostgreSQL 18 server (see "PostgreSQL test tier"), and `test_ops_extra_isolation.py` proves the base modules import without the `ops` extra.
- `tests/unit/`: Cross-cutting repository contracts including static AST import boundaries, per-package `pyproject.toml` dependency hermeticity, Nx project-graph layering, and route manifest ↔ MSW handler alignment and the served OpenAPI paths (`test_module_boundaries.py`), lifecycle script safety/failure cleanup (`test_scripts.py`, `test_crd_scripts.py`), Helm chart rendering/profiles, `values.schema.json` contract tests (`test_chart_contracts.py`), ingress, and OLM/substrate schemas (`test_images.py`, `test_ingress.py`, `test_olm_schemas.py`, `test_database_fixtures.py`, `test_substrate_log_safety.py`), Checkov/Betterleaks/scanner/hook/Nx positive controls (`test_security_gates.py`), the third-party image inventory's format, its parity with the charts and its image name pattern, which must equal the definition contracts' (`test_image_inventory.py`), and the Renovate rules that update it (`test_crd_scripts.py`), the image policy chart (`test_image_policy_chart.py`), `image_policy.py` with the proof that it reads the chart's own policy (`test_image_policy.py`), the toolkit template's pins against `uv.lock` and `mise.lock`, the Renovate managers that read them, its reserved project names, the image names its registry answers give, its publish guard, the version of its sample tool and that every check runs before a release is published (`test_toolkit_template.py`), that its images and kind worker set `HOME` and `TMPDIR` to `/tmp`, and that the kind worker and `e2e.sh` mount a writable, size-limited `/tmp` (`test_toolkit_template_scratch.py`), the schema publishing workflow's concurrency group and main-only deploy (`test_publish_definition_schemas_workflow.py`), the mock tailnet's script and manifests (`test_mock_tailnet.py`), the Docker flags that integration tests derive from a chart workload (`test_container_security.py`), the facts and tiers of the repository scan against those of the database (`test_scan_facts.py`), the [outside-actions guard](#outside-actions) (`test_outside_actions.py`), and the [coverage guard](#coverage-guard) (`test_integration_coverage.py`).
- Release tests in `tests/unit/`: `release.py` over fixture trees and throwaway git repositories (`test_release.py`), the lockstep version of every discovered version file (`test_version_parity.py`), the breaking-change entries under `upgrades/` and the CI step that checks them, run in a shallow clone (`test_upgrade_entries.py`), and contracts for first-party image tags and labels, the integration registry mode, the release, build and scan workflows, and the commands in CONTRIBUTING.md (`test_release_contracts.py`). The workflow tests run the steps that hold an App token under stubs and assert that the token reaches no output, log, file or argument. They use stubs and fake runners in place of GitHub and the registry.
- Run engine tests: run event payloads and the scrubbing of error text (`libs/contracts/tests/unit/test_run_events.py`), the run request (`libs/contracts/tests/unit/test_run_types.py`), the graph outline (`apps/core/tests/unit/test_outline.py`), the planner (`apps/core/tests/unit/test_planner.py`), and how the outline, settled nodes and the run request pass through Temporal's Pydantic converter, and that the planner loads in its sandbox (`apps/core/tests/unit/test_engine_in_temporal.py`). `libs/db/tests/unit/test_models_runs_audit.py` checks that the row check of `run_events` accepts a payload of every event type.

### Ingress plugin suite

`images/caddy-tailscale/identitytest/` is a Go module that tests the Tailscale plugin of the ingress image without a cluster. One process runs a fake control server (Tailscale's `testcontrol`), Caddy with the plugin, and the client nodes. The identity directives come from the rendered chart, so a change in `charts/platform` is tested too.

It checks the exact headers that reach the upstream: a person's login and tailnet arrive, forged `Tailscale-*` headers are replaced, and a tagged node gets 401. The suite does not test network access rules or the WAF. The [mock tailnet](#mock-tailnet) does.

`make test` and `make nx-ci` run it as the Nx project `caddy-plugin`. `make pytest-unit` does not. The plugin and Caddy versions in its `go.mod` must equal those in `images/caddy-tailscale/Dockerfile`: a unit test compares the files, and an integration test compares them with the built image. While the Dockerfile replaces `smallstep/certificates`, the unit test compares that version too. See [CONTRIBUTING.md](../CONTRIBUTING.md#ingress-plugin-suite) for the commands and the Go toolchain.

### PostgreSQL test tier

`libs/db` and `apps/core` tests need the mise-managed PostgreSQL 18 binaries (`github:theseus-rs/postgresql-binaries`); `make setup` (`mise install --locked`) installs them, or run `mise install` directly. A run that includes `libs/db/tests` or `apps/core/tests` (bare root `pytest`, `make pytest-unit`, `nx run db:test`, or `nx run core:test`) starts one server on `127.0.0.1` at an ephemeral port, and stops and deletes it when the run ends. On Linux its data is under `.cache/pytest/pg18/<run-id>/`. On macOS it runs in a Docker container with its data in memory, or on the host when Docker is not running (see [`libs/db/README.md`](../libs/db/README.md#running-the-database-tests)). A host PostgreSQL on port 5432 is never touched. If the binaries are missing, DB tests error with the install command instead of skipping. Runs that include neither `libs/db/tests` nor `apps/core/tests` start no server. Run directories left by killed runs are removed at the next start.

### Regenerating Replayer history fixtures

`apps/core/tests/unit/fixtures/*_history.json` are recorded Temporal histories that `temporalio.worker.Replayer` replays against the current workflow code. When a workflow legitimately changes (new activities, timers, signals or ordering), replay fails with `NondeterminismError`; refresh the histories and review the diff before committing:

```sh
make replay-fixtures
```

The generator (`apps/core/tests/regenerate_replay_fixtures.py`) runs each workflow against the SDK time-skipping test server, including the `AgentWorkflow` signal-path history (`update_status`). Regenerate a single history with `make replay-fixtures REPLAY_ARGS="--only agent_workflow_signal_history.json"`. Output is normalized (worker identity, run IDs, event times and per-run server metadata), so a fixture only changes when its recorded history content changes (workflow commands, activity inputs or results, retry policies, or an SDK version bump). Add new histories to the generator and to `EXPECTED_HISTORY_FIXTURES` in `test_orchestrator.py`. Never regenerate fixtures to silence an unintended replay failure.

The frontend tests (`apps/ui/src/**/*.test.ts`) run with Node's native test runner and cover the page, the MSW contract handlers, the script that records the contract and the generated contract files (`make test` or `mise exec -- pnpm --filter platform-ui run test`).

The unit suite does not create a live Kubernetes cluster or build Docker images. The only image it pulls is the PostgreSQL test server's, on macOS. You can also run per-project targets with isolated `--basetemp` directories via Nx (`make nx-affected` or `mise exec -- pnpm exec nx run-many -t test --parallel=3`).

## Kind integration

`CLUSTER_NAME` defaults to `platform-dev` (or pass an explicit `CLUSTER_NAME=<name>`):

```sh
make cluster-up
make test-integration
make teardown
```

`deploy.sh` installs the `image-policy` release before any other release and waits until the API server refuses an image that is not on its list. The list holds the images that `images.py` finds, with the tag `IMAGE_TAG`, and the third-party images of the inventory. The test images are listed because the suite deploys the mock tailnet. Tags are allowed only on kind: `kind load` stores an image under its tag, and its digest there is not the one in the registry, so a list of digests could not name it. A tag approves a name and not content, so any other cluster needs a list of digests; `IMAGE_POLICY_ALLOW_TAGS=true` is the exception for a cluster that you run tests on. `image_policy.py check-upgrade` compares the images of the rendered charts with the list and stops the deploy before any change when one is missing. `deploy.sh` installs the policy twice: first with the entries of the live list added, so that the version that runs now stays approved during an upgrade, and at the end without them. Before the second, `image_policy.py wait-unused` waits until no pod or workload uses an image that leaves the list. After each, `image_policy.py wait-active` compares the live policy with the rendered one and runs server-side dry runs of a pod with an unapproved and with an approved image in every covered namespace, five times in a row over at least five seconds, and prints the mode, the revision, each namespace, what happened and the whole list. It gives up after 300 seconds, or after a minute in which a quota has no room for the test pod. It runs once before the operator and once, with `--all`, after the last release. A failed wait stops the deploy, and so does a policy in report mode. `test_scripts.py` proves the order, the refusals and the cleanup with fake tools, and CI's `kind-integration` job is the only run against a real API server. A fresh cluster has no earlier list to drop, so `tests/integration/test_image_policy_trim.py` installs a second policy for a scratch namespace, drops an image from its list and proves with dry runs that the image was admitted before and is refused after. It also proves the read of the images in use. It starts no pod and leaves the platform's own policy as it is.

Integration consumes an existing selected cluster; it does not create or destroy one itself. It always deploys the platform with `MOCK_TAILNET=true` (see [Mock tailnet](#mock-tailnet)). Creation/deletion use a dedicated `.cache/clusters/<name>/kubeconfig`, bind the API server strictly to `127.0.0.1`, and verify worktree ownership.

`IMAGE_SOURCE` chooses where the images come from:

- `build` (the default) builds every discovered image from the working tree.
- `local` reuses images that are already in the local Docker store. `BUILD_IMAGES=false` means the same.
- `registry` runs released images. It needs `IMAGE_DIGESTS_FILE`, a file of `name<TAB>sha256:<digest>` lines that names every discovered image exactly once, and `IMAGE_TAG=X.Y.Z`. It pulls `$IMAGE_REGISTRY/<name>@<digest>` for `IMAGE_PLATFORM` (`IMAGE_REGISTRY` defaults to `ghcr.io/agent-director`, and `IMAGE_PLATFORM` to `linux/amd64`; `linux/arm64` is the other value). It reads the expected config digest from the registry with `crane manifest`, tags the pulled image locally, and loads it into kind. It never reads `GH_PAT` or `GITHUB_TOKEN`, so no in-cluster pull secret is created. Every input is checked before any cluster work starts.

After the suite passes, the script writes `.cache/integration/exercised-images.tsv`, one `name<TAB>exercised|not-exercised` line per discovered image. `release.py exercised` builds it from the pods in the cluster and the node image lists. An image counts only when one of its containers is running or ended with exit code 0. Pods in the namespace `mock-tailnet` do not count, because they use the ingress image as a test tool. In registry mode it also requires every running image's config digest to match the expected one. An image whose pods are gone when the snapshot is taken reads as not exercised. The release notes list the images that were not exercised. The run fails when such an image has no [exemption](#exemptions), and when an exempt image did run.

`PROFILE` chooses the Temporal deployment. Local runs default to `kind`, which runs the pinned Temporal CLI dev server **inside Kubernetes**. CI runs `PROFILE=full`, the chart's default with the full Temporal server, in `infra-ci.yml` and in the `verify` job of `release-promote.yml`. To run what CI runs, use a new cluster, because no test covers a change of profile on an existing one:

```sh
make cluster-up CLUSTER_NAME=platform-full
make test-integration CLUSTER_NAME=platform-full PROFILE=full
make teardown CLUSTER_NAME=platform-full
```

Session fixtures own random loopback forwards, wait for functional readiness and clean only their own children on success, failure and interruption.

The successful read-only database readiness connection is retained until session teardown. Each SQL test gets its own scoped forward within the shared signal-aware session registry: libpq TLS connection closure can terminate a shared kubectl tunnel ([upstream issue](https://github.com/kubernetes/kubectl/issues/1746)).

Coverage includes authenticated database queries, real Temporal SDK execution against the deployed worker, API health, standalone frontend rendering/static assets, deployment discovery, validated substrate TLS identity, `objectstore-plugin` native sidecar status, `ateapi` `:9091` `/healthz`+`/readyz` probes, `ate.dev/v1` CRD serving and `ValidatingAdmissionPolicy` enforcement (invalid/valid `gvisor` and `microvm`), live `helm template --dry-run=server` lookup contracts (positive `v1` CRD check, retained chart-managed TLS Secret reuse, and `tls.existingBundleSecret` checksum/missing-key/obsolete-`actorIdentityJWTProvider` guards), `rustfs-bucket-init` snapshot bucket creation, `ateapi` PostgreSQL pool-cap compliance (`poolMaxConns + 6`), `atecontroller` readiness without panics or restarts (accepting `ListWorkers` retry warnings under chart-managed TLS), and identity, access, the WAF and readiness through the deployed ingress (`test_ingress_identity.py`).

`tests/integration/test_image_policy_enforcement.py` proves the image policy on the cluster's API server. It fails first if the live binding does not enforce. With server-side dry runs against the platform's own policy it shows that an unlisted image, another digest, a bare tag, another registry, an init or ephemeral container, an image volume, two digests and a changed image of a running pod are refused, and that every image that runs is admitted. The tests that change a policy (emergency images, report mode, repairs of a manual change) install a second release of the chart for a scratch namespace (`policy_release.py`), so no test switches off the policy of the platform. Three more take one part out of a copy of the chart and require that the matching check then fails.

A test that starts a first-party image with Docker calls `run_hardened` (`tests/integration/container_security.py`). It applies the security settings and writable mounts of the image's workload in the chart, so an image that cannot start in the pod also fails here. A unit test rejects any other way to start a container in `tests/integration/`.

The database cases cover the `db-migrate` initContainer (it completed, and its log holds no password or DSN), `alembic_version` at the head the migrator image reports, and the role privileges. As `platform_app`, `CREATE TABLE` and `UPDATE` on `alembic_version` fail, `INSERT` into `audit_events` succeeds while its `UPDATE` and `DELETE` fail with `permission denied`, an `UPDATE` through `effective_spec_artifact_approvals` fails with `permission denied for view`, and executing a purge function fails with `permission denied for function`. As `platform_probe`, `SELECT` on `audit_events` fails. As `platform_worker`, `SELECT` on `workflows` and allowed-column `INSERT`/`UPDATE` on `runs` and `run_events` pass privilege checks, while `SELECT` on `credentials`, `SELECT *` on `project_integration_bindings`, unlisted-column writes (`origin`), and `DELETE` on `runs` and `run_events` fail with `permission denied`. `platform_app` may execute no session-switching function except Spilo's `public.reset_user()` pair, an accepted residual that the test names, and the executable functions of all three roles are compared with an exact expected set (Spilo's `PUBLIC` functions plus the one function the schema grants on purpose to the runtime roles). `PUBLIC` holds no privilege on the database, and each of the three roles can connect but cannot create temporary tables. The last case enables the first-run restore on an empty platform database and checks that the `db-first-run-restore` initContainer applies a signed records bundle once and is skipped after a restart of the API Deployment. They also cover the backup path (the writer key can `PutObject` but not read, list or delete, a one-off migrator pod uploads a dump that decrypts with the throwaway identity and passes `pg_restore --list`, and the lifecycle rule is set), RustFS serving TLS only, a `unified-api` pod with no database credential, and workers that report ready only at the schema head.

`tests/integration/test_task_tracker.py` covers the headless Vikunja task tracker in both profiles. Every request runs inside the pod of a consumer, with that pod's own token file and URL: the tracker serves its API and no web UI, the orchestrator relates tasks and updates one field with the v2 `PATCH`, the dashboard reads only what is shared with it, neither token can delete or use account routes, only the orchestrator writes, an identity header is not a login, and a one-off pod that carries only the release label cannot connect to the tracker, while it still reaches RustFS. Further cases check that every permission of a token names a real route, that the database schema is the one the chart expects, and that a pending migration is backed up and a downgrade refused. The tokens cannot delete, so the projects of a run stay in the database; their titles are unique. The tests that restart the tracker (the restart that keeps accounts and tokens, and the token rotation) run last in the file, and they have their own time limits.

Unit contract coverage in `tests/unit/test_chart_contracts.py` also verifies the `objectstore-plugin` sidecar, `:9091` probes, `v1`-only CRDs, `ValidatingAdmissionPolicy` toggle, snapshot-bucket parity, `poolMaxConns` cap/validation, opt-in `otel.egress` NetworkPolicy guards, and OpenShift SNO portability. It renders the default, kind and full-Temporal profiles and asserts that the `unified-api` container never sets `ENV=dev` and that the values schema offers no environment passthrough through which it could be set. The matching tests in `apps/core/tests/unit/test_unified_api.py` assert that, under default settings, a request without `Tailscale-User-Login` and an internal-service login without the token are rejected with 401, that no OpenAPI path contains `/export` or `/import`, and that no route except FastAPI's own documentation routes is hidden from the schema. Both groups carry controls that prove the check can fail.

## Mock tailnet

`charts/platform/values-kind.yaml` leaves the Tailscale ingress off. `MOCK_TAILNET=true` turns it on and connects it to a disposable tailnet in the same cluster. No Tailscale account or key is needed. `make test-integration` always sets it. [CONTRIBUTING.md](../CONTRIBUTING.md#using-the-ingress-locally) shows how to use it with `make deploy`.

`tools/scripts/mock_tailnet.py` installs the mock from the files in `tests/integration/tailnet/`:

- The namespace `mock-tailnet` holds [Headscale](https://headscale.net), an open source control server, and one client pod. The client pod runs the platform's own Caddy image and holds one tailnet node per test identity.
- The ingress is the chart's own Deployment, with its shipped NetworkPolicies. `values.yaml` in that directory sets its control server, key and certificate. One extra NetworkPolicy lets it reach Headscale and the client pod.
- The auth keys are valid only for this Headscale. The certificate for `ingress.kind.test.ts.net` comes from a test CA whose private key is never stored.

Each port of the client pod sends requests as one identity:

| Port | Requests arrive as |
|---|---|
| 9001 | `admin@kind.test`, who is in the admin allowlist |
| 9002 | `member@kind.test`, a user without admin rights |
| 9003 | `outsider@kind.test`, whom the tailnet policy gives no access to the ingress |
| 9004 | a device tagged `tag:ci-client`, which has no user |
| 9005 | nobody: straight to the API, around the ingress. The API's NetworkPolicy must block it |
| 9006 | nobody: straight to Headscale. It shows that the pod can reach other pods at all |

The nodes reconnect by themselves after an outage, and a deploy restarts the client pod if one of its nodes is still offline. Only a node that you delete from Headscale stays away until you restart `deployment/tailnet-client` in the namespace `mock-tailnet`.

When a deploy or a test cannot reach the ingress, it prints the pod states, the tailnet nodes and the logs of Headscale, the client pod and the ingress.

### What the mock does not prove

- **Relay traffic.** The nodes always connect to each other directly over UDP. The fallback through relay servers, which real tailnets use when a firewall blocks direct connections, is never used here.
- **Certificates issued by Tailscale.** Headscale cannot issue them, so the ingress serves the test certificate from `caddyTailscale.tls.secretName`.
- **A real tailnet.** Headscale is a separate implementation of the control server, and its behavior can differ from Tailscale's.
- **Different Tailscale versions.** The client and the ingress run the same image, so they always have the same version.

### Adding a test identity

An access case that needs other rights gets its own identity. Do not change the policy during a test run. These steps add the identity `viewer`:

1. Add an `Identity` with a free port to `IDENTITIES` in `tools/scripts/mock_tailnet.py`. Give it a `tag` if it is a device and not a user. Nodes are found by the start of their name, so the name must not begin with the name of another identity or with `ingress`, and none of those may begin with it.
2. In `tests/integration/tailnet/client.Caddyfile`, add the node `viewer` with `auth_key {env.KEY_VIEWER}` to the `tailscale` block, and a listener on the port with `import ingress_as viewer`. Keep the order of `IDENTITIES`.
3. In `tests/integration/tailnet/client.yaml`, add the variable `KEY_VIEWER` from the key of the same name in the Secret `tailnet-client-keys`.
4. In `tests/integration/tailnet/policy.hujson`, add the login `viewer@kind.test` to `group:agent-director-users`, or the tag to `tagOwners` and to the `src` of the grant with `ip`. An identity that must not reach the ingress goes into `WITHOUT_ACCESS` in `tests/integration/tailnet_client.py` instead. An application capability is a separate grant with `app` and without `ip`.
5. Add the port to the table above, and to `print_mock_usage` in `tools/scripts/deploy.sh` if it is useful by hand.

`test_mock_tailnet.py` fails when these files disagree. A test then sends requests with `ingress_client("viewer")`. The next deploy with `MOCK_TAILNET=true` creates the user and the key and restarts what reads them, so an existing cluster needs only this:

```sh
make deploy MOCK_TAILNET=true
make pytest-integration PYTEST_ARGS="-k ingress_identity"
```

## Coverage guard

The integration cluster must run what the charts deploy by default. Two checks enforce this. Both read `tests/integration/coverage-exemptions.toml`.

- **Objects.** `tests/unit/test_integration_coverage.py` needs no cluster and runs with the unit tests. It renders each chart in `charts/` twice: with its defaults, and with the options that `test-integration.sh` and `deploy.sh` pass to Helm for the profile in `infra-ci.yml`.
- **Images.** The integration run fails when a first-party image did not run. See `exercised-images.tsv` under [Kind integration](#kind-integration).

The object check compares the kind and name of every object. For objects in both renders it also compares these parts: replicas, container names, images (without the tag for first-party images), commands, probes, security contexts, service accounts, host settings, NetworkPolicies, Service types and RBAC rules. Other parts, such as environment variables and resource requests, may differ.

The rule for Temporal's tokens is compared as a whole. Only the 32 random digits of its generation may differ between the renders.

The same file guards the image policy. The policy and its binding are compared as a whole: only the list of images and the revision in the refusal message may differ between the renders, so a kind-only change of the failure policy, the rules, the conditions, the actions or the namespaces fails. It also renders the policy that a kind deploy installs, for the profile of CI and for `kind`, and fails when an image that an installed chart, the operator or the mock tailnet starts is not on its list, or when the namespace of a pod, of a `Namespace` object or of a release is not covered. Run it after you add an image, a namespace or a chart.

| Failure | What to do |
|---|---|
| A chart is never installed | Install it in `deploy.sh`. |
| An object is deployed by default but not in the integration run | Turn it on for integration, in `values-kind.yaml` or in the options of `deploy.sh`. Exempt it only if kind cannot run it. |
| An object exists only in the integration run | Deploy it by default, or create it outside the chart, as the mock tailnet does. It cannot be exempted. |
| An object differs between the two renders | Change the chart's default, or remove the integration override. A difference cannot be exempted. |
| An exemption no longer applies | Remove the entry. |

The guard has two limits:

- It sees only what the charts deploy **by default**. It does not notice a workload behind a value that is off by default, or one that only a private values file turns on. Such a workload needs its own integration test.
- It proves that something runs, not that a test checks its behavior.

### Exemptions

An entry in `tests/integration/coverage-exemptions.toml` is a known gap. `[[image]]` entries have a `name`, and `[[object]]` entries have a `kind` and a `name`. Every entry also needs a `reason` and an `owner`, the number of the open item in the maintainers' roadmap that removes the entry, such as `2.1`. The roadmap is not in this repository, so ask a maintainer for the number. Entries with a missing or unknown field are errors.

## Persistence list

`tests/integration/persistence.toml` states what becomes of every database, volume, bucket and Secret when the machine is lost. Something new that nobody decided about would otherwise be missing from every backup without a warning. Two guards read the list:

- `tests/unit/test_persistence_list.py` needs no cluster. It renders the charts with their defaults and compares what they declare with the list.
- `tests/integration/test_persistence_live.py` compares a running cluster with the list. It finds what a render cannot show, such as a bucket that a program creates. To compare Secrets, it lists only their names and types. It also reports a volume that is kept without a claim and a path of the node that a pod mounts. It is skipped when a release or namespace does not have its default name, because the list names the stores of a default installation. It leaves out the namespaces of Kubernetes, of kind and of the mock tailnet, which is a test tool.

Each `[[store]]` entry has these fields:

| Field | Content |
|---|---|
| `kind` | `database`, `volume`, `bucket` or `secret`. With `runtime-` in front, such as `runtime-secret`, for a store that no chart declares because something creates it while the platform runs. |
| `name` | The name in the cluster. `<n>` stands for the number of a pod, at the end of a claim that a StatefulSet or the PostgreSQL operator makes, `<role>` for a database role, and `<id>` for the body of a platform id. A `hostPath` volume is listed by its path. A key that pods read from a Secret of a chart, but that no chart writes, is listed as `<secret>/<key>`, because only a person can have added it. |
| `namespace` | Only for a Secret or a claim. A copy in a second namespace is a store of its own. |
| `fate` | `restored` (comes back from a backup), `lost` (generated again, or given up on purpose), or `outside` (only the operator has it and puts it back). A volume is never `restored`: a backup holds databases and objects, and they come back into a new volume. |
| `reason` | Why this fate is right. |
| `owner` | The number of the item in the maintainers' roadmap that is responsible for the store. |
| `proof` | Only for `restored`: the test function in `tests/integration/recovery/` that restores it. Until such a test exists, write `proof_pending = "recovery job"` instead. |

| Failure | What to do |
|---|---|
| A store has no entry | Copy the lines from the message into the list and fill them in. Ask a maintainer when the fate is not obvious: `lost` means that its data is gone for good. |
| An entry has no store | Remove the entry, or correct the name. |
| The guard does not know a kind of object or volume | Teach `chart_stores` in the test to read it, or add it to `STORELESS_KINDS` or `KNOWN_VOLUMES` there if it stores nothing. |
| A proof is not a test | Name the test function that restores the store. |

The unit guard sees only what the charts declare by default. It skips a Secret that no chart renders and every pod marks as optional, and it finds a bucket only by a `BUCKET` variable of the bucket Job. The live guard finds such a store only when the integration run creates it. No guard reports a `runtime-` entry whose store is gone, because not every run creates each of them. Remove such an entry by hand.

## Outside actions

An outside action (a message, a payment, a ticket, or any stored effect in an external service) must happen at most once, even if the worker stops after the service accepts the action, the reply is lost, the service offers no lookup, or the platform database is restored to an earlier point in time.

- `tests/integration/outside_actions.py` provides the reusable scenario `check_once(gate, service)` with `FakeOutsideService` and the `OutsideGate` protocol (`perform`, `stop_after_send`, `resume`, `snapshot`, `restore`, `unlock_writes`).
- `tests/unit/test_outside_actions.py` self-tests `check_once` against a correct in-memory gate and broken gates (new ID per attempt, no lookup, resending when lookup is not offered, and no outside-write lock after restore), and guards the rendered charts against `[[outside]]` entries in `tests/integration/persistence.toml`.

The guard renders every chart with its defaults and finds every workload whose NetworkPolicies allow egress to public addresses (including any workload with no egress NetworkPolicy). Each such workload needs an `[[outside]]` entry in `tests/integration/persistence.toml`:

| Field | Content |
|---|---|
| `workload` | The workload's name in the rendered chart. |
| `namespace` | The workload's namespace. |
| `writes` | `true` if the workload performs outside actions, `false` otherwise. |
| `reason` | Why `writes` is `true` or `false`. |
| `owner` | The number of the item in the maintainers' roadmap responsible for the workload. |
| `test` | Required when `writes = true` and forbidden when `writes = false`: the unique name of a collected, non-skipped `test_*` function in `tests/integration/` that calls `check_once`. |

| Failure | What to do |
|---|---|
| A workload with public egress has no entry | Copy the `[[outside]]` lines from the message into `tests/integration/persistence.toml` and fill them in. |
| An entry has no matching workload with public egress | Remove the stale `[[outside]]` entry, or correct its name. |
| `writes = true` has no cluster test calling `check_once` | Add a cluster test under `tests/integration/` that calls `check_once`, and name it in `test`. |

The static guard inspects only built-in Kubernetes workload objects rendered with chart defaults. It does not see off-by-default workloads (such as `litellm` while disabled), operator-created pods from custom resources (such as the Zalando `postgresql` cluster), Helm `lookup`-populated egress rules, or new outside-action calls added to a workload that already has an `[[outside]]` entry; code review must catch those.

## Enforcement and positive controls

- `make typecheck`: locked Pyrefly over Python code and TypeScript typechecking for the frontend.
- `make format`: pinned Prek formatting only.
- `make lint`: all default-stage pre-commit hooks running in two parallel priority tiers (`0` autofixers/materializers, `1` formatters, linters, typechecks, and schema/security checks; unit tests and Trivy scans run on `pre-push`).
- `make lint-kubernetes`, `make check-schema`, `make lint-checkov`: rendered profile validation against KubeLinter, Kubeconform (`.schemas/`), and Checkov. They also check the mock tailnet's manifests.
- `make scan-secrets`, `make scan-iac`, `make scan-local`: Betterleaks (`git` mode) and Trivy IaC/image enforcement. Image scans read `trivy-image-secrets.yaml`, which turns off the paths that Trivy leaves out of the secret scan by default. If a false alarm in a dependency blocks an image, allow that one value or file there and name it in `SCAN_POLICY` in `tools/scripts/scan-images.sh`.
- `make scan-mock-images`: Trivy scan of the mock tailnet's third-party images, on every platform they have, with the thresholds of the repository's own images. CI runs it on every pull request, so a new advisory with a fix can fail pull requests that do not touch the mock. Then update the image in `tests/integration/tailnet/headscale.yaml` and `charts/image-policy/files/third-party-images.yaml` by hand, without waiting for Renovate's cooldown. If no fixed Headscale release exists yet, a pull request can remove the CI step until there is one.
