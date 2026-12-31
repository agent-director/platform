# Contributing Guidelines

## Commit Standards

This repository follows [Conventional Commits](https://www.conventionalcommits.org/) format:

```
type(scope): description
```

### Types

| Type | When to use |
|------|-------------|
| `feat` | New feature or capability |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `chore` | Maintenance, dependencies, config |
| `refactor` | Code restructure (no behavior change) |
| `test` | Tests only |
| `perf` | Performance improvement |
| `style` | Formatting only (no logic change) |
| `build` | Build system, CI |
| `ci` | CI/CD config only |

Breaking changes: append `!` after type/scope — `feat(gateway)!: renames route endpoint`. Such a pull request also needs an entry under `upgrades/`; see [Declaring a breaking change](#declaring-a-breaking-change).

### Scopes
- `workspace`: Python `uv` workspaces, `pnpm` workspace configuration, lockfiles
- `layout`: Repository directory structure and package relocations
- `nx`: Nx build graph (`nx.json`, `project.json`), task orchestration
- `dx`: Developer experience, Ripwire code intelligence, editor/MCP tooling
- `core`: Control-plane Python package (`apps/core`: `unified_api`, `orchestrator`, `director`, `git_remote`, `repo_scan`, `temporal_access`)
- `ui`: Next.js frontend application (`apps/ui`), Biome linting, MSW mocks, generated contract types (`tools/contracts-codegen`)
- `sandbox-exec`: In-sandbox Robyn execution daemon (`apps/sandbox-exec`)
- `contracts`: Shared Pydantic schemas (`libs/contracts`)
- `db`: Database package (`libs/db`): models, migrations, backup, export and import, and the `db-migrator` image
- `integration`: Kind integration tests (`tests/integration`)
- `images`: Container images (`images/`) and their inventory
- `deps`: Dependency and pin updates, including `renovate.json`
- `api`: Unified API, API configuration, request handling
- `gateway`: LiteLLM gateway and model routing
- `orchestrator`: Temporal workers, workflows, activities
- `charts`: Helm chart templates, values, dependencies
- `k8s`: Kubernetes manifests, MCP relay configs
- `scripts`: Repository tooling, schema maintenance and local lifecycle (`tools/scripts`), and the toolkit template (`copier.yml`, `tools/toolkit-template`)
- `tests`: Test suites, fixtures, mock harnesses
- `git`: Repository plumbing, workflow configurations
- `release`: Release version bumps; the subject `chore(release): X.Y.Z` is how `release.py resolve` finds a release commit, so use it for nothing else
- `platform`: Cross-cutting orchestrator, gateway, and infrastructure changes

### Rules

- Use present indicative tense: "adds feature" not "add feature" or "added feature"
- Keep the subject line under 72 characters
- No trailing period
- NEVER include `Signed-off-by`, `Assisted-by`, or `Co-Authored-By` trailers
- Use HEREDOC format for multi-word commit messages

## Branch Workflow

- Mainline branch: `main`
- Create all feature branches from `main`:
  ```bash
  git fetch origin main
  git switch -c <type>/<description> origin/main
  ```
- Branch naming: kebab-case descriptive names prefixed with conventional commit types (`feat/`, `fix/`, `chore/`, `refactor/`, `test/`).
- Never stack branches — every feature branch is independent.


## Architecture & Monorepo Structure

The repository is structured as a **SOTA Hybrid Nx Modular Monorepo**:
- `apps/core/`: Control-plane Python package (`agent-director-core`) containing `unified_api/`, `orchestrator/`, `director/`, `git_remote/`, `repo_scan/`, `temporal_access/`, and co-located unit tests (`apps/core/tests/unit/`).
- `apps/ui/`: Next.js 16 frontend application (`platform-ui` in the root `pnpm` workspace) with Biome (`apps/ui/biome.json`) and MSW contract mocks & tests (`apps/ui/src/mocks/`), the contract recorded from them (`apps/ui/pacts/`), and types generated from the API contracts (`apps/ui/src/contracts/`).
- `apps/sandbox-exec/`: Isolated Robyn in-sandbox execution daemon (`agent-director-sandbox-exec`) and unit tests (`apps/sandbox-exec/tests/unit/`).
- `libs/contracts/`: Shared Pydantic v2 contract schemas (`agent-director-contracts`) and unit tests (`libs/contracts/tests/unit/`).
- `libs/db/`: Canonical PostgreSQL data model (`agent-director-db`): models, forward-only Alembic revisions, the migration runner, the pre-migration backup, backup sets, the YAML export and import, and the `director-db` CLI. Unit tests (`libs/db/tests/unit/`) run against a PostgreSQL 18 server that `mise` installs, or on macOS against one in a Docker container. See [Database Migrations](#database-migrations) and [`libs/db/README.md`](libs/db/README.md).
- `tools/scripts/`: Operational and CI scripts (`deploy.sh`, `teardown.sh`, `test-integration.sh`, `scan-images.sh`, `check-token-rule.sh`, `images.py`, `release.py`, `upgrade_entries.py`, `update-crds.py`, `mock_tailnet.py`).
- `tools/contracts-codegen/`: The TypeScript type generator with its own TypeScript 5, run by `make contracts-export`.
- `tools/toolkit-template/`: Copier template for toolkit repositories, with the questions in the root `copier.yml`. Check a change with `mise exec -- pnpm exec nx run toolkit-template:e2e`, which `make nx-ci` does not run.
- `charts/`, `images/`, `tests/`: Helm charts (`charts/platform`, `charts/agent-substrate`), multi-stage container `Dockerfile`s and the ingress plugin's Go suite (`images/caddy-tailscale/identitytest/`), cross-cutting unit contract tests (`tests/unit/`), and live kind integration tests (`tests/integration/`).

Root `mise.toml` and `mise.lock` select the toolchain (including `biome`, `go` and `ripwire`). Static import and dependency boundaries between Python workspace packages are enforced by Ruff `TID251` (`banned-api`) and `tests/unit/test_module_boundaries.py`.

## Tooling & Execution

Use `mise exec --` (or `make` targets) so commands have the same selected tools, interpreter and `.cache` environment as CI (local worktrees share the caches that the README names). `uv` owns the Python workspace (`pyproject.toml` and `uv.lock`):
- Setup all workspaces and hooks: `make setup`
- Run scripts: `mise exec -- uv run --no-project tools/scripts/images.py --format matrix`
- Validate: `make typecheck`, `make lint`, `make test`, `make pytest-unit`, `make pytest-unit-affected`, `make nx-affected`, `make scan-iac`, `make scan-secrets`
- CI parity: `make ci` (`make nx-ci` then `make lint-residual`)
- Format only: `make format` (pinned Prek formatting hook); `ruff format --check` runs as the Nx `format-check` target
- Nx owns `lint`, `format-check`, `typecheck`, `test`, `build` and `pact-check` as exact-input cached tasks. `make typecheck`, `make test`, `make pytest-unit` (without `PYTEST_ARGS`, running every pytest project), `make pytest-unit-affected` (the `pre-push` hook, running only Nx pytest projects affected by committed changes since the merge base of `upstream/main` or `origin/main`, refusing single-ref pushes whose `PRE_COMMIT_TO_REF` differs from `HEAD`, and falling back to all pytest projects when the base cannot be resolved; note `prek` exposes only the first ref on multi-ref pushes, while GitHub CI checks every PR), `make build-frontend`, `make nx-ci` and `make nx-affected` run through Nx; pass `--skip-nx-cache` to `nx` to force a fresh run. Local worktrees share Nx's native per-user cache and database under `~/.nx/`, while CI (`CI=true`) keeps the cache in `.cache/nx` and always runs `make nx-ci` across every project on drafts, ready pull requests, and `merge_group`. Prek still owns the fixers and the gates Nx does not cover; CI runs `make lint-residual`, which skips the hooks (`NX_OWNED_HOOKS` in the `Makefile`) that Nx already runs.
- Code intelligence: `make map`, `make quality-delta`, `make quality-panel`, `make test-gate`

`prek.toml` configures 8 `pre-commit-hooks` (`trailing-whitespace`, `end-of-file-fixer`, `check-yaml`, `check-json`, `check-toml`, `check-added-large-files`, `check-merge-conflict`, `detect-private-key`) and 15 `local` hooks (`actions-lock`, `ruff`, `ruff-format`, `biome`, `betterleaks`, `actionlint`, `hadolint`, `checkov`, `kube-linter`, `typecheck`, `helm-lint`, `kubeconform`, `trivy-fs`, `trivy-ci-parity`, `pytest`) — 23 configured hooks total (20 on the default `pre-commit` stage, including every security check except the Trivy scans and Python-scoped `typecheck`, and 3 — `trivy-fs`, `trivy-ci-parity` (`make scan-local` skips quickly via `git diff` when no image inputs changed, including deletions), and affected-only `pytest` — on the `pre-push`/`manual` stage) across parallel priority tiers (`0`: `trailing-whitespace`, `end-of-file-fixer`, `actions-lock`, `ruff`; `1`: `ruff-format`, `biome`, `check-yaml`, `check-json`, `check-toml`, `check-added-large-files`, `check-merge-conflict`, `detect-private-key`, `actionlint`, `hadolint`, `typecheck`, `betterleaks`, `checkov`, `kube-linter`, `helm-lint`, `kubeconform`, `trivy-fs`, `trivy-ci-parity`, `pytest`).

Use `pnpm` from the repository root (`package.json`, `pnpm-workspace.yaml`, and `pnpm-lock.yaml`) for Nx orchestration and the dependencies of the frontend and the type generator.

### Running Tests

We strictly separate our tests across co-located package unit suites (`apps/core/tests/unit/`, `apps/sandbox-exec/tests/unit/`, `libs/contracts/tests/unit/`, `libs/db/tests/unit/`), cross-cutting repository contract tests (`tests/unit/`), and live cluster integration tests (`tests/integration/`). See [`tests/README.md`](tests/README.md) for the full testing contract and instructions on how to run them locally and in CI.

### Ingress plugin suite

The Go suite in `images/caddy-tailscale/identitytest/` tests the Tailscale plugin of the ingress image without a cluster. [`tests/README.md`](tests/README.md#ingress-plugin-suite) says what it checks. Run it with its lint and format checks:

```sh
mise exec -- pnpm exec nx run-many -t lint,format-check,test --projects=caddy-plugin
```

To run one case, call Go directly. The suite refuses to start without the two variables, which keep it from asking your router for a port mapping and from uploading logs:

```sh
TS_DISABLE_PORTMAPPER=1 TS_NO_LOGS_NO_SUPPORT=1 mise exec -- \
    go -C images/caddy-tailscale/identitytest test -count=1 -v -run 'TestIdentity/tagged' ./...
```

`make setup` installs the Go version from `mise.toml`. Go never downloads another toolchain (`GOTOOLCHAIN=local`). The first run of the suite, also through `make test`, `make nx-ci` or `make nx-affected`, downloads the Go modules from `proxy.golang.org` and compiles them. On an Apple silicon Mac limited to four CPUs that took about two minutes, and it uses about 3 GB under `~/.cache/agent-director-platform/go` (`$XDG_CACHE_HOME` replaces `~/.cache`), which all your worktrees share. Later runs take seconds. An outbound firewall such as LuLu may ask about the new `go` binary. Allow it, or the download fails.

## Cutting a release

A release turns one commit on `main` into a single platform version `X.Y.Z`. Every image, chart, package, git tag and the GitHub Release carry that version.

Images are built once, when a commit lands on `main`. A release never rebuilds them. It checks the images that were built, gives them the version tag, and creates the git tag and the GitHub Release. Releases only roll forward. There are no maintenance branches and no backports. A fix ships in the next version, together with everything else on `main`.

Run every release workflow from `main`. They skip any other ref. [ADR 009](docs/adr/009-release-and-promotion.md) explains the design.

### Repository settings

An administrator sets these up once. Release Prepare needs items 1 to 3. Release Promote needs items 1, 2, 4 and 5. Item 9 comes after the first promote.

1. Create two GitHub Apps. Both are private, owned by the `agent-director` organization, installed on `agent-director/platform` only, and have no webhooks.
   - `agent-director-release-prepare` has Contents read and write, Pull requests read and write, and Metadata read. It is never a bypass actor of the tag ruleset, so it cannot create `v*` tags.
   - `agent-director-release` has Contents read and write, Workflows read and write, and Metadata read. It is the only bypass actor of the tag ruleset. It needs Workflows because GitHub answers 403 to a tag or Release on a commit whose workflow files differ from those on the default branch. That is the normal case once `main` has moved on.
2. Give each App a workload federation policy (App settings, Credentials, Workload federation). Set the repository to `agent-director/platform`, the branch to `main`, and the event to `workflow_dispatch`. Then set the workflow file and the environment:
   - prepare App: `.github/workflows/release-prepare.yml` and environment `release-prepare`;
   - release App: `.github/workflows/release-promote.yml` and environment `release`.

   No private key is stored anywhere. If GitHub generated one, delete your copy. Federation is a GitHub public preview. If GitHub withdraws it, releases stop until the workflows change. The fallback is a private key stored only in the matching environment and passed to `actions/create-github-app-token` as `private-key`.
3. Create the environment `release-prepare`. Allow deployments from `main` only. Add the variable `RELEASE_PREPARE_APP_CLIENT_ID`, set to the prepare App's client ID (not its App ID).
4. Create the environment `release`. Require a reviewer and allow deployments from `main` only. Add the variable `RELEASE_APP_CLIENT_ID`, set to the release App's client ID. Leave "Prevent self-review" off while there is one maintainer. Otherwise the person who dispatches a release can never approve it. By default GitHub lets repository administrators bypass the approval. Turn off "Allow administrators to bypass configured protection rules" if the approval must hold for them too.

   GitHub creates a missing environment with no protection, and a job that names it then runs without approval. `resolve` therefore reads the environment through the API before it does anything else, and fails unless it has a "Required reviewers" rule with at least one reviewer and a deployment branch policy. A policy is absent when the environment allows all branches. `resolve` checks only that. It does not check which branches the policy allows or whether administrators can bypass it. `promote` also refuses to run when `RELEASE_APP_CLIENT_ID` is empty.
5. Create the tag ruleset `release-tags` on `refs/tags/v*` with the rules creation, update, deletion and non-fast-forward. The only bypass actor is the release App, with bypass mode "always". Approving the `release` environment is therefore what gates the tag and the Release.
6. Leave "Allow GitHub Actions to create and approve pull requests" off.
7. Link every GHCR image package to `agent-director/platform`. Check any package that was added later.
8. After any change to `tools/scripts/update-crds.py`, update its SHA-256 in `khepri-deps/renovate`, file `.github/scripts/verified-scripts.json`.
9. After the first promote succeeds, make every GHCR image package public: package settings, Danger Zone, Change visibility. This cannot be undone, and it exposes every existing tag of the package. Repeat it for each package added later. The last step of promote warns about packages that still need a login.

### Before the first release

The first release is `0.0.1`. Other repositories expect the tag `v0.0.1`. Until the first `v*` tag exists, `release.py suggest` proposes a higher version, because the history holds features. Ignore its suggestion until then. If `0.0.1` cannot be released, prepare `0.0.2`.

Some mechanics cannot run before the workflows are on `main`. Check these, in this order, before you dispatch Release Prepare for the first time. None of them needs a release. The packages are still private, so log `docker` in to `ghcr.io` first with a token that can read packages. `crane` and `gh attestation verify` use that login.

1. The first `Build and Push Images` push run on `main` succeeds, and the scan step of a build leg scans a `@sha256:` reference. Then check one image of that run, where `<sha>` is the head of the push:
   - `crane digest ghcr.io/agent-director/<name>:<sha>` prints its digest.
   - Its revision label is `<sha>`. Read it with the `crane config` command in "Verifying images" below.
   - All three signed statements (build provenance, SBOM, and scan result) pass their `gh attestation verify` commands there. In each output, the subject name is the image, `githubWorkflowTrigger` is `push`, and `sourceRepositoryDigest` is `<sha>`.
2. Two pull requests that the merge queue lands in one push are both built. Queue two small ones together, then check that the build matrix lists both commits. Check an image of the older commit as above. Its revision label is the older commit, and its `sourceRepositoryDigest` is the head of the push. If the queue lands them separately, try again.
3. `Image Security Scan` uploads its SARIF reports. Dispatch it only after the build of the head of `main` has succeeded; until a commit on `main` has all of its images published, the `targets` job fails instead of skipping the scan. Code scanning then shows a category `image/<name>/main` for each image, and the `issue` job is skipped.

4. Add every revision in `libs/db/agent_director_db/migrations/versions/` to `RELEASED_REVISIONS` in `libs/db/tests/unit/test_revision_fingerprints.py`, and merge that change before the release. From then on the fingerprint line of each listed revision is fixed and the regeneration option leaves it alone. Every later release adds the revisions it ships the same way.
5. Delete every entry under `upgrades/`, so that only `README.md` stays, and merge that change before you dispatch Release Prepare. See [Declaring a breaking change](#declaring-a-breaking-change).

The first release itself is the first use of App federation, of the App-signed commit, and of tag creation through the ruleset. Each of these mechanics fails closed. The `release` environment is not one of them, because GitHub creates it unprotected when it is missing. `resolve` checks it first, as described in item 4 of the repository settings.

### Choosing the version

Versions follow SemVer. While the version is `0.x`, any bump may break. `0.1.0` is a deliberate "usable" milestone, not an automatic step. From `1.0.0`:

- MAJOR is a breaking change to chart values, API contracts or the upgrade path.
- MINOR is a feature.
- PATCH is a fix or a dependency bump.

The version must be above every `v*` tag and above the version in the files. It must not have been prepared before, even if that attempt was reverted.

`release.py suggest` reads the conventional commits since the latest tag and prints the bump they imply. It also prints the next version that `validate` accepts. That version skips a version that was already prepared. The suggestion is a hint. You choose the version. It reads the version files of `HEAD`, as `validate` reads a clean checkout. The pull request body that Release Prepare generates ends with the suggestion marked as the one made when the release was prepared, because the body stays in the squash commit message. When you prepared the suggested version, that line names the version in the pull request title.

```sh
mise exec -- uv run --no-project tools/scripts/release.py suggest
```

### Release steps

1. Dispatch Release Prepare:

   ```sh
   gh workflow run release-prepare.yml -f version=X.Y.Z
   ```

   The workflow checks the version, bumps every version file and `uv.lock`, and checks that `main` has not moved. It creates the branch `release-prep/X.Y.Z`, adds one commit through the API so GitHub signs it, and opens a draft pull request titled `chore(release): X.Y.Z`. Last, it checks that the pull request changes only version files. If any step after the branch fails, it closes the pull request and deletes the branch.

2. Review the draft, mark it ready, and merge it through the merge queue. Marking it ready starts the full CI. The squash title must stay `chore(release): X.Y.Z (#N)`, because promote finds the release commit by that subject.

   Never put a CI skip directive in the title or the body of any pull request, not only a release pull request. The merge queue can land another pull request in the same push as the release commit. The directives are `[skip ci]`, `[ci skip]`, `[no ci]`, `[skip actions]` and `[actions skip]`, and a `skip-checks: true` line at the end of the message. A squash merge copies the pull request body into the commit message, and GitHub starts no workflows for a push whose message holds one. The images of that release would then never be built. The only recovery is to prepare the next version. The generated body already changes the bracketed directives in commit subjects to the same words in parentheses. Do not add one by hand.

3. Wait for the `Build and Push Images` push run that contains the release commit to succeed. The merge queue can land several commits in one push, and every first-parent commit of the push is built. Each build job is named `build-push (<sha>, <image>)`, and `release.py build-status` reads the commit from that name, so do not rename the job. If a job fails for a transient reason, use "Re-run failed jobs" on that run. After 7 days use "Re-run all jobs", because the shared vulnerability database artifact has expired. Never re-run that build once promote has started to tag images for the version. A re-run moves `:<sha>` to a new digest, and promote then refuses the version.

4. Dispatch Release Promote with the same version:

   ```sh
   gh workflow run release-promote.yml -f version=X.Y.Z
   ```

   It has three jobs.
   - `resolve` first checks the `release` environment (see item 4 of the repository settings). It then finds the release commit: the first-parent commit on `main` that set every version file to `X.Y.Z` while its parent did not. `main` may have moved on since. The commit must be exactly what `release.py bump` makes of its parent, with the same file modes. `resolve` also refuses a version that already has a Release, or whose tag points at another commit, and any version while the newest earlier tag has no GitHub Release. For each image it reads the digest at `:<sha>` and checks that the revision label names the release commit. It then verifies all three signed statements (build provenance, SBOM, and scan result) for that digest and image name. Each must come from the signer workflow `_build-scan-push.yml` on `main` for a `push` event, with a source commit that is the release commit or a later first-parent commit of `main`, the SBOM predicate must be a non-empty SPDX 2.3 document for that image and digest, and the scan predicate must record a passing Trivy scan for that image, digest, and release commit, each on the same attestation entry.
   - `verify` checks the image plan against the registry again. It then rescans every digest with a freshly downloaded vulnerability database at the full thresholds, using the policy of the workflow ref, and records the scan time. Only after the last scan does it check out the release commit. It starts a kind cluster, pulls the images by digest, loads them with `kind load`, and runs the integration suite with `PROFILE=full`. It rebuilds nothing. The release commit's own scripts and charts run here, because they are part of what is released.
   - `promote` waits for approval of the `release` environment. Approve it within 24 hours of the scan, or the run refuses. It then reads the digests and all three signed statements again, tags each digest `X.Y.Z` (the substrate images also get `<upstream>-platform.X.Y.Z`, for example `1.0.1-platform.0.0.1`), writes the release notes, and creates the tag `vX.Y.Z` and the GitHub Release on the release commit with the release App's token. It checks that the tag points at the release commit. A Release is marked Latest only when its version is the highest `v*` tag.

   If an image or attestation is missing, `resolve` adds a one-line hint from `release.py build-status` to the run summary. The hint is not a gate.

5. Make any package named in the visibility warning public. See the repository settings above. This cannot be undone.

### When a step fails

Dispatch the workflow again. Never use "Re-run" on Release Prepare, Release Promote or Image Security Scan, because a re-run keeps the workflow commit of the first attempt. Only `Build and Push Images` may be re-run. Never revert a release commit to retry its version.

| Situation | What to do |
|---|---|
| The build is still running | Wait for it to finish, then dispatch promote again. |
| A build job failed, `setup` failed, or the build jobs were skipped or cancelled | `build-status` names the run. Re-run the failed jobs of that run (all jobs after 7 days), then dispatch promote again. If the scan fails again, the version cannot be released: prepare the next version. |
| No push run built the release commit | No run covers the commit, so a CI skip directive in the push is a likely cause. Prepare the next version. |
| Verify failed | Fix the cause and dispatch promote again. If it fails for the same reason every time, skip that version and prepare the next one. Never prepare the same version twice. |
| `resolve` says the release environment cannot be read, has no required reviewer, or has no deployment branch policy | The environment `release` is missing or not set up as in item 4 of the repository settings. If the first message appears for an environment that exists, read the API error above it. Fix the environment, then dispatch promote again. |
| `promote` says the release App client ID is empty | The variable `RELEASE_APP_CLIENT_ID` is missing from the environment `release`. Add it, then dispatch promote again. |
| The scan is older than 24 hours at approval | Dispatch promote again. It scans again. |
| A run waiting for approval | It holds the `release` concurrency group and blocks other releases. Reject or cancel it before releasing another version. Only one more run can wait behind it: a third dispatch replaces the second. |
| Release Prepare says that `main` moved | Dispatch it again. |
| Promote says that the tag conflicts | The tag `vX.Y.Z` points at another commit. Do not move it. Find out who created it. Then have the tag removed, as described after this table, and prepare the next version. |
| Promote says that an earlier version has a tag but no GitHub Release | Promote that version first, because the notes of the next one start from its tag. If it cannot be published any more, have its tag removed, as described after this table. |
| Some image tags were written | Dispatch promote again. It creates the missing tags, accepts tags that already point at the right digest, and refuses before writing anything if a tag points at a different digest. |
| The tag exists but the Release does not | Dispatch promote again. It creates the Release on the existing tag. The Release is marked Latest only if the version is the highest `v*` tag. |
| The Release is already published | Promote refuses. Prepare the next version. |
| Release Prepare ran before for this version | A failed run deletes its own branch, but a cancelled run can leave `release-prep/X.Y.Z` behind. Delete that branch, and close its pull request, before you dispatch again. |

A tag that will never get its Release has to be removed, or no later version can be promoted. The tag ruleset refuses that, also to administrators:

1. An administrator lifts the deletion rule of `release-tags`, deletes the tag, and turns the rule on again.
2. Restore every entry under `upgrades/` that was deleted because that tag contained it.
3. If you restored one, prepare a new version, and do not promote a version that was prepared before. The notes come from the release commit, so they would leave the entry out.

### Verifying images

Do not trust the digest table in the Release notes alone. Anyone with `contents: write` on the repository can edit a Release. The notes show the same checks, which you can run for any image. Every released image carries three signed statements from `_build-scan-push.yml`:

- Build provenance (`https://slsa.dev/provenance/v1`): which workflow, repository, branch, trigger, and source commit built the digest.
- SBOM (`https://spdx.dev/Document/v2.3`): the SPDX 2.3 package inventory Trivy produced for that exact image and digest.
- Scan result (`https://cosign.sigstore.dev/attestation/vuln/v1`): the Trivy scan at build time passed the repository's vulnerability and secret gates for that exact image, digest, and release commit.

Resolve the commit from the tag. The tag is looked up as `commits/tags/vX.Y.Z`. Do not drop the `tags/` part: a bare name under `commits/` can also match a branch of that name, and the tag ruleset does not cover branches.

```sh
gh api repos/agent-director/platform/commits/tags/vX.Y.Z --jq .sha
```

Verify the provenance attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/<name>`:

```sh
gh attestation verify oci://ghcr.io/agent-director/<name>@<digest> \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://slsa.dev/provenance/v1 \
    --format json
```

Verify the SBOM attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/<name>`:

```sh
gh attestation verify oci://ghcr.io/agent-director/<name>@<digest> \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://spdx.dev/Document/v2.3 \
    --format json
```

Verify the scan attestation of an image, and check that the subject name in its output is `ghcr.io/agent-director/<name>`:

```sh
gh attestation verify oci://ghcr.io/agent-director/<name>@<digest> \
    --repo agent-director/platform \
    --signer-workflow agent-director/platform/.github/workflows/_build-scan-push.yml \
    --source-ref refs/heads/main \
    --deny-self-hosted-runners \
    --predicate-type https://cosign.sigstore.dev/attestation/vuln/v1 \
    --format json
```

An attestation alone also passes for older `main` builds, so require the image's revision label to equal the commit above:

```sh
crane config --platform linux/amd64 ghcr.io/agent-director/<name>@<digest> | jq -r '.config.Labels["org.opencontainers.image.revision"]'
```

Pull by digest, with `docker pull ghcr.io/agent-director/<name>@<digest>`, and not by tag. GHCR tags can be written by any job that has `packages: write`.

### Vulnerability response

The pull request gate is unchanged. It blocks library HIGH and CRITICAL findings and OS CRITICAL findings.

The workflow `Image Security Scan` runs every day and can be dispatched by hand. It scans the images of the head of `main` and of the newest release. It uploads a SARIF report per image and scope to code scanning. It keeps one open issue with the label `release-vulnerability` for fixable findings in the newest release. The issue is updated on each run and closed when nothing fixable remains. If the scan fails or is incomplete, the issue is left as it is.

Respond with the next release from `main`, once `main` carries the fix. There is no patch to an old version. GitHub disables scheduled workflows after 60 days without repository activity. If the daily scan stops, enable it again.

### Version files

Never edit a version file by hand. Run `release.py bump X.Y.Z`. It sets every version field and `uv.lock`. The version files are discovered, not listed: the root and member `pyproject.toml`, the root and workspace `package.json`, and every `charts/*/Chart.yaml` (`version` and `appVersion`). `tests/unit/test_version_parity.py` fails CI when any of them differs. A new workspace package or chart starts at the current version, which `release.py check --format json` prints.

### Pinned tools

The build, release, image scan, image exceptions and toolkit template workflows pin the mise version in the `version` input of `jdx/mise-action`. Renovate's github-actions manager supports that input, so it should open the updates. If none appear, set the same new version in each of them by hand. A test fails if they differ. The other workflows use the newest mise release.

The BuildKit image of the builder is pinned by tag and digest in `_build-scan-push.yml` (the build that `main` signs) and in `_build-scan.yml` (the pull request build), so a pull request tests the builder that `main` uses. Nothing updates this pin automatically. To bump it:

1. Pick the new release, for example `vX.Y.Z`, and read its digest with `mise exec -- crane digest mirror.gcr.io/moby/buildkit:vX.Y.Z`.
2. In both workflow files, replace the `image=` line under `driver-opts` of the `docker/setup-buildx-action` step with `image=mirror.gcr.io/moby/buildkit:vX.Y.Z@sha256:<digest>`. The two files must hold the same value. A test in `tests/unit/test_security_gates.py` fails if they differ or if the value is not pinned by both tag and digest.

The SBOM generator image `docker/buildkit-syft-scanner` is pinned by version and digest in the `sbom` input of the `docker/build-push-action` step of `_build-scan-push.yml`. The default `stable-1` tag moves, and the build that `main` signs must not depend on a tag that moves. The pull request build in `_build-scan.yml` attaches no SBOM. Nothing updates this pin automatically. To bump it:

1. Pick the new release, for example `X.Y.Z`, and read its digest with `mise exec -- crane digest docker.io/docker/buildkit-syft-scanner:X.Y.Z`.
2. Replace the value of `sbom` with `generator=docker/buildkit-syft-scanner:X.Y.Z@sha256:<digest>`. Keep the name free of a registry prefix. That makes it a `docker.io` image, which the builder pulls through the `mirror.gcr.io` mirror of its `buildkitd-config-inline`. A test in `tests/unit/test_security_gates.py` fails if the value is not pinned by both version and digest.

The Vikunja image (`images/vikunja/Dockerfile`) builds the upstream tag in `VIKUNJA_VERSION`. Renovate opens a separate pull request for each new release, and it never merges that pull request by itself. Releases can carry database migrations, so every bump needs a person. To review one:

1. The build fails at first, because the pull request changes `VIKUNJA_VERSION` but not `VIKUNJA_COMMIT`. The error prints the commit that the new tag points to. Compare it with the commit on the upstream release page before you copy it into `VIKUNJA_COMMIT`. A tag can be moved, and this check is the only guard.
2. The build may then fail on the migration check. Copy the printed `VIKUNJA_MIGRATION_HEAD` and `VIKUNJA_MIGRATION_COUNT` into the Dockerfile and into the `platform.vikunjaMigrations` helper in `charts/platform/templates/_helpers.tpl`. A chart test compares the helper's values with the Dockerfile's.
3. If the new release needs a newer Go than the builder image has, the build fails, because `GOTOOLCHAIN=local` stops Go from downloading another toolchain. Update the pinned `golang` builder image first.
4. Before you approve, read the new migrations in `pkg/migration` upstream, and look for changes to the `users` and `api_tokens` tables. If `libs/db/agent_director_db/vikunja.py` has to change for the new version, keep it working with the previous version's tables as well so that rolling back stays possible. Also compare the `Dockerfile` of both upstream tags. No check reports a new runtime setting there, such as the `GODEBUG` value that this image copies.

If the commit check fails on a version that built before, upstream moved the tag. Find out why, and review the new commit like a new release before you pin it.

### `release.py` commands

`tools/scripts/release.py` holds all of the release logic. It needs only the Python standard library. Run it with `mise exec -- uv run --no-project tools/scripts/release.py <command>`. A unit test compares this list with the commands the script defines.

- `check`: report the version fields that differ, and exit 1 on a mismatch. `--version X.Y.Z` is the expected version, `--format json` prints every field, and `--list-files` prints the version-file paths.
- `bump`: set every version field and `uv.lock`.
- `validate`: check that a version is a valid next release.
- `suggest`: print the bump implied by the commits since the latest tag, and the next version that `validate` accepts. `--format markdown` is for the pull request body.
- `build-matrix`: print the commit and image build matrix as JSON.
- `exercised`: list the images that ran in the integration cluster. `--exemptions FILE` lists the images allowed not to run and makes any other image that did not run, or an exempt image that did, exit 1; `--ignore-namespace NS` (repeatable) leaves the pods of a namespace out.
- `resolve`: print the first-parent commit of `refs/remotes/origin/main` that released a version.
- `images`: print the image digests of a commit as JSON, after checking each image's revision and upstream-version labels.
- `upgrade-base`: find the published version that an upgrade to a change starts from. `--base` is the commit the change is on and `--head` the commit with the change. When the change touches `charts/` or `libs/db/agent_director_db/` and `--base` contains a release, that is the newest such release. Otherwise it is `--base`, or the nearest earlier first-parent commit whose images are all published, at most 20 commits back. It writes `digests.tsv` (the format of `IMAGE_DIGESTS_FILE`) and `base.json` to the directory `--out`. It needs the full history and the `v*` tags. A release that has its tag but not yet its GitHub Release counts too. It reads the registry with the login that `crane` finds, if any, and says so when a package cannot be read without one.
- `verify-attestations`: require provenance, SBOM, and scan attestations for every image of a plan.
- `retag`: tag every image digest with the version, and never move an existing tag.
- `notes`: write the GitHub Release notes. Entries under `upgrades/` that are new since the previous release become the section "Breaking changes and upgrade steps".
- `commit-payload`: print the GraphQL request that commits the version bump of the working tree.
- `tag-state`: print `absent`, `resumable`, `released` or `conflict` for the tag of a version. The last two exit 1. So do the others while the newest earlier tag has no GitHub Release.
- `images-equal`: exit 1 unless two image plans are identical.
- `build-status`: print one line about the push build of a commit. It is a hint, not a gate.
- `scan-targets`: print the images that the daily scan covers.
- `vuln-issue`: write the issue body for the fixable findings in a release's scan reports. Exit 3 means there are none. Exit 2 means an expected report is missing.

## Developer Guidelines

### Writing Temporal Activities (LLM Invocations)
Due to the inherent non-determinism of LLMs, all LLM invocations **must** be isolated inside Temporal Activities.
- All workflows (`AgentWorkflow`, `CIPipelineWorkflow`, `PMStandupWorkflow`) execute inside the Temporal deterministic sandbox (`sandboxed=True`), and `temporalio.worker.Replayer` validates committed history fixtures in `apps/core/tests/unit/fixtures/`; regenerate them with `make replay-fixtures` after an intentional workflow change.
- `make dev-temporal` starts a host-local Temporal CLI dev server (`127.0.0.1:7233`, UI `8233`) for local interactive workflow development.
- Never call the Gateway or LiteLLM directly from a Temporal Workflow.
- **Steps must be idempotent, including under overlapping attempts.** Temporal executes activities at least once, and a stalled worker whose heartbeat times out can leave attempt 1 still running while attempt 2 starts on another worker. A naive "check if the key was seen, then act" guard fails this race; outside effects must be deduplicated atomically using `StepRequest.idempotency_key` (stable across every attempt of one step in a run) or `StepRequest.action_id` (stable across repeated runs of the same task, with `child_action_id(action_id, n)` when one step performs multiple outside actions).
- **Prove every `StepExecutor` with `check_idempotent`.** Any executor registered in `orchestrator.engine.executors.default_registry()` must have a unit test in `apps/core/tests/unit/` awaiting `executor_conformance.check_idempotent(executor, request, observe, ...)` covering repeat-after-finish, cancel-and-repeat (including post-effect cancellation via `post_effect_gate`), and overlapping concurrent attempts (passing `reset` and `EffectGate` for stateful executors). `test_executors.py` scans the unit test sources and fails if a registered executor lacks that test.
- Pass necessary state via LangGraph checkpoint serialization.

### Local Bring-Up & Helm Deployment
Local integration uses a kind cluster bound to `127.0.0.1`, the upstream PostgreSQL operator release, the platform chart and the substrate chart. See the chart and testing READMEs for profiles.
- `make cluster-up` creates a worktree-owned cluster (default `CLUSTER_NAME=platform-dev`) with isolated kubeconfig.
- `make test-integration` builds images, deploys with the [mock tailnet](tests/README.md#mock-tailnet), and runs the integration suite against that cluster. It uses `PROFILE=kind` unless you set `PROFILE=full`, which CI does.
- `make deploy` only deploys. It does not build images or load them into the cluster.
- `make teardown` destroys only a cluster with verified local creation ownership.

### Using the ingress locally
The kind values leave the Tailscale ingress off. The mock tailnet lets you use the shipped ingress as different users, without a Tailscale account. `make test-integration` leaves it installed, so after a run you can start at step 2.
1. Deploy with the mock. The images must be in the cluster, for example from an earlier `make test-integration`:
   ```sh
   make deploy MOCK_TAILNET=true
   ```
2. Forward the port of the user you want to be. The deploy prints this command with the values of your cluster. For the default cluster and the admin, run it from the checkout root:
   ```sh
   mise exec -- kubectl --kubeconfig .cache/clusters/platform-dev/kubeconfig --context kind-platform-dev \
       --namespace mock-tailnet port-forward --address 127.0.0.1 deployment/tailnet-client 9001
   ```
3. Open `http://127.0.0.1:9001`. [`tests/README.md`](tests/README.md#mock-tailnet) lists the user of each port. The first request of a user can take about 15 seconds, while its node joins the tailnet.
4. Remove the mock and its ingress when you are done:
   ```sh
   make mock-tailnet-down
   ```

In this mode `deploy.sh` ignores `TAILSCALE_AUTH_KEY` and `TAILSCALE_DOMAIN`, also from `.env`, and says so. A real key never reaches the mock. Set `MOCK_TAILNET` on the command line. In `.env` it is an error.

While the mock is installed, `make deploy` without `MOCK_TAILNET=true` stops before it changes anything and names the command that removes the mock. A deploy with the mock stops when its namespace holds the state of an ingress that joined another tailnet and belongs to the same release or to none. It does not look for an ingress in other namespaces or of other releases.

### When a pod is refused for its image
`make deploy` compares the images of the rendered platform and substrate charts with the list. When one is missing, it stops before it changes anything and names the image. Otherwise it installs the `image-policy` release first. It then waits until the API server refuses an image that is not on the list, and only then installs the rest. A pod in a covered namespace starts only if every image it names is on the list. A refusal reads:

```text
ValidatingAdmissionPolicy 'image-policy-approved-images' with binding 'image-policy-approved-images' denied request: image not approved (list 3f9a1c0b2d4e): ghcr.io/me/worker:dev; see CONTRIBUTING.md
```

The images after the colon are the ones that are not on the list. The twelve hex digits name the list that refused them: they are the first twelve of the SHA-256 of the sorted entries. The annotation `agent-director.io/image-list-revision` of the live policy shows them too. For the default cluster, run this from the checkout root:

```sh
mise exec -- kubectl --kubeconfig .cache/clusters/platform-dev/kubeconfig --context kind-platform-dev \
    get validatingadmissionpolicy image-policy-approved-images -o yaml
```

A refused pod of a Deployment, StatefulSet or Job never appears in `get pods`: its controller records a `FailedCreate` event with the refusal. `make image-policy-status` names every owner that lacks a pod for this reason, together with the mode of the policy and anything else that needs attention. `make deploy` prints the same when it fails after it has started to install the policy, followed by all `FailedCreate` events, because a quota or another rule can refuse a pod too. The [chart README](charts/image-policy/README.md#status) explains the output.

On kind, `deploy.sh` builds the list from the two chart renders:
- Every image that `tools/scripts/images.py` finds is listed as `ghcr.io/agent-director/<name>:<IMAGE_TAG>`. `IMAGE_TAG` is `local` unless you set it.
- Every image of [`charts/image-policy/files/third-party-images.yaml`](charts/image-policy/files/third-party-images.yaml) is listed by digest. Test images, such as Headscale, are listed only when `MOCK_TAILNET=true`.
- The covered namespaces are those that the renders use, the three release namespaces, and `mock-tailnet` when `MOCK_TAILNET=true`.
- `values-kind.yaml` allows tags, so a tag approves a name and not content. A production list holds digests only.

To run an image that you built, name it with a registry host that has a dot, with or without a port, put the same name in the pod, and list it in a values file with an absolute path:

```sh
docker build -t ghcr.io/me/worker:dev .
mise exec -- kind load docker-image ghcr.io/me/worker:dev --name platform-dev
printf 'additionalImages:\n  - ghcr.io/me/worker:dev\n' > "$PWD/.cache/worker-policy.yaml"
make deploy IMAGE_POLICY_VALUES="$PWD/.cache/worker-policy.yaml"
```

Your file comes before `values-kind.yaml` and the generated one, so it cannot replace `firstPartyImages` or `namespaces`, or switch off the tags that kind needs. It can switch off the test images with `includeTestImages: false`; a deploy with `MOCK_TAILNET=true` then stops before it changes anything. Run `make deploy` again for each new image: a deploy replaces the list, and an image that no values file names is refused again. The toolkit's `make test-e2e` does this for its worker image.

A deploy with another `IMAGE_TAG` also approves every image of the live list, until its last policy step installs the list of the new version alone. Only then is an old image refused. Before that step the deploy waits up to 600 seconds until no pod, Deployment, StatefulSet or DaemonSet in a covered namespace uses an image that the new list lacks. If one still does, the deploy fails, names it and leaves the list as it is. This also happens when a worker with an image that you built still runs, and this deploy got no `IMAGE_POLICY_VALUES` file that lists the image: pass the file again, or delete the worker.

`deploy.sh` stops before it changes anything when `CLUSTER_NAME` is empty, because the list would then approve mutable tags. `IMAGE_POLICY_ALLOW_TAGS=true` accepts that and prints a warning. Use it only for a cluster that you run tests on. Any value other than `true` or `false` is an error.

`NAMESPACE`, `SUBSTRATE_NAMESPACE` and `PROVIDER_NAMESPACE` cannot be `default`, `kube-*`, `openshift` or `openshift-*`: the policy would refuse the cluster's own pods there. Rename one of them on an existing cluster only after you delete the old namespace. The live binding covers the old name, and a deploy that would stop covering a namespace that still exists stops at the check, before the policy changes. Deploy with the old name if you want to keep it.

A Renovate update of a base image changes only the digests of the platform's own images. No checked-in file lists them: `firstPartyImages` is empty in the chart, and kind lists tags. CI's kind run builds the images from the tree and deploys them under the policy, so a refused image fails that run.

### Going back to the previous version
The image policy decides only which images may start. Whether the old version can run is another question: after a schema migration it cannot, and `helm rollback` of the platform release is never allowed (see [Schema migrations](charts/platform/README.md#schema-migrations)).

- **The deploy stopped before its last policy step.** Its last line then begins `The image policy still approves the images of earlier versions`. If no migration ran, go back with `make deploy IMAGE_TAG=<old>` from a checkout of the old version. `helm rollback` of the substrate release works too. The next deploy that finishes removes the images of the other versions from the list.
- **The deploy reached its last policy step.** That step revokes the old images, so also a deploy that failed after it approves only the new version. If the step itself failed, the last line begins `The image policy may already approve only the new version`, and running the deploy again settles it. Go back with a new deploy of the old version, which approves both while it runs. `helm rollback` of a workload release would start images that the policy refuses.
- **The old version is from before the image policy.** Its `make deploy` does not update the list, so its pods would be refused. Remove the policy first. This ends enforcement in every namespace. For the default cluster, run it from the checkout root:

  ```sh
  mise exec -- helm uninstall image-policy --namespace image-policy \
      --kubeconfig .cache/clusters/platform-dev/kubeconfig --kube-context kind-platform-dev
  ```

The first deploy with the policy on a cluster that already runs the platform has no earlier list to keep. Until that deploy ends, a pod of the old version that is recreated is refused.

### Approving images for a cluster
Production clusters admit images by digest only. Before installing, upgrading or rolling back a release, run `tools/scripts/image_policy.py approve` directly (never through `make`, which turns every failure into exit code 2). The command reads GitHub, GHCR and optionally the live cluster, verifies the provenance, SBOM and scan attestations of every first-party image and the publisher SLSA provenance of every non-test `verified` third-party entry at each release's commit, exports `charts/` from the release commit, checks that the rendered policy admits every workload image, and writes the values files and exported charts into a new or empty directory `<dir>`. Any failure writes nothing and exits 1.

**Who may approve, how it is recorded, and how it is taken back:**
- **Who may approve:** an operator who has `gh` access to `agent-director/platform`, `crane` access to `ghcr.io`, and cluster RBAC to install or upgrade the `image-policy` Helm release (including cluster-scoped `ValidatingAdmissionPolicy` and `ValidatingAdmissionPolicyBinding`). Kubernetes RBAC on those objects is the trust boundary.
- **How it is recorded:** commit the settled approval directory (`<dir-final>` after an upgrade, or `<dir>` on a first install — the generated `image-policy.values.yaml`, `platform.values.yaml`, `agent-substrate.values.yaml` and exported `charts/` with `previousImages: []`) into your deployment repository. Keep `<dir-final>` for the running version: an emergency needs it, and GitHub may be down then. The live policy also records the list revision, namespaces, mode, reason, emergency images and previous-image count in its annotations.
- **How it is taken back (revoked):** to revoke an earlier version's digests after an upgrade settles, run `approve` again for the running version without `--also` into `<dir-final>` and apply `<dir-final>/image-policy.values.yaml` (which sets `previousImages: []`). To revoke an emergency image, remove its entry from your `emergency.yaml` and repeat the `image-policy` Helm upgrade with both files.

#### First install or upgrade
1. Fetch the canonical remote and its tags:
   ```sh
   git fetch upstream --tags
   ```
2. Approve the target release `<new>` (on an upgrade, pass `--also <running>` and `--context <cluster>`; on a first install, omit `--also` and pass `--no-cluster`). Pass your cluster's values files so required values and image overrides are checked (if `<new>` and `<running>` have incompatible values schemas, pass `--also-platform-values` and/or `--also-substrate-values` for `<running>`):
   ```sh
   mise exec -- uv run --locked tools/scripts/image_policy.py approve \
     --version <new> \
     --also <running> \
     --context <cluster> \
     --platform-values /path/to/platform-values.yaml \
     --substrate-values /path/to/substrate-values.yaml \
     --out <dir>
   ```
   With `--context`, `approve` checks `status` first and warns loudly if the policy is in report mode or holds an overdue emergency image. A version older than the newest release tag requires `--allow-older`.
3. On a first install, create the platform and substrate namespaces (and the `tailscale-auth` Secret in `platform` unless `caddyTailscale.enabled: false` in your platform values) before installing the policy:
   ```sh
   kubectl --context <cluster> create namespace platform
   kubectl --context <cluster> create namespace agent-substrate
   kubectl --context <cluster> create secret generic tailscale-auth \
     --namespace platform --from-literal=TS_AUTHKEY=<tailscale-auth-key>
   ```
4. Render the expected policy, install or upgrade `image-policy` from `<dir>/charts/image-policy`, then prove the exact rendered policy is active:
   ```sh
   mise exec -- helm template image-policy <dir>/charts/image-policy \
     --namespace image-policy -f <dir>/image-policy.values.yaml > expected-policy.yaml
   mise exec -- helm --kube-context <cluster> upgrade --install image-policy <dir>/charts/image-policy \
     --namespace image-policy --create-namespace \
     -f <dir>/image-policy.values.yaml
   mise exec -- uv run --locked tools/scripts/image_policy.py wait-active \
     --context <cluster> --release image-policy --expect expected-policy.yaml
   ```
   If you carry active emergency images, append `-f /path/to/emergency.yaml` to both `helm template` and `helm upgrade`.
5. Install or upgrade the Postgres operator rights, its CRDs, the operator, and `charts/platform` from `<dir>/charts/` with the generated values files, copy the database/RustFS credentials and trust ConfigMaps into `agent-substrate`, then install or upgrade `charts/agent-substrate`:
   ```sh
   mise exec -- helm --kube-context <cluster> upgrade --install postgres-operator-rbac <dir>/charts/postgres-operator-rbac \
     --namespace platform --set watchedNamespace=platform
   mise exec -- helm show crds postgres-operator \
     --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator \
     --version 2.0.3 \
     | kubectl --context <cluster> apply --server-side --force-conflicts -f -
   mise exec -- helm --kube-context <cluster> upgrade --install postgres-operator postgres-operator \
     --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator \
     --version 2.0.3 --namespace platform \
     -f <dir>/charts/postgres-operator-values.yaml \
     --set configKubernetes.watched_namespace=platform
   mise exec -- helm --kube-context <cluster> upgrade --install platform <dir>/charts/platform \
     --namespace platform \
     -f /path/to/platform-values.yaml \
     -f <dir>/platform.values.yaml \
     --wait --wait-for-jobs --timeout 900s
   for resource in \
     secret/agent-substrate.platform-db.credentials.postgresql.acid.zalan.do \
     secret/platform-rustfs-auth \
     configmap/platform-db-trust \
     configmap/platform-rustfs-trust; do
     kubectl --context <cluster> get "$resource" --namespace platform -o json \
       | jq 'del(.metadata.uid,.metadata.resourceVersion,.metadata.creationTimestamp,.metadata.managedFields,.metadata.ownerReferences) | .metadata.namespace="agent-substrate" | del(.metadata.annotations."meta.helm.sh/release-name",.metadata.annotations."meta.helm.sh/release-namespace")' \
       | kubectl --context <cluster> apply --namespace agent-substrate -f -
   done
   mise exec -- helm --kube-context <cluster> upgrade --install agent-substrate <dir>/charts/agent-substrate \
     --namespace agent-substrate \
     -f /path/to/substrate-values.yaml \
     -f <dir>/agent-substrate.values.yaml \
     --wait --timeout 600s
   ```
6. Prove the expected policy is active across every covered namespace and check its status:
   ```sh
   mise exec -- uv run --locked tools/scripts/image_policy.py wait-active \
     --context <cluster> --release image-policy --expect expected-policy.yaml --all
   mise exec -- uv run --locked tools/scripts/image_policy.py status \
     --context <cluster> --release image-policy
   ```
   During an upgrade with `--also`, `status` prints a reminder that earlier-version images are still approved (`previousImages`).
7. Once the new version has settled and no workload uses the old images, approve `<new>` again into a fresh directory `<dir-final>` without `--also`, and apply the policy to revoke the old version's digests:
   ```sh
   mise exec -- uv run --locked tools/scripts/image_policy.py approve \
     --version <new> --context <cluster> \
     --platform-values /path/to/platform-values.yaml \
     --substrate-values /path/to/substrate-values.yaml \
     --out <dir-final>
   mise exec -- helm template image-policy <dir-final>/charts/image-policy \
     --namespace image-policy -f <dir-final>/image-policy.values.yaml > expected-policy.yaml
   mise exec -- helm --kube-context <cluster> upgrade --install image-policy <dir-final>/charts/image-policy \
     --namespace image-policy --create-namespace \
     -f <dir-final>/image-policy.values.yaml
   mise exec -- uv run --locked tools/scripts/image_policy.py wait-active \
     --context <cluster> --release image-policy --expect expected-policy.yaml --all
   mise exec -- uv run --locked tools/scripts/image_policy.py status \
     --context <cluster> --release image-policy
   ```
   If you still carry active emergency images, append `-f /path/to/emergency.yaml` to both `helm template` and `helm upgrade` (omitting it revokes them). Keep `<dir-final>` (not the temporary `--also` `<dir>`) as the running version's directory in your deployment repository.

#### Rollback
Approve the older version `<old>` with `--also <running>` and `--allow-older`, apply `<dir>/image-policy.values.yaml` (step 4 above), and only then roll back the workload release. Without approving `<old>` first, the policy refuses the old images. Remember that `helm rollback` of `charts/platform` is never allowed after a database schema migration (see [Database Migrations](#database-migrations)).

#### Emergency: getting a broken cluster running again
- **First choice (without switching the policy off):** add the exact image digest (`<repository>@sha256:<digest>`), reason, `added` date and `review_by` date to an `emergency.yaml` file kept in your deployment repository:
  ```yaml
  emergencyImages:
    - image: docker.io/example/debug@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
      reason: "Incident 123: inspect stalled database pod"
      added: "2026-12-30"
      review_by: "2027-01-06"
  ```
  Apply it together with the running version's settled `<dir-final>/image-policy.values.yaml` (never `emergency.yaml` alone, because Helm drops earlier values and the chart refuses an empty `firstPartyImages`; and never an upgrade `<dir>` that still carries `previousImages`):
  ```sh
  mise exec -- helm template image-policy <dir-final>/charts/image-policy \
    --namespace image-policy -f <dir-final>/image-policy.values.yaml -f /path/to/emergency.yaml > expected-policy.yaml
  mise exec -- helm --kube-context <cluster> upgrade --install image-policy <dir-final>/charts/image-policy \
    --namespace image-policy \
    -f <dir-final>/image-policy.values.yaml -f /path/to/emergency.yaml
  mise exec -- uv run --locked tools/scripts/image_policy.py wait-active \
    --context <cluster> --release image-policy --expect expected-policy.yaml --all
  ```
  `emergency.yaml` is the permanent record, and `status` flags the entry as `PROBLEM: OVERDUE` once `review_by` passes.
- **Last resort (report-only mode):** repeat step 7's `helm template` and `helm upgrade` against the settled `<dir-final>` (never an upgrade `<dir>` carrying `previousImages`; append `-f /path/to/emergency.yaml` if active) with `--set enforcement.mode=report --set-string enforcement.reason="<why>"`, and pass `--allow-report` to `wait-active --expect expected-policy.yaml --all`. `status` exits 3 until you run the upgrade again without those flags.

#### After a manual change to the binding
If someone patched `validationActions` with `kubectl`, Helm loses ownership of the field and subsequent upgrades fail (even with `--force-conflicts`). Patch `validationActions` to exactly `["Audit"]` and immediately run step 7's `helm template`, `helm upgrade`, `wait-active --expect expected-policy.yaml --all`, and `status` against the settled `<dir-final>` (append `-f /path/to/emergency.yaml` if active):
```sh
kubectl --context <cluster> patch validatingadmissionpolicybinding image-policy-approved-images \
  --type=merge -p '{"spec":{"validationActions":["Audit"]}}'
```
For those few seconds the policy only audits. Do not patch back to `["Deny","Audit"]` (that breaks the next switch to report mode) and never delete the binding. For any other manual change to the policy or binding, see [Repairing a manual change](charts/image-policy/README.md#repairing-a-manual-change).

#### Outages and private packages
- **GitHub, Sigstore or GHCR is down:** running clusters are unaffected because the approved list lives inside the cluster's `ValidatingAdmissionPolicy` object. A new release cannot be approved until those services are back.
- **Private packages:** until a maintainer makes the GHCR packages public, the cluster needs an image pull secret (`imagePullSecrets`) to pull images; admission itself never contacts GHCR.

### Agent Substrate Sandbox Capabilities
Temporal workers are control-plane workloads, not the sandbox itself. Agent Substrate manages sandbox execution. When implementing sandbox-bound work:
- Assume the execution environment drops all elevated capabilities (e.g., `CAP_SYS_ADMIN`).
- Sandboxes operate on a read-only root filesystem.
- Network routes to cluster-internal control plane services are strictly dropped. Allowlist required MCP endpoints explicitly.

### Adding an API route
The browser-facing API is described by the route manifest in `libs/contracts`, and the manifest comes before the handler. See [`libs/contracts/README.md`](libs/contracts/README.md#api-contracts) for the rules and [`docs/adr/007-contracts-first-api.md`](docs/adr/007-contracts-first-api.md) for the reasons.
1. Define the request, query and response models in `libs/contracts/contracts/` and add a `Route` to `ROUTES` in `contracts/manifest.py` with `status="planned"`. The README lists the error statuses each kind of route must document.
2. Add an example payload under `libs/contracts/openapi/examples/<domain>/` for each 2xx status that has a JSON body, and for an error whose text differs from the shared example in `examples/_errors/`. That file keeps the code of the shared example. An error with another code is a variant, `<operationId>.<status>.<variant>.json`. Do not write the 422 of a route with a path parameter, because the export generates it. The export in the next step names any example that is missing.
3. Run `make contracts-export` and commit the changes under `libs/contracts/openapi/` and the generated files in `apps/ui/src/`, which [`apps/ui/README.md`](apps/ui/README.md#api-contracts) lists.
4. Add an MSW handler in `apps/ui/src/mocks/handlers/`, also for a `planned` route. Write its path as a double-quoted string literal, because `tests/unit/test_module_boundaries.py` finds handlers by reading the source and fails when a route has none. If the route has a request body or a required query, add a valid one to the test next to the handler. See [`apps/ui/README.md`](apps/ui/README.md#api-mocks).
5. Implement the route in `apps/core` declaring `response_model` and `responses=fastapi_responses("<operationId>")` from `contracts`, then change the route's `status` to `"implemented"` in `libs/contracts/contracts/manifest.py` and rerun `make contracts-export`. If the route has an id or slug path parameter, add a row to `ID_SLUG_CONFORMANCE_CASES` in `apps/core/tests/unit/test_conformance.py`.
6. Register the route's provider states in `apps/core/tests/contract/provider_states.py`, run `mise exec -- pnpm exec nx run ui:pact-record` to update `apps/ui/pacts/`, and verify the contract against the API with `mise exec -- pnpm exec nx run core:pact-verify` (or `make pact-verify`). `make nx-ci` fails when the committed pact is out of date or fails provider verification.

### Adding or updating a third-party image
Every image that the platform runs and does not build has an entry in [`charts/image-policy/files/third-party-images.yaml`](charts/image-policy/files/third-party-images.yaml). Images built here (`ghcr.io/agent-director/`) have none. The pull request that first uses an image adds its entry, and the one that stops using it removes the entry. `tests/unit/test_image_inventory.py` compares the entries with the images that the charts render and with the operator values, and it names each image that differs.
1. Write the entry with the registry host, repository, version and digest exactly as the chart writes them. Read the digest with `mise exec -- crane digest <repository>:<version>`. A floating tag such as `latest` is allowed when the digest is pinned. Keep `repository`, `version` and `digest` next to each other, in this order, with only the version in quotes: Renovate reads them with a regular expression. Elsewhere in the entry, put text such as `1e3` in quotes, because Helm would read it as a number.
2. Choose the scope. `platform` is for an image that a chart or the operator values start. `runtime` is for an image that a controller starts and no chart renders, such as a substrate worker image, and it needs a `note` that names the controller. `test` is for an image that only the integration tests start, and its reference must appear in a file below `tests/integration`.
3. Choose the trust. Use `exception` unless the publisher attests the image on GitHub, so that `gh attestation verify` accepts it. An image that has only a cosign signature stays an `exception`; say so in its `reason`. Name the `upstream` issue or pull request if there is one, or write `null`. `probe_tag` is a tag that follows the newest release, such as `latest`, where a new signature shows up first. Write `null` if no tag does; then the weekly review takes the newest release from the tag list, by the version form that `renovate.json` uses for the image. `review_by` is a date without quotes. Use `verified` only after you have run `gh attestation verify` with the values of the entry, for example `gh attestation verify oci://<repository>@<digest> --repo <repository of the trust block> --signer-workflow <signer_workflow> --source-ref <source_ref> --deny-self-hosted-runners --format json --jq '.[].verificationResult.signature.certificate.githubWorkflowTrigger'`. The command prints the `trigger`. For an entry with `source_ref_pattern`, pass the tag of the pinned version, for example `refs/tags/v1.2.3`, and check that it matches the pattern.
4. Add the repository to the `third-party-images` rule in `renovate.json`, unless a rule there already names it. The rule makes Renovate change the chart and the entry in one pull request, which a person merges. Read the `trust` block of each image in that pull request: replace an `exception` with `verified` when `gh attestation verify` accepts the new version, and check that its `reason` is still true. Only Docker Hub reports release dates, and only for version tags, so an image from another registry or with a tag such as `latest` also needs a rule with `minimumReleaseAgeBehaviour: timestamp-optional`; without it, its updates stay pending. An image with scope `test` needs a rule with its own `groupName` and `automerge: false`: Renovate reads files below `tests/` only where `kubernetes.managerFilePatterns` in `renovate.json` lists them, today the manifests in `tests/integration/tailnet/`, and the rule must match the package for both files. For any other file below `tests/`, change the reference by hand in the same pull request.
5. Run `make image-inventory-check`. It proves the format only: it makes no network call and checks no signature. CI also runs `check --changed-since` on a pull request: the version of each entry that is new, or whose version or digest changed, must have the pinned digest, and a `verified` entry must verify if it is new or its version, digest or `trust` changed. It looks up no other entry. Also run `make pytest-unit PYTEST_ARGS=tests/unit/test_image_inventory.py` to compare the entries with the charts.

An exception for an image that nobody signs:

```yaml
images:
  - repository: docker.io/example/plain
    version: "1.2.3"
    digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    scope: platform
    trust:
      exception:
        reason: The publisher does not sign this image.
        upstream: null
        probe_tag: latest
        review_by: 2027-06-30
```

An image that the publisher attests from a release workflow. Write a dot in a tag pattern as `[.]`, and use `source_ref` instead of `source_ref_pattern` for a branch or one tag:

```yaml
images:
  - repository: ghcr.io/example/signed
    version: "1.2.3"
    digest: sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    scope: platform
    trust:
      verified:
        repository: example/signed
        signer_workflow: example/signed/.github/workflows/release.yml
        source_ref_pattern: ^refs/tags/v[0-9]+[.][0-9]+[.][0-9]+$
        trigger: push
```

### Verifying an image against an approved publisher
`verify-publisher` checks that an approved publisher built an image. The publishers file holds the `trust` block of the inventory and the exact image repositories that it covers, without wildcards:

```yaml
publishers:
  - repositories:
      - ghcr.io/example/signed
    trust:
      verified:
        repository: example/signed
        signer_workflow: example/signed/.github/workflows/release.yml
        source_ref: refs/heads/main
        trigger: push
```

```sh
mise exec -- uv run --locked tools/scripts/image_inventory.py verify-publisher \
    --image ghcr.io/example/signed@sha256:<digest> --publishers publishers.yaml --scan
```

`--scan` also runs the scan gate of `make scan-image`. Call the script directly where the exit code matters, because `make` turns every failure into 2:

- 0: the publisher is `verified` and one attestation passes every check. The command prints one JSON line with `status: verified`.
- 3: the publisher has an `exception`. The JSON line has `status: exception` and the reason. Stop until a person approves the image and that approval is stored.
- 1: refused. The image has no digest, no publisher lists it, its evidence is missing or wrong, or the scan found something.

Accept only 0. Any other code, such as 2 for a wrong argument, is a refusal too.

A private repository on the GitHub Free plan cannot create attestations, so its images need an `exception`.

### Checking a toolkit release
`tools/scripts/toolkit_import.py` checks a tagged toolkit release on a workstation and writes a `ToolkitLock` JSON file with mode `0600`. It verifies that the tag points to a commit on the repository's default branch, validates `definitions/` (accepting stdio integrations with `transport.image` only), resolves each image digest, verifies the publisher attestation against that commit and runs the Trivy single-platform scan gate, pulls and inspects the image for `linux/amd64` (refusing images that declare `VOLUME`), lists its tools in an isolated container without network, checks tool version conformance against other releases when `tools.json` is present, and writes the lock file together with its SHA-256.

```sh
mise exec -- uv run --locked tools/scripts/toolkit_import.py \
    agent-director/toolkit-core v0.1.0 --out toolkit-core.lock.json
```

- **Approved public publishers** live in [`tools/scripts/toolkit-publishers.yaml`](tools/scripts/toolkit-publishers.yaml) using the same `publishers:` format as `verify-publisher`. To add a public toolkit, add an entry naming its exact image repository and `verified` trust block.
- **Private toolkits** do not belong in `tools/scripts/toolkit-publishers.yaml`. Keep their publishers file outside this repository and pass it with `--publishers FILE`.
- **Unsigned images (`--approve-image DIGEST`):** when a publisher entry uses `exception`, `toolkit_import.py` prints the repository, commit, image, digest, reason, and a warning that nothing proves the image was built from that commit, then stops. Re-run with `--approve-image sha256:<digest>` only after you have verified that exact digest yourself.
- **Recommended tag ruleset:** for a tag push, GitHub Actions runs the workflow file of the tagged commit, so someone who can push a tag without merging could tag an unreviewed commit and still obtain a valid attestation. `toolkit_import.py` therefore checks that the commit is on the repository's default branch; as a second layer, configure a GitHub tag ruleset on toolkit repositories restricting who can create or move `v*` tags.

### Reviewing image exceptions
`Image Exceptions` runs every week and keeps one open issue with the label `image-exceptions`. It closes the issue when nothing is left. An expired `review_by` date never fails a pull request; only this issue shows it. The issue also gives the number of fixable CRITICAL and HIGH vulnerabilities of each pinned image, for information. To print the same report, run `mise exec -- uv run --locked tools/scripts/image_inventory.py review-exceptions`. Each line means:

- `upstream now signs`: the newest image has a Sigstore bundle, a referrers tag or a cosign `.sig` tag. A referrers tag can also hold something else, such as an SBOM. Try to turn the exception into `verified`, as described below.
- `review due`: `review_by` has passed. Check that the reason is still true, then set a new date.
- `version was retagged`: the tag of the pinned version now has another digest. Find out why before you change the digest.
- `verification failed`: `gh attestation verify` no longer accepts a `verified` entry. Read the message: an outage of GitHub looks the same. If it fails again, do not update the image until you know why.
- `could not check`: a registry or the scan gave an error. It says nothing about signatures. Run the workflow again.

To turn an exception into `verified`:

1. Find the first release that `gh attestation verify` accepts, and update the chart and the inventory entry to it.
2. Replace the `exception` block with a `verified` block that names the repository, workflow, ref and trigger of the attestation. Step 3 of [Adding or updating a third-party image](#adding-or-updating-a-third-party-image) has the command.
3. Open a pull request. CI verifies the entry.

If the publisher signs with cosign only, `gh attestation verify` does not accept the image. Keep the `exception`, say so in its `reason`, and set `probe_tag` and `review_by` as before; the line stays in the issue.

### Adding a workload or image
Everything that a chart deploys by default, and every image under `images/`, must run in the integration cluster. The [coverage guard](tests/README.md#coverage-guard) fails otherwise.
1. Turn the workload on in the integration run as well. `charts/platform/values-kind.yaml` must not switch it off, and it must have the same security settings, probes and third-party images there as by default.
2. Add an integration test that checks its behavior. The guard proves only that the workload runs.
3. If the workload is off by default, the guard cannot see it. Give it its own integration coverage.
4. If kind cannot run it, or an image has no workload yet, add an entry with a reason and an owner to `tests/integration/coverage-exemptions.toml`. See [Exemptions](tests/README.md#exemptions).

### Adding an outside action
Every workload deployed by default whose NetworkPolicies allow egress to public addresses (or that has no egress NetworkPolicy) must be listed in `tests/integration/persistence.toml` as an `[[outside]]` entry. The [outside-actions guard](tests/README.md#outside-actions) (`tests/unit/test_outside_actions.py`) fails otherwise.
1. If the workload only reads from public addresses or carries transport traffic (such as the Tailscale ingress or a model gateway with no stored external effect), add an `[[outside]]` entry with `writes = false`, a `reason`, and an `owner`.
2. If the workload performs outside actions (sending a message, making a payment, opening or updating a ticket, or any other stored effect outside the cluster), set `writes = true`, add a dedicated cluster test under `tests/integration/` that calls `check_once` from `tests/integration/outside_actions.py`, and name that test function in `test`.
3. If a change removes public egress from a workload, remove its stale `[[outside]]` entry in the same pull request.

### Declaring a breaking change
A change is breaking when an existing installation needs more than a normal deploy to keep working, or when it loses something on the way. Examples are a renamed chart value, a Secret that the operator must create, a workflow type that no longer runs, data that cannot be carried over, and a definition or an export that is refused from then on. Until the first release, an in-place edit of `0001_baseline` is breaking only when the import refuses the data that the old version exported.

1. Mark the pull request title with `!`. A footer `BREAKING CHANGE: <text>` in the description has the same effect. It starts a paragraph or follows other footers.
2. Add a directory `upgrades/<YYYY-MM-DD>-<slug>/`. [`upgrades/README.md`](upgrades/README.md) describes its files.

`scan-and-lint` fails when the pull request is marked as breaking and adds no entry. `release.py suggest` recognises the same marks. A `!` in the wrong place, as in `Feat!:`, fails too. A footer inside `<details>`, a code block or a quote does not count, because dependency bots copy upstream changelogs into the description. A mark on a commit of the branch does not count either, because the squash commit takes only the title and the description. If the mark is wrong, remove it and re-run the job; it reads the current title and description. An edit alone starts no run, but the merge queue checks the squash commit of each pull request in the same way.

The maintainer approves the entry by merging the pull request. The release notes of the next version copy its text. The first release has no such section, because nobody upgrades to it from an earlier release.

Entries are not kept forever:
- Before the first release commit, delete all of them. Only `upgrades/README.md` stays.
- After that, an entry may be deleted once the newest `v*` tag contains it. `scan-and-lint` refuses to delete it earlier, also while the first version is prepared but not tagged. The notes of the first release leave such entries out. If the change was reverted before a release commit contains the entry, rewrite the entry to say so. After that, add a new entry that says so.
- The content of a release is fixed from its release commit on, hours before its tag exists. From then on `scan-and-lint` refuses to change the entries it contains. To correct one, write a new entry.
- An entry that repeats a released one word for word is refused, and a copy of any existing entry does not count as the entry of a breaking change. The reviewer has to notice a copy with small edits.

### Database Migrations
Schema changes are forward-only Alembic revisions in `libs/db/agent_director_db/migrations/versions/`.
- Create one with `director-db revision -m "<message>" [--autogenerate]` against a database at head. It numbers the revision `NNNN_<slug>` (at most 32 characters, the `alembic_version` column width), links it to the current head, and rewrites `libs/db/agent_director_db/SCHEMA_HEAD`. Commit both.
- `SCHEMA_HEAD` is rewritten only by `director-db revision`; never edit it by hand. The worker image copies it to `/app/db_schema_head`. A worker starts polling Temporal only once `alembic_version` equals it; after that, a head change only makes it report not ready (expand-only migrations keep it compatible). Workers rolled back to an older image therefore stay not ready against a newer schema.
- Every revision's `downgrade()` raises. `helm rollback` does not undo a migration; restoring the pre-migration dump is the only rollback.
- Migrations are expand-only: a revision must stay compatible with the previous release's code, because workers of the previous release keep running during DDL. A contract step ships only in a release after no running code reads the dropped shape.
- Create tables as the owner role; default privileges grant every wide runtime role DML on them (a narrowed role gets only what its `tables` lists). Never grant ad hoc in a revision, and never name a runtime role yourself: `RUNTIME_ROLES` in `migrations/helpers.py` is the only source of runtime grantees. Use the helpers in `migrations/helpers.py` instead: `make_append_only` for append-only tables, `make_immutable_columns`, `create_view` (always `security_invoker`, `SELECT` only), `create_check_function` (grants `EXECUTE` to every runtime role), and `create_purge_project_function` with a frozen, foreign-key-safe table list for project-owned tables.
- The baseline and the first release. The schema is one revision, `0001_baseline`, built from one function per section (roles and privileges, identity, outside accounts and their areas, catalogue, spec, runs and audit, risk, OpenAPPA, the limits of every timestamp, purge functions).
  - Until the first `v*` release tag, `0001_baseline` is the only revision. A schema change edits it in place, together with its models and tests, and does not add a revision. A kind or dev database built from an earlier edit must be recreated: if the edit changed a role's grants, the runner refuses it with `RuntimeGrantsError`, otherwise it sees the same head and applies nothing.
  - A change that adds a runtime database role appends a `RuntimeRole(x_key, env_key, default, revision=...)` entry to `RUNTIME_ROLES` in `migrations/helpers.py`, adding the Zalando user to the chart and rendering the role's environment variable on the `db-migrate` initContainer. Each of the three arguments is a string literal or the name of a string constant in `helpers.py`, which `tests/unit/test_chart_contracts.py` reads without importing the module. A role without `tables` is wide: it gets what the app role gets. A role that needs less is narrowed with `tables=`, a mapping from revision id (in revision order) to a per-table mapping of table name to a tuple of grants (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) or revokes (`helpers.RevokePrivilege`). A string is a privilege on the whole table; `helpers.ColumnPrivilege("INSERT", ("id", "status"))` is a privilege on those columns only (`SELECT`, `INSERT` and `UPDATE`; `DELETE` cannot be limited to columns); `helpers.RevokePrivilege("UPDATE")` or `helpers.RevokePrivilege("UPDATE", ("col",))` revokes a previously granted whole-table or column privilege in a later revision (revokes in a revision apply before its grants, so a revision may narrow a whole-table privilege to specific columns in one step). A narrowed role gets no default privileges, no `SELECT` on views and no column `UPDATE` of an append-only table, only the net privileges merged across the applied revisions, plus schema `USAGE`, `SELECT` on `alembic_version`, `CONNECT` and `EXECUTE` on the CHECK functions. Every revision that introduces a narrowed role or changes a narrowed role's `tables` ends its `upgrade()` with `helpers.grant_narrowed_roles(op, revision)` (or calls it before a `DROP COLUMN`/`DROP TABLE` whose privileges it revokes in the same revision, because PostgreSQL refuses `REVOKE` on dropped objects), which runs the revokes and grants listed under `revision` once the tables and columns exist (and, for a role introduced in `revision`, `EXECUTE` on the CHECK functions that exist then). It refuses an empty revision or table listing, a privilege outside `TABLE_DEFAULT_PRIVILEGES`, one granted or revoked twice for a table (within a revision or across active revisions), a revoke of a privilege or column not granted by an earlier revision, a `ColumnPrivilege` with no column, a column listed twice (within a revision or across active revisions), a column-scoped entry outside `COLUMN_PRIVILEGES`, a privilege that `make_append_only` or `make_delete_guarded` takes away from a protected table, and any revision entry listed before its role's introducing revision in `tables` (`test_every_entry_names_a_packaged_revision` also checks revision ancestry for all packaged roles). A table added later is not readable by a narrowed role until a revision lists it under its revision id in `tables` and calls `grant_narrowed_roles(op, revision)`, and a column added to a table that is limited to columns stays out of reach until a revision adds a `ColumnPrivilege` for it under its revision id: write the columns out, never compute "every column but". Every `REVOKE` and every CHECK function grant names every listed role, wide or narrowed. Because `tables` is keyed by revision, before a pending revision runs the runner judges an existing or restored database against the merged listings of its applied revisions only, and `migrations/env.py` checks each applied revision inside its own transaction.
  - The runner compares what every runtime role holds with the expected-privilege constants in `migrations/helpers.py` (`runtime_grants`) and refuses any difference with `RuntimeGrantsError`, so every deploy exits 1 until the constants match what the revision grants. A revision that grants a wide runtime role anything new, or that adds a wide runtime role, updates the constants in the same change (`TABLE_DEFAULT_PRIVILEGES`, `SEQUENCE_DEFAULT_PRIVILEGES`, `APPEND_ONLY_REVOKED_PRIVILEGES`, `DELETE_GUARDED_REVOKED_PRIVILEGES`, `VIEW_PRIVILEGES`, `ALEMBIC_VERSION_PRIVILEGES` and `expected_relation_privileges`), and `runtime_grants` when the privilege is of a kind it does not compare. The `tables` entry of a narrowed role is itself the expectation, so it needs no constant, and a narrowed role, the probe role and a role that its revision has not introduced yet are also refused for membership of another role, for owning an object, for a privilege on an object another role owns, for a privilege that another role granted, for default privileges that are not limited to a schema, for a role attribute (`SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, `REPLICATION`), for a `session_replication_role` setting other than `origin`, for any privilege on the database or on `public` but `CONNECT` and `USAGE`, for any other grant by name that the queries do not compare (other schemas, types, languages, parameters, tablespaces) and for anything granted to `PUBLIC` in `public` that is not an extension member. `test_runtime_grants.py::test_a_migrated_database_has_no_gap` fails until they match.
  - The columns a revision makes updatable on an append-only table (the `allowed_update` of `make_append_only`) go in `APPEND_ONLY_UPDATE_COLUMNS`, and the revision reads them back with `helpers.update_columns(table, [revision])`. A later revision that calls the helper again for the same table names every revision whose columns it means.
  - Every entry of `RUNTIME_ROLES`, `APPEND_ONLY_TABLES`, `DELETE_GUARDED_TABLES` and `APPEND_ONLY_UPDATE_COLUMNS` names the revision that introduced it. Give a new entry the id of its own revision, never an older one: before the backup and the DDL the runner applies only the entries of the revisions the database holds, so an entry with an older id makes every existing database fail its upgrade. After the DDL all entries apply, so a revision that does not do what its entry says fails there. `test_runtime_grants.py` upgrades a database across a revision that adds each kind of entry.
  - A new append-only table goes in `APPEND_ONLY_TABLES`, and a new delete-guarded table in `DELETE_GUARDED_TABLES`, in the same change, with the revision's id. The runner treats every listed table as protected and refuses one whose triggers are missing or disabled (`ProtectionTriggerError`). `test_runtime_grants.py::test_the_lists_match_what_the_baseline_protected` fails when a list and the helpers' registrations differ.
  - `libs/db/tests/unit/test_revision_fingerprints.py` upgrades a fresh database one revision at a time and compares a hash of what each revision adds to the catalog (functions, triggers, constraints, indexes, views, columns, grants) with `libs/db/tests/unit/fixtures/revision_fingerprints.txt`. Before the first release, a schema or helper edit that changes `0001_baseline` fails it; regenerate the line with `pytest libs/db/tests/unit/test_revision_fingerprints.py --update-revision-fingerprints` and commit the fixture. The option rewrites only revisions that are not in `RELEASED_REVISIONS` in that file. A new revision needs its line too: run the same command after `director-db revision`. Editing `RUNTIME_ROLES` changes the baseline line on purpose.
  - From the first release on, `0001_baseline` and every released revision never change. A change ships as a new revision made by `director-db revision`. Growing `RUNTIME_ROLES` after the first release needs a new revision that grants the role on the existing objects.
- Identifiers and role names pass through the helpers' validation and quoting. `condition_sql` and function bodies are constants in the revision file. The allowed-update column lists (`APPEND_ONLY_UPDATE_COLUMNS`, which `0001_baseline` reads) and the lists of append-only and delete-guarded tables (`APPEND_ONLY_TABLES`, `DELETE_GUARDED_TABLES`) are constants in `migrations/helpers.py`. None of them is derived from the environment, `-x` arguments or CLI input, and after the first release the entry of a released table never changes.
- Schema conventions every table follows, each asserted by a helper in `libs/db/tests/unit/schema_asserts.py`:
  - Ids are `<prefix>-<cuid2>` text keys with an `id_format` CHECK, generated by `make_id`, with no database default. A new table needs its prefix in `contracts.uids` and its entry in `ids.TABLE_ENTITY`. A login and every column with the shape of a slug also carry the not-an-id CHECK, frozen as a literal in the revision.
  - Every row has `owner_id` (except `users`) and every `project_id` is the composite foreign key `(owner_id, project_id)`. A project-owned child references its parent through `(project_id, <parent>_id)`, and a table with nullable scope adds a CHECK that the reference is empty when the project is. Foreign keys are `ON DELETE RESTRICT`.
  - Enums are text with a named CHECK from `enums.py`. Every JSONB column is `JSONB(none_as_null=True)` with a `jsonb_typeof` CHECK and a validator registered with `register_config_schema` or `register_row_schema`. A Core or bulk writer calls `validate_row` first.
  - Generated columns use `Computed(..., persisted=True)`, because PostgreSQL 18 makes an omitted `persisted` a virtual column. A partial index states its `postgresql_where`, and `alembic check` does not compare predicates, CHECKs or generated expressions, so a test must.
  - A time is a `timestamptz` column. `Base` adds the CHECK `times_representable` over all of a table's times, so `infinity` and years Python cannot hold are refused. Add a new time column to `_TIME_COLUMNS` in `0001_baseline` (after the first release, the revision that adds the column replaces the table's CHECK). `test_representable_times.py` fails for a date, time or interval column of any type that the CHECK does not cover.
  - A text rule never uses `[:space:]`, `btrim` or a plain `lower()`, which depend on the locale or know only the space. Use `WHITESPACE_SQL`, `not_blank_sql` and `is_lowercase_sql` from `base.py`. A column with a contracts rule (the catalogue names and bodies, and the names of data areas and outside accounts) uses the pattern of `contracts.definitions`.
  - A table that needs a child row uses `make_min_children`, and passes its `id` to `make_immutable_columns`. An ordered list is a child table with a `position` that is `DEFERRABLE INITIALLY DEFERRED`, or a JSONB array whose order is the meaning.
  - A change that adds a table with a `project_id` adds it to the baseline's purge list (after the first release, a revision re-creates `agent_director_purge_project` through `create_purge_project_function`) and adds a seeder to `SEEDERS` in `libs/db/tests/unit/test_purge_completeness.py`, which fails until it does. A purge function takes the caller's `p_audit_id`, made with `make_id('audit')`.
  - A recency rule bounds the caller's time: the lower bound is `now()` (the transaction start) minus a named tolerance, and the upper bound is the statement time. A default-time insert in a long transaction therefore passes, and a time cannot be backdated to mature at once. An append-only table's recorded time uses `create_not_in_future_trigger`, and a table the records scope exports is then listed in `FUTURE_COLUMNS` in `yamlio/records.py`.
  - A trigger that looks up a referenced row raises `23503` when it does not find it. The foreign key is checked at the end of the statement, so treating a missing row as acceptable lets one statement write the two rows in the wrong order and skip the rule.
- Changing a trigger or function. A helper renders the DDL of every revision that calls it, so a helper edit changes a fresh install of an old revision and leaves migrated databases on the old DDL; `test_revision_fingerprints.py` fails on it. Either add a keyword to the helper whose default renders what every existing call rendered, or ship the change as a new revision (before the first release, edit `0001_baseline` and regenerate its fingerprint line). A new revision changes the catalog through these steps:
  - Function body: call the helper again with the new arguments, all of them, also those that do not change. Functions are `CREATE OR REPLACE`, so the new body replaces the old one in place. A helper that also creates the trigger does it with a plain `CREATE TRIGGER`, so write `DROP TRIGGER <table><suffix> ON <table>` before the call. For a body no helper renders, write `CREATE OR REPLACE FUNCTION public.<name>() ... SET search_path = pg_catalog, pg_temp` and keep the privilege rules above.
  - Trigger timing, event or function: write `DROP TRIGGER <table><suffix> ON <table>` and the new `CREATE TRIGGER` in the revision. A trigger is created with a plain `CREATE TRIGGER`, because `CREATE OR REPLACE TRIGGER` is refused for constraint triggers and a plain create keeps an accidental name collision an error. Replace a constraint trigger with `DROP TRIGGER` plus the new `CREATE CONSTRAINT TRIGGER`.
  - Removing a trigger: `DROP TRIGGER`; drop the function in the same revision once nothing else calls it.
  - A project-owned table list: re-create `agent_director_purge_project` as described above.
- Adding an id prefix. Add the prefix to `contracts.uids` and, for a table, to `ids.TABLE_ENTITY`. The prefix is also a schema change: the not-an-id CHECKs (`*_not_an_id`) and `subject_id_format` embed the registry as a frozen literal. One revision rewrites them (before the first release, edit `0001_baseline`):
  1. Before any `ALTER`, count the rows that already match `<prefix>-<id body>` in every not-an-id column and raise, naming each table and column, so the failure comes before the migration changes anything.
  2. Rewrite each CHECK in the revision (`DROP CONSTRAINT`, `ADD CONSTRAINT ... NOT VALID`, `VALIDATE CONSTRAINT`), using the predicate that `ids.not_an_id_sql` and `ids.first_party_id_sql` build from the new registry, frozen as a literal in the revision. The drop holds the table lock until the revision commits, so schedule it for a quiet window.
  3. Mark the pull request as breaking, and say in its entry under `upgrades/` (see [Declaring a breaking change](#declaring-a-breaking-change)) that a definition whose slug (or an integration's `provider`) matches `<prefix>-<id body>` no longer validates, because `contracts.Slug` is built from the same registry.
- Register a table's export fate in the same change. Add an `ExportKind` (or a record kind) to `libs/db/agent_director_db/yamlio/registry.py` with its natural key, column allowlist and a reason for every column left out, or list the table in `NOT_EXPORTED` with a reason. `test_export_import_definitions.py` fails for a table or column that is neither, and the round-trip tests must stay byte-identical. Never export by reflection: the allowlist is also the leakage control.
- Give every new column and every new allowed value a row in the seed (`seed_definitions.py` or `seed_records.py` in `libs/db/tests/unit/fixtures/`). The round-trip and restore tests see only what the seed holds. `test_seed_coverage.py` fails for a column that is NULL or has its default in every row, and for an allowed value that no row has, `true` and `false` included. List a value in `unseeded.toml` there, with the reason, only when no valid row can hold it. Build the CHECK of a value list with `TextEnum.check` or `enum_check`, because the test cannot read one written as plain SQL.
- `libs/db/tests/unit/test_migrations.py` runs `alembic check` at head and compares constraint definitions, index predicates and generated columns against a database built from the models (autogenerate cannot see them); `test_db_privileges.py` enforces the privilege model. Both run in the `db:test` Nx target.
- `libs/db` imports packages from its `[ops]` extra (`boto3`, `pyrage`, `cryptography`, `ruamel.yaml`) only inside the subcommand or hook that needs them. `cli.py` imports `backup` and `backup_crypto` inside the backup factory and `backup_set` inside the `backup` subcommands, so `agent_director_db.models`, `engine`, `migrate`, `locks`, `backup_types`, `digests` and `cli` import with only the base dependencies, and an up-to-date or fresh-install `upgrade` never loads them. `libs/db/tests/unit/test_ops_extra_isolation.py` blocks those packages in a subprocess and fails if a base module imports one.
