# ADR 009: Release and Promotion

## Status
Accepted. The pipeline is implemented and unit-tested. Several of its mechanics can only run once the workflows are on `main`, so they are unexercised. The Consequences section lists them. A failure in one of them stops a release and does not publish a bad one. The `release` environment is the exception to that, because GitHub creates a missing environment without protection, so `resolve` checks it first.

## Context
Before this decision the repository had no release. Its version fields disagreed (`0.1.0`, `0.1.1`, `1.0.0` and `1.0.1`), no image carried a version, and nothing tied an image to the commit it was built from.

A release must turn one verified commit on `main` into a single platform version `X.Y.Z`. Every image, chart, package, git tag and the GitHub Release must carry it. Several constraints shape how:

- The merge queue lands up to five pull requests in one push to `main`. A push-level build is keyed to the head of that batch, not to each commit in it.
- A token from a fork pull request cannot upload SARIF reports, and a token that can create tags must not be reachable from code that a pull request controls.
- GHCR packages start private, and there is no API to make them public.
- A repository ruleset can protect tags, but not Release notes, and not GHCR tags.
- A job that holds a write token must not run code it did not check out from a trusted ref.

## Decision

### Versions
The platform has one version, `X.Y.Z`, in lockstep. It is in both charts (`version` and `appVersion`), every uv workspace member and the root `pyproject.toml`, the root `package.json`, every pnpm workspace package, `uv.lock`, the git tag and every released image tag. Version files are discovered, never listed, so a new package is covered automatically. `tests/unit/test_version_parity.py` fails CI when one differs. Everything starts at a `0.0.0` baseline, so the first release, `0.0.1`, goes through the whole flow. Only strict `X.Y.Z` is accepted. There are no prereleases, no floating tags, and no chart publication to an OCI registry. The upstream version of the substrate images is not a platform version. It is recorded in the label `io.agent-director.upstream-version` and the chart annotation `agent-director.io/upstream-version`, and the substrate images get the extra tag `<upstream>-platform.X.Y.Z`.

Chart image tags default to empty and resolve to `.Chart.AppVersion`. The tag that a chart installs is therefore the version it was released with.

### Two phases
Prepare and promote are separate workflows, so that the tag's tree matches the tag. Tagging first and bumping the files later would put `vX.Y.Z` on a commit that still says the old version.

`release-prepare.yml` opens a draft pull request with a GitHub-signed commit that bumps the version files (one GraphQL `createCommitOnBranch` call on `release-prep/X.Y.Z`). A human marks it ready, which starts the full CI. The commit must be exactly what `release.py bump` produces from its parent: the same bytes, the same set of version files, the same file modes, and a `uv.lock` that differs only in the versions of workspace packages. No other change can travel in a release pull request.

`release-promote.yml` runs `resolve`, `verify` and `promote`. It never builds. Promote is a manual dispatch, not an automatic step on merge, because releases are rare and a flaky kind run should be re-dispatched without a new commit.

### First-parent resolution
Promote is dispatched from `main` and finds the release commit itself: the first-parent commit of `refs/remotes/origin/main` that set every version to `X.Y.Z` while its parent did not. `main` may have moved on. A model with a human-pushed immutable `release/X.Y.Z` branch was considered and not adopted. That model exists for pipelines that build inside the release run and so need the workflow's commit to equal the release commit. Our promote builds nothing.

### Single build, scan, then attest
Each image is built once, on the push to `main`, by `_build-scan-push.yml`. That workflow is the attestation signer. It pushes the image with an SBOM, max-mode provenance and the label `org.opencontainers.image.revision=<commit>`. It scans the pushed digest. Only then does the `attest` job, which has no checkout, run `actions/attest` on that digest, with `create-storage-record: false`. Pull request and merge-queue runs build, load and scan with no write permission.

Every first-parent commit in `before..after` of a push is built, because of merge-queue batching. A build is tagged `:<commit>`. The `workflow_dispatch` push path is removed, so only push-event runs write `:<sha>` tags.

An attestation records the head of the batch as its source, not the commit of the image. Promote therefore binds an image to the release commit with three checks. The revision label must equal the release commit. The attestation must name this exact image and digest, because `gh` matches the digest only. Its trigger must be `push`, its source commit must lie on the first-parent history of `main`, and the release commit must be that source commit or an ancestor of it. Every check looks at the same attestation, so two attestations that each pass half of the checks do not pass together.

In addition to SLSA build provenance (`https://slsa.dev/provenance/v1`), `attest` signs two Trivy-produced statements on each pushed digest before provenance, so any image with provenance also carries both: an SPDX 2.3 SBOM (`https://spdx.dev/Document/v2.3`) and a scan result (`https://cosign.sigstore.dev/attestation/vuln/v1`) recording that the build-time scan passed the repository's vulnerability and secret gates. Release verification checks all three statements and their predicate contents on the same attestation entry, refusing a missing SBOM or scan statement, a failed or inconsistent gate result, an empty SBOM, or a predicate that names a different image, digest, or release commit.

The attested build restores no cache: no `cache-from`, no `actions/cache`, no mise cache, a fresh vulnerability database, and `cache-binary: false` on the Buildx setup action. Other jobs on `main` can write the shared cache scope, and `attest` would otherwise sign whatever a poisoned entry produced. The build of the head of the push still writes the BuildKit cache, so pull request builds stay warm. Builds of the earlier commits of a batch do not, because they would write the same scope. The `setup` job of a push saves the vulnerability database directory with `actions/cache/save` so that pull requests can restore it. It restores nothing itself, and no step of the signing workflow uses a cache action.

### Apps, federation and the tag ruleset
Two private GitHub Apps do the privileged work, and both authenticate with GitHub Actions OIDC workload federation through `actions/create-github-app-token`. No private key is stored anywhere.

- The prepare App has Contents and Pull requests write. Its federation policy trusts only `release-prepare.yml` on `main`, in the main-only `release-prepare` environment. It is not a bypass actor of the tag ruleset, so it can never create a `v*` tag.
- The release App has Contents and Workflows write. Its policy trusts only `release-promote.yml` on `main`, in the `release` environment. That environment needs a reviewer and allows `main` only. GitHub creates a missing environment with no protection, and the App's policy would then trust a job that nobody approved. So `resolve` reads `repos/<repo>/environments/release` through the API before it does anything else, with the `actions: read` permission it already holds. It decides from the parsed response and fails unless the environment has a `required_reviewers` rule with at least one reviewer and a `deployment_branch_policy` that is not null, which is how the API reports that every branch may deploy. It does not check which branches the policy allows or whether administrators can bypass it. `promote` also refuses an empty `RELEASE_APP_CLIENT_ID` in its first step, before any login or write. A ruleset on `refs/tags/v*` blocks creation, update, deletion and non-fast-forward, and this App is its only bypass actor. Approval of the environment therefore really gates the tag and the Release.
- Workflows write is required. Without it, both `gh release create --target` and `POST /git/refs` return 403 for a commit whose workflow files differ from the default branch, which is the normal case once `main` has moved on. Creating the tag first is no workaround.

A single App was rejected, because the unreviewed prepare environment would then hold tag authority. Stored private keys were rejected, because they are long-lived secrets to rotate. Federation is a public preview. If GitHub withdraws it, releases stop until the workflows change, and the fallback is a key stored only in the matching environment.

GHCR retag uses `GITHUB_TOKEN` with `packages: write`, granted to the promote job only. The release token is created after approval, only the step that runs `gh release create` receives it, and it never reaches an output, an environment file or an artifact.

### The workflow ref is the tool, the release commit is data
`release.py`, the scan policy and every workflow step that holds a write permission or an App token come from the workflow ref, checked out as `tool/`. The release commit, checked out as `release/`, is data. The one exception is `verify`, which runs the release commit's own setup, cluster and integration scripts, because they are part of what is released.

- In `verify`, no step uses `release/` before the last scan and the scan time are written. Otherwise the release commit's mise environment could shape the scan that is meant to use only the policy of the workflow ref.
- `verify` has `contents: read` and `packages: read` only, no job-level token, and no `GH_PAT` or `GITHUB_TOKEN` passed to `deploy.sh`, so no in-cluster pull secret is created. The registry login is a step of its own, in a variable that `deploy.sh` does not read.
- `resolve` and `promote` check out no release commit. Code from a release checkout never runs beside the write permissions or the OIDC token.
- The scan loop loads the image references into an array, reads nothing from its stdin, and writes the scan time only when as many scans passed as the plan has images.

### Artifacts are isolated from checkouts
Each downloaded artifact is unpacked into a fresh directory under `$RUNNER_TEMP`, never into the workspace or a checkout. Later steps read only the named files they expect, and require each to be a regular file, not a link. An artifact entry such as `tool/tools/scripts/release.py` would otherwise replace the code that runs with write permissions. This holds for the image plan, the exercised-image record, the vulnerability databases and the scan reports, and a contract test discovers every `download-artifact` step to enforce it.

### Exact refs
The main branch is always `refs/remotes/origin/main`, in `release.py` and in every workflow command. A bare `origin/main` is looked up in `refs/tags` first, so a tag of that name would replace the branch. Release tags are looked up as `commits/tags/vX.Y.Z` through the API, or `refs/tags/vX.Y.Z^{commit}` in git, never as a bare name under `commits/`. A branch named like the tag is not covered by the tag ruleset and could otherwise answer. HTTP 404 is the only answer that means a tag is absent.

### Pinned tools
Every `jdx/mise-action` step of the release, build and scan workflows sets an exact `version`, an input that Renovate's github-actions manager supports. `crane` and `gh` are pinned in `mise.toml`. The BuildKit builder is pinned by tag and digest in `_build-scan-push.yml` and in `_build-scan.yml`, so a pull request tests the builder that `main` signs. The SBOM generator, `docker/buildkit-syft-scanner`, is pinned the same way in the `sbom` input of the build that `main` signs, because BuildKit's default `stable-1` tag moves, and the build that `main` signs must not depend on a tag that moves. It is a `docker.io` image, so the builder's mirror applies to it. The pull request build attaches no SBOM. Nothing updates the BuildKit or SBOM generator pins automatically. CONTRIBUTING.md says how to bump them by hand.

### Retag with crane
`crane tag` re-points a tag at the same manifest bytes, so the SBOM and provenance stay bound to the digest. It would overwrite, so `release.py retag` first reads every planned tag. An absent tag is created, a tag with the same digest is left alone, and a tag with a different digest aborts before anything is written. A version tag is never re-pushed. Every tag is read again afterwards. On a resumed promote, `--latest` is passed only when `X.Y.Z` is the highest strict `v*` tag.

### Vulnerability gating
The pull request gate is unchanged and blocks library HIGH and CRITICAL findings and OS CRITICAL findings. Promote rescans every digest with a freshly downloaded database at the same thresholds, using the policy of the workflow ref. The approval must come within 24 hours of that scan, and the age check also rejects a scan dated in the future. After that, promote is dispatched again. A daily `image-security-scan.yml` scans the images of the head of `main` and of the newest release, uploads SARIF to code scanning, and keeps one `release-vulnerability` issue for fixable findings in the newest release.

### Release pull request bodies and CI skip directives
The repository squash-merges with the pull request title as the subject and the pull request body as the message. A body that contains `[skip ci]`, `[ci skip]`, `[no ci]`, `[skip actions]` or `[actions skip]`, or that ends with a `skip-checks: true` line, would make GitHub start no workflows for the push, and the images of that release would never be built. `release.py suggest --format markdown` turns the bracketed directives in commit subjects into the same words in parentheses, and CONTRIBUTING.md says never to put one in any pull request, because another pull request can land in the same push as the release commit. `release.py build-status` reports an unbuilt release commit as a hint to the operator and is never a gate. The recovery is the next version.

### Untrusted text
Commit subjects, registry labels, tool stderr and scan findings are untrusted. Text that reaches a log is printed on one line with control characters escaped, because the runner reads workflow commands from stderr as well as stdout. `suggest` wraps raw subjects in `::stop-commands::`. Text that reaches GitHub is placed in a Markdown code span, which stops mentions, issue links and autolinks. Values that flow into outputs are validated with full-match patterns, and an output value that contains a line break is rejected. No `run:` block contains a `${{ }}` expression. Values pass through `env:`.

### Roll-forward only, public packages
There are no maintenance branches and no backports. A fix ships in the next version. All GHCR image packages become public at the first release, as an operator step, and again for each package added later.

## Consequences
- **Positive:** `vX.Y.Z` names a commit whose files say `X.Y.Z`. Images are never rebuilt for a release, and a release verifies the digests that passed the scan and were attested. Signing is separated from repository code. Tag authority needs a human approval.
- **Negative:** Builds on `main` are cold, once per commit and image, so they are slower than cached builds. A release needs one person to mark the draft ready and another approval of `release`. With one maintainer, the approval is a deliberate confirmation, not a separation of duties.
- **Negative:** The release App can write workflow files, because GitHub requires that to tag an older commit. `main` stays protected by its ruleset, the token is created after approval, and only the step that creates the Release receives it.
- **Negative:** A promote run that waits for approval holds the `release` concurrency group, so it must be rejected or cancelled before another version is released. A cancelled Release Prepare can leave `release-prep/X.Y.Z` behind, because its cleanup runs only on failure. That branch must be deleted before the version is prepared again.
- **Negative:** A chart installed from `main` defaults to an image tag that may not exist or that is older than its templates. Docs tell users to install from a `vX.Y.Z` tag or to set the tag. The platform chart's schema accepts its four first-party images only from `ghcr.io/agent-director/`, so a mirror or a fork needs a schema change.
- **Negative:** GHCR tags stay writable by any job with `packages: write`, and Release notes can be edited by any credential with `contents: write`. Consumers are told to pull by digest and to verify the attestation and the revision label, and not to trust the notes' digest table.
- **Negative:** Attestations from a public repository go to the public Rekor log, which shows image names and digests before the packages are public. Buildx attestations are not reproducible across re-runs.
- **Negative:** Changing `update-crds.py` changes its SHA-256, so `khepri-deps/renovate` must be updated after the merge.
- **Unexercised until after merge:** App federation for both Apps, the App-signed `createCommitOnBranch` commit, tag creation through the ruleset, a merge-queue batch of two commits, and the SARIF upload without default code scanning setup. Each fails closed, so a failure stops a release and does not publish a bad one. The unit tests check these steps under stubs and fake runners only. The environment check of `resolve` is exercised only against stubbed API answers. What the live API returns for the `release` environment is first seen on the first dispatch.
