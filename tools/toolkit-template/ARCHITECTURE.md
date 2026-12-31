# Toolkit template

The toolkit template generates a repository that extends Agent Director. This document explains what such a repository contains, how the platform consumes it, and how to create and update one. It is written for developers who build a toolkit.

## What a toolkit ships

A toolkit is one Git repository that builds up to three artifacts (a toolkit may leave out one of the two images, see below):

| Artifact | Built from | How the platform uses it |
|----------|------------|--------------------------|
| Definitions | YAML files in `definitions/` | Ingested into the catalogue: integrations, logical models, instruction profiles, variants, agents, blocks and workflows |
| MCP server image | `src/<module>/mcp/`, `images/mcp/Dockerfile` | Started where the `kind` of its `integration` definition says, inside a sandbox (`sandbox_mcp`) or on the platform (`platform_mcp`), and spoken to over stdio |
| Nexus worker image | `src/<module>/nexus/`, `images/nexus/Dockerfile` | Run as a Temporal worker that serves a Nexus service to platform workflows |

The generated repository tests all three without a platform: the Nexus service runs against Temporal's test environment, a recorded workflow history guards workflow determinism, and the MCP server is exercised through an in-memory FastMCP client. An optional `make test-e2e` runs the worker on a local kind cluster with the platform deployed.

### One artifact instead of two

Two questions, `include_nexus` and `include_mcp`, both true by default, choose the artifacts. At least one must be true. Answering false leaves out everything that belongs to that artifact:

| Left out | Not rendered |
|----------|--------------|
| `include_nexus=false` | `src/<module>/nexus`, `tests/nexus`, `images/nexus`, `deploy/`, `scripts/record_history.py`, `scripts/e2e-kind.sh`, the `temporalio` and `nexus-rpc` pins, the worker console script, and the `record-history` and `test-e2e` targets |
| `include_mcp=false` | `src/<module>/mcp`, `tests/mcp`, `images/mcp`, the sample integration, the `fastmcp` pin, the server console script, the `snapshot-tools` and `check-tools` targets, the sample block's `integrations` entry, and the sample agent's tool entry |

The Makefile builds one list, `IMAGES`, and `build-image`, `scan-local`, `publish` and `print-image-names` loop over it. `print-image-names` prints `<name>-name=<image>` and `publish` writes `dist/<name>.digest` for the listed images only; the generated workflow reads those.

To change the answer later, run `copier update --data include_mcp=false` (or `include_nexus`, or `=true` to add one back). Template-owned files follow the new answer: the Makefile, `pyproject.toml`, `images/<name>/`, `deploy/` and `scripts/` are changed, deleted or restored. Your own files do not. After leaving an artifact out, delete by hand its `src/<module>/<name>` directory, its tests, and, for the MCP server, `tools.json`, the integration definition, the `integrations` entries that name it and its entries in agents' tool lists. A list left without entries must be written as `[]`. After adding one back, copy its `src/`, `tests/` and `definitions/` files from a fresh render, then run the `make` commands under "First run" in the README of that render.

## Definitions

Each file under `definitions/<kind>/` describes one item. The kinds are `integrations`, `logical_models`, `instruction_profiles`, `variants`, `agents`, `blocks` and `workflows`, and every directory is optional. Files start with `schema_version: 1`.

Definitions refer to one another by slug, never by identifier. An agent names its logical model with `logical_model: <slug>`, a block names its agent, and a workflow node names its block. A toolkit can also use definitions that it does not define, such as a model the platform provides. It declares them in `definitions/requires.yaml`:

```yaml
schema_version: 1
requires:
  logical_models: [platform-default]
```

An integration whose tool signs in to an outside service names that service in `provider`. Only a `platform_mcp` integration may do so, because the sandbox never holds a credential. The account is chosen when a project binds the tool; a toolkit never names one.

The platform resolves declared references against its catalogue when the toolkit is ingested. A reference that is neither defined in the toolkit nor declared is an error.

An agent names each tool it may call as `<integration>/<tool>@<major>`, for example `toolkit-core-fs/read_file@1`. The integration must be defined in the toolkit or declared in `definitions/requires.yaml`. The validator checks only that: it does not look for the tool or its major version. `platform/<tool>@<major>` names a tool the platform provides and needs no declaration. No such tool exists yet, and the validator does not report an unknown one. The slug `platform` is reserved, so no integration may use it and no block may require it.

### Tool versions

Every tool of the MCP server states its own version as `MAJOR.MINOR.PATCH` in `@mcp.tool(version="1.0.0")`, and agents name its major version. `make snapshot-tools` starts the server and writes what it offers to `tools.json`. `make check-tools` starts it again and fails when it cannot read the server's tools, when `tools.json` does not match them, or when the version of a tool does not fit the other releases. A tagged release runs the check before it publishes, and pushes no image when the check fails.

Both run `contracts.tool_list` from the platform commit that the repository was rendered from. [`libs/contracts/README.md`](../../libs/contracts/README.md#tool-versions) has the rules and their limits.

`tools.json` is committed for two reasons. A reviewer sees in the diff how a change alters what a model is told. And the file at each release tag is what later versions are compared with, without building or starting an old release.

The check reads the file at the `vMAJOR.MINOR.PATCH` tags of the repository. A commit is compared with every release in its history, also with a tag whose CI run failed. A commit with a release tag must also fit the releases of other branches. Two branches can pass on their own and clash at release time. The second one then needs a higher tool version, or, if the tag of the first one was refused and nothing was published for it, that tag is deleted.

A commit with a release tag must also fit the releases that are built on it, because their own check compares them with this commit. One with a higher number gives only a note: it normally came later, and a later mistake must not make an earlier release fail when its check is repeated. Git cannot tell this from an old commit that is tagged after the release built on it. CI then publishes, so create such a tag locally, run the check on that commit, and only then push the tag. Do not push it when the note names a published release.

A release without the file is skipped, so a toolkit that adds the file later is checked from then on. A tag whose `tools.json` cannot be read stops the check, unless it is a release that gives only a note. If nothing was published for that tag, delete it. If something was, for example because the file had another purpose then, leave the tag out in the loop of `check-tools` in your Makefile. Copier merges updates with that change. Whoever repeats the check elsewhere leaves the tag out too.

The platform does not trust `tools.json`. It comes from the same people as the server, and nothing ties it to the image that was published. Only a list read from the image itself shows what the image offers. A passed CI run proves nothing to others either, because a toolkit can change or switch off its CI. `contracts.tool_list.conformance_problems` repeats the check from the lists alone.

### Two layers of validation

1. `contracts.validate` is authoritative. It checks every file against the platform's Pydantic models, including the credential guard and the limits, then checks that every slug reference resolves. `make validate-definitions` runs it from the platform commit the repository was rendered from.
2. The JSON Schemas exported from the same models are a partial, structural pre-check. They give editors autocomplete (each sample file starts with a `# yaml-language-server` comment) and let `check-jsonschema` catch most structural mistakes. They cannot express cross-file references, unique slugs, the credential guard or the value scan, so passing them proves little on its own. `definitions/requires.yaml` is checked by the first layer only.

Both layers use the platform commit that the repository was rendered from. The Makefile holds it as `CONTRACTS_REF`, and `copier update` refreshes it, so a later change to the published schemas cannot change what your CI accepts. To validate against a different version, or from a local platform checkout, override the defaults:

```sh
make validate-definitions \
  CONTRACTS_SPEC="agent-director-contracts @ git+ssh://git@github.com/agent-director/platform.git@<commit>#subdirectory=libs/contracts" \
  SCHEMA_BASE="file:///path/to/platform/libs/contracts/schemas/v1"
```

`make snapshot-tools` and `make check-tools` use `CONTRACTS_SPEC` too.

Always run the validator as `python -P -m contracts.validate`, as the Makefile does. Without `-P`, Python imports modules from the directory being validated.

### Trust boundary

Definitions are untrusted input. A third-party toolkit supplies commands, inline scripts and endpoint URLs that the platform later executes or contacts, so the models reject credentials, plain-HTTP and IP-literal endpoints, and oversized values, and the platform applies its own network policy on top. The `command` and `inline_script` of a block, and the `command` of a `sandbox_mcp` integration, run inside the platform's sandbox, never in a platform process. The `command` of a `platform_mcp` integration runs on the platform. A check of a release may also start the `command` of an integration once, in a container without network, so it must start without network or credentials. Do not put secrets in a definition: the validator rejects keys that look like credentials and values that look like well-known tokens.

## Images

The images are built in two stages from a digest-pinned public Python base image. The runtime stage holds only the virtual environment, carries no `pip`, and runs as user `65532:65532`. The images are meant to run with a read-only root filesystem and all capabilities dropped, with `HOME` and `TMPDIR` set to `/tmp`. Whatever runs them must mount a writable `/tmp` with a size limit, such as an `emptyDir` or a tmpfs. The images keep none of their own files in `/workspace`: it is the shared volume of a task and may be mounted read-only. `.dockerignore` and explicit `COPY` lines keep the Git history, environment files, test code and Copier answers out of the layers.

The optional `make test-e2e` runs the worker on a local kind cluster next to the platform's `temporal-dev` service. It needs `PLATFORM_DIR=<platform checkout>` and kind, kubectl, helm, docker, make, mise and temporal on the PATH. `deploy/kind/worker.yaml` gives the worker a network policy that allows egress only to the `temporal-dev` pods on port 7233 and to the `kube-dns` pods, and allows no ingress. This is a guard rail for a local test, not isolation. DNS stays open, so the worker can still resolve names and DNS can carry data out. The worker also has the whole Temporal namespace it connects to: Temporal's dev server has no per-task-queue access control, so the worker can start, signal or terminate any workflow in that namespace, not only its own.

`make build-image` tags them `<image_registry>/<project_slug>-nexus:<VERSION>` and `<image_registry>/<project_slug>-mcp:<VERSION>`, and labels them with `org.opencontainers.image.source` set to the repository URL. `VERSION` is `dev` or a release tag `vMAJOR.MINOR.PATCH`, and nothing else is accepted. `make scan-local` runs Trivy over both images and fails on a HIGH or CRITICAL finding that has a fix. A finding in the base image is fixed by a template update that moves the digest. Until that update exists, the scan keeps failing: there is no list of accepted findings. The scan refuses a `.trivyignore`, `trivy-secret.yaml` or `trivy.yaml` file and every exported `TRIVY_*` variable except `TRIVY_CACHE_DIR`, because they could hide a finding without the result saying so. It needs `trivy-image-secrets.yaml`, which turns off the paths that Trivy leaves out of its secret scan by default, and it also fails when Trivy logs that it could not read something in an image. `make publish` refuses `VERSION=dev`, builds and scans the images by running `build-image` and `scan-local` first, so nothing unscanned is pushed, then pushes them. Before the first push it removes the digest files of an earlier publish, and afterwards each digest is in `dist/nexus.digest` and `dist/mcp.digest`. The Makefile is not run in parallel (`.NOTPARALLEL`), which keeps that order.

The sample integration names its image in `transport.image`, as `<image_registry>/<project_slug>-mcp` with no tag or digest. A definition is committed before its image is built, so it cannot hold a digest, and the name proves nothing about what the image holds. Whoever publishes to another `REGISTRY` changes `image` too.

## Generated CI

`.github/workflows/ci.yml` is a thin wrapper over the Makefile. Pull requests and pushes to `main` run `make check` and a secret scan. The workflow file is copied unchanged and cannot depend on the answers, so the Makefile decides what `make check` covers: the lock check, the tests, definition validation and, with an MCP server, the check of its tools. A tag matching `v*` additionally runs `make publish`, which builds, scans and pushes the images.

- The workflow never uses `pull_request_target`, and its default permissions are read-only. Only the publish job can write packages, and it runs only for tags.
- Every action is pinned to a full commit SHA, and checkout does not persist credentials.
- The tag name reaches the shell only through an environment variable, and the Makefile rejects any version that is not `dev` or `vMAJOR.MINOR.PATCH`.
- Provenance attestations are made only on public repositories, because GitHub supports them on private repositories only with Enterprise Cloud.
- Publishing requires the tagged commit to be on the default branch, so a commit that never went through review cannot be published by tagging it.
- Protect `v*` tags with a tag ruleset so only maintainers can create or move them. A tag push publishes images.
- Running the publish job again for the same tag replaces the image behind the tag. Consumers should pin the digest, which the job logs and records in `dist/`. A failed release is best fixed with a new patch version.

## Template-owned and user-owned files

Copier merges template changes into your repository when you run `copier update`. Which side wins depends on who owns the file.

| Owner | Files | On `copier update` |
|-------|-------|--------------------|
| Template | `Makefile`, `pyproject.toml`, `prek.toml`, `renovate.json`, `.github/workflows/ci.yml`, `images/**`, `scripts/**`, `deploy/**`, `.gitignore`, `.dockerignore`, `.python-version`, `trivy-image-secrets.yaml`, `.copier-answers.yml` | Updated, and merged with your changes |
| You | `README.md`, `src/**`, `tests/**`, `definitions/**` | Created once; `src/`, `tests/` and `definitions/` are left out of every update |

`copier update` renders the template again and would bring back a user file that you deleted or renamed, so `copier.yml` excludes `src`, `tests` and `definitions` from updates. Four consequences:

- Files you delete or rename there stay deleted or renamed.
- New template files under those directories, such as a new sample test or definition, never reach an existing repository. Copy them from a fresh render if you want them.
- Your code does not follow API changes behind new pins. After an update, read the pin changes in `pyproject.toml` and fix your code by hand; `make test` shows what broke.
- An update also moves the platform commit that checks your definitions, and with it the definition rules. It never changes your files under `definitions/`, so run `make validate-definitions` after an update and correct what it reports by hand. A fresh render shows the current form.

`README.md` is still rendered by an update, and is recreated if you deleted it, because `pyproject.toml` names it as the package readme. An existing one is never overwritten. The `_skip_if_exists` setting in `copier.yml` also stops a second `copier copy` into the same directory from overwriting any of these files. To start without the sample definitions, answer `include_examples=false` when you create the repository: no `definitions/` tree is rendered.

`pyproject.toml` is shared. The template pins the packages it needs, and the generated repository's `renovate.json` leaves those pins alone, because they change only through `copier update`. Put your own runtime dependencies in the `toolkit` dependency group, in the block marked for them. The images install that group and leave out `dev`.

## Creating and updating a repository

```sh
uvx copier==9.19.1 copy --vcs-ref <commit> git+ssh://git@github.com/agent-director/platform.git <destination>
```

Use `gh:agent-director/platform` instead for anonymous access. Copier asks for the project name, slug, description, repository URL, image registry, schema location, which artifacts to include (`include_nexus`, `include_mcp`) and whether to include examples. Every answer is validated, and answers containing quotes, line breaks, `$` or other shell and YAML metacharacters are refused.

The slug becomes the Python distribution name, the package name (with hyphens replaced by underscores) and the image name. It must be 2 to 50 characters, start with a letter, use only lowercase letters and digits separated by single hyphens, and not be a Python keyword, a standard library module name (such as `email` or `platform`), a module of the tests (such as `conftest`) or the name of a package that the template creates, depends on directly or commonly pulls in (such as `pydantic`). Any other name that clashes with an installed package shows up as a failing `make lock` or `make test`. The default image registry is `ghcr.io/` followed by the lowercase owner in the repository URL.

First run, in `<destination>` (leave out `record-history` when `include_nexus` is false, and `snapshot-tools` when `include_mcp` is false):

```sh
git init -b main
make lock record-history snapshot-tools test validate-definitions
git add -A
git commit -m "feat: initial toolkit"
git remote add origin git@github.com:<owner>/<repository>.git
git push -u origin main
```

The first `make record-history` or `make test` of the Nexus service downloads Temporal's test server, so it needs network access. `make record-history` runs once: it refuses to overwrite a history unless you pass `FORCE=1`.

Then open the first pull request from a branch. The `uv.lock` file, the histories in `tests/nexus/histories/*.json` and `tools.json` must be committed: the images build from the lock file, the replay test needs a history, and `make check` fails without `tools.json`. `make tools` installs `prek` and `betterleaks` into `.cache/bin/` on macOS arm64, Linux x86_64 and Linux arm64 only. On another platform, put both binaries in `.cache/bin/` yourself.

To update later, from a clean branch:

```sh
uvx copier==9.19.1 update --vcs-ref <commit>
```

Resolve any conflicts, run `make lock snapshot-tools test validate-definitions` (without `snapshot-tools` when there is no MCP server), and commit the result. Check the pin changes against your code, as described above. Every tool needs a `version` first. If `tools.json` changed, run `make check-tools` after the commit, because new pins can change how a tool is described.

Always pass `--vcs-ref <commit>` to `copy` and `update`. Copier records the commit it rendered from in `.copier-answers.yml`, and the validator and the schemas come from that commit. Without `--vcs-ref`, Copier picks the newest `vMAJOR.MINOR.PATCH` tag of the platform, or the latest commit when there is no tag, and the commit you render from is then not the one you chose.

## How the template is organized

`copier.yml` at the root of the platform repository holds the questions and validators. It points Copier at `tools/toolkit-template/template`, so the platform repository itself is the template source and Copier can record and diff commits. Files in the template without templating have no `.jinja` suffix, so tools such as Hadolint, Ruff and Pyrefly check them as they are. `prek.toml.jinja` keeps the suffix on purpose: a file named `prek.toml` inside the platform repository would be read by the platform's own prek as a nested project and its hooks would run there.
