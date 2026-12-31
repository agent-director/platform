SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

MISE := mise
RUN := $(MISE) exec --
NX := $(RUN) pnpm exec nx
NX_PARALLEL ?= 3
NX_CI_TARGETS := lint,format-check,typecheck,test,build,pact-check,pact-verify
NX_PYTEST_PROJECTS := core,sandbox-exec,contracts,db,repo-tests
# Prek hooks whose checks are owned by cached Nx targets; `lint-residual` skips them in CI.
# Keep in sync with project.json targets (tests/unit/test_security_gates.py enforces parity).
NX_OWNED_HOOKS := ruff ruff-format biome typecheck pytest helm-lint kubeconform kube-linter checkov
# renovate: datasource=pypi depName=checkov
CHECKOV_VERSION ?= 3.4.15
# Public test recipient: dbMigrator.backupEncryption.recipients needs at least one entry, so every charts/platform render passes it.
PLATFORM_CI := -f charts/platform/ci/test-recipient-values.yaml
POLICY_CI := -f charts/image-policy/ci/test-images-values.yaml
# Every schema is in .schemas/, so lint needs no network and a kind without a schema is an error.
KUBECONFORM_FLAGS := -strict -summary -skip KataConfig -schema-location '.schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
# The mock tailnet's manifests. Each lint tool reads them in one run, so that a policy is matched to
# pods in another file. config.yaml and values.yaml in the directory are not manifests.
MOCK_TAILNET_MANIFESTS := tests/integration/tailnet/headscale.yaml tests/integration/tailnet/client.yaml tests/integration/tailnet/peer-policy.yaml
# Local folders that the Trivy scan of the repository skips. Not in trivy.yaml, which image scans also read.
TRIVY_REPO_SKIP_DIRS := .cache,.claude,.mise,.nx,.venv,hack,node_modules,apps/ui/node_modules,apps/ui/.cache,apps/ui/.next,.git
CLUSTER_NAME ?= platform-dev
KUBE_CONTEXT ?= $(if $(CLUSTER_NAME),kind-$(CLUSTER_NAME),)
KUBECONFIG := $(if $(CLUSTER_NAME),$(CURDIR)/.cache/clusters/$(CLUSTER_NAME)/kubeconfig,$(KUBECONFIG))
NAMESPACE ?= platform
RELEASE_NAME ?= platform
SUBSTRATE_NAMESPACE ?= agent-substrate
SUBSTRATE_RELEASE_NAME ?= agent-substrate
PROVIDER_NAMESPACE ?= $(NAMESPACE)
PROVIDER_RELEASE_NAME ?= postgres-operator
PROFILE ?= kind
MOCK_TAILNET ?= false
IMAGE_TAG ?= local
CADDY_IMAGE ?= ghcr.io/agent-director/caddy-tailscale:$(IMAGE_TAG)
PYTEST_ARGS ?=

export CLUSTER_NAME KUBE_CONTEXT KUBECONFIG NAMESPACE RELEASE_NAME SUBSTRATE_NAMESPACE
export SUBSTRATE_RELEASE_NAME PROVIDER_NAMESPACE PROVIDER_RELEASE_NAME PROFILE IMAGE_TAG CADDY_IMAGE MOCK_TAILNET

.PHONY: help setup typecheck build-frontend lint lint-residual format test pytest-unit pytest-unit-affected image-matrix nx-graph nx-affected nx-ci ci map quality-delta quality-panel test-gate dev-temporal replay-fixtures
.PHONY: cluster-up cluster-down check-cluster deploy image-policy-status mock-tailnet-down teardown test-integration pytest-integration
.PHONY: lint-helm lint-checkov lint-kubernetes lint-kube update-schemas check-schema
.PHONY: scan-iac scan-secrets scan-secrets-staged scan-image scan-local scan-mock-images actions-lock verify-actions-lock

help:
	@printf '%s\n' 'setup / typecheck / build-frontend / lint / format / pytest-unit' \
	  'cluster-up [CLUSTER_NAME=platform-dev] [REUSE_CLUSTER=true]' \
	  'deploy [CLUSTER_NAME=platform-dev] [PROFILE=kind|full] [DEPLOY_VALUES=<yaml>] [IMAGE_POLICY_VALUES=<absolute yaml>] [MOCK_TAILNET=true]' \
	  'image-policy-status [CLUSTER_NAME=platform-dev] (whether the image policy enforces, and what needs attention)' \
	  'mock-tailnet-down [CLUSTER_NAME=platform-dev] (removes the mock tailnet and its ingress)' \
	  'scan-mock-images (Trivy scan of the mock tailnet'"'"'s third-party images)' \
	  'test-integration [CLUSTER_NAME=platform-dev] (uses an existing cluster and the mock tailnet)' \
	  'teardown [CLUSTER_NAME=platform-dev] (owned local kind cluster only)'

setup:
	@mkdir -p .cache
	$(MISE) install --locked
	$(RUN) uv sync --locked --all-packages
	$(RUN) pnpm install --frozen-lockfile
	@if [[ "$${CI:-false}" != "true" ]]; then $(RUN) prek install; fi

typecheck:
	$(NX) run-many -t typecheck --parallel=$(NX_PARALLEL)

build-frontend:
	$(NX) run ui:build

lint:
	$(RUN) prek run --all-files

# Commit gates Nx does not own (whitespace/EOF/syntax, actions-lock, betterleaks, actionlint, hadolint).
lint-residual: scan-secrets
	$(RUN) prek run --all-files $(addprefix --skip ,$(NX_OWNED_HOOKS))

format:
	$(RUN) prek run ruff-format --all-files

test:
	$(NX) run-many -t test --parallel=$(NX_PARALLEL)

# Cached through Nx unless PYTEST_ARGS selects an ad-hoc run.
pytest-unit:
ifeq ($(strip $(PYTEST_ARGS)),)
	$(NX) run-many -t test -p $(NX_PYTEST_PROJECTS) --parallel=$(NX_PARALLEL)
else
	$(RUN) uv run --locked --no-sync pytest $(PYTEST_ARGS)
endif

# Pre-push gate: runs only Nx pytest projects affected since upstream/main (or origin/main).
pytest-unit-affected:
	MISE="$(MISE)" $(RUN) uv run --no-project tools/scripts/pytest_affected.py --projects "$(NX_PYTEST_PROJECTS)" --parallel "$(NX_PARALLEL)"

image-matrix:
	@$(RUN) uv run --no-project tools/scripts/images.py --format matrix

nx-graph:
	$(NX) graph --print

nx-affected:
	$(NX) affected -t $(NX_CI_TARGETS) --parallel=$(NX_PARALLEL)

# Every Nx-owned gate, exact-input cached (the CI path).
nx-ci:
	$(NX) run-many -t $(NX_CI_TARGETS) --parallel=$(NX_PARALLEL)

ci: nx-ci lint-residual

map:
	@mkdir -p .cache
	$(RUN) ripwire . --legend=dict --top-k=25

quality-delta:
	@mkdir -p .cache
	$(RUN) ripwire . --quality-delta --legend=dict

quality-panel:
	@mkdir -p .cache
	$(RUN) ripwire . --quality-panel --ignore-tests --limit=15 --legend=dict

test-gate:
	@mkdir -p .cache
	$(RUN) ripwire . --test-gate --legend=dict

dev-temporal:
	@mkdir -p .cache/temporal
	$(RUN) temporal server start-dev --ip 127.0.0.1 --port 7233 --ui-port 8233 --db-filename .cache/temporal/dev.db

# Rewrites apps/core/tests/unit/fixtures/*_history.json after an intentional workflow change.
replay-fixtures:
	$(RUN) uv run --locked --no-sync python apps/core/tests/regenerate_replay_fixtures.py $(REPLAY_ARGS)

.PHONY: contracts-export pact-verify
# Rewrites libs/contracts/openapi and the UI's generated types after a change to the
# route manifest, its models or the examples.
contracts-export:
	$(NX) run contracts:export-api
	$(RUN) pnpm --filter platform-ui run contracts:types

# Replays the committed UI Pact contract against the Unified API.
pact-verify:
	$(NX) run core:pact-verify

cluster-up:
	./tools/scripts/deploy.sh cluster-up

cluster-down: teardown

check-cluster:
	./tools/scripts/deploy.sh check-cluster

deploy:
	./tools/scripts/deploy.sh deploy

# Make turns every exit status into 2. Call the script itself to tell report mode from a problem.
image-policy-status: check-cluster
	$(RUN) uv run --locked python tools/scripts/image_policy.py status $(if $(CLUSTER_NAME),--kind) --context "$(KUBE_CONTEXT)"

mock-tailnet-down: check-cluster
	$(RUN) uv run --locked python tools/scripts/mock_tailnet.py down --context "$(KUBE_CONTEXT)"

teardown:
	./tools/scripts/teardown.sh "$(CLUSTER_NAME)"

test-integration:
	./tools/scripts/test-integration.sh "$(CLUSTER_NAME)" $(PYTEST_ARGS)

pytest-integration: check-cluster
	$(RUN) uv run --locked pytest tests/integration/ -n 0 --basetemp=.cache/pytest/tmp-integration $(PYTEST_ARGS)

lint-helm:
	@$(RUN) helm lint charts/platform $(PLATFORM_CI)
	@$(RUN) helm lint charts/platform -f charts/platform/values-kind.yaml $(PLATFORM_CI)
	@$(RUN) helm lint charts/agent-substrate
	@$(RUN) helm lint charts/postgres-operator-rbac
	@$(RUN) helm lint charts/image-policy $(POLICY_CI)
	@$(RUN) helm lint charts/image-policy -f charts/image-policy/values-kind.yaml $(POLICY_CI)
	@$(RUN) helm template platform charts/platform --namespace platform $(PLATFORM_CI) > /dev/null
	@$(RUN) helm template platform charts/platform --namespace platform -f charts/platform/values-kind.yaml $(PLATFORM_CI) > /dev/null
	@$(RUN) helm template agent-substrate charts/agent-substrate --namespace agent-substrate > /dev/null
	@$(RUN) helm template postgres-operator-rbac charts/postgres-operator-rbac --namespace platform > /dev/null
	@$(RUN) helm template image-policy charts/image-policy --namespace image-policy $(POLICY_CI) > /dev/null
	@$(RUN) helm template image-policy charts/image-policy --namespace image-policy -f charts/image-policy/values-kind.yaml $(POLICY_CI) > /dev/null

update-schemas:
	$(RUN) uv run --locked tools/scripts/update-crds.py all
	$(RUN) uv run --no-project tools/scripts/update-kubernetes-schemas.py

lint-checkov:
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework helm -d charts/platform --var-file charts/platform/ci/test-recipient-values.yaml --config-file .checkov.yaml --quiet --compact
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework helm -d charts/agent-substrate --config-file .checkov.yaml --quiet --compact
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework helm -d charts/postgres-operator-rbac --config-file .checkov.yaml --quiet --compact
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework helm -d charts/image-policy --var-file charts/image-policy/ci/test-images-values.yaml --config-file .checkov.yaml --quiet --compact
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework helm -d charts/platform --var-file charts/platform/values-kind.yaml --var-file charts/platform/ci/test-recipient-values.yaml --config-file .checkov.yaml --quiet --compact
	env -u http_proxy -u https_proxy -u all_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
	  $(RUN) uvx "checkov@$(CHECKOV_VERSION)" --framework kubernetes $(addprefix -f ,$(MOCK_TAILNET_MANIFESTS)) --config-file .checkov.yaml --quiet --compact

lint-kube: lint-kubernetes

lint-kubernetes:
	$(RUN) helm template platform charts/platform --namespace platform $(PLATFORM_CI) | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) helm template platform charts/platform --namespace platform -f charts/platform/values-kind.yaml $(PLATFORM_CI) | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) helm template agent-substrate charts/agent-substrate --namespace agent-substrate | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) helm template postgres-operator-rbac charts/postgres-operator-rbac --namespace platform | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) helm template image-policy charts/image-policy --namespace image-policy $(POLICY_CI) | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) helm template image-policy charts/image-policy --namespace image-policy -f charts/image-policy/values-kind.yaml $(POLICY_CI) | $(RUN) kube-linter lint - --config .kube-linter.yaml
	$(RUN) kube-linter lint $(MOCK_TAILNET_MANIFESTS) --config .kube-linter.yaml

check-schema:
	$(RUN) helm template platform charts/platform --namespace platform $(PLATFORM_CI) | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) helm template platform charts/platform --namespace platform -f charts/platform/values-kind.yaml $(PLATFORM_CI) | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) helm template agent-substrate charts/agent-substrate --namespace agent-substrate | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) helm template postgres-operator-rbac charts/postgres-operator-rbac --namespace platform | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) helm template image-policy charts/image-policy --namespace image-policy $(POLICY_CI) | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) helm template image-policy charts/image-policy --namespace image-policy -f charts/image-policy/values-kind.yaml $(POLICY_CI) | $(RUN) kubeconform $(KUBECONFORM_FLAGS)
	$(RUN) kubeconform $(KUBECONFORM_FLAGS) $(MOCK_TAILNET_MANIFESTS)

# Trivy applies --helm-values to every chart, and the schemas of agent-substrate, postgres-operator-rbac and
# image-policy reject the platform's keys, so each is scanned on its own (the first run skips their templates
# with a warning).
scan-iac:
	$(RUN) trivy fs --config trivy.yaml --scanners misconfig,secret --skip-dirs $(TRIVY_REPO_SKIP_DIRS) --helm-values charts/platform/ci/test-recipient-values.yaml .
	$(RUN) trivy fs --config trivy.yaml --scanners misconfig,secret charts/agent-substrate
	$(RUN) trivy fs --config trivy.yaml --scanners misconfig,secret charts/postgres-operator-rbac
	$(RUN) trivy fs --config trivy.yaml --scanners misconfig,secret --helm-values charts/image-policy/ci/test-images-values.yaml charts/image-policy

scan-secrets:
	$(RUN) betterleaks git . --revision=HEAD --redact --config .betterleaks.toml

scan-secrets-staged:
	git diff --cached --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ | $(RUN) betterleaks stdin --git-diff --redact --config .betterleaks.toml
	@tmp="$$(mktemp -d)"; trap 'rm -rf "$$tmp"' EXIT; \
	mkdir -p "$$tmp/staged"; \
	git diff --cached --no-renames --numstat -z --diff-filter=AMT > "$$tmp/numstat.z"; \
	count=0; \
	prefix=$$'-\t-\t'; \
	while IFS= read -r -d '' record; do \
	  [[ "$$record" == "$$prefix"* ]] || continue; \
	  path="$${record#"$$prefix"}"; \
	  if [[ "$$path" == */* ]]; then mkdir -p "$$tmp/staged/$${path%/*}"; fi; \
	  git cat-file blob ":0:$$path" > "$$tmp/staged/$$path"; \
	  count=$$((count + 1)); \
	done < "$$tmp/numstat.z"; \
	if [[ "$$count" -gt 0 ]]; then \
	  $(RUN) betterleaks fs "$$tmp/staged" --redact --config .betterleaks.toml; \
	fi

TRIVY_IMAGE_FLAGS ?=

scan-image:
	MISE="$(MISE)" TRIVY_IMAGE_FLAGS="$(TRIVY_IMAGE_FLAGS)" ./tools/scripts/scan-images.sh scan-image "$(IMAGE_REF)"

scan-local:
	MISE="$(MISE)" ./tools/scripts/scan-images.sh scan-local "$(IMAGE)"

# The mock tailnet's third-party images get the same thresholds as the repository's own, and
# no scan evidence: a directory that is set for the first image is not empty for the second.
# A scan covers one platform, so each platform of a listed image is scanned by its own digest.
scan-mock-images:
	unset SCAN_EVIDENCE_DIR SCAN_EVIDENCE_COMMIT; \
	images="$$($(RUN) uv run --locked --no-sync python tools/scripts/mock_tailnet.py images)" || exit 1; \
	[[ -n "$$images" ]] || { printf '%s\n' 'ERROR: no image listed for the mock tailnet' >&2; exit 1; }; \
	for image in $$images; do \
	  refs="$$($(RUN) crane manifest "$$image" | $(RUN) jq -r --arg image "$$image" ' \
	    if has("manifests") then .manifests[] \
	      | select((.platform.os == "unknown" and .annotations["vnd.docker.reference.type"] == "attestation-manifest") | not) \
	      | ($$image | sub("@.*"; "")) + "@" + .digest \
	    else $$image end')" || exit 1; \
	  [[ -n "$$refs" ]] || { printf 'ERROR: no platform found for %s\n' "$$image" >&2; exit 1; }; \
	  for ref in $$refs; do \
	    $(MAKE) --no-print-directory scan-image IMAGE_REF="$$ref" || exit 1; \
	  done; \
	done

actions-lock:
	gh actions-lock --ignore-local-actions

verify-actions-lock:
	gh actions-lock --verify --ignore-local-actions

.PHONY: image-inventory-check
# Checks the format only: no registry, chart or signature is read.
image-inventory-check:
	$(RUN) uv run --locked tools/scripts/image_inventory.py check
