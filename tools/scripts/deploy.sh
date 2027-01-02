#!/bin/bash
# Shared local lifecycle contract. No command uses the caller's ambient context.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
run() { mise exec -- "$@"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# renovate: datasource=github-tags depName=zalando/postgres-operator extractVersion=^v?(?<version>.*)$
POSTGRES_OPERATOR_VERSION=2.0.3
# renovate: datasource=docker depName=kindest/node
KIND_NODE_IMAGE="kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"

CLUSTER_NAME=${CLUSTER_NAME-platform-dev}
KUBE_CONTEXT=${KUBE_CONTEXT:-${CLUSTER_NAME:+kind-$CLUSTER_NAME}}
if [[ -n "$CLUSTER_NAME" ]]; then
    # Never let kind update the user's global kubeconfig/current context.
    export KUBECONFIG="$ROOT/.cache/clusters/$CLUSTER_NAME/kubeconfig"
fi
NAMESPACE=${NAMESPACE:-platform}
RELEASE_NAME=${RELEASE_NAME:-platform}
SUBSTRATE_NAMESPACE=${SUBSTRATE_NAMESPACE:-agent-substrate}
SUBSTRATE_RELEASE_NAME=${SUBSTRATE_RELEASE_NAME:-agent-substrate}
PROVIDER_NAMESPACE=${PROVIDER_NAMESPACE:-$NAMESPACE}
PROVIDER_RELEASE_NAME=${PROVIDER_RELEASE_NAME:-postgres-operator}
PROFILE=${PROFILE:-kind}
MOCK_TAILNET=${MOCK_TAILNET:-false}
IMAGE_TAG=${IMAGE_TAG:-local}
WAIT_TIMEOUT=${WAIT_TIMEOUT:-600s}
# Platform release only: the schema migrator runs inside the unified-api pod, so this budget covers the lock wait,
# the pre-migration dump and the DDL. Helm's atomic mode must never be used here: a rollback after a migration runs
# old code on the new schema, so recovery is a restore from the pre-migration dump.
MIGRATION_WAIT_TIMEOUT=${MIGRATION_WAIT_TIMEOUT:-900s}
# The chart caps lockTimeoutSeconds + dumpBudgetSeconds at 420 s (the dump budget covers the dump, verification,
# encryption and upload), and the pod needs about a minute to start before the migrator runs.
MIGRATION_WAIT_FLOOR_SECONDS=480
READINESS_ATTEMPTS=${READINESS_ATTEMPTS:-120}
READINESS_INTERVAL=${READINESS_INTERVAL:-2}
KUBE_REQUEST_TIMEOUT=${KUBE_REQUEST_TIMEOUT:-15s}
SQL_PROBE_TIMEOUT=${SQL_PROBE_TIMEOUT:-15}
# The image policy lives in a release and a namespace of its own. IMAGE_POLICY_VALUES is an optional values file with
# an absolute path; IMAGE_POLICY_ALLOW_TAGS=true accepts a list of mutable tags on a cluster that CLUSTER_NAME does not name.
IMAGE_POLICY_RELEASE=image-policy
IMAGE_POLICY_NAMESPACE=image-policy
IMAGE_POLICY_VALUES=${IMAGE_POLICY_VALUES:-}
IMAGE_POLICY_ALLOW_TAGS=${IMAGE_POLICY_ALLOW_TAGS:-}
MOCK_NAMESPACE=mock-tailnet

PRIVATE_VALUES_FILE=
SUBSTRATE_VALUES_FILE=
KIND_VERIFY_CONFIG=
IMAGE_POLICY_DIRECTORY=
IMAGE_POLICY_ARGS=()
CONTRACT=
SUBSTRATE_HELM_ARGS=()
# Armed immediately before the platform helm upgrade and cleared when the normal flow reaches the substrate step.
SUBSTRATE_CATCHUP_ARMED=false
# True once this deploy starts to install the policy: from then on its status can explain a failure.
IMAGE_POLICY_STARTED=false
# What a deploy that stops now leaves in the live list, when that needs saying.
IMAGE_POLICY_NOTE=
# True when the pre-upgrade token rule check found the live rule missing, changed, or unreadable.
TOKEN_RULE_BROKEN_BEFORE=false
TOKEN_RULE_ERR_FILE=
BUCKET_ERR_FILE=
remove_private_files() {
    if [[ -n "$PRIVATE_VALUES_FILE" ]]; then rm -f "$PRIVATE_VALUES_FILE"; fi
    if [[ -n "$SUBSTRATE_VALUES_FILE" ]]; then rm -f "$SUBSTRATE_VALUES_FILE"; fi
    if [[ -n "$KIND_VERIFY_CONFIG" ]]; then rm -f "$KIND_VERIFY_CONFIG"; fi
    if [[ -n "$IMAGE_POLICY_DIRECTORY" ]]; then rm -rf "$IMAGE_POLICY_DIRECTORY"; fi
    if [[ -n "$TOKEN_RULE_ERR_FILE" ]]; then rm -f "$TOKEN_RULE_ERR_FILE"; fi
    if [[ -n "$BUCKET_ERR_FILE" ]]; then rm -f "$BUCKET_ERR_FILE"; fi
}
print_token_rule_broken_before() {
    if [[ "$TOKEN_RULE_BROKEN_BEFORE" == true ]]; then
        printf '%s\n' 'The token rule was not whole before this deploy: change temporal.access.generation in a second deploy.' >&2
    fi
}
cleanup_private_values() {
    local status=$?
    trap - EXIT
    # A signal during the catch-up still removes the private files and reports a broken pre-deploy rule.
    trap 'remove_private_files; print_token_rule_broken_before; exit 130' INT
    trap 'remove_private_files; print_token_rule_broken_before; exit 143' TERM
    # A failed platform release may already have moved RustFS to TLS, which breaks substrate snapshots until the
    # substrate release follows. Catch up before the files are removed; never on an interrupt. The status comes
    # first, so that it shows what made the deploy fail.
    if [[ "$status" -ne 130 && "$status" -ne 143 ]]; then
        if [[ "$status" -ne 0 ]]; then print_image_policy_status || true; fi
        catch_up_substrate || true
    fi
    if [[ "$status" -eq 0 && "$TOKEN_RULE_BROKEN_BEFORE" == true ]]; then
        status=1
    fi
    if [[ "$status" -ne 0 && -n "$IMAGE_POLICY_NOTE" ]]; then printf '%s\n' "$IMAGE_POLICY_NOTE" >&2; fi
    remove_private_files
    print_token_rule_broken_before
    exit "$status"
}
# A pod that the policy refuses never exists, so no list of pods shows the refusal. The status names what waits for one.
# The events also show a pod that a quota or another rule refused.
print_image_policy_status() {
    [[ "$IMAGE_POLICY_STARTED" == true ]] || return 0
    printf '%s\n' 'The status of the image policy follows; a pod that the policy refused never appears in a list of pods.' >&2
    image_policy_on_cluster status --kind >&2 || true
    printf '%s\n' 'Recent FailedCreate events of all namespaces follow; they also show refusals by a quota or another rule.' >&2
    kube get events --all-namespaces --field-selector reason=FailedCreate >&2
}
trap cleanup_private_values EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

load_application_settings() {
    # Parse only literal application settings. .env is data, never executable shell,
    # and cannot replace the caller's already-established lifecycle destination.
    APPLICATION_SETTINGS=$(run uv run --no-project python -c '
import json, os, pathlib, shlex, sys
allowed = ("GH_USER", "GH_PAT", "TAILSCALE_AUTH_KEY", "TAILSCALE_DOMAIN", "LANGFUSE_NEXTAUTH_SECRET", "LANGFUSE_SALT")
protected = {"CLUSTER_NAME", "KUBE_CONTEXT", "KUBECONFIG", "NAMESPACE", "RELEASE_NAME", "SUBSTRATE_NAMESPACE", "SUBSTRATE_RELEASE_NAME", "PROVIDER_NAMESPACE", "PROVIDER_RELEASE_NAME", "PROFILE", "KUBE_API_URL", "MOCK_TAILNET", "IMAGE_POLICY_VALUES", "IMAGE_POLICY_ALLOW_TAGS"}
values = {}
path = pathlib.Path(sys.argv[1])
if path.exists():
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        key = key.strip().removeprefix("export ").strip()
        if key in protected:
            raise ValueError("Lifecycle destination settings are forbidden in .env: " + key)
        if key not in allowed:
            continue
        if not separator:
            raise ValueError("Malformed application setting: " + key)
        words = shlex.split(value, comments=True)
        if len(words) > 1:
            raise ValueError("Application setting must be one literal value: " + key)
        values[key] = words[0] if words else ""
json.dump({key: os.environ.get(key, values.get(key, "")) for key in allowed}, sys.stdout)
' "$ROOT/.env")
}

ignore_real_tailnet() {
    # The mock's ingress must never hold a key or a name of a real tailnet.
    if run jq -e '.TAILSCALE_AUTH_KEY + .TAILSCALE_DOMAIN | length > 0' > /dev/null <<< "$APPLICATION_SETTINGS"; then
        printf '%s\n' 'MOCK_TAILNET=true: ignoring TAILSCALE_AUTH_KEY and TAILSCALE_DOMAIN; the ingress joins only the mock tailnet.'
    fi
    APPLICATION_SETTINGS=$(run jq '.TAILSCALE_AUTH_KEY = "" | .TAILSCALE_DOMAIN = ""' <<< "$APPLICATION_SETTINGS")
    unset TAILSCALE_AUTH_KEY TAILSCALE_DOMAIN
}

validate_value_option() {
    local expression="$1"
    local reserved='(^|,)[[:space:]]*(temporal|temporalDev|workers)([.]enabled)?[[:space:]]*='
    [[ ! "$expression" =~ $reserved ]] || fail 'PROFILE owns Temporal/worker switches; conflicting Helm value override rejected.'
    local substrate_port='(^|,)[[:space:]]*workers[.]substratePort[[:space:]]*='
    [[ ! "$expression" =~ $substrate_port ]] || fail 'SUBSTRATE_VALUES owns the substrate API port; conflicting workers.substratePort override rejected.'
}

validate_helm_options() {
    local index=0 option
    while [[ "$index" -lt "${#HELM_OPTIONS[@]}" ]]; do
        option=${HELM_OPTIONS[$index]}
        # Helm applies --set-file after every other option, so it could replace the mock's own values.
        # Its keys can be escaped, so no pattern recognises the harmless ones.
        if [[ "$MOCK_TAILNET" == true && ( "$option" == --set-file || "$option" == --set-file=* ) ]]; then
            fail 'MOCK_TAILNET=true does not allow --set-file; use a values file.'
        fi
        case "$option" in
            -f|--values|--set|--set-string|--set-json|--set-file)
                index=$((index + 1))
                [[ "$index" -lt "${#HELM_OPTIONS[@]}" && -n "${HELM_OPTIONS[$index]}" ]] || fail "Missing value for $option."
                if [[ "$option" != -f && "$option" != --values ]]; then validate_value_option "${HELM_OPTIONS[$index]}"; fi
                ;;
            --values=*) ;;
            --set=*|--set-string=*|--set-json=*|--set-file=*) validate_value_option "${option#*=}" ;;
            *) fail "Only Helm chart-value options are allowed; destination/transport option rejected: $option" ;;
        esac
        index=$((index + 1))
    done
}

usage() {
    printf '%s\n' \
        'Usage: tools/scripts/deploy.sh cluster-up|check-cluster|deploy [Helm options after --]' \
        'Set CLUSTER_NAME (defaults to platform-dev), NAMESPACE, RELEASE_NAME and PROFILE=kind|full.' \
        'Existing clusters require REUSE_CLUSTER=true and are not newly owned.' \
        'DEPLOY_VALUES and SUBSTRATE_VALUES optionally name Helm values files.' \
        'IMAGE_POLICY_VALUES optionally names a values file for the image policy chart (an absolute path), for example' \
        'additionalImages for an image that you built; the kind values and the generated list come after it.' \
        'IMAGE_POLICY_ALLOW_TAGS=true is required when CLUSTER_NAME is empty: the approved list then holds mutable tags.' \
        'MOCK_TAILNET=true deploys the Tailscale ingress of a kind cluster against a disposable control server' \
        'and ignores TAILSCALE_AUTH_KEY and TAILSCALE_DOMAIN; make mock-tailnet-down removes it.'
}

validate_name() {
    [[ "$2" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#2} -le 63 ]] || fail "$1 must be a DNS label."
}

validate_contract() {
    [[ -n "$KUBE_CONTEXT" ]] || fail 'Set CLUSTER_NAME or KUBE_CONTEXT explicitly.'
    if [[ -n "$CLUSTER_NAME" ]]; then
        validate_name CLUSTER_NAME "$CLUSTER_NAME"
        [[ "$KUBE_CONTEXT" == "kind-$CLUSTER_NAME" ]] || fail 'CLUSTER_NAME and KUBE_CONTEXT disagree.'
    fi
    for name in NAMESPACE RELEASE_NAME SUBSTRATE_NAMESPACE SUBSTRATE_RELEASE_NAME PROVIDER_NAMESPACE PROVIDER_RELEASE_NAME; do
        validate_name "$name" "${!name}"
    done
    [[ "$PROFILE" == kind || "$PROFILE" == full ]] || fail 'PROFILE must be kind or full.'
    [[ "$MOCK_TAILNET" == true || "$MOCK_TAILNET" == false ]] || fail 'MOCK_TAILNET must be true or false.'
    [[ "$MOCK_TAILNET" == false || -n "$CLUSTER_NAME" ]] || fail 'MOCK_TAILNET=true requires a kind cluster named by CLUSTER_NAME.'
    [[ "$READINESS_ATTEMPTS" =~ ^[1-9][0-9]*$ ]] || fail 'READINESS_ATTEMPTS must be positive.'
    [[ "$SQL_PROBE_TIMEOUT" =~ ^[1-9][0-9]*$ ]] || fail 'SQL_PROBE_TIMEOUT must be positive.'
    [[ "$MIGRATION_WAIT_TIMEOUT" =~ ^[1-9][0-9]*[smh]$ ]] || fail 'MIGRATION_WAIT_TIMEOUT must be a duration such as 900s.'
    local wait_seconds=${MIGRATION_WAIT_TIMEOUT%[smh]}
    case "${MIGRATION_WAIT_TIMEOUT: -1}" in
        m) wait_seconds=$((wait_seconds * 60)) ;;
        h) wait_seconds=$((wait_seconds * 3600)) ;;
    esac
    (( wait_seconds >= MIGRATION_WAIT_FLOOR_SECONDS )) ||
        fail "MIGRATION_WAIT_TIMEOUT must be at least ${MIGRATION_WAIT_FLOOR_SECONDS}s: the chart allows 420s of lock wait and backup, plus 60s for the pod to start."
}

# Runs before any tool. The list that this script generates holds tags, which approve a name and not content, so a
# cluster that CLUSTER_NAME does not name must ask for that.
validate_image_policy_values() {
    case "$IMAGE_POLICY_ALLOW_TAGS" in
        ''|true|false) ;;
        *) fail 'IMAGE_POLICY_ALLOW_TAGS must be true or false.' ;;
    esac
    if [[ -n "$IMAGE_POLICY_VALUES" ]]; then
        [[ "$IMAGE_POLICY_VALUES" == /* ]] || fail 'IMAGE_POLICY_VALUES must be an absolute path.'
        [[ -f "$IMAGE_POLICY_VALUES" && -r "$IMAGE_POLICY_VALUES" ]] || fail "IMAGE_POLICY_VALUES must name a readable file: $IMAGE_POLICY_VALUES"
    fi
    if [[ -z "$CLUSTER_NAME" ]]; then
        [[ "$IMAGE_POLICY_ALLOW_TAGS" == true ]] ||
            fail 'Without CLUSTER_NAME the approved image list would hold mutable tags. Set IMAGE_POLICY_ALLOW_TAGS=true to accept that.'
        printf 'WARNING: IMAGE_POLICY_ALLOW_TAGS=true: the approved image list holds mutable tags, so it approves names and not content.\n' >&2
    fi
}

kube() { run kubectl --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" "$@"; }

bounded_sql_exec() {
    run uv run --no-project python -c '
import subprocess, sys
try:
    subprocess.run(sys.argv[2:], input=sys.stdin.buffer.read(), timeout=float(sys.argv[1]), check=True)
except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
    raise SystemExit(1)
' "$SQL_PROBE_TIMEOUT" mise exec -- kubectl --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" "$@"
}

helm_context() {
    if [[ -n "${KUBECONFIG:-}" ]]; then
        run helm "$@" --kube-context "$KUBE_CONTEXT" --kubeconfig "$KUBECONFIG"
    else
        run helm "$@" --kube-context "$KUBE_CONTEXT"
    fi
}

check_cluster() {
    validate_contract
    if [[ -n "$CLUSTER_NAME" && ! -s "$KUBECONFIG" ]]; then
        fail "Kubeconfig not found at $KUBECONFIG; run 'make cluster-up' (or 'make cluster-up REUSE_CLUSTER=true' for an existing cluster)."
    fi
    local server uid fresh_server fresh_uid
    server=$(kube config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ -n "$server" ]] || fail "No API server found for context $KUBE_CONTEXT."
    [[ "$server" =~ ^https://127\.0\.0\.1:[0-9]+$ ]] || fail "Cluster API server must bind strictly to 127.0.0.1 (got $server)."
    if [[ -n "${KUBE_API_URL:-}" && "$KUBE_API_URL" != "$server" ]]; then
        fail 'KUBE_API_URL does not match the explicitly selected context.'
    fi
    uid=$(kube get namespace kube-system -o 'jsonpath={.metadata.uid}')
    [[ -n "$uid" ]] || fail 'Selected cluster identity is unavailable.'
    if [[ -n "$CLUSTER_NAME" ]]; then
        mkdir -p "$ROOT/.cache/clusters/$CLUSTER_NAME"
        KIND_VERIFY_CONFIG=$(umask 077; mktemp "$ROOT/.cache/clusters/$CLUSTER_NAME/verify.XXXXXXXX")
        run kind get kubeconfig --name "$CLUSTER_NAME" > "$KIND_VERIFY_CONFIG"
        fresh_uid=$(run kubectl --kubeconfig "$KIND_VERIFY_CONFIG" --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" get namespace kube-system -o 'jsonpath={.metadata.uid}')
        fresh_server=$(run kubectl --kubeconfig "$KIND_VERIFY_CONFIG" --context "$KUBE_CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
        [[ "$fresh_uid" == "$uid" && "$fresh_server" == "$server" ]] || fail 'Cached context and selected kind backend identify different clusters; refusing mutation.'
        rm -f "$KIND_VERIFY_CONFIG"
        KIND_VERIFY_CONFIG=
    fi
}

mock_tailnet() { run uv run --locked python tools/scripts/mock_tailnet.py "$@"; }

image_policy() { run uv run --locked python tools/scripts/image_policy.py "$@"; }

# Writes the renders of the platform and the substrate with the image tags of their upgrades to standard output. They
# hold Secrets, so they only go through a pipe. The substrate upgrade reads its tag from a generated file that comes
# before the caller's options, and so does this render.
render_workloads() {
    run helm template "$RELEASE_NAME" charts/platform "${platform_args[@]}"
    run jq -n --arg ns "$NAMESPACE" --arg tag "$IMAGE_TAG" '{platformNamespace:$ns,global:{image:{tag:$tag}}}' |
        run helm template "$SUBSTRATE_RELEASE_NAME" charts/agent-substrate -f - "${substrate_args[@]}"
}

image_policy_on_cluster() {
    local kubeconfig=()
    if [[ -n "${KUBECONFIG:-}" ]]; then kubeconfig=(--kubeconfig "$KUBECONFIG"); fi
    image_policy "$1" --context "$KUBE_CONTEXT" ${kubeconfig[@]+"${kubeconfig[@]}"} \
        --release "$IMAGE_POLICY_RELEASE" "${@:2}"
}

# The policy has two lists. `final` holds the images of this deploy, and `upgrade` also those of the live list, so that
# the version that runs now is not refused while a deploy is in progress. A Helm list replaces an earlier one, so the
# caller's file comes before the tags that a kind deploy needs and the generated values. It comes after the test
# images of the mock, so that a caller who switches them off gets a list without them.
set_image_policy_args() {
    IMAGE_POLICY_ARGS=()
    if [[ "$MOCK_TAILNET" == true ]]; then IMAGE_POLICY_ARGS+=(-f charts/image-policy/values-mock-tailnet.yaml); fi
    if [[ -n "$IMAGE_POLICY_VALUES" ]]; then IMAGE_POLICY_ARGS+=(-f "$IMAGE_POLICY_DIRECTORY/caller.yaml"); fi
    IMAGE_POLICY_ARGS+=(-f charts/image-policy/values-kind.yaml -f "$IMAGE_POLICY_DIRECTORY/$1-values.json")
}

render_image_policy() {
    set_image_policy_args "$1"
    run helm template "$IMAGE_POLICY_RELEASE" charts/image-policy --namespace "$IMAGE_POLICY_NAMESPACE" \
        "${IMAGE_POLICY_ARGS[@]}" > "$IMAGE_POLICY_DIRECTORY/$1.yaml"
}

# Writes both lists and their renders to private files. It refuses a policy that would weaken the live one, or whose
# final list lacks an image of the workloads. It only reads the cluster.
# Call it as a plain command: inside `if`, `||` or `&&` a failed render would not stop the script.
prepare_image_policy() {
    mkdir -p "$ROOT/.cache/deploy"
    IMAGE_POLICY_DIRECTORY=$(umask 077; mktemp -d "$ROOT/.cache/deploy/image-policy.XXXXXXXX")
    # Both lists must come from the same file, also when the caller changes it during the deploy.
    if [[ -n "$IMAGE_POLICY_VALUES" ]]; then cp "$IMAGE_POLICY_VALUES" "$IMAGE_POLICY_DIRECTORY/caller.yaml"; fi
    local mock=()
    if [[ "$MOCK_TAILNET" == true ]]; then mock=(--namespace "$MOCK_NAMESPACE"); fi
    render_workloads | image_policy local-list --tag "$IMAGE_TAG" --platform-namespace "$NAMESPACE" \
        --substrate-namespace "$SUBSTRATE_NAMESPACE" --operator-namespace "$PROVIDER_NAMESPACE" \
        ${mock[@]+"${mock[@]}"} > "$IMAGE_POLICY_DIRECTORY/final-values.json"
    render_image_policy final
    {
        cat "$IMAGE_POLICY_DIRECTORY/final.yaml"
        render_workloads
        if [[ "$MOCK_TAILNET" == true ]]; then printf '\n---\n'; cat tests/integration/tailnet/headscale.yaml; fi
    } | image_policy_on_cluster check-upgrade
    image_policy_on_cluster keep-live-list --values "$IMAGE_POLICY_DIRECTORY/final-values.json" \
        > "$IMAGE_POLICY_DIRECTORY/upgrade-values.json"
    render_image_policy upgrade
}

# Installs the policy with the `upgrade` or the `final` list, and proves on the API server that the live policy is the
# rendered one and refuses an unapproved image. It never allows the report mode, so a policy in report mode stops the
# deploy. The other arguments are the namespaces that must be covered, or --all.
install_image_policy() {
    set_image_policy_args "$1"
    if [[ "$1" == final && -n "$IMAGE_POLICY_NOTE" ]]; then
        IMAGE_POLICY_NOTE='The image policy may already approve only the new version: run the deploy again to settle it.'
    fi
    helm_context upgrade --install "$IMAGE_POLICY_RELEASE" charts/image-policy \
        --namespace "$IMAGE_POLICY_NAMESPACE" --create-namespace "${IMAGE_POLICY_ARGS[@]}" \
        --timeout "$WAIT_TIMEOUT"
    # The renders differ only when the live list had an image that the final one lacks.
    if [[ "$1" == upgrade ]] && ! cmp -s "$IMAGE_POLICY_DIRECTORY/upgrade.yaml" "$IMAGE_POLICY_DIRECTORY/final.yaml"; then
        IMAGE_POLICY_NOTE='The image policy still approves the images of earlier versions: run the deploy again to finish, or deploy the previous version to go back.'
    fi
    image_policy_on_cluster wait-active --expect "$IMAGE_POLICY_DIRECTORY/$1.yaml" "${@:2}" ||
        fail 'The image policy is not active.'
    if [[ "$1" == final ]]; then IMAGE_POLICY_NOTE=; fi
}

refuse_installed_mock() {
    # The ingress volume would still hold a node of the mock tailnet. Only kind clusters can have the mock.
    if [[ "$MOCK_TAILNET" == true || "$KUBE_CONTEXT" != kind-* ]]; then return 0; fi
    local installed cluster=${KUBE_CONTEXT#kind-}
    installed=$(kube get namespace mock-tailnet --ignore-not-found -o name) \
        || fail 'Could not determine whether the mock tailnet is installed.'
    [[ -z "$installed" ]] || fail "The mock tailnet is installed in $cluster. Run 'make mock-tailnet-down CLUSTER_NAME=$cluster' first, or deploy with MOCK_TAILNET=true."
}

fail_mock_stage() {
    # Shows why the mock or its ingress failed, then ends with the status of the failed command.
    local status="$1" stage="$2"
    if [[ "$MOCK_TAILNET" == true ]]; then
        mock_tailnet diagnose --context "$KUBE_CONTEXT" --namespace "$NAMESPACE" >&2 || true
        printf 'ERROR: %s failed with status %s; its error is above the diagnosis.\n' "$stage" "$status" >&2
    fi
    exit "$status"
}

cluster_up() {
    [[ -n "$CLUSTER_NAME" ]] || fail 'cluster-up requires an explicitly named CLUSTER_NAME.'
    validate_contract
    local existing name marker uid server
    existing=$(run kind get clusters)
    while IFS= read -r name; do
        if [[ "$name" == "$CLUSTER_NAME" ]]; then
            [[ "${REUSE_CLUSTER:-false}" == true ]] || fail "Cluster $CLUSTER_NAME already exists; use REUSE_CLUSTER=true to reuse without claiming ownership."
            mkdir -p "$ROOT/.cache/clusters/$CLUSTER_NAME"
            run kind export kubeconfig --name "$CLUSTER_NAME" --kubeconfig "$KUBECONFIG"
            check_cluster
            printf 'Reusing %s; no creation ownership marker written.\n' "$CLUSTER_NAME"
            return
        fi
    done <<< "$existing"
    mkdir -p "$ROOT/.cache/kind" "$ROOT/.cache/clusters/$CLUSTER_NAME"
    marker="$ROOT/.cache/kind/$CLUSTER_NAME.json"
    [[ ! -e "$marker" ]] || fail "A stale ownership marker exists at $marker; inspect it before creating a replacement cluster."
    local config="$ROOT/.cache/kind/$CLUSTER_NAME-config.yaml"
    local certs_dir="$ROOT/.cache/kind/$CLUSTER_NAME-certs.d/docker.io"
    local host_path_yaml
    mkdir -p "$certs_dir"
    printf '%s\n' \
        'server = "https://registry-1.docker.io"' \
        '' \
        '[host."https://mirror.gcr.io"]' \
        '  capabilities = ["pull", "resolve"]' > "$certs_dir/hosts.toml"
    host_path_yaml=$(run jq -n --arg p "$certs_dir" '$p')
    printf '%s\n' \
        'kind: Cluster' \
        'apiVersion: kind.x-k8s.io/v1alpha4' \
        'networking:' \
        '  apiServerAddress: "127.0.0.1"' \
        'featureGates:' \
        '  ClusterTrustBundle: true' \
        'containerdConfigPatches:' \
        '  - |-' \
        '    [plugins."io.containerd.grpc.v1.cri".registry]' \
        '      config_path = "/etc/containerd/certs.d"' \
        'nodes:' \
        '  - role: control-plane' \
        '    extraMounts:' \
        "      - hostPath: $host_path_yaml" \
        '        containerPath: /etc/containerd/certs.d/docker.io' \
        '        readOnly: true' > "$config"
    run kind create cluster --name "$CLUSTER_NAME" --image "$KIND_NODE_IMAGE" --config "$config" --kubeconfig "$KUBECONFIG" --wait "$WAIT_TIMEOUT"
    check_cluster
    uid=$(kube get namespace kube-system -o 'jsonpath={.metadata.uid}')
    server=$(kube config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ -n "$uid" && -n "$server" ]] || fail 'Created cluster identity could not be verified; no ownership marker written.'
    run jq -n --arg name "$CLUSTER_NAME" --arg context "$KUBE_CONTEXT" --arg uid "$uid" \
        --arg server "$server" --arg root "$ROOT" --arg kubeconfig "$KUBECONFIG" \
        '{name:$name,context:$context,uid:$uid,server:$server,root:$root,kubeconfig:$kubeconfig,created:true}' > "$marker"
    printf 'Created owned kind cluster %s.\n' "$CLUSTER_NAME"
}

wait_credentials() {
    local secret="$1" attempt payload
    for ((attempt=1; attempt<=READINESS_ATTEMPTS; attempt++)); do
        if payload=$(kube get secret "$secret" --namespace "$NAMESPACE" -o json 2>/dev/null) && \
            run jq -e '.data.username != null and .data.password != null and (.data.username | length) > 0 and (.data.password | length) > 0' > /dev/null <<< "$payload"; then
            return
        fi
        sleep "$READINESS_INTERVAL"
    done
    fail "Credentials did not become available: $secret."
}

wait_sql() {
    local secret="$1" database="$2" db_service="$3" db_port="$4" attempt credentials username password pod output
    wait_credentials "$secret"
    credentials=$(kube get secret "$secret" --namespace "$NAMESPACE" -o json)
    username=$(run jq -er '.data.username | @base64d' <<< "$credentials")
    password=$(run jq -er '.data.password | @base64d' <<< "$credentials")
    for ((attempt=1; attempt<=READINESS_ATTEMPTS; attempt++)); do
        pod=$(kube get pods --namespace "$NAMESPACE" \
            --selector "cluster-name=$db_service,spilo-role=master" -o json | \
            run jq -r '[.items[] | select(.status.phase == "Running") | .metadata.name][0] // empty')
        if [[ -n "$pod" ]] && output=$(printf '%s\n' "$password" | \
            bounded_sql_exec exec --namespace "$NAMESPACE" -i "$pod" -- bash -c \
            'IFS= read -r PGPASSWORD; export PGPASSWORD PGSSLMODE=require PGCONNECT_TIMEOUT=5; export PGOPTIONS="-c statement_timeout=5000 -c lock_timeout=5000"; exec psql --host "$1" --port "$2" --username "$3" --dbname "$4" --no-psqlrc --tuples-only --no-align --command "SELECT 1"' \
            readiness "$db_service" "$db_port" "$username" "$database" 2>/dev/null) && [[ "$output" == 1 ]]; then
            printf 'Authenticated SQL ready for database %s.\n' "$database"
            return
        fi
        sleep "$READINESS_INTERVAL"
    done
    fail "Authenticated SQL readiness failed for $database (credential secret $secret)."
}

wait_configmap_key() {
    local name="$1" key="$2" attempt payload
    for ((attempt=1; attempt<=READINESS_ATTEMPTS; attempt++)); do
        if payload=$(kube get configmap "$name" --namespace "$NAMESPACE" -o json 2>/dev/null) && \
            run jq -e --arg key "$key" '.data[$key] | type == "string" and length > 0' > /dev/null <<< "$payload"; then
            return
        fi
        sleep "$READINESS_INTERVAL"
    done
    fail "CA prerequisite did not become ready: ConfigMap $name key $key."
}

copy_resource() {
    local kind="$1" name="$2"
    kube get "$kind" "$name" --namespace "$NAMESPACE" -o json | \
        run jq --arg namespace "$SUBSTRATE_NAMESPACE" \
        'del(.metadata.uid,.metadata.resourceVersion,.metadata.creationTimestamp,.metadata.managedFields,.metadata.ownerReferences) | .metadata.namespace=$namespace | del(.metadata.annotations."meta.helm.sh/release-name",.metadata.annotations."meta.helm.sh/release-namespace")' | \
        kube apply --namespace "$SUBSTRATE_NAMESPACE" -f -
}

wait_deployments() {
    local namespace="$1" release="$2" timeout="${3:-$WAIT_TIMEOUT}" names name
    names=$(kube get deployments --namespace "$namespace" \
        --selector "app.kubernetes.io/instance=$release" -o json | run jq -r '.items[].metadata.name')
    [[ -n "$names" ]] || fail "No deployments discovered for release $release in $namespace."
    while IFS= read -r name; do
        kube rollout status "deployment/$name" --namespace "$namespace" --timeout "$timeout" || return 1
    done <<< "$names"
}

# Reads one container of the pods of a platform component. The caller passes --tail: kubectl returns only the last ten
# lines of pods that it finds by label.
component_logs() {
    local component="$1" container="$2"
    kube logs --namespace "$NAMESPACE" --selector "app=$component,app.kubernetes.io/instance=$RELEASE_NAME" \
        --container "$container" "$3"
}

print_migration_logs() {
    local container
    printf 'Platform rollout did not finish; db-migrate log follows.\n' >&2
    component_logs unified-api db-migrate --tail=200 >&2 || true
    for container in vikunja-prepare vikunja-migrate vikunja-provision; do
        printf '%s log follows.\n' "$container" >&2
        component_logs vikunja "$container" --tail=200 >&2 || true
    done
}

# The restore of the task tracker needs the object key and both digests of the dump taken before its migration, and
# the log that records them disappears with the pod. Nothing else of that log is printed, and nothing at all without a
# dump or without the task tracker. The rollout has succeeded, so this never fails the deploy.
print_vikunja_backup() {
    local log backup
    log=$(component_logs vikunja vikunja-prepare --tail=-1 2>/dev/null) \
        || printf 'Could not read the whole log of vikunja-prepare. If it took a backup, save its "backup s3://" line before the pod is replaced.\n' >&2
    backup=$(grep -F 'backup s3://' <<< "$log") || return 0
    printf 'Keep this line off the cluster: a restore of the task tracker database needs it.\n%s\n' "$backup"
}

# Copies the RustFS and database trust material into the substrate namespace and upgrades the substrate release.
# Used by the normal flow and by the EXIT-trap catch-up, so it reports failure instead of calling fail/exit.
upgrade_substrate() {
    local rustfs_secret sub_cred_secret trust rustfs_trust image_values
    IFS=$'\t' read -r rustfs_secret sub_cred_secret trust rustfs_trust < <(
        run jq -er '[.rustfsSecret, .substrateDatabaseCredentialSecret, .databaseTrustConfigMap, .rustfsTrustConfigMap] | @tsv' <<< "$CONTRACT"
    ) || return 1
    run jq -e '.rustfsSnapshotBucket | type == "string" and test("\\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\\z")' > /dev/null <<< "$CONTRACT" || return 1
    copy_resource secret "$rustfs_secret" || return 1
    copy_resource secret "$sub_cred_secret" || return 1
    copy_resource configmap "$trust" || return 1
    copy_resource configmap "$rustfs_trust" || return 1
    mkdir -p "$ROOT/.cache/deploy"
    SUBSTRATE_VALUES_FILE=$(umask 077; mktemp "$ROOT/.cache/deploy/substrate-values.XXXXXXXX") || return 1
    run jq -n --argjson c "$CONTRACT" --arg ns "$NAMESPACE" \
        '{platformNamespace:$ns,database:{host:$c.databaseService,port:($c.databasePort|tonumber),user:$c.substrateDatabaseUser,name:$c.substrateDatabaseName,credentialSecret:$c.substrateDatabaseCredentialSecret,trustConfigMap:$c.databaseTrustConfigMap,trustKey:$c.databaseTrustKey},rustfs:{host:$c.rustfsService,port:($c.rustfsPort|tonumber),secretName:$c.rustfsSecret,trustConfigMap:$c.rustfsTrustConfigMap,trustKey:$c.rustfsTrustKey},ateapi:{snapshotLocation:("s3://"+$c.rustfsSnapshotBucket)}}' > "$SUBSTRATE_VALUES_FILE" || return 1
    # Keep the caller's image overrides, but bind storage to the platform contract last.
    image_values=$(run jq -n --arg tag "$IMAGE_TAG" '{global:{image:{tag:$tag}}}') || return 1
    helm_context upgrade --install "$SUBSTRATE_RELEASE_NAME" charts/agent-substrate \
        -f - "${SUBSTRATE_HELM_ARGS[@]}" -f "$SUBSTRATE_VALUES_FILE" \
        --wait --timeout "$WAIT_TIMEOUT" <<< "$image_values"
}

catch_up_substrate() {
    [[ "$SUBSTRATE_CATCHUP_ARMED" == true ]] || return 0
    SUBSTRATE_CATCHUP_ARMED=false
    local rustfs_deployment rustfs_trust trust_key
    IFS=$'\t' read -r rustfs_deployment rustfs_trust trust_key < <(
        run jq -er '[.rustfsService, .rustfsTrustConfigMap, .rustfsTrustKey] | @tsv' <<< "$CONTRACT"
    ) || return 0
    kube get deployment "$rustfs_deployment" --namespace "$NAMESPACE" -o json 2>/dev/null | \
        run jq -e '[.spec.template.spec.containers[].env[]? | select(.name == "RUSTFS_TLS_PATH")] | length > 0' > /dev/null || return 0
    kube get configmap "$rustfs_trust" --namespace "$NAMESPACE" -o json 2>/dev/null | \
        run jq -e --arg key "$trust_key" '.data[$key] | type == "string" and length > 0' > /dev/null || return 0
    printf 'The deploy failed after RustFS moved to TLS; upgrading substrate so snapshots keep working.\n' >&2
    upgrade_substrate
}

build_substrate_options() {
    substrate_args=(--namespace "$SUBSTRATE_NAMESPACE")
    if [[ -n "$CLUSTER_NAME" ]]; then
        substrate_args+=(--set ateapi.image.pullPolicy=IfNotPresent --set atecontroller.image.pullPolicy=IfNotPresent --set objectstorePlugin.image.pullPolicy=IfNotPresent)
    fi
    if [[ -n "${SUBSTRATE_VALUES:-}" ]]; then substrate_args+=(-f "$SUBSTRATE_VALUES"); fi
    SUBSTRATE_API_PORT=$(run helm template "$SUBSTRATE_RELEASE_NAME" charts/agent-substrate "${substrate_args[@]}" \
        --set "platformNamespace=$NAMESPACE" \
        --show-only templates/deployment-ateapi.yaml | run uv run --locked python -c '
import sys, yaml
services = [doc for doc in yaml.safe_load_all(sys.stdin) if doc and doc.get("kind") == "Service" and doc.get("spec", {}).get("selector", {}).get("app.kubernetes.io/component") == "ateapi"]
if len(services) != 1:
    raise ValueError("Expected exactly one substrate API Service")
ports = [entry["port"] for entry in services[0]["spec"]["ports"] if entry.get("name") == "grpc"]
if len(ports) != 1 or type(ports[0]) is not int or not 1 <= ports[0] <= 65535:
    raise ValueError("Expected one valid substrate API gRPC port")
print(ports[0])
')
    substrate_args+=(--set "ateapi.service.port=$SUBSTRATE_API_PORT")
}

# Prints the age recipient of the cluster's throwaway backup identity, generating the identity on first use. The
# identity stays under the gitignored .cache directory and is reused on redeploy; the chart only ever sees the
# public recipient.
kind_backup_recipient() {
    local directory="$ROOT/.cache/clusters/$CLUSTER_NAME"
    mkdir -p "$directory"
    run uv run --locked --no-sync python -c '
import os, pathlib, sys
import pyrage
path = pathlib.Path(sys.argv[1])
if path.exists():
    identity = pyrage.x25519.Identity.from_str(path.read_text().strip())
else:
    identity = pyrage.x25519.Identity.generate()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(str(identity) + "\n")
print(identity.to_public())
' "$directory/db-backup-age.key"
}

kube_api_server_endpoints() {
    local require_cidrs="${1:-required}" raw
    if ! raw=$(kube get endpointslice --namespace default --selector kubernetes.io/service-name=kubernetes -o json); then
        if [[ "$require_cidrs" == optional ]]; then
            printf '[]\t6443\n'
            return 0
        fi
        fail 'Could not read the EndpointSlices of Service kubernetes in namespace default.'
    fi
    run uv run --locked --no-sync python -c '
import ipaddress, json, sys
require_cidrs = sys.argv[1] != "optional"
data = json.load(sys.stdin)
cidrs = []
seen = set()
ports = []
for item in data.get("items") or []:
    for port in item.get("ports") or []:
        if (port.get("protocol") or "TCP") == "TCP" and isinstance(port.get("port"), int):
            ports.append((port.get("name") == "https", port["port"]))
    for endpoint in item.get("endpoints") or []:
        for address in endpoint.get("addresses") or []:
            ip = ipaddress.ip_address(address)
            cidr = f"{ip}/{ip.max_prefixlen}"
            if cidr not in seen:
                seen.add(cidr)
                cidrs.append(cidr)
if require_cidrs and not cidrs:
    sys.exit("No endpoint addresses found for Service kubernetes in namespace default.")
https_ports = [p for is_https, p in ports if is_https]
chosen_port = https_ports[0] if https_ports else (ports[0][1] if ports else 6443)
encoded = json.dumps(cidrs, separators=(",", ":"))
sys.stdout.write(f"{encoded}\t{chosen_port}\n")
' "$require_cidrs" <<< "$raw" || fail 'Could not determine networkPolicy.kubeApiServer.cidrs from Service kubernetes in namespace default.'
}

deploy_values_kube_api_overrides() {
    if [[ -z "${DEPLOY_VALUES:-}" || ! -f "$DEPLOY_VALUES" ]]; then
        printf 'false\tfalse\n'
        return 0
    fi
    run uv run --locked --no-sync python -c '
import sys, yaml
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        docs = [d for d in yaml.safe_load_all(handle) if isinstance(d, dict)]
except (OSError, yaml.YAMLError):
    sys.stdout.write("false\tfalse\n")
    sys.exit(0)
has_cidrs = False
has_port = False
for data in docs:
    netpol = data.get("networkPolicy")
    if not isinstance(netpol, dict) or "kubeApiServer" not in netpol:
        continue
    section = netpol.get("kubeApiServer")
    if not isinstance(section, dict):
        continue
    if "cidrs" in section:
        val = section.get("cidrs")
        has_cidrs = isinstance(val, list) and len(val) > 0
    if "port" in section:
        has_port = section.get("port") is not None
sys.stdout.write(f"{str(has_cidrs).lower()}\t{str(has_port).lower()}\n")
' "$DEPLOY_VALUES"
}

build_platform_options() {
    platform_args=(--namespace "$NAMESPACE" --set "workers.image.tag=$IMAGE_TAG" \
        --set "unifiedApi.image.tag=$IMAGE_TAG" --set "frontend.image.tag=$IMAGE_TAG" \
        --set "caddyTailscale.image.tag=$IMAGE_TAG" --set "dbMigrator.image.tag=$IMAGE_TAG" \
        --set "vikunja.image.tag=$IMAGE_TAG" \
        --set "workers.substrateNamespace=$SUBSTRATE_NAMESPACE" --set "rustfs.substrateNamespace=$SUBSTRATE_NAMESPACE")
    if [[ -n "$CLUSTER_NAME" || "$PROFILE" == kind ]]; then
        platform_args+=(-f charts/platform/values-kind.yaml)
    fi
    if [[ "$MOCK_TAILNET" == true ]]; then platform_args+=(-f tests/integration/tailnet/values.yaml); fi
    if [[ -n "$CLUSTER_NAME" ]]; then
        platform_args+=(--set unifiedApi.image.pullPolicy=IfNotPresent \
            --set frontend.image.pullPolicy=IfNotPresent \
            --set workers.image.pullPolicy=IfNotPresent \
            --set caddyTailscale.image.pullPolicy=IfNotPresent \
            --set dbMigrator.image.pullPolicy=IfNotPresent \
            --set vikunja.image.pullPolicy=IfNotPresent)
        local recipient
        recipient=$(kind_backup_recipient)
        [[ "$recipient" =~ ^age1[0-9a-z]{58}$ ]] || fail 'Could not derive the kind backup recipient.'
        platform_args+=(--set-json "dbMigrator.backupEncryption.recipients=[\"$recipient\"]")
    fi
    if [[ "$PROFILE" == full ]]; then
        local override_flags has_cidrs has_port
        override_flags=$(deploy_values_kube_api_overrides)
        IFS=$'\t' read -r has_cidrs has_port <<< "$override_flags"
        if [[ "$has_cidrs" == false || "$has_port" == false ]]; then
            local kube_api_endpoints kube_api_cidrs kube_api_port mode=required
            if [[ "$has_cidrs" == true ]]; then mode=optional; fi
            kube_api_endpoints=$(kube_api_server_endpoints "$mode")
            IFS=$'\t' read -r kube_api_cidrs kube_api_port <<< "$kube_api_endpoints"
            if [[ "$has_cidrs" == false ]]; then
                platform_args+=(--set-json "networkPolicy.kubeApiServer.cidrs=$kube_api_cidrs")
            fi
            if [[ "$has_port" == false && "$kube_api_port" != 6443 ]]; then
                platform_args+=(--set "networkPolicy.kubeApiServer.port=$kube_api_port")
            fi
        fi
    fi
    if [[ -n "${DEPLOY_VALUES:-}" ]]; then platform_args+=(-f "$DEPLOY_VALUES"); fi
    mkdir -p "$ROOT/.cache/deploy"
    PRIVATE_VALUES_FILE=$(umask 077; mktemp "$ROOT/.cache/deploy/private-values.XXXXXXXX")
    run jq '{secrets:({langfuseNextauthSecret:.LANGFUSE_NEXTAUTH_SECRET,langfuseSalt:.LANGFUSE_SALT}|with_entries(select(.value|length>0)))}' \
        <<< "$APPLICATION_SETTINGS" > "$PRIVATE_VALUES_FILE"
    platform_args+=(-f "$PRIVATE_VALUES_FILE")
    local tailnet
    tailnet=$(run jq -r '.TAILSCALE_DOMAIN' <<< "$APPLICATION_SETTINGS")
    if [[ -n "$tailnet" ]]; then platform_args+=(--set-string "caddyTailscale.tailnet=$tailnet"); fi
    platform_args+=(${HELM_OPTIONS[@]+"${HELM_OPTIONS[@]}"})
    platform_args+=(--set "workers.substratePort=$SUBSTRATE_API_PORT")
    if [[ "$PROFILE" == kind ]]; then
        platform_args+=(--set temporal.enabled=false --set temporalDev.enabled=true --set workers.enabled=true)
    else
        platform_args+=(--set temporal.enabled=true --set temporalDev.enabled=false --set workers.enabled=true)
    fi
    if [[ "$MOCK_TAILNET" == true ]]; then
        # Last, so that neither DEPLOY_VALUES nor a Helm option can connect the ingress to another tailnet.
        platform_args+=(--set caddyTailscale.enabled=true \
            --set-string caddyTailscale.hostname=ingress \
            --set-string caddyTailscale.tailnet=kind.test.ts.net \
            --set-string caddyTailscale.controlUrl=http://10.96.0.80:8080 \
            --set-string caddyTailscale.secretName=mock-tailnet-ingress-auth \
            --set-string caddyTailscale.tls.secretName=mock-tailnet-ingress-tls)
    fi
}

resolve_platform_contract() {
    # Render locally to resolve chart-derived resource names/ports without a cluster ConfigMap.
    CONTRACT=$(run helm template "$RELEASE_NAME" charts/platform "${platform_args[@]}" | run uv run --locked python -c '
import json, sys, yaml
docs = [doc for doc in yaml.safe_load_all(sys.stdin) if isinstance(doc, dict)]
def by_kind(kind):
    return [d for d in docs if d.get("kind") == kind]
pg = by_kind("postgresql")[0]
db_name = pg["metadata"]["name"]
db_ns = sys.argv[1]
db_dns = f"{db_name}.{db_ns}.svc.cluster.local"
annotations = pg["metadata"].get("annotations") or {}
def substrate_name(annotation, section):
    value = annotations.get(annotation)
    if not value:
        sys.exit(f"postgresql/{db_name} lacks the annotation {annotation}")
    if value not in pg["spec"][section]:
        sys.exit(f"annotation {annotation} of postgresql/{db_name} names {value}, which is not in spec.{section}")
    return value
substrate_user = substrate_name("agent-director.io/substrate-database-user", "users")
substrate_db = substrate_name("agent-director.io/substrate-database", "databases")
rustfs_svc = [s for s in by_kind("Service") if s.get("spec", {}).get("selector", {}).get("app") == "rustfs"][0]
rustfs_secret = [s for s in by_kind("Secret") if s["metadata"]["name"].endswith("-rustfs-auth")][0]["metadata"]["name"]
rustfs_bucket_jobs = [
    j for j in by_kind("Job")
    if ((j.get("metadata") or {}).get("labels") or {}).get("app") == "rustfs-bucket-init"
]
rustfs_bucket_containers = (
    (((rustfs_bucket_jobs[0].get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    if rustfs_bucket_jobs else []
)
rustfs_bucket_env = (
    {e["name"]: e.get("value", "") for e in (rustfs_bucket_containers[0].get("env") or []) if isinstance(e, dict) and "name" in e}
    if rustfs_bucket_containers else {}
)
rustfs_snapshot_bucket = rustfs_bucket_env.get("BUCKET") or ""
api_svc = [s for s in by_kind("Service") if s.get("spec", {}).get("selector", {}).get("app") == "unified-api"][0]
workers_dep = [d for d in by_kind("Deployment") if d.get("spec", {}).get("selector", {}).get("matchLabels", {}).get("app") == "workers"][0]
worker_env = {e["name"]: e.get("value", "") for e in workers_dep["spec"]["template"]["spec"]["containers"][0]["env"]}
temporal_url = worker_env["TEMPORAL_URL"]
temporal_svc = temporal_url.split(".")[0]
temporal_port = temporal_url.rsplit(":", 1)[1]
trust_cm = [c for c in by_kind("ConfigMap") if c["metadata"]["name"] == f"{db_name}-trust"][0]
rustfs_trust_cm = [c for c in by_kind("ConfigMap") if c["metadata"]["name"].endswith("-rustfs-trust")][0]
def ca_key(config_map):
    # The OpenShift service CA fills an annotated ConfigMap in the cluster, so the render shows no key.
    if "service.beta.openshift.io/inject-cabundle" in (config_map["metadata"].get("annotations") or {}):
        return "service-ca.crt"
    return next(iter(config_map.get("data") or {}), "ca.crt")
substrate_secret_user = substrate_user.replace("_", "-")
token_rule_name = next(
    (
        d["metadata"]["name"]
        for d in by_kind("ValidatingAdmissionPolicy")
        if "agent-director.io/temporal-audience-prefix" in (d["metadata"].get("annotations") or {})
        or "agent-director.io/temporal-permissions-pattern" in (d["metadata"].get("annotations") or {})
    ),
    "",
)
json.dump({
    "databaseResource": db_name,
    "databaseService": db_name,
    "databaseDNS": db_dns,
    "databasePort": "5432",
    "databaseUser": "platform",
    "databaseName": "platform",
    "databaseCredentialSecret": f"platform.{db_name}.credentials.postgresql.acid.zalan.do",
    "temporalCredentialSecret": f"temporal.{db_name}.credentials.postgresql.acid.zalan.do",
    "temporalDatabase": "temporal",
    "temporalVisibilityDatabase": "temporal_visibility",
    "substrateDatabaseUser": substrate_user,
    "substrateDatabaseName": substrate_db,
    "substrateDatabaseCredentialSecret": f"{substrate_secret_user}.{db_name}.credentials.postgresql.acid.zalan.do",
    "databaseTrustConfigMap": trust_cm["metadata"]["name"],
    "databaseTrustKey": ca_key(trust_cm),
    "rustfsService": rustfs_svc["metadata"]["name"],
    "rustfsPort": str(rustfs_svc["spec"]["ports"][0]["port"]),
    "rustfsSecret": rustfs_secret,
    "rustfsTrustConfigMap": rustfs_trust_cm["metadata"]["name"],
    "rustfsTrustKey": ca_key(rustfs_trust_cm),
    "rustfsSnapshotBucket": rustfs_snapshot_bucket,
    "rustfsBackupBucket": rustfs_bucket_env.get("DB_BACKUP_BUCKET", ""),
    "apiService": api_svc["metadata"]["name"],
    "apiPort": str(api_svc["spec"]["ports"][0]["port"]),
    "temporalService": temporal_svc,
    "temporalPort": temporal_port,
    "temporalNamespace": worker_env["TEMPORAL_NAMESPACE"],
    "temporalTaskQueue": worker_env["TEMPORAL_TASK_QUEUE"],
    "tokenRuleName": token_rule_name,
}, sys.stdout)
' "$NAMESPACE")
}

check_mock_render() {
    run helm template "$RELEASE_NAME" charts/platform "${platform_args[@]}" "$@" | mock_tailnet check-render
}

start_tailnet_clients() {
    # The clients use the image of the ingress, and the API's full name because they run in another namespace.
    local api_address
    api_address=$(run jq -er --arg namespace "$NAMESPACE" '"\(.apiService).\($namespace).svc.cluster.local:\(.apiPort)"' <<< "$CONTRACT")
    mock_tailnet clients --context "$KUBE_CONTEXT" --image "$INGRESS_IMAGE" --api-address "$api_address" \
        || fail_mock_stage "$?" 'Deploying the tailnet clients'
    # A failed probe prints the diagnosis itself.
    mock_tailnet probe --context "$KUBE_CONTEXT"
}

print_mock_usage() {
    printf '%s\n' 'The ingress serves the mock tailnet. Each port of the client pod sends requests as one user:' \
        '  9001  admin@kind.test' \
        '  9002  member@kind.test' \
        '  9003  outsider@kind.test (has no access)' \
        '  9004  tag:ci-client, a tagged device' \
        "  mise exec -- kubectl --kubeconfig '$KUBECONFIG' --context $KUBE_CONTEXT --namespace mock-tailnet port-forward --address 127.0.0.1 deployment/tailnet-client 9001" \
        "Remove the mock with: make mock-tailnet-down CLUSTER_NAME=$CLUSTER_NAME"
}

check_token_rule_before() {
    [[ "$PROFILE" == full ]] || return 0
    local manifest installed_rule check_status=0 output manifest_status=0 err_text
    mkdir -p "$ROOT/.cache/deploy"
    TOKEN_RULE_ERR_FILE=$(umask 077; mktemp "$ROOT/.cache/deploy/token-rule-err.XXXXXXXX")
    manifest=$(helm_context get manifest "$RELEASE_NAME" --namespace "$NAMESPACE" 2>"$TOKEN_RULE_ERR_FILE") || manifest_status=$?
    err_text=$(<"$TOKEN_RULE_ERR_FILE")
    rm -f "$TOKEN_RULE_ERR_FILE"
    TOKEN_RULE_ERR_FILE=
    if [[ "$manifest_status" -ne 0 ]]; then
        if grep -qi 'release: not found' <<< "$err_text"; then
            printf 'NOTE: First deploy with the token rule: after this deploy succeeds, change temporal.access.generation in a second deploy.\n' >&2
            return 0
        fi
        if [[ -n "$err_text" ]]; then printf '%s\n' "$err_text" >&2; fi
        TOKEN_RULE_BROKEN_BEFORE=true
        printf 'cannot read: installed release %s before upgrade\n' "$RELEASE_NAME" >&2
        return 0
    fi
    installed_rule=$(run uv run --locked --no-sync python -c '
import sys, yaml
for doc in yaml.safe_load_all(sys.stdin):
    if isinstance(doc, dict) and doc.get("kind") == "ValidatingAdmissionPolicy":
        annotations = (doc.get("metadata") or {}).get("annotations") or {}
        if "agent-director.io/temporal-audience-prefix" in annotations or "agent-director.io/temporal-permissions-pattern" in annotations:
            print(doc["metadata"]["name"])
            break
' <<< "$manifest") || {
        TOKEN_RULE_BROKEN_BEFORE=true
        printf 'cannot read: could not inspect installed release %s for a token rule\n' "$RELEASE_NAME" >&2
        return 0
    }
    if [[ -z "$installed_rule" ]]; then
        printf 'NOTE: First deploy with the token rule: after this deploy succeeds, change temporal.access.generation in a second deploy.\n' >&2
        return 0
    fi
    output=$(bash "$ROOT/tools/scripts/check-token-rule.sh" "$KUBE_CONTEXT" "$RELEASE_NAME" "$NAMESPACE" "$installed_rule" 2>&1) || check_status=$?
    if [[ "$check_status" -ne 0 ]]; then
        TOKEN_RULE_BROKEN_BEFORE=true
        printf '%s\n' "$output" >&2
    fi
}

check_token_rule_after_failure() {
    [[ "$PROFILE" == full ]] || return 0
    local rule_name check_status=0 output
    rule_name=$(run jq -r '.tokenRuleName // empty' <<< "$CONTRACT" 2>/dev/null) || return 0
    [[ -n "$rule_name" ]] || return 0
    output=$(bash "$ROOT/tools/scripts/check-token-rule.sh" "$KUBE_CONTEXT" "$RELEASE_NAME" "$NAMESPACE" "$rule_name" 2>&1) || check_status=$?
    if [[ "$check_status" -eq 0 ]]; then
        printf 'The live token rule is intact; fix the error above and deploy again.\n' >&2
    elif [[ "$check_status" -eq 10 ]]; then
        printf '%s\n' "$output" >&2
        printf 'The live token rule differs from the release; delete both the policy and its binding and deploy again (see "Restoring the rule" in charts/platform/README.md).\n' >&2
    else
        printf '%s\n' "$output" >&2
        printf 'The live token rule state is not known; run tools/scripts/check-token-rule.sh again.\n' >&2
    fi
}

check_token_rule_after() {
    [[ "$PROFILE" == full ]] || return 0
    local rule_name check_status=0 output
    if ! rule_name=$(run jq -er '.tokenRuleName' <<< "$CONTRACT") || [[ -z "$rule_name" ]]; then
        print_vikunja_backup || true
        fail 'Rendered full-profile platform manifest holds no token rule.'
    fi
    output=$(bash "$ROOT/tools/scripts/check-token-rule.sh" "$KUBE_CONTEXT" "$RELEASE_NAME" "$NAMESPACE" "$rule_name" 2>&1) || check_status=$?
    if [[ "$check_status" -eq 0 ]]; then
        return 0
    elif [[ "$check_status" -eq 10 ]]; then
        print_vikunja_backup || true
        printf '%s\n' "$output" >&2
        fail 'The live token rule differs from the installed release. Delete both the policy and its binding, deploy again, verify with check-token-rule.sh and kubectl create token, then change temporal.access.generation in a second deploy (see "Restoring the rule" in charts/platform/README.md).'
    else
        print_vikunja_backup || true
        printf '%s\n' "$output" >&2
        fail 'The live token rule state is not known; run tools/scripts/check-token-rule.sh again.'
    fi
}

check_bucket_names() {
    # Use computed values so an old chart default counts even without an override.
    # The rest of the release values can include credentials. Never log them.
    local values installed proposed
    mkdir -p "$ROOT/.cache/deploy"
    BUCKET_ERR_FILE=$(umask 077; mktemp "$ROOT/.cache/deploy/bucket-err.XXXXXXXX")
    if ! values=$(helm_context get values "$RELEASE_NAME" --namespace "$NAMESPACE" --all -o json 2>"$BUCKET_ERR_FILE"); then
        if grep -qi 'release: not found' "$BUCKET_ERR_FILE"; then return 0; fi
        cat "$BUCKET_ERR_FILE" >&2
        fail "Cannot read installed buckets for $RELEASE_NAME. Check Helm release access and retry."
    fi
    installed=$(run jq -er '[.rustfs.snapshotBucket, .rustfs.dbBackupBucket] |
        select(all(.[]; type == "string" and length > 0)) | join(", ")' <<< "$values" 2>/dev/null) ||
        fail "Cannot identify installed buckets for $RELEASE_NAME. Check the release values and retry."
    proposed=$(run jq -er '[.rustfsSnapshotBucket, .rustfsBackupBucket] | join(", ")' <<< "$CONTRACT")
    if [[ "$installed" != "$proposed" ]]; then
        fail "Refusing bucket change (snapshots, backups) from [$installed] to [$proposed]. Follow 'Moving buckets' in charts/platform/README.md before upgrading."
    fi
}

deploy() {
    validate_helm_options
    validate_image_policy_values
    check_cluster
    refuse_installed_mock
    load_application_settings
    if [[ "$MOCK_TAILNET" == true ]]; then ignore_real_tailnet; fi
    local platform_args=() substrate_args=()
    build_substrate_options
    build_platform_options
    resolve_platform_contract
    check_bucket_names
    if [[ "$MOCK_TAILNET" == true ]]; then
        # A template can depend on whether the release is installed or upgraded.
        check_mock_render --is-upgrade > /dev/null
        INGRESS_IMAGE=$(check_mock_render)
    fi

    # The image policy comes before any workload, and nothing else is installed until it is proven active.
    prepare_image_policy
    kube create namespace "$NAMESPACE" --dry-run=client -o json | kube apply -f -
    kube create namespace "$SUBSTRATE_NAMESPACE" --dry-run=client -o json | kube apply -f -
    IMAGE_POLICY_STARTED=true
    install_image_policy upgrade --require "$NAMESPACE" --require "$SUBSTRATE_NAMESPACE"

    helm_context upgrade --install "${PROVIDER_RELEASE_NAME}-rbac" charts/postgres-operator-rbac \
        --namespace "$PROVIDER_NAMESPACE" --create-namespace \
        --set-string "watchedNamespace=$NAMESPACE" \
        --wait --timeout "$WAIT_TIMEOUT"
    run helm show crds postgres-operator \
        --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator \
        --version "$POSTGRES_OPERATOR_VERSION" | \
        kube apply --server-side --force-conflicts -f -
    kube wait --for=condition=Established \
        crd/operatorconfigurations.acid.zalan.do \
        crd/postgresqls.acid.zalan.do \
        crd/postgresteams.acid.zalan.do \
        --timeout "$WAIT_TIMEOUT"
    helm_context upgrade --install "$PROVIDER_RELEASE_NAME" postgres-operator \
        --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator \
        --version "$POSTGRES_OPERATOR_VERSION" \
        --namespace "$PROVIDER_NAMESPACE" --create-namespace \
        -f charts/postgres-operator-values.yaml \
        --set-string "configKubernetes.watched_namespace=$NAMESPACE" \
        --wait --timeout "$WAIT_TIMEOUT"
    wait_deployments "$PROVIDER_NAMESPACE" "$PROVIDER_RELEASE_NAME"

    if run jq -e '.GH_PAT | length > 0' > /dev/null <<< "$APPLICATION_SETTINGS"; then
        run jq --arg namespace "$NAMESPACE" \
            'if (.GH_USER | length) == 0 then error("GH_USER is required with GH_PAT") else {apiVersion:"v1",kind:"Secret",metadata:{name:"ghcr-secret",namespace:$namespace},type:"kubernetes.io/dockerconfigjson",data:{".dockerconfigjson":({auths:{"ghcr.io":{username:.GH_USER,password:.GH_PAT,auth:((.GH_USER+":"+.GH_PAT)|@base64)}}}|tojson|@base64)}} end' <<< "$APPLICATION_SETTINGS" | kube apply -f - # betterleaks:allow
    fi
    if run jq -e '.TAILSCALE_AUTH_KEY | length > 0' > /dev/null <<< "$APPLICATION_SETTINGS"; then
        run jq --arg namespace "$NAMESPACE" \
            '{apiVersion:"v1",kind:"Secret",metadata:{name:"tailscale-auth",namespace:$namespace},type:"Opaque",data:{TS_AUTHKEY:(.TAILSCALE_AUTH_KEY|@base64)}}' \
            <<< "$APPLICATION_SETTINGS" | kube apply -f -
    fi

    if [[ "$MOCK_TAILNET" == true ]]; then
        mock_tailnet up --context "$KUBE_CONTEXT" --namespace "$NAMESPACE" --release "$RELEASE_NAME" \
            || fail_mock_stage "$?" 'Installing the mock tailnet'
    fi
    check_token_rule_before
    SUBSTRATE_HELM_ARGS=("${substrate_args[@]}")
    SUBSTRATE_CATCHUP_ARMED=true
    helm_context upgrade --install "$RELEASE_NAME" charts/platform "${platform_args[@]}" \
        --wait --wait-for-jobs --timeout "$MIGRATION_WAIT_TIMEOUT" \
        || { status=$?; check_token_rule_after_failure; print_migration_logs; fail_mock_stage "$status" 'The platform upgrade'; }
    check_token_rule_after

    local db_service db_port db_cred_secret db_name sub_cred_secret sub_db_name temp_cred_secret temp_db_name temp_vis_db trust trust_key rustfs_trust rustfs_trust_key rustfs_secret
    IFS=$'\t' read -r db_service db_port db_cred_secret db_name sub_cred_secret sub_db_name temp_cred_secret temp_db_name temp_vis_db trust trust_key rustfs_trust rustfs_trust_key rustfs_secret < <(
        run jq -er 'if (.rustfsSnapshotBucket | type == "string" and test("\\A[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\\z")) then [.databaseService, .databasePort, .databaseCredentialSecret, .databaseName, .substrateDatabaseCredentialSecret, .substrateDatabaseName, .temporalCredentialSecret, .temporalDatabase, .temporalVisibilityDatabase, .databaseTrustConfigMap, .databaseTrustKey, .rustfsTrustConfigMap, .rustfsTrustKey, .rustfsSecret] | if all(.[]; type == "string" and length > 0) then @tsv else error("missing contract field") end else error("invalid rustfsSnapshotBucket") end' <<< "$CONTRACT"
    )
    kube wait --for=create "postgresql/$db_service" --namespace "$NAMESPACE" --timeout "$WAIT_TIMEOUT"
    wait_sql "$db_cred_secret" "$db_name" "$db_service" "$db_port"
    wait_sql "$sub_cred_secret" "$sub_db_name" "$db_service" "$db_port"
    if [[ "$PROFILE" == full ]]; then
        wait_sql "$temp_cred_secret" "$temp_db_name" "$db_service" "$db_port"
        wait_sql "$temp_cred_secret" "$temp_vis_db" "$db_service" "$db_port"
    fi
    wait_configmap_key "$trust" "$trust_key"
    # On OpenShift the service CA fills this bundle asynchronously; an empty ConfigMap must not be copied.
    wait_configmap_key "$rustfs_trust" "$rustfs_trust_key"
    wait_configmap_key kube-root-ca.crt ca.crt
    wait_deployments "$NAMESPACE" "$RELEASE_NAME" "$MIGRATION_WAIT_TIMEOUT" \
        || { status=$?; print_migration_logs; fail_mock_stage "$status" 'The platform rollout'; }
    print_vikunja_backup

    if [[ "$MOCK_TAILNET" == true ]]; then start_tailnet_clients; fi
    # The normal flow owns the substrate step from here, so the EXIT trap must not repeat it.
    SUBSTRATE_CATCHUP_ARMED=false
    upgrade_substrate
    wait_deployments "$SUBSTRATE_NAMESPACE" "$SUBSTRATE_RELEASE_NAME"
    # Every namespace that the policy covers exists now. The images of earlier versions leave the list only when nothing
    # uses them any more: the Postgres operator can still be replacing a database pod.
    image_policy_on_cluster wait-unused --final "$IMAGE_POLICY_DIRECTORY/final.yaml"
    install_image_policy final --all
    printf 'Deployed %s profile to context %s; namespace=%s release=%s.\n' "$PROFILE" "$KUBE_CONTEXT" "$NAMESPACE" "$RELEASE_NAME"
    if [[ "$MOCK_TAILNET" == true ]]; then print_mock_usage; fi
}

COMMAND=${1:-}
if [[ "$COMMAND" == --help || "$COMMAND" == -h ]]; then usage; exit 0; fi
[[ -n "$COMMAND" ]] || { usage; exit 1; }
shift
if [[ "${1:-}" == -- ]]; then shift; fi
HELM_OPTIONS=("$@")
case "$COMMAND" in
    cluster-up) cluster_up ;;
    check-cluster) check_cluster ;;
    deploy) deploy ;;
    *) usage; fail "Unknown lifecycle command: $COMMAND" ;;
esac
