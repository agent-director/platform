#!/usr/bin/env bash
# Optional end-to-end run of the Nexus worker on a local kind cluster that runs the
# platform's kind profile. `make test-e2e` runs it; CI never does.
#
#   PLATFORM_DIR=/path/to/platform scripts/e2e-kind.sh
#
# Steps: make sure the platform is up, build the worker image and load it into kind,
# deploy the worker (deploy/kind/worker.yaml), forward the Temporal frontend to a free
# local port, register a Nexus endpoint for the worker, and run CallerWorkflow against
# it. The run passes when the workflow completes with a summary.
#
# Environment:
#   PLATFORM_DIR    required, a checkout of the platform repository
#   CLUSTER_NAME    kind cluster name, default platform-dev
#   NAMESPACE       namespace of the platform release, default platform
#   REBUILD_PLATFORM_IMAGES=true
#                   rebuild the platform images even when they exist locally
#
# What the script owns. When the kind cluster does not exist, it creates the cluster
# and deploys the platform into it (building and loading the platform images, as the
# platform's own integration run does). The platform's image policy admits only listed
# images, so the deploy lists the worker image: the script writes it to
# .cache/e2e/image-policy-values.yaml and passes the file as IMAGE_POLICY_VALUES. When
# the cluster exists, the cluster and the platform release are left exactly as they are;
# they must already be running the kind profile in NAMESPACE under the release name
# `platform`. The script then tries a server-side dry run of the worker pod. If the
# policy refuses the worker image, the script prints the `make deploy` command that
# lists it and stops. The worker's Deployment, its
# two NetworkPolicies and the Nexus endpoint are created if missing and reused on a
# second run; an object or endpoint of the same name that this script did not create
# stops the run. Nothing is deleted. The only process the script stops is its own
# port-forward. To remove the worker afterwards:
#   kubectl --kubeconfig <kubeconfig> --context kind-<cluster> -n <namespace> \
#     delete -f deploy/kind/worker.yaml
#
# Every kubectl call names the cluster's own kubeconfig and context, so the current
# kubectl context is never used. Every temporal call names its address and namespace
# and ignores TEMPORAL_* variables and configuration files.
#
# Exit status: 0 passed, 1 failed, 2 a prerequisite or an input is missing.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MANIFEST="$ROOT/deploy/kind/worker.yaml"
CACHE_DIR="$ROOT/.cache/e2e"

# The platform release these names and ports come from is rendered by its kind profile.
RELEASE=platform
TEMPORAL_SERVICE=platform-temporal-dev
TEMPORAL_PORT=7233
TEMPORAL_NAMESPACE_NAME=default
MANAGED_BY=toolkit-e2e
PLATFORM_IMAGE_TAG=local
IMAGE_TAG=dev

ROLLOUT_TIMEOUT=${ROLLOUT_TIMEOUT:-180s}
FORWARD_ATTEMPTS=30
HEALTH_ATTEMPTS=30
WORKFLOW_TIMEOUT=120s

log() { printf 'e2e-kind: %s\n' "$*"; }
die() { printf 'e2e-kind: %s\n' "$*" >&2; exit 1; }

# ---- prerequisites: every problem is collected before exiting ----------------------

problems=
note() { problems="${problems}  - $1"$'\n'; }

for tool in kind kubectl helm docker make mise temporal; do
    command -v "$tool" > /dev/null 2>&1 || note "$tool is not on PATH"
done

PLATFORM_DIR=${PLATFORM_DIR:-}
if [ -z "$PLATFORM_DIR" ]; then
    note "PLATFORM_DIR is not set; point it at a checkout of the platform repository"
elif [ ! -d "$PLATFORM_DIR" ]; then
    note "PLATFORM_DIR=$PLATFORM_DIR is not a directory"
else
    PLATFORM_DIR=$(cd "$PLATFORM_DIR" && pwd -P)
    if ! grep -qx 'name: platform' "$PLATFORM_DIR/charts/platform/Chart.yaml" 2> /dev/null \
        || [ ! -f "$PLATFORM_DIR/tools/scripts/deploy.sh" ] \
        || [ ! -f "$PLATFORM_DIR/charts/platform/values-kind.yaml" ] \
        || [ ! -f "$PLATFORM_DIR/charts/platform/templates/temporal-dev.yaml" ] \
        || ! grep -q '^cluster-up:' "$PLATFORM_DIR/Makefile" 2> /dev/null; then
        note "PLATFORM_DIR=$PLATFORM_DIR is not a platform checkout (charts/platform, tools/scripts/deploy.sh and the Makefile cluster-up target are expected)"
    fi
fi

CLUSTER_NAME=${CLUSTER_NAME:-platform-dev}
NAMESPACE=${NAMESPACE:-platform}
for pair in "CLUSTER_NAME=$CLUSTER_NAME" "NAMESPACE=$NAMESPACE"; do
    value=${pair#*=}
    if ! [[ "$value" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || [ "${#value}" -gt 63 ]; then
        note "${pair%%=*} must be a DNS label (lowercase letters, digits and hyphens, at most 63 characters)"
    fi
done
if [ -n "${RELEASE_NAME:-}" ] && [ "$RELEASE_NAME" != "$RELEASE" ]; then
    note "RELEASE_NAME must be unset or $RELEASE; the worker manifest addresses the $TEMPORAL_SERVICE Service"
fi
[ -f "$MANIFEST" ] || note "$MANIFEST is missing"

if [ -n "$problems" ]; then
    printf 'e2e-kind: cannot run, missing prerequisites:\n%s' "$problems" >&2
    exit 2
fi

KUBECONFIG="$PLATFORM_DIR/.cache/clusters/$CLUSTER_NAME/kubeconfig"
export KUBECONFIG
KUBE_CONTEXT="kind-$CLUSTER_NAME"

# kubectl bound to the kind cluster. Not a function, so that a backgrounded call is
# the kubectl process itself.
KC=(kubectl --kubeconfig "$KUBECONFIG" --context "$KUBE_CONTEXT")

# ---- cleanup: every exit path ------------------------------------------------------

FORWARD_PID=
FORWARD_LOG=
cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [ -n "$FORWARD_PID" ]; then
        kill "$FORWARD_PID" 2> /dev/null || true
        wait "$FORWARD_PID" 2> /dev/null || true
    fi
    if [ -n "$FORWARD_LOG" ]; then
        rm -f "$FORWARD_LOG"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ---- platform ----------------------------------------------------------------------

platform_make() {
    make -C "$PLATFORM_DIR" "$@" \
        CLUSTER_NAME="$CLUSTER_NAME" KUBE_CONTEXT="$KUBE_CONTEXT" NAMESPACE="$NAMESPACE" \
        RELEASE_NAME="$RELEASE" PROFILE=kind IMAGE_TAG="$PLATFORM_IMAGE_TAG"
}

cluster_exists() {
    local clusters name
    clusters=$(kind get clusters 2> /dev/null) || clusters=
    while IFS= read -r name; do
        if [ "$name" = "$CLUSTER_NAME" ]; then
            return 0
        fi
    done <<< "$clusters"
    return 1
}

# Builds the platform images (unless they exist locally) and loads them into kind, so
# that the platform's deploy finds them: it never pulls them.
load_platform_images() {
    local definitions name dockerfile target image local_image
    local images=() target_args=()
    definitions=$(cd "$PLATFORM_DIR" && mise exec -- uv run --no-project tools/scripts/images.py --format tsv)
    [ -n "$definitions" ] || die "the platform lists no images to build"
    while IFS=$'\t' read -r name dockerfile target; do
        [ -n "$name" ] && [ -f "$PLATFORM_DIR/$dockerfile" ] || die "unexpected image definition from the platform: $name $dockerfile"
        image="ghcr.io/agent-director/$name:$PLATFORM_IMAGE_TAG"
        local_image="$name:$PLATFORM_IMAGE_TAG"
        images+=("$image" "$local_image")
        if [ "${REBUILD_PLATFORM_IMAGES:-false}" = true ] \
            || ! docker image inspect "$image" "$local_image" > /dev/null 2>&1; then
            target_args=()
            if [ -n "$target" ]; then
                target_args=(--target "$target")
            fi
            log "building $image"
            (cd "$PLATFORM_DIR" && docker buildx build --load ${target_args[@]+"${target_args[@]}"} \
                -t "$image" -t "$local_image" -f "$dockerfile" .)
        fi
    done <<< "$definitions"
    kind load docker-image "${images[@]}" --name "$CLUSTER_NAME"
}

# The platform's image policy lists the worker image from this file. The file holds the
# image reference between double quotes, so a reference with a quote, a backslash, a
# space or a newline is refused before anything is written.
POLICY_VALUES="$CACHE_DIR/image-policy-values.yaml"

check_image_reference() {
    [[ "$NEXUS_IMAGE" =~ ^[A-Za-z0-9._/:@-]+$ ]] \
        || die "the worker image name must not hold a quote, a backslash, a space or a newline: $NEXUS_IMAGE"
}

write_image_policy_values() {
    check_image_reference
    mkdir -p "$CACHE_DIR"
    printf 'additionalImages:\n  - "%s"\n' "$NEXUS_IMAGE" > "$POLICY_VALUES"
}

# The deploy command for a platform whose policy has to list the worker image.
print_deploy_command() {
    printf '  make -C %q deploy CLUSTER_NAME=%q KUBE_CONTEXT=%q NAMESPACE=%q RELEASE_NAME=%q PROFILE=kind IMAGE_TAG=%q IMAGE_POLICY_VALUES=%q\n' \
        "$PLATFORM_DIR" "$CLUSTER_NAME" "$KUBE_CONTEXT" "$NAMESPACE" "$RELEASE" "$PLATFORM_IMAGE_TAG" "$POLICY_VALUES" >&2
}

# A running platform has a policy that may not list the worker image. Ask the API server,
# with a dry run, so that the answer is the policy's own. The pod has the security settings and
# the resources of the worker, so that another rule of the namespace refuses it only when it
# would refuse the worker too.
check_worker_admitted() {
    local answer pod
    pod=$(printf '{"apiVersion":"v1","kind":"Pod","metadata":{"name":"%s-admission"},"spec":{"automountServiceAccountToken":false,"securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},"containers":[{"name":"worker","image":"%s","resources":{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"cpu":"500m","memory":"512Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}}' \
        "$WORKER" "$NEXUS_IMAGE")
    if answer=$("${KC[@]}" --request-timeout=20s -n "$NAMESPACE" create --dry-run=server -f - -o name \
        <<< "$pod" 2>&1); then
        return 0
    fi
    if [[ "$answer" == *'image not approved'* ]]; then
        write_image_policy_values
        printf 'e2e-kind: the platform in %s refuses the worker image %s:\n%s\n' "$CLUSTER_NAME" "$NEXUS_IMAGE" "$answer" >&2
        printf 'e2e-kind: deploy the platform again with the image on the list, then run this script again:\n' >&2
        print_deploy_command
        printf 'e2e-kind: that deploy replaces the additional images of an earlier deploy; add any other local image to %s first\n' "$POLICY_VALUES" >&2
        exit 1
    fi
    die "the dry run of the worker pod with $NEXUS_IMAGE failed: $answer"
}

ensure_platform() {
    local reused=false
    if cluster_exists; then
        [ -s "$KUBECONFIG" ] || die "kind cluster $CLUSTER_NAME exists but $KUBECONFIG does not; run: make -C $PLATFORM_DIR cluster-up CLUSTER_NAME=$CLUSTER_NAME REUSE_CLUSTER=true, then deploy the platform with PROFILE=kind, or choose another CLUSTER_NAME"
        log "kind cluster $CLUSTER_NAME exists; leaving it and the platform release as they are"
        platform_make check-cluster
        reused=true
    else
        log "creating kind cluster $CLUSTER_NAME and deploying the platform"
        platform_make cluster-up
        load_platform_images
        write_image_policy_values
        platform_make deploy IMAGE_POLICY_VALUES="$POLICY_VALUES"
    fi

    local port
    port=$("${KC[@]}" --request-timeout=20s -n "$NAMESPACE" get service "$TEMPORAL_SERVICE" \
        -o 'jsonpath={.spec.ports[0].port}' 2> /dev/null) \
        || die "service $TEMPORAL_SERVICE not found in namespace $NAMESPACE; deploy the platform kind profile there (make -C $PLATFORM_DIR deploy CLUSTER_NAME=$CLUSTER_NAME PROFILE=kind NAMESPACE=$NAMESPACE) or set NAMESPACE"
    [ "$port" = "$TEMPORAL_PORT" ] || die "service $TEMPORAL_SERVICE listens on port $port, expected $TEMPORAL_PORT"
    "${KC[@]}" -n "$NAMESPACE" rollout status "deployment/$TEMPORAL_SERVICE" --timeout "$ROLLOUT_TIMEOUT" \
        || die "deployment $TEMPORAL_SERVICE is not ready"
    if [ "$reused" = true ]; then
        check_worker_admitted
    fi
}

# ---- worker ------------------------------------------------------------------------

NEXUS_NAME=
NEXUS_IMAGE=
WORKER=

resolve_image() {
    local names
    names=$(make -s -C "$ROOT" print-image-names VERSION="$IMAGE_TAG") || die "make print-image-names failed"
    NEXUS_NAME=$(printf '%s\n' "$names" | sed -n 's/^nexus-name=//p')
    [ -n "$NEXUS_NAME" ] || die "could not read the Nexus image name from make print-image-names"
    NEXUS_IMAGE="$NEXUS_NAME:$IMAGE_TAG"
    WORKER=${NEXUS_NAME##*/}
    check_image_reference
    # The manifest names the image literally; a REGISTRY override would build a
    # different one.
    grep -qxF "          image: $NEXUS_IMAGE" "$MANIFEST" \
        || die "deploy/kind/worker.yaml does not use the image $NEXUS_IMAGE that make builds; unset REGISTRY or re-render the manifest"
    local object
    for object in "name: $WORKER" "name: $WORKER-egress" "name: $WORKER-temporal-ingress"; do
        grep -qxF "  $object" "$MANIFEST" || die "deploy/kind/worker.yaml does not define '$object'"
    done
}

# Fails when KIND/NAME exists and was not created by this script.
require_ours_or_absent() {
    local kind=$1 name=$2 found owner
    found=$("${KC[@]}" --request-timeout=20s -n "$NAMESPACE" get "$kind" "$name" --ignore-not-found -o name) \
        || die "could not look up $kind/$name"
    [ -n "$found" ] || return 0
    owner=$("${KC[@]}" --request-timeout=20s -n "$NAMESPACE" get "$kind" "$name" \
        -o 'jsonpath={.metadata.labels.app\.kubernetes\.io/managed-by}') \
        || die "could not read $kind/$name"
    [ "$owner" = "$MANAGED_BY" ] \
        || die "$kind/$name already exists in $NAMESPACE and was not created by this script; refusing to change it"
}

deploy_worker() {
    log "building the worker image $NEXUS_IMAGE"
    make -C "$ROOT" build-image VERSION="$IMAGE_TAG"
    kind load docker-image "$NEXUS_IMAGE" --name "$CLUSTER_NAME"

    require_ours_or_absent deployment "$WORKER"
    require_ours_or_absent networkpolicy "$WORKER-egress"
    require_ours_or_absent networkpolicy "$WORKER-temporal-ingress"

    local existed
    existed=$("${KC[@]}" --request-timeout=20s -n "$NAMESPACE" get deployment "$WORKER" --ignore-not-found -o name) \
        || die "could not look up deployment/$WORKER"
    "${KC[@]}" -n "$NAMESPACE" apply -f "$MANIFEST"
    # The image tag does not change between runs and is never pulled, so an unchanged
    # manifest would keep running the previous image.
    if [ -n "$existed" ]; then
        "${KC[@]}" -n "$NAMESPACE" rollout restart "deployment/$WORKER"
    fi
    if ! "${KC[@]}" -n "$NAMESPACE" rollout status "deployment/$WORKER" --timeout "$ROLLOUT_TIMEOUT"; then
        "${KC[@]}" -n "$NAMESPACE" get pods -l "app.kubernetes.io/name=$WORKER" -o wide || true
        "${KC[@]}" -n "$NAMESPACE" describe pods -l "app.kubernetes.io/name=$WORKER" || true
        "${KC[@]}" -n "$NAMESPACE" logs "deployment/$WORKER" --tail=50 || true
        die "worker deployment $WORKER did not become ready within $ROLLOUT_TIMEOUT"
    fi
}

# ---- temporal ----------------------------------------------------------------------

LOCAL_PORT=
TCTL_UNSET=()
for var in $(compgen -e); do
    case "$var" in
        TEMPORAL_*) TCTL_UNSET+=(-u "$var") ;;
    esac
done

# The temporal CLI, pointed at the forwarded port and nothing else.
tctl() {
    env ${TCTL_UNSET[@]+"${TCTL_UNSET[@]}"} temporal "$@" \
        --disable-config-file --disable-config-env \
        --address "127.0.0.1:$LOCAL_PORT" --namespace "$TEMPORAL_NAMESPACE_NAME"
}

forward_temporal() {
    mkdir -p "$CACHE_DIR"
    FORWARD_LOG=$(mktemp "$CACHE_DIR/port-forward.XXXXXX")
    # An empty local port lets kubectl pick a free one, which it then reports.
    "${KC[@]}" -n "$NAMESPACE" port-forward --address 127.0.0.1 "service/$TEMPORAL_SERVICE" ":$TEMPORAL_PORT" \
        > "$FORWARD_LOG" 2>&1 &
    FORWARD_PID=$!

    local attempt
    for ((attempt = 0; attempt < FORWARD_ATTEMPTS; attempt++)); do
        kill -0 "$FORWARD_PID" 2> /dev/null || die "port-forward exited: $(< "$FORWARD_LOG")"
        LOCAL_PORT=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9][0-9]*\) -> .*/\1/p' "$FORWARD_LOG" | sed -n '1p')
        [ -z "$LOCAL_PORT" ] || break
        sleep 1
    done
    [ -n "$LOCAL_PORT" ] || die "port-forward did not report a local port within ${FORWARD_ATTEMPTS}s: $(< "$FORWARD_LOG")"

    for ((attempt = 0; attempt < HEALTH_ATTEMPTS; attempt++)); do
        kill -0 "$FORWARD_PID" 2> /dev/null || die "port-forward exited: $(< "$FORWARD_LOG")"
        if tctl operator cluster health --command-timeout 5s > /dev/null 2>&1; then
            log "Temporal is reachable on 127.0.0.1:$LOCAL_PORT"
            return 0
        fi
        sleep 1
    done
    die "Temporal did not answer through the port-forward within ${HEALTH_ATTEMPTS} attempts"
}

# Creates the endpoint when it is missing. An existing endpoint is reused only when it
# already targets this worker; it is never updated or deleted.
ensure_endpoint() {
    local out
    if out=$(tctl operator nexus endpoint get --name "$WORKER" --output json 2>&1); then
        if grep -qF "\"namespace\": \"$TEMPORAL_NAMESPACE_NAME\"" <<< "$out" \
            && grep -qF "\"taskQueue\": \"$WORKER\"" <<< "$out"; then
            log "Nexus endpoint $WORKER already exists and targets this worker"
            return 0
        fi
        die "Nexus endpoint $WORKER exists but does not target namespace $TEMPORAL_NAMESPACE_NAME and task queue $WORKER; not changing it"
    fi
    if ! grep -qi 'not found' <<< "$out"; then
        die "could not read Nexus endpoint $WORKER: $out"
    fi
    log "creating Nexus endpoint $WORKER"
    tctl operator nexus endpoint create --name "$WORKER" \
        --target-namespace "$TEMPORAL_NAMESPACE_NAME" --target-task-queue "$WORKER" \
        || die "could not create Nexus endpoint $WORKER"
}

run_workflow() {
    local workflow_id result
    workflow_id="$WORKER-e2e-$(date +%s)-$$"
    log "running CallerWorkflow as $workflow_id"
    if ! result=$(tctl workflow execute --type CallerWorkflow --task-queue "$WORKER" \
        --workflow-id "$workflow_id" --execution-timeout "$WORKFLOW_TIMEOUT" \
        --input '{"text": "Nexus calls the workflow and the workflow calls the activity."}' \
        --input "\"$WORKER\"" --output json 2>&1); then
        printf '%s\n' "$result" >&2
        die "CallerWorkflow did not complete"
    fi
    printf '%s\n' "$result"
    grep -qF '"status": "COMPLETED"' <<< "$result" || die "CallerWorkflow did not report status COMPLETED"
    grep -qF '"summary"' <<< "$result" || die "CallerWorkflow completed without a summary in its result"
}

# ---- run ---------------------------------------------------------------------------

resolve_image
ensure_platform
deploy_worker
forward_temporal
ensure_endpoint
run_workflow
log "passed"
