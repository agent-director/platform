#!/bin/bash
# Uses an existing kind cluster. Creation/deletion belong to the caller.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
run() { mise exec -- "$@"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    printf '%s\n' 'Usage: tools/scripts/test-integration.sh [existing-kind-cluster-name] [pytest-args...]' \
        'Environment: NAMESPACE, RELEASE_NAME, SUBSTRATE_NAMESPACE, SUBSTRATE_RELEASE_NAME, PROFILE=kind|full.' \
        'The platform is always deployed with MOCK_TAILNET=true, so the tests reach its ingress over a disposable tailnet.' \
        'IMAGE_SOURCE=build|local|registry chooses where the images come from (default build).' \
        'BUILD_IMAGES=false explicitly reuses already-built local artifacts, like IMAGE_SOURCE=local; no cluster is created or destroyed.' \
        'IMAGE_SOURCE=registry pulls IMAGE_REGISTRY/<name>@<digest> (default ghcr.io/agent-director) for each name<TAB>digest line of IMAGE_DIGESTS_FILE,' \
        'for IMAGE_PLATFORM (linux/amd64 by default, or linux/arm64), and needs IMAGE_TAG=X.Y.Z. It never reads GH_PAT or GITHUB_TOKEN.'
    exit 0
fi

# Records of an earlier run must never be mistaken for this run's.
INTEGRATION_DIR="$ROOT/.cache/integration"
rm -f "$INTEGRATION_DIR/expected-ids.tsv" "$INTEGRATION_DIR/pods.json" \
    "$INTEGRATION_DIR"/node-images-*.json "$INTEGRATION_DIR/exercised-images.tsv"
if [[ $# -gt 0 && "${1:-}" != -* ]]; then
    CLUSTER_NAME=${1:-${CLUSTER_NAME:-platform-dev}}
    shift
else
    CLUSTER_NAME=${CLUSTER_NAME:-platform-dev}
fi
[[ -n "$CLUSTER_NAME" ]] || fail 'Integration requires an existing CLUSTER_NAME.'
[[ "$CLUSTER_NAME" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || fail 'Invalid cluster name.'
KUBE_CONTEXT=${KUBE_CONTEXT:-kind-$CLUSTER_NAME}
[[ "$KUBE_CONTEXT" == "kind-$CLUSTER_NAME" ]] || fail 'CLUSTER_NAME and KUBE_CONTEXT disagree.'
export CLUSTER_NAME KUBE_CONTEXT
export KUBECONFIG="$ROOT/.cache/clusters/$CLUSTER_NAME/kubeconfig"
export NAMESPACE=${NAMESPACE:-platform} RELEASE_NAME=${RELEASE_NAME:-platform}
export SUBSTRATE_NAMESPACE=${SUBSTRATE_NAMESPACE:-agent-substrate} SUBSTRATE_RELEASE_NAME=${SUBSTRATE_RELEASE_NAME:-agent-substrate}
export PROVIDER_NAMESPACE=${PROVIDER_NAMESPACE:-$NAMESPACE} PROVIDER_RELEASE_NAME=${PROVIDER_RELEASE_NAME:-postgres-operator}
export PROFILE=${PROFILE:-kind} IMAGE_TAG=${IMAGE_TAG:-local}
export MOCK_TAILNET=true
export CADDY_IMAGE=${CADDY_IMAGE:-ghcr.io/agent-director/caddy-tailscale:$IMAGE_TAG}

set -m
OWNED_PID=
OWNED_GROUP=
KIND_LISTING=

stop_owned_group() {
    local group="$1" attempt alive=true
    if ! kill -0 -- "-$group" 2>/dev/null; then return 0; fi
    kill -TERM -- "-$group" 2>/dev/null || true
    for ((attempt=0; attempt<50; attempt++)); do
        if ! kill -0 -- "-$group" 2>/dev/null; then alive=false; break; fi
        sleep 0.1
    done
    if [[ "$alive" == true ]]; then
        kill -KILL -- "-$group" 2>/dev/null || true
        for ((attempt=0; attempt<50; attempt++)); do
            if ! kill -0 -- "-$group" 2>/dev/null; then alive=false; break; fi
            sleep 0.1
        done
    fi
    if [[ "$alive" == true ]]; then
        printf 'Owned process group %s did not exit after bounded cancellation.\n' "$group" >&2
        return 1
    fi
    wait "$group" 2>/dev/null || true
}

cleanup() {
    local status=$? group pgid
    trap - EXIT INT TERM
    for group in $OWNED_GROUP $(jobs -p); do
        pgid=$(ps -o pgid= -p "$group" 2>/dev/null || true)
        pgid=${pgid//[[:space:]]/}
        if [[ -n "$pgid" && "$pgid" != "$group" ]]; then
            printf 'Refusing to signal non-isolated child group %s.\n' "$group" >&2
            status=1
            continue
        fi
        stop_owned_group "$group" || status=1
    done
    if [[ -n "$KIND_LISTING" ]]; then rm -f "$KIND_LISTING"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

run_owned() {
    "$@" &
    OWNED_PID=$!
    OWNED_GROUP=$OWNED_PID
    local pgid status=0
    pgid=$(ps -o pgid= -p "$OWNED_PID" 2>/dev/null || true)
    pgid=${pgid//[[:space:]]/}
    [[ -z "$pgid" || "$pgid" == "$OWNED_GROUP" ]] || fail 'Operational child was not isolated in its own group.'
    wait "$OWNED_PID" || status=$?
    stop_owned_group "$OWNED_GROUP" || status=1
    OWNED_PID=
    OWNED_GROUP=
    return "$status"
}

if [[ -z "${IMAGE_SOURCE:-}" ]]; then
    if [[ "${BUILD_IMAGES:-true}" == true ]]; then IMAGE_SOURCE=build; else IMAGE_SOURCE=local; fi
fi
case "$IMAGE_SOURCE" in
    build|local|registry) ;;
    *) fail 'IMAGE_SOURCE must be build, local or registry' ;;
esac
IMAGE_REGISTRY=${IMAGE_REGISTRY:-ghcr.io/agent-director}
IMAGE_PLATFORM=${IMAGE_PLATFORM:-linux/amd64}
IMAGE_DEFINITIONS=

# Registry mode runs what was released, so every input is checked before any cluster work.
# Bash 3.2 compatible: no associative arrays, mapfile or empty-array expansion.
NAME_PATTERN='^[a-z0-9][a-z0-9._-]*$'
DIGEST_PATTERN='^sha256:[0-9a-f]{64}$'
VERSION_PATTERN='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ "$IMAGE_SOURCE" == registry ]]; then
    # deploy.sh stores these in an in-cluster pull secret. Empty rather than unset, because
    # it reads an unset one from .env.
    export GH_USER='' GH_PAT=''
    [[ -f "${IMAGE_DIGESTS_FILE:-}" && -s "${IMAGE_DIGESTS_FILE:-}" ]] \
        || fail 'IMAGE_DIGESTS_FILE must name a non-empty digest file'
    while IFS= read -r line || [[ -n "$line" ]]; do
        IFS=$'\t' read -r name digest extra <<< "$line"
        # read collapses adjacent tabs, so rebuilding the line also rejects doubled,
        # leading, trailing and extra fields.
        [[ "$line" == "$name"$'\t'"$digest" && -z "$extra" \
            && "$name" =~ $NAME_PATTERN && "$digest" =~ $DIGEST_PATTERN ]] \
            || fail "Invalid digest file line (expected name<TAB>sha256:<64 hex>): $line"
    done < "$IMAGE_DIGESTS_FILE"
    IMAGE_DEFINITIONS=$(run uv run --no-project tools/scripts/images.py --format tsv)
    [[ -n "$IMAGE_DEFINITIONS" ]] || fail 'No exported images discovered.'
    # comm and uniq need the sort's collation.
    discovered=$(printf '%s\n' "$IMAGE_DEFINITIONS" | cut -f1 | LC_ALL=C sort)
    listed=$(cut -f1 "$IMAGE_DIGESTS_FILE" | LC_ALL=C sort)
    missing=$(LC_ALL=C comm -23 <(printf '%s\n' "$discovered") <(printf '%s\n' "$listed"))
    unexpected=$(LC_ALL=C comm -13 <(printf '%s\n' "$discovered") <(printf '%s\n' "$listed"))
    duplicated=$(printf '%s\n' "$listed" | uniq -d)
    if [[ -n "$missing$unexpected$duplicated" ]]; then
        fail "digest file names differ from discovered images: missing [${missing//$'\n'/ }] unexpected [${unexpected//$'\n'/ }] duplicated [${duplicated//$'\n'/ }]"
    fi
    [[ "$IMAGE_TAG" =~ $VERSION_PATTERN ]] || fail "IMAGE_TAG must be a strict X.Y.Z version in registry mode, not $IMAGE_TAG"
    [[ "$IMAGE_PLATFORM" == linux/amd64 || "$IMAGE_PLATFORM" == linux/arm64 ]] \
        || fail "IMAGE_PLATFORM must be linux/amd64 or linux/arm64, not $IMAGE_PLATFORM"
fi

digest_for() {
    local wanted="$1" name digest
    # The last line may lack a newline, which makes read fail after filling its variables.
    while IFS=$'\t' read -r name digest || [[ -n "$name" ]]; do
        if [[ "$name" == "$wanted" ]]; then printf '%s' "$digest"; return 0; fi
    done < "$IMAGE_DIGESTS_FILE"
    fail "No digest for $wanted in $IMAGE_DIGESTS_FILE"
}

run_owned "$ROOT/tools/scripts/deploy.sh" check-cluster
mkdir -p "$INTEGRATION_DIR"
# Holds the output of one `kind get` at a time: the clusters here, the nodes after the suite.
KIND_LISTING=$(mktemp "$INTEGRATION_DIR/kind-listing.XXXXXXXX")
run_owned mise exec -- kind get clusters > "$KIND_LISTING"
EXISTING=$(< "$KIND_LISTING")
FOUND=false
while IFS= read -r name; do
    if [[ "$name" == "$CLUSTER_NAME" ]]; then FOUND=true; fi
done <<< "$EXISTING"
[[ "$FOUND" == true ]] || fail "Kind cluster $CLUSTER_NAME does not exist; the caller must create it explicitly."

if [[ "$IMAGE_SOURCE" != registry ]]; then
    IMAGE_DEFINITIONS=$(run uv run --no-project tools/scripts/images.py --format tsv)
fi
[[ -n "$IMAGE_DEFINITIONS" ]] || fail 'No exported images discovered.'
IMAGES_TO_LOAD=()
while IFS=$'\t' read -r name dockerfile target; do
    [[ -n "$name" && -f "$dockerfile" ]] || fail 'Malformed shared image definition.'
    image="ghcr.io/agent-director/$name:$IMAGE_TAG"
    local_image="$name:$IMAGE_TAG"
    IMAGES_TO_LOAD+=("$image" "$local_image")
    case "$IMAGE_SOURCE" in
        build)
            target_args=()
            if [[ -n "$target" ]]; then target_args=(--target "$target"); fi
            printf 'Building %s from %s.\n' "$image" "$dockerfile"
            run_owned mise exec -- docker buildx build --load ${target_args[@]+"${target_args[@]}"} \
                -t "$image" -t "$local_image" -f "$dockerfile" .
            ;;
        local)
            run_owned mise exec -- docker image inspect "$image" "$local_image" > /dev/null
            ;;
        registry)
            reference="$IMAGE_REGISTRY/$name@$(digest_for "$name")"
            printf 'Pulling %s for %s.\n' "$reference" "$IMAGE_PLATFORM"
            run_owned mise exec -- docker pull --platform "$IMAGE_PLATFORM" "$reference" < /dev/null
            # The expected ID comes from the registry, independent of the image store
            # that served the pull.
            config_digest=$(run crane manifest --platform "$IMAGE_PLATFORM" "$reference" | run jq -r .config.digest)
            [[ "$config_digest" =~ $DIGEST_PATTERN ]] || fail "No config digest for $reference"
            printf '%s\t%s\n' "$name" "$config_digest" >> "$INTEGRATION_DIR/expected-ids.tsv"
            run_owned mise exec -- docker tag "$reference" "$image"
            run_owned mise exec -- docker tag "$reference" "$local_image"
            ;;
    esac
done <<< "$IMAGE_DEFINITIONS"
run_owned mise exec -- kind load docker-image "${IMAGES_TO_LOAD[@]}" --name "$CLUSTER_NAME"
run_owned "$ROOT/tools/scripts/deploy.sh" deploy

# Every pytest run empties its base directory, and other runs in this checkout use the default one.
run_owned mise exec -- uv run --locked pytest tests/integration/ -n 0 --basetemp=.cache/pytest/tmp-integration "$@"

# Record what ran. The pod snapshot comes after the suite, so an image whose pods are
# gone by then reads as not-exercised, which fails the run unless the image is exempt.
run_owned mise exec -- kubectl --context "$KUBE_CONTEXT" get pods -A -o json > "$INTEGRATION_DIR/pods.json"
run_owned mise exec -- kind get nodes --name "$CLUSTER_NAME" > "$KIND_LISTING"
NODE_IMAGE_ARGS=()
while IFS= read -r node; do
    [[ -n "$node" ]] || continue
    run_owned mise exec -- docker exec "$node" crictl images -o json > "$INTEGRATION_DIR/node-images-$node.json"
    NODE_IMAGE_ARGS+=(--node-images "$INTEGRATION_DIR/node-images-$node.json")
done < "$KIND_LISTING"
[[ ${#NODE_IMAGE_ARGS[@]} -gt 0 ]] || fail "Kind cluster $CLUSTER_NAME has no nodes."
EXPECTED_ARGS=()
if [[ "$IMAGE_SOURCE" == registry ]]; then EXPECTED_ARGS=(--expected "$INTEGRATION_DIR/expected-ids.tsv"); fi
run_owned mise exec -- uv run --no-project tools/scripts/release.py exercised \
    --pods "$INTEGRATION_DIR/pods.json" "${NODE_IMAGE_ARGS[@]}" \
    ${EXPECTED_ARGS[@]+"${EXPECTED_ARGS[@]}"} \
    --exemptions tests/integration/coverage-exemptions.toml --ignore-namespace mock-tailnet \
    > "$INTEGRATION_DIR/exercised-images.tsv"
printf 'Integration suite passed; selected cluster %s is retained.\n' "$CLUSTER_NAME"
