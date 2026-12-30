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

OWNED_PID=
OWNED_GROUP=
OWNED_FIFO_DIR=
KIND_LISTING=

target_alive() {
    local mode="$1" id="$2" pgid stat ps_out proc_file line rest state _ppid pgrp
    if [[ "$mode" == group ]]; then
        kill -0 -- "-$id" 2>/dev/null || return 1
        if ps_out=$(ps -eo pgid=,stat= 2>/dev/null); then
            while read -r pgid stat; do
                if [[ "$pgid" == "$id" && "${stat#Z}" == "$stat" ]]; then
                    return 0
                fi
            done <<< "$ps_out"
            return 1
        fi
        # Linux kill -0 -- -pgid still succeeds on an unreaped zombie leader;
        # fall back to /proc when ps is unavailable.
        if [[ -d /proc ]]; then
            for proc_file in /proc/[0-9]*/stat; do
                [[ -r "$proc_file" ]] || continue
                IFS= read -r line 2>/dev/null < "$proc_file" || continue
                rest=${line##*)}
                read -r state _ppid pgrp _ <<< "$rest"
                if [[ "$pgrp" == "$id" && "$state" != Z ]]; then
                    return 0
                fi
            done
            return 1
        fi
        return 0
    fi
    kill -0 "$id" 2>/dev/null || return 1
    if stat=$(ps -o stat= -p "$id" 2>/dev/null); then
        stat=${stat//[[:space:]]/}
        [[ -n "$stat" && "${stat#Z}" == "$stat" ]]
        return
    fi
    if [[ -r "/proc/$id/stat" ]]; then
        IFS= read -r line 2>/dev/null < "/proc/$id/stat" || return 0
        rest=${line##*)}
        read -r state _ <<< "$rest"
        [[ -n "$state" && "$state" != Z ]]
        return
    fi
    return 0
}

pid_pgid() {
    local pid="$1" pgid="" line rest _state _ppid
    if pgid=$(ps -o pgid= -p "$pid" 2>/dev/null); then
        pgid=${pgid//[[:space:]]/}
    elif [[ -r "/proc/$pid/stat" ]]; then
        if IFS= read -r line 2>/dev/null < "/proc/$pid/stat"; then
            rest=${line##*)}
            read -r _state _ppid pgid _ <<< "$rest"
        fi
    elif kill -0 -- "-$pid" 2>/dev/null; then
        # Only called for an unreaped child in job_active: group -$pid can exist
        # only if that child already isolated itself as its own group leader.
        pgid="$pid"
    fi
    printf '%s' "$pgid"
}

job_active() {
    local target="$1" pid
    for pid in $(jobs -p); do
        if [[ "$pid" == "$target" ]]; then return 0; fi
    done
    return 1
}

stop_owned() {
    local mode="$1" id="$2" label="child" sig attempt alive=true
    if [[ "$mode" == group ]]; then label="process group"; fi
    if ! target_alive "$mode" "$id"; then
        if [[ "$mode" == group ]]; then wait "$id" 2>/dev/null || true; fi
        return 0
    fi
    for sig in TERM KILL; do
        if [[ "$mode" == group ]]; then
            kill "-$sig" -- "-$id" 2>/dev/null || true
        else
            kill "-$sig" "$id" 2>/dev/null || true
        fi
        for ((attempt=0; attempt<50; attempt++)); do
            if ! target_alive "$mode" "$id"; then alive=false; break 2; fi
            sleep 0.1
        done
    done
    if [[ "$alive" == true ]]; then
        printf 'Owned %s %s did not exit after bounded cancellation.\n' "$label" "$id" >&2
        return 1
    fi
    if [[ "$mode" == group ]]; then wait "$id" 2>/dev/null || true; fi
}

stop_unconfirmed_child() {
    local pid="$1" pgid status=0
    pgid=$(pid_pgid "$pid")
    if [[ "$pgid" == "$pid" ]]; then
        stop_owned group "$pid"
        return
    fi
    stop_owned pid "$pid" || status=1
    if job_active "$pid"; then
        pgid=$(pid_pgid "$pid")
        if [[ "$pgid" == "$pid" ]]; then
            stop_owned group "$pid" || status=1
        else
            wait "$pid" 2>/dev/null || true
        fi
    else
        wait "$pid" 2>/dev/null || true
    fi
    return "$status"
}

cleanup() {
    local status=$? pid
    trap - EXIT INT TERM
    exec 3<&- 2>/dev/null || true
    if [[ -n "$OWNED_GROUP" ]]; then
        if job_active "$OWNED_GROUP"; then
            stop_owned group "$OWNED_GROUP" || status=1
        fi
    elif [[ -n "$OWNED_PID" ]]; then
        if job_active "$OWNED_PID"; then
            stop_unconfirmed_child "$OWNED_PID" || status=1
        fi
    else
        for pid in $(jobs -p); do
            stop_unconfirmed_child "$pid" || status=1
        done
    fi
    if [[ -n "$OWNED_FIFO_DIR" ]]; then rm -rf "$OWNED_FIFO_DIR"; fi
    if [[ -n "$KIND_LISTING" ]]; then rm -f "$KIND_LISTING"; fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# A read that times out inside a line loses what it took (bash 3.2) or leaves only the rest for the next read, so
# the child sends its PID twice in one atomic write and the second read replaces a damaged first line.
# Sets run_owned's local ready_pgid via dynamic scoping (bash 3.2 has no namerefs); the trailing `|| true` keeps
# single-line wrong-PGID children failing fast while run_owned still requires an exact match against OWNED_PID.
read_ready() {
    local expected="$1"
    IFS= read -r -t 1 ready_pgid <&3 || return 1
    [[ "$ready_pgid" == "$expected" ]] || IFS= read -r -t 1 ready_pgid <&3 || true
}

# Isolate each child synchronously from the child side so only one process calls
# setpgrp, group ownership is confirmed before the command runs, and surviving
# grandchildren are stopped while the leader still pins the process group ID.
run_owned() {
    local ready_fifo ready_pgid="" attempt status=0
    if [[ -z "$OWNED_FIFO_DIR" ]]; then
        mkdir -p "$INTEGRATION_DIR"
        OWNED_FIFO_DIR=$(mktemp -d "$INTEGRATION_DIR/run-owned.XXXXXXXX")
    fi
    ready_fifo="$OWNED_FIFO_DIR/ready"
    mkfifo "$ready_fifo"
    exec 3<>"$ready_fifo"
    perl -MErrno -e '
        setpgrp(0, 0) or die "setpgrp failed: $!\n";
        getpgrp(0) == $$ or die "pgrp mismatch\n";
        open(my $fh, ">&=", 9) or die "ready fd failed: $!\n";
        print $fh "$$\n$$\n" or die "ready write failed: $!\n";
        close($fh) or die "ready close failed: $!\n";
        $SIG{INT} = "DEFAULT";
        $SIG{QUIT} = "DEFAULT";
        my $kid = fork();
        if (!defined $kid) {
            warn "fork failed: $!\n";
            exit 126;
        }
        if ($kid == 0) {
            exec { $ARGV[0] } @ARGV;
            my $err = $!;
            my $is_enoent = $!{ENOENT};
            warn "exec $ARGV[0] failed: $err\n";
            exit($is_enoent ? 127 : 126);
        }
        my $rc = 1;
        while (1) {
            my $w = waitpid($kid, 0);
            if ($w == $kid) {
                $rc = ($? & 127) ? (128 + ($? & 127)) : ($? >> 8);
                last;
            }
            last if $w < 0 && !$!{EINTR};
        }
        my $self = $$;
        my $group_survivors = sub {
            my $ps_pid = open(my $ps, "-|", "ps", "-eo", "pid=,pgid=,stat=");
            if ($ps_pid) {
                my @pids;
                while (my $line = <$ps>) {
                    if ($line =~ /^\s*(\d+)\s+(\d+)\s+(\S+)/) {
                        my ($pid, $pgid, $stat) = ($1, $2, $3);
                        push @pids, $pid if $pgid == $self && $pid != $self && $pid != $ps_pid && $stat !~ /^Z/;
                    }
                }
                if (close($ps)) {
                    return @pids;
                }
            }
            return () unless -d "/proc";
            my @pids;
            if (opendir(my $dh, "/proc")) {
                for my $entry (readdir($dh)) {
                    next unless $entry =~ /^\d+$/ && $entry != $self;
                    open(my $sf, "<", "/proc/$entry/stat") or next;
                    local $/;
                    my $line = <$sf>;
                    close($sf);
                    if (defined $line && $line =~ /.*\)\s+(\S+)\s+\S+\s+(\d+)/s) {
                        push @pids, $entry if $2 == $self && $1 ne "Z";
                    }
                }
                closedir($dh);
            }
            return @pids;
        };
        { local $SIG{TERM} = "IGNORE"; kill("TERM", -$self); }
        my @survivors = $group_survivors->();
        if (@survivors) {
            for my $sig ("TERM", "KILL") {
                for (1 .. 50) {
                    if ($sig eq "KILL") {
                        @survivors = $group_survivors->();
                        last unless @survivors;
                        kill("KILL", @survivors);
                    }
                    select(undef, undef, undef, 0.1);
                    @survivors = $group_survivors->();
                    last unless @survivors;
                }
                last unless @survivors;
            }
            if (@survivors) {
                warn "Owned process group $self did not exit after bounded cancellation.\n";
                exit 1;
            }
        }
        exit $rc;
    ' -- "$@" 3<&- 9>"$ready_fifo" &
    OWNED_PID=$!
    for ((attempt=0; attempt<30; attempt++)); do
        if read_ready "$OWNED_PID"; then break; fi
        if ! job_active "$OWNED_PID" || ! target_alive pid "$OWNED_PID"; then
            read_ready "$OWNED_PID" || true
            break
        fi
    done
    if [[ "$ready_pgid" == "$OWNED_PID" ]]; then
        OWNED_GROUP=$OWNED_PID
    fi
    exec 3<&-
    rm -f "$ready_fifo"
    if [[ -z "$OWNED_GROUP" ]]; then
        if job_active "$OWNED_PID"; then
            stop_unconfirmed_child "$OWNED_PID" || true
        else
            wait "$OWNED_PID" 2>/dev/null || true
        fi
        OWNED_PID=
        fail 'Operational child was not isolated in its own group.'
    fi
    wait "$OWNED_PID" || status=$?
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
