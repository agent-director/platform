#!/bin/bash
# CI-only direct-Docker MicroShift lifecycle helper (amd64 Linux, zero sudo, no REUSE_CLUSTER).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
run() { mise exec -- "$@"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Digest-pinned images tracked by the dedicated microshift.sh custom manager in renovate.json.
MINC_IMAGE_AMD64="quay.io/minc-org/minc:4.22.0-okd-scos.ec.10-amd64@sha256:950825d29249b06f535cf839394bcf7095a175c57b4afc9d187a6c8f2096348b"
LOCAL_PATH_PROVISIONER_IMAGE="docker.io/rancher/local-path-provisioner:v0.0.39@sha256:1032cd465cdc5be1a30ac0516d19faa853effcb8affba6b5a3d9c71779dc54a7"
LOCAL_PATH_HELPER_IMAGE="docker.io/library/busybox:1.38.0-musl@sha256:d08c8fa1bd2ff48a2e28bab531d5076edf66eed42730a526557206210ebe529c"

CLUSTER_NAME=${CLUSTER_NAME:-}
KUBE_CONTEXT=${KUBE_CONTEXT:-}
MICROSHIFT_API_PORT=${MICROSHIFT_API_PORT:-}
WAIT_ATTEMPTS=${WAIT_ATTEMPTS:-120}
WAIT_INTERVAL=${WAIT_INTERVAL:-2}
WAIT_TIMEOUT_SECONDS=${WAIT_TIMEOUT_SECONDS:-300}
ROLLOUT_TIMEOUT=${ROLLOUT_TIMEOUT:-120s}
KUBE_REQUEST_TIMEOUT=${KUBE_REQUEST_TIMEOUT:-15s}
STAGE_FILE=${STAGE_FILE:-}

TMP_FILES=()
CLUSTER_UP_IN_PROGRESS=false
CREATED_CONTAINER_ID=
CREATED_VOLUME=

cleanup_on_exit() {
    local f
    for f in "${TMP_FILES[@]+${TMP_FILES[@]}}"; do
        if [[ -n "$f" ]]; then rm -f "$f"; fi
    done
    if [[ "$CLUSTER_UP_IN_PROGRESS" == true ]]; then
        local rm_cid="$CREATED_CONTAINER_ID"
        if [[ -z "$rm_cid" && -n "${CONTAINER_NAME:-}" ]] && (verify_resource_labels container "$CONTAINER_NAME" '.Config.Labels') 2>/dev/null; then
            rm_cid=$(run docker container inspect --format '{{.Id}}' "$CONTAINER_NAME" 2>/dev/null || true)
        fi
        if [[ -n "$rm_cid" ]]; then
            run docker rm -f "$rm_cid" >/dev/null 2>&1 || true
        fi
        if [[ -n "$CREATED_VOLUME" ]] && (verify_resource_labels volume "$CREATED_VOLUME" '.Labels') 2>/dev/null; then
            run docker volume rm -f "$CREATED_VOLUME" >/dev/null 2>&1 || true
        fi
        remove_managed_files
    fi
}
trap cleanup_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    printf '%s\n' \
        'Usage: tools/scripts/microshift.sh cluster-up|check-cluster|load-images|node-images|teardown [args...]' \
        'CI-only amd64 Linux MicroShift helper using direct docker run (no sudo, no REUSE_CLUSTER).' \
        'Set CLUSTER_NAME (DNS label, <= 63 chars); context is microshift-<CLUSTER_NAME>.'
}

validate_cluster_name() {
    [[ -n "$CLUSTER_NAME" ]] || fail 'CLUSTER_NAME must be set explicitly.'
    [[ "$CLUSTER_NAME" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#CLUSTER_NAME} -le 63 ]] ||
        fail "CLUSTER_NAME must be a DNS label (<= 63 chars): $CLUSTER_NAME"
    CONTAINER_NAME="microshift-$CLUSTER_NAME"
    VOLUME_NAME="microshift-$CLUSTER_NAME-storage"
    EXPECTED_CONTEXT="microshift-$CLUSTER_NAME"
    if [[ -n "$KUBE_CONTEXT" && "$KUBE_CONTEXT" != "$EXPECTED_CONTEXT" ]]; then
        fail "CLUSTER_NAME ($CLUSTER_NAME) and KUBE_CONTEXT ($KUBE_CONTEXT) disagree."
    fi
    KUBE_CONTEXT="$EXPECTED_CONTEXT"
    CLUSTER_CACHE_DIR="$ROOT/.cache/clusters/$CLUSTER_NAME"
    KUBECONFIG_PATH="$CLUSTER_CACHE_DIR/kubeconfig"
    MICROSHIFT_CACHE_DIR="$ROOT/.cache/microshift"
    CONFIG_DIR="$MICROSHIFT_CACHE_DIR/$CLUSTER_NAME"
    MARKER_PATH="$MICROSHIFT_CACHE_DIR/$CLUSTER_NAME.json"
}

assert_no_symlink() {
    local path="$1"
    if [[ -L "$path" ]]; then
        fail "Refusing to follow symlink at managed path: $path"
    fi
}

assert_managed_paths_safe() {
    assert_no_symlink "$ROOT/.cache"
    assert_no_symlink "$ROOT/.cache/clusters"
    assert_no_symlink "$CLUSTER_CACHE_DIR"
    assert_no_symlink "$KUBECONFIG_PATH"
    assert_no_symlink "$MICROSHIFT_CACHE_DIR"
    assert_no_symlink "$CONFIG_DIR"
    assert_no_symlink "$CONFIG_DIR/10-ci-override.yaml"
    assert_no_symlink "$CONFIG_DIR/99-mirror.conf"
    assert_no_symlink "$MARKER_PATH"
}

remove_managed_files() {
    local p
    for p in "$MARKER_PATH" "$KUBECONFIG_PATH" "$CONFIG_DIR/10-ci-override.yaml" "$CONFIG_DIR/99-mirror.conf"; do
        if [[ -n "$p" && ! -L "$p" ]]; then
            rm -f "$p" 2>/dev/null || true
        fi
    done
    if [[ -n "${CONFIG_DIR:-}" && ! -L "$CONFIG_DIR" ]]; then
        rmdir "$CONFIG_DIR" 2>/dev/null || true
    fi
    if [[ -n "${CLUSTER_CACHE_DIR:-}" && ! -L "$CLUSTER_CACHE_DIR" ]]; then
        rmdir "$CLUSTER_CACHE_DIR" 2>/dev/null || true
    fi
}

write_atomic() {
    local target="$1" content="$2" mode="${3:-600}" dir tmp
    dir=$(dirname "$target")
    assert_no_symlink "$dir"
    assert_no_symlink "$target"
    tmp=$(umask 077; mktemp "$dir/.tmp.XXXXXXXX")
    TMP_FILES+=("$tmp")
    printf '%s' "$content" > "$tmp"
    chmod "$mode" "$tmp"
    mv "$tmp" "$target"
}

write_stage() {
    local stage="$1" dir
    [[ -n "$STAGE_FILE" ]] || return 0
    dir=$(dirname "$STAGE_FILE")
    assert_no_symlink "$dir"
    assert_no_symlink "$STAGE_FILE"
    mkdir -p "$dir"
    assert_no_symlink "$dir"
    write_atomic "$STAGE_FILE" "${stage}"$'\n'
}

require_ci_environment() {
    if [[ "${CI:-false}" == true || "${GITHUB_ACTIONS:-false}" == true ]]; then
        return 0
    fi
    if [[ "${ALLOW_NON_CI_MICROSHIFT:-false}" == true ]]; then
        printf 'WARNING: Running MicroShift helper outside CI (launches a --privileged container with hostPath storage).\n' >&2
        return 0
    fi
    fail 'MicroShift helper is CI-only (launches a --privileged container with hostPath storage). Set CI=true in CI or ALLOW_NON_CI_MICROSHIFT=true to override.'
}

require_amd64_linux_docker() {
    local info os_type arch
    info=$(run docker info --format '{{.OSType}} {{.Architecture}}') || fail 'Unable to query Docker daemon.'
    read -r os_type arch <<< "$info"
    [[ "$os_type" == linux ]] || fail "MicroShift CI helper requires a Linux Docker host (got $os_type)."
    case "$arch" in
        x86_64|amd64) ;;
        *) fail "MicroShift CI helper requires an amd64/x86_64 Docker host (got $arch)." ;;
    esac
}

pick_free_loopback_port() {
    if [[ -n "$MICROSHIFT_API_PORT" ]]; then
        [[ "$MICROSHIFT_API_PORT" =~ ^[0-9]+$ && "$MICROSHIFT_API_PORT" -ge 1024 && "$MICROSHIFT_API_PORT" -le 65535 ]] ||
            fail "MICROSHIFT_API_PORT must be an integer between 1024 and 65535 (got $MICROSHIFT_API_PORT)."
        printf '%s' "$MICROSHIFT_API_PORT"
        return 0
    fi
    run uv run --no-project python -c '
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
'
}

rewrite_kubeconfig() {
    local raw_kubeconfig="$1" api_port="$2" target="$3" dir tmp meta cluster_name context_name ca_data insecure
    dir=$(dirname "$target")
    assert_no_symlink "$dir"
    assert_no_symlink "$target"
    tmp=$(umask 077; mktemp "$dir/.kubeconfig.XXXXXXXX")
    TMP_FILES+=("$tmp")
    printf '%s' "$raw_kubeconfig" > "$tmp"
    chmod 600 "$tmp"

    meta=$(run kubectl --kubeconfig "$tmp" config view --raw -o json | run jq -r '[
        (.clusters[0].name // ""),
        (.contexts[0].name // ""),
        (.clusters[0].cluster["certificate-authority-data"] // ""),
        ((.clusters[0].cluster["insecure-skip-tls-verify"] // false) | tostring)
    ] | join("|")')
    IFS='|' read -r cluster_name context_name ca_data insecure <<< "$meta"
    [[ -n "$cluster_name" && -n "$context_name" ]] || fail 'Extracted MicroShift kubeconfig is missing cluster or context.'

    # Preserve certificate-authority-data and never disable TLS verification.
    [[ -n "$ca_data" ]] || fail 'Extracted MicroShift kubeconfig is missing certificate-authority-data.'
    [[ "$insecure" != true ]] || fail 'Refusing kubeconfig with insecure-skip-tls-verify: true.'

    # MicroShift rejects 127.0.0.1 in apiServer.subjectAltNames and serves its built-in
    # loopback certificate (SAN DNS:localhost) when SNI is localhost. Dial 127.0.0.1
    # directly with tls-server-name: localhost so deploy.sh's strict loopback guard holds
    # without nip.io DNS or insecure-skip-tls-verify.
    run kubectl --kubeconfig "$tmp" config set-cluster "$cluster_name" \
        --server="https://127.0.0.1:${api_port}" \
        --tls-server-name=localhost >/dev/null
    if [[ "$context_name" != "$KUBE_CONTEXT" ]]; then
        run kubectl --kubeconfig "$tmp" config rename-context "$context_name" "$KUBE_CONTEXT" >/dev/null
    fi
    run kubectl --kubeconfig "$tmp" config use-context "$KUBE_CONTEXT" >/dev/null

    chmod 600 "$tmp"
    mv "$tmp" "$target"
}

verify_resource_labels() {
    local kind="$1" name="$2" expr="$3" out actual_cluster actual_root
    out=$(run docker "$kind" inspect --format "{{printf \"%s\n%s\" (index ${expr} \"agent-director.io/microshift-cluster\") (index ${expr} \"agent-director.io/root\")}}" "$name" 2>/dev/null) ||
        fail "MicroShift $kind $name not found."
    {
        IFS= read -r actual_cluster || true
        IFS= read -r actual_root || true
    } <<< "$out"
    [[ "$actual_cluster" == "$CLUSTER_NAME" && "$actual_root" == "$ROOT" ]] ||
        fail "MicroShift $kind $name is not owned by this worktree (cluster=$actual_cluster root=$actual_root)."
}

container_api_port() {
    local host_port
    host_port=$(run docker port "$CONTAINER_NAME" 6443/tcp 2>/dev/null | head -n 1) ||
        fail "Unable to determine published API port for $CONTAINER_NAME."
    [[ "$host_port" =~ ^127\.0\.0\.1:([0-9]+)$ ]] ||
        fail "Container $CONTAINER_NAME API port must bind strictly to 127.0.0.1 (got $host_port)."
    printf '%s' "${BASH_REMATCH[1]}"
}

fetch_live_cluster_identity() {
    # Runs inside command substitution subshells; install a local EXIT trap so
    # verify_cfg and any rewrite_kubeconfig temp files are always removed on failure.
    TMP_FILES=()
    CLUSTER_UP_IN_PROGRESS=false
    trap cleanup_on_exit EXIT

    local api_port raw_kc verify_cfg live_uid live_server
    api_port=$(container_api_port)
    raw_kc=$(run docker exec "$CONTAINER_NAME" cat /var/lib/microshift/resources/kubeadmin/kubeconfig)
    mkdir -p "$CLUSTER_CACHE_DIR"
    verify_cfg=$(umask 077; mktemp "$CLUSTER_CACHE_DIR/verify.XXXXXXXX")
    TMP_FILES+=("$verify_cfg")
    rewrite_kubeconfig "$raw_kc" "$api_port" "$verify_cfg"

    live_uid=$(run kubectl --kubeconfig "$verify_cfg" --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" get namespace kube-system -o 'jsonpath={.metadata.uid}')
    live_server=$(run kubectl --kubeconfig "$verify_cfg" --context "$KUBE_CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ -n "$live_uid" && -n "$live_server" ]] || fail 'Live MicroShift cluster identity is unavailable.'
    printf '%s\n%s\n' "$live_uid" "$live_server"
}

kube() {
    run kubectl --kubeconfig "$KUBECONFIG_PATH" --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" "$@"
}

# Disposable CI cluster only: MicroShift in a container ships zero StorageClasses, so
# bootstrap rancher/local-path-provisioner with a hardened custom hostPath SCC scoped
# strictly to its service account in local-path-storage (outside image-policy namespaces).
install_storage() {
    write_stage "storage-bootstrap"
    kube apply -f - <<EOF
apiVersion: v1
kind: Namespace
metadata:
  name: local-path-storage
  labels:
    pod-security.kubernetes.io/enforce: privileged
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata:
  name: local-path-hostpath
allowPrivilegedContainer: false
allowPrivilegeEscalation: false
requiredDropCapabilities:
  - ALL
allowHostNetwork: false
allowHostPID: false
allowHostIPC: false
allowHostPorts: false
allowHostDirVolumePlugin: true
volumes:
  - hostPath
  - configMap
  - projected
  - downwardAPI
  - emptyDir
  - secret
runAsUser:
  type: RunAsAny
seLinuxContext:
  type: MustRunAs
fsGroup:
  type: RunAsAny
supplementalGroups:
  type: RunAsAny
seccompProfiles:
  - runtime/default
priority: null
users:
  - system:serviceaccount:local-path-storage:local-path-provisioner-service-account
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: local-path-provisioner-service-account
  namespace: local-path-storage
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: local-path-provisioner-role
  namespace: local-path-storage
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list", "watch", "create", "patch", "update", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: local-path-provisioner-role
rules:
  - apiGroups: [""]
    resources: ["nodes", "persistentvolumeclaims", "configmaps", "pods", "pods/log"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["persistentvolumes"]
    verbs: ["get", "list", "watch", "create", "patch", "update", "delete"]
  - apiGroups: [""]
    resources: ["events"]
    verbs: ["create", "patch"]
  - apiGroups: ["storage.k8s.io"]
    resources: ["storageclasses"]
    verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: local-path-provisioner-bind
  namespace: local-path-storage
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: local-path-provisioner-role
subjects:
  - kind: ServiceAccount
    name: local-path-provisioner-service-account
    namespace: local-path-storage
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: local-path-provisioner-bind
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: local-path-provisioner-role
subjects:
  - kind: ServiceAccount
    name: local-path-provisioner-service-account
    namespace: local-path-storage
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: local-path-provisioner
  namespace: local-path-storage
spec:
  replicas: 1
  selector:
    matchLabels:
      app: local-path-provisioner
  template:
    metadata:
      labels:
        app: local-path-provisioner
    spec:
      serviceAccountName: local-path-provisioner-service-account
      securityContext:
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: local-path-provisioner
          image: ${LOCAL_PATH_PROVISIONER_IMAGE}
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          command:
            - local-path-provisioner
            - --debug
            - start
            - --config
            - /etc/config/config.json
          ports:
            - name: health
              containerPort: 8080
              protocol: TCP
          startupProbe:
            httpGet:
              path: /health
              port: health
            initialDelaySeconds: 5
            periodSeconds: 5
            failureThreshold: 12
          livenessProbe:
            httpGet:
              path: /health
              port: health
            initialDelaySeconds: 10
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /ready
              port: health
            initialDelaySeconds: 5
            periodSeconds: 5
          volumeMounts:
            - name: config-volume
              mountPath: /etc/config/
          env:
            - name: POD_NAMESPACE
              valueFrom:
                fieldRef:
                  fieldPath: metadata.namespace
            - name: CONFIG_MOUNT_PATH
              value: /etc/config/
            - name: SERVICE_ACCOUNT_NAME
              value: local-path-provisioner-service-account
            - name: HEALTH_PORT
              value: "8080"
      volumes:
        - name: config-volume
          configMap:
            name: local-path-config
---
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: local-path
  annotations:
    storageclass.kubernetes.io/is-default-class: "true"
provisioner: rancher.io/local-path
volumeBindingMode: WaitForFirstConsumer
reclaimPolicy: Delete
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: local-path-config
  namespace: local-path-storage
data:
  config.json: |-
    {
      "nodePathMap": [
        {
          "node": "DEFAULT_PATH_FOR_NON_LISTED_NODES",
          "paths": ["/opt/local-path-provisioner"]
        }
      ]
    }
  setup: |-
    #!/bin/sh
    set -eu
    mkdir -m 0777 -p "\$VOL_DIR"
  teardown: |-
    #!/bin/sh
    set -eu
    rm -rf "\$VOL_DIR"
  helperPod.yaml: |-
    apiVersion: v1
    kind: Pod
    metadata:
      name: helper-pod
    spec:
      automountServiceAccountToken: false
      priorityClassName: system-node-critical
      securityContext:
        seccompProfile:
          type: RuntimeDefault
      tolerations:
        - key: node.kubernetes.io/disk-pressure
          operator: Exists
          effect: NoSchedule
      containers:
        - name: helper-pod
          image: ${LOCAL_PATH_HELPER_IMAGE}
          imagePullPolicy: IfNotPresent
          securityContext:
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
EOF
    kube -n local-path-storage rollout status deployment/local-path-provisioner --timeout="$ROLLOUT_TIMEOUT"
}

write_marker() {
    local container_id="$1" uid="$2" server="$3" created="$4" marker_json
    marker_json=$(run jq -n \
        --arg name "$CLUSTER_NAME" \
        --arg context "$KUBE_CONTEXT" \
        --arg container "$CONTAINER_NAME" \
        --arg container_id "$container_id" \
        --arg volume "$VOLUME_NAME" \
        --arg uid "$uid" \
        --arg server "$server" \
        --arg root "$ROOT" \
        --arg kubeconfig "$KUBECONFIG_PATH" \
        --argjson created "$created" \
        '{name:$name,context:$context,container:$container,container_id:$container_id,volume:$volume,uid:$uid,server:$server,root:$root,kubeconfig:$kubeconfig,created:$created}')
    write_atomic "$MARKER_PATH" "${marker_json}"$'\n'
}

cluster_up() {
    if [[ -n "${REUSE_CLUSTER:-}" && "${REUSE_CLUSTER}" != false ]]; then
        fail 'MicroShift CI helper does not support REUSE_CLUSTER.'
    fi
    [[ "$WAIT_ATTEMPTS" =~ ^[1-9][0-9]*$ ]] || fail "WAIT_ATTEMPTS must be a positive integer (got $WAIT_ATTEMPTS)."
    [[ "$WAIT_INTERVAL" =~ ^[0-9]+$ ]] || fail "WAIT_INTERVAL must be a non-negative integer (got $WAIT_INTERVAL)."
    [[ "$WAIT_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] || fail "WAIT_TIMEOUT_SECONDS must be a positive integer (got $WAIT_TIMEOUT_SECONDS)."
    validate_cluster_name
    assert_managed_paths_safe
    require_ci_environment
    require_amd64_linux_docker
    write_stage "cluster-up"

    if run docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
        fail "MicroShift container $CONTAINER_NAME already exists; refusing to overwrite or reuse."
    fi
    if run docker volume inspect "$VOLUME_NAME" >/dev/null 2>&1; then
        fail "MicroShift volume $VOLUME_NAME already exists; refusing to overwrite or reuse."
    fi
    if [[ -e "$MARKER_PATH" || -L "$MARKER_PATH" ]]; then
        fail "A stale ownership marker exists at $MARKER_PATH; inspect or remove it first."
    fi
    if [[ -e "$KUBECONFIG_PATH" || -L "$KUBECONFIG_PATH" ]]; then
        fail "Kubeconfig already exists at $KUBECONFIG_PATH; refusing to overwrite another cluster's kubeconfig."
    fi
    if [[ -e "$ROOT/.cache/kind/$CLUSTER_NAME.json" || -L "$ROOT/.cache/kind/$CLUSTER_NAME.json" ]]; then
        fail "A kind cluster marker exists for $CLUSTER_NAME; refusing to collide with an existing kind cluster."
    fi

    mkdir -p "$CLUSTER_CACHE_DIR" "$CONFIG_DIR"
    assert_managed_paths_safe

    local api_port container_id attempt ready_kc=false raw_kc ready_status='' pods_json total not_ready pods_ready=false uid server
    api_port=$(pick_free_loopback_port)

    write_atomic "$CONFIG_DIR/10-ci-override.yaml" "$(printf '%s\n' \
        'network:' \
        '  serviceNetwork:' \
        '    - "10.96.0.0/12"')"$'\n' 644

    write_atomic "$CONFIG_DIR/99-mirror.conf" "$(printf '%s\n' \
        '[[registry]]' \
        'prefix = "docker.io"' \
        'location = "registry-1.docker.io"' \
        '[[registry.mirror]]' \
        'location = "mirror.gcr.io"')"$'\n' 644

    CLUSTER_UP_IN_PROGRESS=true
    run docker volume create \
        --label "agent-director.io/microshift-cluster=$CLUSTER_NAME" \
        --label "agent-director.io/root=$ROOT" \
        "$VOLUME_NAME" >/dev/null
    CREATED_VOLUME="$VOLUME_NAME"

    # MINC's built-in node/router bootstrap expects hostname 127.0.0.1.nip.io; the
    # host kubeconfig dials 127.0.0.1 directly with tls-server-name: localhost (no nip.io DNS).
    container_id=$(run docker run -d \
        --name "$CONTAINER_NAME" \
        --hostname 127.0.0.1.nip.io \
        --privileged \
        --label "agent-director.io/microshift-cluster=$CLUSTER_NAME" \
        --label "agent-director.io/root=$ROOT" \
        -p "127.0.0.1:${api_port}:6443" \
        -v "$CONFIG_DIR/10-ci-override.yaml:/etc/microshift/config.d/10-ci-override.yaml:ro" \
        -v "$CONFIG_DIR/99-mirror.conf:/etc/containers/registries.conf.d/99-mirror.conf:ro" \
        -v "${VOLUME_NAME}:/host-container" \
        "$MINC_IMAGE_AMD64")
    CREATED_CONTAINER_ID="$container_id"
    write_marker "$container_id" "" "" false

    local deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS)) running
    for ((attempt=1; attempt<=WAIT_ATTEMPTS && SECONDS<deadline; attempt++)); do
        if run docker exec "$CONTAINER_NAME" sh -c 'systemctl is-active --quiet microshift && test -s /var/lib/microshift/resources/kubeadmin/kubeconfig' 2>/dev/null; then
            ready_kc=true
            break
        fi
        running=$(run docker container inspect --format '{{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null || printf 'false')
        [[ "$running" == true ]] || fail "MicroShift container $CONTAINER_NAME exited before becoming active."
        sleep "$WAIT_INTERVAL"
    done
    [[ "$ready_kc" == true ]] || fail "MicroShift did not become active in container $CONTAINER_NAME."

    raw_kc=$(run docker exec "$CONTAINER_NAME" cat /var/lib/microshift/resources/kubeadmin/kubeconfig)
    rewrite_kubeconfig "$raw_kc" "$api_port" "$KUBECONFIG_PATH"

    deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    for ((attempt=1; attempt<=WAIT_ATTEMPTS && SECONDS<deadline; attempt++)); do
        ready_status=$(kube get nodes -o 'jsonpath={.items[0].status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
        if [[ "$ready_status" == True ]]; then
            break
        fi
        sleep "$WAIT_INTERVAL"
    done
    [[ "$ready_status" == True ]] || fail "MicroShift node did not become Ready."

    deadline=$((SECONDS + WAIT_TIMEOUT_SECONDS))
    for ((attempt=1; attempt<=WAIT_ATTEMPTS && SECONDS<deadline; attempt++)); do
        pods_json=$(kube get pods -A -o json 2>/dev/null || printf '{"items":[]}')
        read -r total not_ready < <(run jq -r '[
            (.items | length),
            ([.items[] | select(
                .status.phase != "Succeeded"
                and (
                    .status.phase != "Running"
                    or ([.status.containerStatuses[]?.ready] | length == 0)
                    or ([.status.containerStatuses[]?.ready] | all | not)
                )
            )] | length)
        ] | @tsv' <<< "$pods_json")
        if [[ "$total" -gt 0 && "$not_ready" -eq 0 ]]; then
            pods_ready=true
            break
        fi
        sleep "$WAIT_INTERVAL"
    done
    [[ "$pods_ready" == true ]] || fail "MicroShift system pods did not all become Ready."

    install_storage

    uid=$(kube get namespace kube-system -o 'jsonpath={.metadata.uid}')
    server=$(kube config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ -n "$uid" && -n "$server" ]] || fail 'Created MicroShift cluster identity could not be verified.'
    [[ "$server" =~ ^https://127\.0\.0\.1:[0-9]+$ ]] || fail "Cluster API server must bind strictly to 127.0.0.1 (got $server)."

    write_marker "$container_id" "$uid" "$server" true
    CLUSTER_UP_IN_PROGRESS=false
    printf 'Created owned MicroShift cluster %s (%s).\n' "$CLUSTER_NAME" "$server"
}

check_cluster() {
    validate_cluster_name
    assert_managed_paths_safe
    [[ -f "$KUBECONFIG_PATH" && -s "$KUBECONFIG_PATH" ]] ||
        fail "Kubeconfig not found at $KUBECONFIG_PATH; run tools/scripts/microshift.sh cluster-up first."

    verify_resource_labels container "$CONTAINER_NAME" '.Config.Labels'
    verify_resource_labels volume "$VOLUME_NAME" '.Labels'

    local meta server ca_data insecure uid live_out live_uid live_server
    meta=$(kube config view --raw --minify -o json | run jq -r '[
        (.clusters[0].cluster.server // ""),
        (.clusters[0].cluster["certificate-authority-data"] // ""),
        ((.clusters[0].cluster["insecure-skip-tls-verify"] // false) | tostring)
    ] | join("|")')
    IFS='|' read -r server ca_data insecure <<< "$meta"
    [[ -n "$server" ]] || fail "No API server found for context $KUBE_CONTEXT."
    [[ "$server" =~ ^https://127\.0\.0\.1:[0-9]+$ ]] || fail "Cluster API server must bind strictly to 127.0.0.1 (got $server)."
    [[ -n "$ca_data" ]] || fail "Kubeconfig $KUBECONFIG_PATH is missing certificate-authority-data."
    [[ "$insecure" != true ]] || fail "Refusing kubeconfig with insecure-skip-tls-verify: true."

    uid=$(kube get namespace kube-system -o 'jsonpath={.metadata.uid}')
    [[ -n "$uid" ]] || fail 'Selected MicroShift cluster identity is unavailable.'

    live_out=$(fetch_live_cluster_identity)
    {
        IFS= read -r live_uid || true
        IFS= read -r live_server || true
    } <<< "$live_out"
    [[ "$live_uid" == "$uid" && "$live_server" == "$server" ]] ||
        fail 'Cached kubeconfig and live MicroShift container identify different clusters.'
}

load_images() {
    validate_cluster_name
    assert_managed_paths_safe
    verify_resource_labels container "$CONTAINER_NAME" '.Config.Labels'
    [[ $# -gt 0 ]] || fail 'load-images requires at least one image reference.'
    run docker save -- "$@" | run docker exec -i "$CONTAINER_NAME" podman load
}

node_images() {
    validate_cluster_name
    assert_managed_paths_safe
    verify_resource_labels container "$CONTAINER_NAME" '.Config.Labels'
    # Normalize CRI-O crictl JSON to match containerd conventions expected by release.py:
    # - bare 64-hex id -> sha256:<hex>
    # - localhost/<name> repoTags -> docker.io/library/<name>
    run docker exec "$CONTAINER_NAME" crictl images -o json | run jq '
        .images |= map(
            .id |= (if (type == "string") and test("^[0-9a-f]{64}$") then "sha256:" + . else . end)
            | .repoTags |= (
                if . == null then null
                else map(if startswith("localhost/") then "docker.io/library/" + ltrimstr("localhost/") else . end)
                end
            )
        )
    '
}

teardown() {
    if [[ $# -gt 0 && -n "$1" ]]; then
        CLUSTER_NAME="$1"
    fi
    validate_cluster_name
    assert_managed_paths_safe

    [[ -f "$MARKER_PATH" && ! -L "$MARKER_PATH" ]] ||
        fail "No creation ownership marker for $CLUSTER_NAME; refusing deletion."
    run jq -e \
        --arg name "$CLUSTER_NAME" \
        --arg context "$KUBE_CONTEXT" \
        --arg container "$CONTAINER_NAME" \
        --arg volume "$VOLUME_NAME" \
        --arg root "$ROOT" \
        --arg kubeconfig "$KUBECONFIG_PATH" \
        '(.created | type == "boolean") and .name == $name and .context == $context and .container == $container and .volume == $volume and .root == $root and .kubeconfig == $kubeconfig and (.container_id | type == "string" and length > 0) and (if .created then (.uid | type == "string" and length > 0) and (.server | type == "string" and length > 0) else true end)' \
        "$MARKER_PATH" >/dev/null || fail 'Invalid MicroShift ownership marker; refusing deletion.'

    local container_exists=false volume_exists=false marker_created cinfo actual_id running=false live_out live_uid live_server
    if run docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
        container_exists=true
        verify_resource_labels container "$CONTAINER_NAME" '.Config.Labels'
        cinfo=$(run docker container inspect --format '{{.Id}} {{.State.Running}}' "$CONTAINER_NAME" 2>/dev/null) ||
            fail "Unable to inspect container ID for $CONTAINER_NAME."
        read -r actual_id running <<< "$cinfo"
        run jq -e --arg cid "$actual_id" '.container_id == $cid' "$MARKER_PATH" >/dev/null ||
            fail 'Current MicroShift container ID differs from creation marker; refusing deletion.'
    fi

    if run docker volume inspect "$VOLUME_NAME" >/dev/null 2>&1; then
        volume_exists=true
        verify_resource_labels volume "$VOLUME_NAME" '.Labels'
    fi

    marker_created=$(run jq -r '.created' "$MARKER_PATH")
    if [[ "$container_exists" == true ]]; then
        if [[ "$running" == true && "$marker_created" == true ]]; then
            if live_out=$(fetch_live_cluster_identity 2>/dev/null); then
                {
                    IFS= read -r live_uid || true
                    IFS= read -r live_server || true
                } <<< "$live_out"
                run jq -e --arg uid "$live_uid" --arg server "$live_server" \
                    '.uid == $uid and .server == $server' "$MARKER_PATH" >/dev/null ||
                    fail 'Current MicroShift cluster identity differs from creation marker; refusing deletion.'
            else
                printf 'WARNING: Owned container %s is unreachable; removing by verified container ID and labels.\n' "$CONTAINER_NAME" >&2
            fi
        else
            printf 'WARNING: Owned container %s is not running or never finished startup; removing by verified container ID and labels.\n' "$CONTAINER_NAME" >&2
        fi
        run docker rm -f "$actual_id" >/dev/null
    fi

    if [[ "$volume_exists" == true ]]; then
        run docker volume rm -f "$VOLUME_NAME" >/dev/null
    fi

    remove_managed_files
    printf 'Owned MicroShift cluster %s is absent.\n' "$CLUSTER_NAME"
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
    '') usage; exit 1 ;;
    cluster-up) shift; [[ $# -eq 0 ]] || fail 'cluster-up takes no positional arguments.'; cluster_up ;;
    check-cluster) shift; [[ $# -eq 0 ]] || fail 'check-cluster takes no positional arguments.'; check_cluster ;;
    load-images) shift; load_images "$@" ;;
    node-images) shift; [[ $# -eq 0 ]] || fail 'node-images takes no positional arguments.'; node_images ;;
    teardown) shift; [[ $# -le 1 ]] || fail 'teardown takes at most one positional argument.'; teardown "${1:-}" ;;
    *) fail "Unknown command: $1" ;;
esac
