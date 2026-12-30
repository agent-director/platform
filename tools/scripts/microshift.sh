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
LOCAL_PATH_HELPER_IMAGE="docker.io/library/busybox:1.37.0-musl@sha256:ab3c17bffe320906cb217e1ef8d840a2c188a4a133b53216f6f10acb6360981d"

CLUSTER_NAME=${CLUSTER_NAME:-}
KUBE_CONTEXT=${KUBE_CONTEXT:-}
MICROSHIFT_API_PORT=${MICROSHIFT_API_PORT:-}
WAIT_ATTEMPTS=${WAIT_ATTEMPTS:-120}
WAIT_INTERVAL=${WAIT_INTERVAL:-2}
ROLLOUT_TIMEOUT=${ROLLOUT_TIMEOUT:-120s}
KUBE_REQUEST_TIMEOUT=${KUBE_REQUEST_TIMEOUT:-15s}
STAGE_FILE=${STAGE_FILE:-}

VERIFY_CONFIG=
TMP_FILES=()

cleanup_temp_files() {
    local f
    if [[ -n "$VERIFY_CONFIG" ]]; then rm -f "$VERIFY_CONFIG"; fi
    for f in "${TMP_FILES[@]+${TMP_FILES[@]}}"; do
        if [[ -n "$f" ]]; then rm -f "$f"; fi
    done
}
trap cleanup_temp_files EXIT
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

write_atomic_0600() {
    local target="$1" content="$2" dir tmp
    dir=$(dirname "$target")
    assert_no_symlink "$dir"
    assert_no_symlink "$target"
    tmp=$(umask 077; mktemp "$dir/.tmp.XXXXXXXX")
    TMP_FILES+=("$tmp")
    printf '%s' "$content" > "$tmp"
    chmod 600 "$tmp"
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
    write_atomic_0600 "$STAGE_FILE" "${stage}"$'\n'
}

require_amd64_linux_docker() {
    local os_type arch
    os_type=$(docker info --format '{{.OSType}}') || fail 'Unable to query Docker daemon.'
    arch=$(docker info --format '{{.Architecture}}') || fail 'Unable to query Docker architecture.'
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
    local raw_kubeconfig="$1" api_port="$2" target="$3" dir tmp cluster_name context_name ca_data insecure
    dir=$(dirname "$target")
    assert_no_symlink "$dir"
    assert_no_symlink "$target"
    tmp=$(umask 077; mktemp "$dir/.kubeconfig.XXXXXXXX")
    TMP_FILES+=("$tmp")
    printf '%s' "$raw_kubeconfig" > "$tmp"
    chmod 600 "$tmp"

    cluster_name=$(run kubectl --kubeconfig "$tmp" config view --raw -o 'jsonpath={.clusters[0].name}')
    context_name=$(run kubectl --kubeconfig "$tmp" config view --raw -o 'jsonpath={.contexts[0].name}')
    [[ -n "$cluster_name" && -n "$context_name" ]] || fail 'Extracted MicroShift kubeconfig is missing cluster or context.'

    # Preserve certificate-authority-data and never disable TLS verification.
    ca_data=$(run kubectl --kubeconfig "$tmp" config view --raw -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}')
    insecure=$(run kubectl --kubeconfig "$tmp" config view --raw -o 'jsonpath={.clusters[0].cluster.insecure-skip-tls-verify}')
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

verify_container_labels() {
    local actual_cluster actual_root
    actual_cluster=$(docker container inspect --format '{{index .Config.Labels "agent-director.io/microshift-cluster"}}' "$CONTAINER_NAME" 2>/dev/null) ||
        fail "MicroShift container $CONTAINER_NAME not found."
    actual_root=$(docker container inspect --format '{{index .Config.Labels "agent-director.io/root"}}' "$CONTAINER_NAME" 2>/dev/null) ||
        fail "Unable to inspect labels on container $CONTAINER_NAME."
    [[ "$actual_cluster" == "$CLUSTER_NAME" && "$actual_root" == "$ROOT" ]] ||
        fail "Container $CONTAINER_NAME is not owned by this worktree (cluster=$actual_cluster root=$actual_root)."
}

verify_volume_labels() {
    local actual_cluster actual_root
    actual_cluster=$(docker volume inspect --format '{{index .Labels "agent-director.io/microshift-cluster"}}' "$VOLUME_NAME" 2>/dev/null) ||
        fail "MicroShift volume $VOLUME_NAME not found."
    actual_root=$(docker volume inspect --format '{{index .Labels "agent-director.io/root"}}' "$VOLUME_NAME" 2>/dev/null) ||
        fail "Unable to inspect labels on volume $VOLUME_NAME."
    [[ "$actual_cluster" == "$CLUSTER_NAME" && "$actual_root" == "$ROOT" ]] ||
        fail "Volume $VOLUME_NAME is not owned by this worktree (cluster=$actual_cluster root=$actual_root)."
}

container_api_port() {
    local host_port
    host_port=$(docker port "$CONTAINER_NAME" 6443/tcp 2>/dev/null | head -n 1) ||
        fail "Unable to determine published API port for $CONTAINER_NAME."
    [[ "$host_port" =~ ^127\.0\.0\.1:([0-9]+)$ ]] ||
        fail "Container $CONTAINER_NAME API port must bind strictly to 127.0.0.1 (got $host_port)."
    printf '%s' "${BASH_REMATCH[1]}"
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

cluster_up() {
    if [[ -n "${REUSE_CLUSTER:-}" && "${REUSE_CLUSTER}" != false ]]; then
        fail 'MicroShift CI helper does not support REUSE_CLUSTER.'
    fi
    validate_cluster_name
    assert_managed_paths_safe
    require_amd64_linux_docker
    write_stage "cluster-up"

    if docker container inspect "$CONTAINER_NAME" >/dev/null 2>&1; then
        fail "MicroShift container $CONTAINER_NAME already exists; refusing to overwrite or reuse."
    fi
    if docker volume inspect "$VOLUME_NAME" >/dev/null 2>&1; then
        fail "MicroShift volume $VOLUME_NAME already exists; refusing to overwrite or reuse."
    fi
    if [[ -e "$MARKER_PATH" || -L "$MARKER_PATH" ]]; then
        fail "A stale ownership marker exists at $MARKER_PATH; inspect or remove it first."
    fi

    mkdir -p "$CLUSTER_CACHE_DIR" "$CONFIG_DIR"
    assert_managed_paths_safe

    local api_port container_id attempt ready_kc=false raw_kc ready_status pods_json total not_ready pods_ready=false uid server marker_json
    api_port=$(pick_free_loopback_port)

    write_atomic_0600 "$CONFIG_DIR/10-ci-override.yaml" "$(printf '%s\n' \
        'network:' \
        '  serviceNetwork:' \
        '    - "10.96.0.0/12"')"$'\n'
    chmod 644 "$CONFIG_DIR/10-ci-override.yaml"

    write_atomic_0600 "$CONFIG_DIR/99-mirror.conf" "$(printf '%s\n' \
        '[[registry]]' \
        'prefix = "docker.io"' \
        'location = "registry-1.docker.io"' \
        '[[registry.mirror]]' \
        'location = "mirror.gcr.io"')"$'\n'
    chmod 644 "$CONFIG_DIR/99-mirror.conf"

    docker volume create \
        --label "agent-director.io/microshift-cluster=$CLUSTER_NAME" \
        --label "agent-director.io/root=$ROOT" \
        "$VOLUME_NAME" >/dev/null

    container_id=$(docker run -d \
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

    for ((attempt=1; attempt<=WAIT_ATTEMPTS; attempt++)); do
        if docker exec "$CONTAINER_NAME" systemctl is-active --quiet microshift 2>/dev/null \
            && docker exec "$CONTAINER_NAME" test -s /var/lib/microshift/resources/kubeadmin/kubeconfig 2>/dev/null; then
            ready_kc=true
            break
        fi
        sleep "$WAIT_INTERVAL"
    done
    [[ "$ready_kc" == true ]] || fail "MicroShift did not become active in container $CONTAINER_NAME."

    raw_kc=$(docker exec "$CONTAINER_NAME" cat /var/lib/microshift/resources/kubeadmin/kubeconfig)
    rewrite_kubeconfig "$raw_kc" "$api_port" "$KUBECONFIG_PATH"

    for ((attempt=1; attempt<=WAIT_ATTEMPTS; attempt++)); do
        ready_status=$(kube get nodes -o 'jsonpath={.items[0].status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)
        if [[ "$ready_status" == True ]]; then
            break
        fi
        sleep "$WAIT_INTERVAL"
    done
    [[ "$ready_status" == True ]] || fail "MicroShift node did not become Ready."

    for ((attempt=1; attempt<=WAIT_ATTEMPTS; attempt++)); do
        pods_json=$(kube get pods -A -o json 2>/dev/null || printf '{"items":[]}')
        total=$(run jq '.items | length' <<< "$pods_json")
        not_ready=$(run jq '[.items[] | select(.status.phase != "Running" or ([.status.containerStatuses[]?.ready] | length == 0) or ([.status.containerStatuses[]?.ready] | all | not))] | length' <<< "$pods_json")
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
        '{name:$name,context:$context,container:$container,container_id:$container_id,volume:$volume,uid:$uid,server:$server,root:$root,kubeconfig:$kubeconfig,created:true}')
    write_atomic_0600 "$MARKER_PATH" "${marker_json}"$'\n'
    printf 'Created owned MicroShift cluster %s (%s).\n' "$CLUSTER_NAME" "$server"
}

check_cluster() {
    validate_cluster_name
    assert_managed_paths_safe
    [[ -f "$KUBECONFIG_PATH" && -s "$KUBECONFIG_PATH" ]] ||
        fail "Kubeconfig not found at $KUBECONFIG_PATH; run tools/scripts/microshift.sh cluster-up first."

    verify_container_labels
    verify_volume_labels

    local server ca_data insecure uid api_port raw_kc fresh_uid fresh_server
    server=$(kube config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ -n "$server" ]] || fail "No API server found for context $KUBE_CONTEXT."
    [[ "$server" =~ ^https://127\.0\.0\.1:[0-9]+$ ]] || fail "Cluster API server must bind strictly to 127.0.0.1 (got $server)."
    ca_data=$(kube config view --raw --minify -o 'jsonpath={.clusters[0].cluster.certificate-authority-data}')
    insecure=$(kube config view --raw --minify -o 'jsonpath={.clusters[0].cluster.insecure-skip-tls-verify}')
    [[ -n "$ca_data" ]] || fail "Kubeconfig $KUBECONFIG_PATH is missing certificate-authority-data."
    [[ "$insecure" != true ]] || fail "Refusing kubeconfig with insecure-skip-tls-verify: true."

    uid=$(kube get namespace kube-system -o 'jsonpath={.metadata.uid}')
    [[ -n "$uid" ]] || fail 'Selected MicroShift cluster identity is unavailable.'

    api_port=$(container_api_port)
    raw_kc=$(docker exec "$CONTAINER_NAME" cat /var/lib/microshift/resources/kubeadmin/kubeconfig)
    mkdir -p "$CLUSTER_CACHE_DIR"
    VERIFY_CONFIG=$(umask 077; mktemp "$CLUSTER_CACHE_DIR/verify.XXXXXXXX")
    rewrite_kubeconfig "$raw_kc" "$api_port" "$VERIFY_CONFIG"

    fresh_uid=$(run kubectl --kubeconfig "$VERIFY_CONFIG" --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" get namespace kube-system -o 'jsonpath={.metadata.uid}')
    fresh_server=$(run kubectl --kubeconfig "$VERIFY_CONFIG" --context "$KUBE_CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    [[ "$fresh_uid" == "$uid" && "$fresh_server" == "$server" ]] ||
        fail 'Cached kubeconfig and live MicroShift container identify different clusters.'
    rm -f "$VERIFY_CONFIG"
    VERIFY_CONFIG=
}

load_images() {
    validate_cluster_name
    assert_managed_paths_safe
    verify_container_labels
    [[ $# -gt 0 ]] || fail 'load-images requires at least one image reference.'
    docker save -- "$@" | docker exec -i "$CONTAINER_NAME" podman load
}

node_images() {
    validate_cluster_name
    assert_managed_paths_safe
    verify_container_labels
    # Normalize CRI-O crictl JSON to match containerd conventions expected by release.py:
    # - bare 64-hex id -> sha256:<hex>
    # - localhost/<name> repoTags -> docker.io/library/<name>
    docker exec "$CONTAINER_NAME" crictl images -o json | run jq '
        .images |= map(
            .id |= (if test("^[0-9a-f]{64}$") then "sha256:" + . else . end)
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
        '.created == true and .name == $name and .context == $context and .container == $container and .volume == $volume and .root == $root and .kubeconfig == $kubeconfig and (.container_id | type == "string" and length > 0) and (.uid | type == "string" and length > 0) and (.server | type == "string" and length > 0)' \
        "$MARKER_PATH" >/dev/null || fail 'Invalid MicroShift ownership marker; refusing deletion.'

    verify_container_labels
    verify_volume_labels

    local actual_id api_port raw_kc uid_actual server_actual
    actual_id=$(docker container inspect --format '{{.Id}}' "$CONTAINER_NAME" 2>/dev/null) ||
        fail "Unable to inspect container ID for $CONTAINER_NAME."
    run jq -e --arg cid "$actual_id" '.container_id == $cid' "$MARKER_PATH" >/dev/null ||
        fail 'Current MicroShift container ID differs from creation marker; refusing deletion.'

    api_port=$(container_api_port)
    raw_kc=$(docker exec "$CONTAINER_NAME" cat /var/lib/microshift/resources/kubeadmin/kubeconfig)
    mkdir -p "$CLUSTER_CACHE_DIR"
    VERIFY_CONFIG=$(umask 077; mktemp "$CLUSTER_CACHE_DIR/verify.XXXXXXXX")
    rewrite_kubeconfig "$raw_kc" "$api_port" "$VERIFY_CONFIG"

    uid_actual=$(run kubectl --kubeconfig "$VERIFY_CONFIG" --context "$KUBE_CONTEXT" --request-timeout="$KUBE_REQUEST_TIMEOUT" get namespace kube-system -o 'jsonpath={.metadata.uid}')
    server_actual=$(run kubectl --kubeconfig "$VERIFY_CONFIG" --context "$KUBE_CONTEXT" config view --minify -o 'jsonpath={.clusters[0].cluster.server}')
    run jq -e --arg uid "$uid_actual" --arg server "$server_actual" \
        '.uid == $uid and .server == $server' "$MARKER_PATH" >/dev/null ||
        fail 'Current MicroShift cluster identity differs from creation marker; refusing deletion.'

    rm -f "$VERIFY_CONFIG"
    VERIFY_CONFIG=

    docker rm -f "$CONTAINER_NAME" >/dev/null
    docker volume rm -f "$VOLUME_NAME" >/dev/null
    rm -f "$MARKER_PATH" "$KUBECONFIG_PATH" "$CONFIG_DIR/10-ci-override.yaml" "$CONFIG_DIR/99-mirror.conf"
    rmdir "$CONFIG_DIR" 2>/dev/null || true
    rmdir "$CLUSTER_CACHE_DIR" 2>/dev/null || true
    printf 'Owned MicroShift cluster %s is absent.\n' "$CLUSTER_NAME"
}

case "${1:-}" in
    -h|--help|'') usage; [[ -n "${1:-}" ]] && exit 0 || exit 2 ;;
    cluster-up) shift; [[ $# -eq 0 ]] || fail 'cluster-up takes no positional arguments.'; cluster_up ;;
    check-cluster) shift; [[ $# -eq 0 ]] || fail 'check-cluster takes no positional arguments.'; check_cluster ;;
    load-images) shift; load_images "$@" ;;
    node-images) shift; [[ $# -eq 0 ]] || fail 'node-images takes no positional arguments.'; node_images ;;
    teardown) shift; teardown "${1:-}" ;;
    *) fail "Unknown command: $1" ;;
esac
