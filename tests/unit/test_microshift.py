"""Unit tests for the CI-only direct-Docker MicroShift helper and Renovate pins."""

import json
import os
import re
import shutil
import stat
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import release

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_SOURCE = REPO_ROOT / "tools" / "scripts" / "microshift.sh"

FAKE_RAW_KUBECONFIG = """\
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: Q0EtREFUQQ==
    server: https://localhost:6443
  name: microshift
contexts:
- context:
    cluster: microshift
    user: user
  name: microshift
current-context: microshift
users:
- name: user
  user:
    client-certificate-data: Q0VSVA==
    client-key-data: S0VZ
"""

FAKE_MISE = r"""#!/bin/bash
set -euo pipefail
[[ "$1" == exec && "$2" == -- ]] || exit 90
shift 2
printf '%s\n' "$*" >> "$FAKE_MISE_LOG"
cmd="$1"
shift

inspect_labels() {
  local labels_file="$1"
  local c r
  c=$(grep '^agent-director.io/microshift-cluster=' "$labels_file" | head -n1 | cut -d= -f2- || true)
  r=$(grep '^agent-director.io/root=' "$labels_file" | head -n1 | cut -d= -f2- || true)
  printf '%s\n%s\n' "$c" "$r"
}

case "$cmd" in
  jq) exec "$FAKE_JQ" "$@" ;;
  uv)
    if [[ "$1" == run && "$2" == --no-project && "$3" == python ]]; then
      printf '%s\n' "${FAKE_FREE_PORT:-16443}"
      exit 0
    fi
    exit 91
    ;;
  kubectl)
    args=" $* "
    if [[ "$args" == *" config "* ]]; then
      exec "$FAKE_KUBECTL" "$@"
    fi
    case "$args" in
      *" get nodes "*)
        printf '%s' "${FAKE_NODE_READY:-True}"
        ;;
      *" get pods -A -o json "*)
        default_pods='{"items":[{"status":{"phase":"Running","containerStatuses":[{"ready":true}]}}]}'
        printf '%s' "${FAKE_PODS_JSON:-$default_pods}"
        ;;
      *" apply -f - "*)
        cat > "$FAKE_APPLIED_MANIFEST"
        ;;
      *" rollout status deployment/local-path-provisioner "*)
        [[ "${FAKE_ROLLOUT_FAIL:-false}" != true ]] || exit 1
        ;;
      *" get namespace kube-system "*)
        if [[ "$args" == *"/verify."* ]]; then
          [[ "${FAKE_LIVE_KUBE_FAIL:-false}" != true ]] || exit 1
          printf '%s' "${FAKE_LIVE_UID:-${FAKE_UID:-ms-uid-123}}"
        else
          printf '%s' "${FAKE_UID:-ms-uid-123}"
        fi
        ;;
      *)
        printf 'unexpected kubectl args: %s\n' "$*" >&2
        exit 92
        ;;
    esac
    ;;
  docker)
    printf '%s\n' "$*" >> "$FAKE_DOCKER_LOG"
    state_dir="$FAKE_DOCKER_STATE"
    mkdir -p "$state_dir/containers" "$state_dir/volumes"
    sub="${1:-}"
    shift || true
    case "$sub" in
      info)
        printf '%s %s\n' "${FAKE_DOCKER_OS:-linux}" "${FAKE_DOCKER_ARCH:-x86_64}"
        ;;
      volume)
        action="${1:-}"
        shift || true
        case "$action" in
          create)
            labels=()
            while [[ $# -gt 0 ]]; do
              case "$1" in
                --label) labels+=("$2"); shift 2 ;;
                *) vol_name="$1"; shift ;;
              esac
            done
            mkdir -p "$state_dir/volumes/$vol_name"
            printf '%s\n' "${labels[@]+${labels[@]}}" > "$state_dir/volumes/$vol_name/labels"
            printf '%s\n' "$vol_name"
            ;;
          inspect)
            fmt=""
            while [[ $# -gt 0 ]]; do
              case "$1" in
                --format) fmt="$2"; shift 2 ;;
                *) vol_name="$1"; shift ;;
              esac
            done
            [[ -d "$state_dir/volumes/$vol_name" ]] || exit 1
            if [[ -z "$fmt" ]]; then
              printf '[{"Name":"%s"}]\n' "$vol_name"
            else
              inspect_labels "$state_dir/volumes/$vol_name/labels"
            fi
            ;;
          rm)
            for arg in "$@"; do
              [[ "$arg" == -* ]] && continue
              rm -rf "$state_dir/volumes/$arg"
            done
            ;;
          *) exit 94 ;;
        esac
        ;;
      container)
        action="${1:-}"
        shift || true
        case "$action" in
          inspect)
            fmt=""
            while [[ $# -gt 0 ]]; do
              case "$1" in
                --format) fmt="$2"; shift 2 ;;
                *) cname="$1"; shift ;;
              esac
            done
            [[ -d "$state_dir/containers/$cname" ]] || exit 1
            if [[ -z "$fmt" ]]; then
              printf '[{"Id":"%s"}]\n' "$(cat "$state_dir/containers/$cname/id")"
            elif [[ "$fmt" == *"{{.Id}}"* && "$fmt" == *"{{.State.Running}}"* ]]; then
              running=$(cat "$state_dir/containers/$cname/running" 2>/dev/null || printf 'true')
              printf '%s %s\n' "$(cat "$state_dir/containers/$cname/id")" "$running"
            elif [[ "$fmt" == "{{.State.Running}}" ]]; then
              cat "$state_dir/containers/$cname/running" 2>/dev/null || printf 'true\n'
            elif [[ "$fmt" == "{{.Id}}" ]]; then
              cat "$state_dir/containers/$cname/id"
            else
              inspect_labels "$state_dir/containers/$cname/labels"
            fi
            ;;
          *) exit 95 ;;
        esac
        ;;
      run)
        cname=""
        port_spec=""
        labels=()
        while [[ $# -gt 0 ]]; do
          case "$1" in
            -d|--privileged) shift ;;
            --name) cname="$2"; shift 2 ;;
            --hostname) shift 2 ;;
            --label) labels+=("$2"); shift 2 ;;
            -p) port_spec="$2"; shift 2 ;;
            -v) shift 2 ;;
            *) shift ;;
          esac
        done
        mkdir -p "$state_dir/containers/$cname"
        cid="cid-${cname}-1234567890"
        printf '%s\n' "$cid" > "$state_dir/containers/$cname/id"
        printf '%s\n' "${labels[@]+${labels[@]}}" > "$state_dir/containers/$cname/labels"
        printf '%s\n' "${port_spec%:*}" > "$state_dir/containers/$cname/port"
        if [[ "${FAKE_RUN_FAIL_AFTER_CREATE:-false}" == true ]]; then
          printf 'false\n' > "$state_dir/containers/$cname/running"
          printf 'simulated port bind failure after container create\n' >&2
          exit 125
        fi
        printf 'true\n' > "$state_dir/containers/$cname/running"
        printf '%s\n' "$cid"
        ;;
      port)
        cname="$1"
        [[ "$(cat "$state_dir/containers/$cname/running" 2>/dev/null || printf 'true')" == true ]] || exit 1
        cat "$state_dir/containers/$cname/port"
        ;;
      exec)
        if [[ "${1:-}" == -i ]]; then shift; fi
        cname="$1"
        shift
        [[ "$(cat "$state_dir/containers/$cname/running" 2>/dev/null || printf 'true')" == true ]] || exit 1
        case "$*" in
          "sh -c systemctl is-active --quiet microshift && test -s /var/lib/microshift/resources/kubeadmin/kubeconfig")
            [[ "${FAKE_SYSTEMD_READY:-true}" == true ]] || exit 1
            ;;
          "cat /var/lib/microshift/resources/kubeadmin/kubeconfig")
            printf '%s' "${FAKE_RAW_KUBECONFIG_CONTENT}"
            ;;
          "podman load")
            cat > "$FAKE_PODMAN_LOAD_IN"
            printf 'Loaded image(s)\n'
            ;;
          "crictl images -o json")
            printf '%s' "${FAKE_CRICTL_JSON}"
            ;;
          *)
            printf 'unexpected docker exec: %s\n' "$*" >&2
            exit 96
            ;;
        esac
        ;;
      save)
        printf 'SAVED:%s\n' "$*"
        ;;
      rm)
        for arg in "$@"; do
          [[ "$arg" == -* ]] && continue
          if [[ -d "$state_dir/containers/$arg" ]]; then
            rm -rf "$state_dir/containers/$arg"
          else
            for d in "$state_dir/containers"/*; do
              [[ -f "$d/id" ]] || continue
              if [[ "$(cat "$d/id")" == "$arg" ]]; then
                rm -rf "$d"
              fi
            done
          fi
        done
        ;;
      *)
        printf 'unexpected docker subcommand: %s\n' "$sub" >&2
        exit 97
        ;;
    esac
    ;;
  *)
    printf 'unexpected mise command: %s\n' "$cmd" >&2
    exit 93
    ;;
esac
"""


def _resolve_tool(name: str) -> str:
    found = shutil.which(name)
    if found is not None:
        return found
    resolved = subprocess.run(
        ["mise", "which", name],
        capture_output=True,
        text=True,
        check=True,
        cwd=REPO_ROOT,
    )
    return resolved.stdout.strip()


class MicroShiftHarness:
    """Isolated worktree with fake mise shim (mocking docker, kubectl RPCs, uv)."""

    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path / "repo"
        (self.root / "tools" / "scripts").mkdir(parents=True)
        script = self.root / "tools" / "scripts" / "microshift.sh"
        shutil.copy2(SCRIPT_SOURCE, script)
        script.chmod(0o755)

        self.bin_dir = tmp_path / "bin"
        self.bin_dir.mkdir()
        self.state_dir = tmp_path / "docker-state"
        self.state_dir.mkdir()
        self.docker_log = tmp_path / "docker.log"
        self.mise_log = tmp_path / "mise.log"
        self.applied_manifest = tmp_path / "applied.yaml"
        self.podman_load_in = tmp_path / "podman-load.in"
        self.global_kubeconfig = tmp_path / "global.kubeconfig"
        self.global_kubeconfig.write_text("global-untouched\n", encoding="utf-8")

        mise_bin = self.bin_dir / "mise"
        mise_bin.write_text(FAKE_MISE, encoding="utf-8")
        mise_bin.chmod(0o755)

        self.env: dict[str, str] = {
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "HOME": str(tmp_path / "home"),
            "KUBECONFIG": str(self.global_kubeconfig),
            "CI": "true",
            "CLUSTER_NAME": "ci-unit",
            "WAIT_ATTEMPTS": "2",
            "WAIT_INTERVAL": "0",
            "FAKE_JQ": _resolve_tool("jq"),
            "FAKE_KUBECTL": _resolve_tool("kubectl"),
            "FAKE_DOCKER_STATE": str(self.state_dir),
            "FAKE_DOCKER_LOG": str(self.docker_log),
            "FAKE_MISE_LOG": str(self.mise_log),
            "FAKE_APPLIED_MANIFEST": str(self.applied_manifest),
            "FAKE_PODMAN_LOAD_IN": str(self.podman_load_in),
            "FAKE_RAW_KUBECONFIG_CONTENT": FAKE_RAW_KUBECONFIG,
            "FAKE_CRICTL_JSON": json.dumps({"images": []}),
        }
        (tmp_path / "home").mkdir()

    def run(
        self,
        *args: str,
        env_override: Mapping[str, str | None] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = dict(self.env)
        if env_override:
            for k, v in env_override.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        return subprocess.run(
            [str(self.root / "tools" / "scripts" / "microshift.sh"), *args],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    @property
    def docker_commands(self) -> list[str]:
        if not self.docker_log.exists():
            return []
        return self.docker_log.read_text(encoding="utf-8").splitlines()

    def temp_files_under_cache(self) -> list[Path]:
        cache_dir = self.root / ".cache"
        if not cache_dir.exists():
            return []
        return [
            p
            for p in cache_dir.rglob("*")
            if p.name.startswith((".tmp.", ".kubeconfig.", "verify."))
        ]

    def seed_foreign_cluster(self, container: str, volume: str) -> None:
        cdir = self.state_dir / "containers" / container
        vdir = self.state_dir / "volumes" / volume
        cdir.mkdir(parents=True, exist_ok=True)
        vdir.mkdir(parents=True, exist_ok=True)
        (cdir / "id").write_text(f"foreign-{container}\n", encoding="utf-8")
        (cdir / "labels").write_text(
            "agent-director.io/microshift-cluster=other\nagent-director.io/root=/elsewhere\n",
            encoding="utf-8",
        )
        (cdir / "port").write_text("127.0.0.1:26443\n", encoding="utf-8")
        (cdir / "running").write_text("true\n", encoding="utf-8")
        (vdir / "labels").write_text(
            "agent-director.io/microshift-cluster=other\nagent-director.io/root=/elsewhere\n",
            encoding="utf-8",
        )


@pytest.fixture
def harness(tmp_path: Path) -> MicroShiftHarness:
    return MicroShiftHarness(tmp_path)


def test_cluster_up_hardened_scc_mounts_ca_and_atomic_files(
    harness: MicroShiftHarness, tmp_path: Path
) -> None:
    stage_file = tmp_path / "stage.txt"
    result = harness.run("cluster-up", env_override={"STAGE_FILE": str(stage_file)})
    assert result.returncode == 0, result.stderr
    assert harness.temp_files_under_cache() == []

    # Global kubeconfig stays untouched.
    assert harness.global_kubeconfig.read_text(encoding="utf-8") == "global-untouched\n"

    # Dedicated kubeconfig & marker have 0600 permissions and strict loopback + CA + SNI.
    kc_path = harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
    marker_path = harness.root / ".cache" / "microshift" / "ci-unit.json"
    assert stat.S_IMODE(kc_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(marker_path.stat().st_mode) == 0o600

    kc = yaml.safe_load(kc_path.read_text(encoding="utf-8"))
    assert kc["current-context"] == "microshift-ci-unit"
    cluster_cfg = kc["clusters"][0]["cluster"]
    assert cluster_cfg["server"] == "https://127.0.0.1:16443"
    assert cluster_cfg["tls-server-name"] == "localhost"
    assert cluster_cfg["certificate-authority-data"] == "Q0EtREFUQQ=="
    assert not cluster_cfg.get("insecure-skip-tls-verify")

    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    assert marker["created"] is True
    assert marker["name"] == "ci-unit"
    assert marker["context"] == "microshift-ci-unit"
    assert marker["container"] == "microshift-ci-unit"
    assert marker["volume"] == "microshift-ci-unit-storage"
    assert marker["server"] == "https://127.0.0.1:16443"
    assert marker["root"] == str(harness.root)
    assert marker["kubeconfig"] == str(kc_path)

    # Stage file recorded storage-bootstrap last.
    assert stage_file.read_text(encoding="utf-8").strip() == "storage-bootstrap"

    # Docker run uses :ro mounts under .cache/microshift (never /tmp), loopback port, and labels.
    run_cmds = [c for c in harness.docker_commands if c.startswith("run ")]
    assert len(run_cmds) == 1
    run_cmd = run_cmds[0]
    cfg_dir = harness.root / ".cache" / "microshift" / "ci-unit"
    assert "-p 127.0.0.1:16443:6443" in run_cmd
    assert (
        f"-v {cfg_dir}/10-ci-override.yaml:/etc/microshift/config.d/10-ci-override.yaml:ro"
        in run_cmd
    )
    assert (
        f"-v {cfg_dir}/99-mirror.conf:/etc/containers/registries.conf.d/99-mirror.conf:ro"
        in run_cmd
    )
    assert "-v /tmp/" not in run_cmd
    assert "agent-director.io/microshift-cluster=ci-unit" in run_cmd
    assert f"agent-director.io/root={harness.root}" in run_cmd

    # Verify hardened local-path-hostpath SCC and storage bootstrap manifest.
    docs = [
        d
        for d in yaml.safe_load_all(
            harness.applied_manifest.read_text(encoding="utf-8")
        )
        if d
    ]
    by_kind = {(d["kind"], d["metadata"]["name"]): d for d in docs}

    ns = by_kind[("Namespace", "local-path-storage")]
    assert (
        ns["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "privileged"
    )

    scc = by_kind[("SecurityContextConstraints", "local-path-hostpath")]
    assert scc["allowPrivilegedContainer"] is False
    assert scc["allowPrivilegeEscalation"] is False
    assert scc["requiredDropCapabilities"] == ["ALL"]
    assert scc["allowHostNetwork"] is False
    assert scc["allowHostPID"] is False
    assert scc["allowHostIPC"] is False
    assert scc["allowHostPorts"] is False
    assert scc["allowHostDirVolumePlugin"] is True
    assert scc["volumes"] == [
        "hostPath",
        "configMap",
        "projected",
        "downwardAPI",
        "emptyDir",
        "secret",
    ]
    assert scc["runAsUser"] == {"type": "RunAsAny"}
    assert scc["seLinuxContext"] == {"type": "MustRunAs"}
    assert scc["fsGroup"] == {"type": "RunAsAny"}
    assert scc["supplementalGroups"] == {"type": "RunAsAny"}
    assert scc["seccompProfiles"] == ["runtime/default"]
    assert scc["priority"] is None
    assert scc["users"] == [
        "system:serviceaccount:local-path-storage:local-path-provisioner-service-account"
    ]

    dep = by_kind[("Deployment", "local-path-provisioner")]
    container = dep["spec"]["template"]["spec"]["containers"][0]
    assert "@sha256:" in container["image"]
    env_map = {e["name"]: e.get("value") for e in container["env"]}
    assert env_map["SERVICE_ACCOUNT_NAME"] == "local-path-provisioner-service-account"

    cm = by_kind[("ConfigMap", "local-path-config")]
    helper_pod = yaml.safe_load(cm["data"]["helperPod.yaml"])
    assert helper_pod["spec"]["automountServiceAccountToken"] is False
    assert "serviceAccountName" not in helper_pod["spec"]
    assert "@sha256:" in helper_pod["spec"]["containers"][0]["image"]
    assert (
        helper_pod["spec"]["containers"][0]["securityContext"][
            "allowPrivilegeEscalation"
        ]
        is False
    )

    sc = by_kind[("StorageClass", "local-path")]
    assert (
        sc["metadata"]["annotations"]["storageclass.kubernetes.io/is-default-class"]
        == "true"
    )


def test_cluster_up_refuses_non_ci_reuse_cluster_and_non_amd64(
    harness: MicroShiftHarness,
) -> None:
    res_non_ci = harness.run(
        "cluster-up", env_override={"CI": None, "GITHUB_ACTIONS": None}
    )
    assert res_non_ci.returncode != 0
    assert "CI-only" in res_non_ci.stderr
    assert not any(c.startswith("run ") for c in harness.docker_commands)

    res_override = harness.run(
        "cluster-up",
        env_override={
            "CI": None,
            "GITHUB_ACTIONS": None,
            "ALLOW_NON_CI_MICROSHIFT": "true",
        },
    )
    assert res_override.returncode == 0, res_override.stderr
    assert "WARNING:" in res_override.stderr
    assert harness.run("teardown", "ci-unit").returncode == 0

    res_reuse = harness.run("cluster-up", env_override={"REUSE_CLUSTER": "true"})
    assert res_reuse.returncode != 0
    assert "REUSE_CLUSTER" in res_reuse.stderr

    res_arch = harness.run("cluster-up", env_override={"FAKE_DOCKER_ARCH": "aarch64"})
    assert res_arch.returncode != 0
    assert "amd64" in res_arch.stderr

    res_os = harness.run("cluster-up", env_override={"FAKE_DOCKER_OS": "darwin"})
    assert res_os.returncode != 0
    assert "Linux" in res_os.stderr


@pytest.mark.parametrize(
    "failure_env",
    [
        {"FAKE_RUN_FAIL_AFTER_CREATE": "true"},
        {"FAKE_SYSTEMD_READY": "false"},
        {"FAKE_NODE_READY": "False"},
        {"FAKE_PODS_JSON": json.dumps({"items": []})},
        {
            "FAKE_PODS_JSON": json.dumps(
                {
                    "items": [
                        {
                            "status": {
                                "phase": "Pending",
                                "containerStatuses": [{"ready": False}],
                            }
                        }
                    ]
                }
            )
        },
        {"FAKE_ROLLOUT_FAIL": "true"},
    ],
)
def test_cluster_up_rolls_back_created_resources_on_crash(
    harness: MicroShiftHarness, failure_env: dict[str, str]
) -> None:
    harness.seed_foreign_cluster("microshift-foreign", "microshift-foreign-storage")
    res = harness.run("cluster-up", env_override=failure_env)
    assert res.returncode != 0

    # Newly created container, volume, marker, kubeconfig, and temp files are cleaned up.
    assert not (harness.state_dir / "containers" / "microshift-ci-unit").exists()
    assert not (harness.state_dir / "volumes" / "microshift-ci-unit-storage").exists()
    assert not (harness.root / ".cache" / "microshift" / "ci-unit.json").exists()
    assert not (
        harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
    ).exists()
    assert harness.temp_files_under_cache() == []

    # Unrelated cluster is untouched.
    assert (harness.state_dir / "containers" / "microshift-foreign").exists()
    assert (harness.state_dir / "volumes" / "microshift-foreign-storage").exists()


def test_cluster_up_tolerates_succeeded_pods(harness: MicroShiftHarness) -> None:
    pods = {
        "items": [
            {
                "status": {
                    "phase": "Running",
                    "containerStatuses": [{"ready": True}],
                }
            },
            {
                "status": {
                    "phase": "Succeeded",
                    "containerStatuses": [{"ready": False}],
                }
            },
        ]
    }
    res = harness.run("cluster-up", env_override={"FAKE_PODS_JSON": json.dumps(pods)})
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize(
    "collision", ["container", "volume", "marker", "kubeconfig", "kind_marker"]
)
def test_cluster_up_refuses_existing_resources_or_stale_marker(
    harness: MicroShiftHarness, collision: str
) -> None:
    if collision == "container":
        harness.seed_foreign_cluster("microshift-ci-unit", "unrelated-vol")
    elif collision == "volume":
        harness.seed_foreign_cluster("unrelated-c", "microshift-ci-unit-storage")
    elif collision == "kubeconfig":
        kc = harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
        kc.parent.mkdir(parents=True, exist_ok=True)
        kc.write_text("kind-kubeconfig\n", encoding="utf-8")
    elif collision == "kind_marker":
        km = harness.root / ".cache" / "kind" / "ci-unit.json"
        km.parent.mkdir(parents=True, exist_ok=True)
        km.write_text('{"created":true}\n', encoding="utf-8")
    else:
        marker = harness.root / ".cache" / "microshift" / "ci-unit.json"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text('{"created":true}\n', encoding="utf-8")

    res = harness.run("cluster-up")
    assert res.returncode != 0
    assert not any(c.startswith("run ") for c in harness.docker_commands)
    if collision == "kubeconfig":
        assert (
            harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
        ).read_text(encoding="utf-8") == "kind-kubeconfig\n"


def test_symlink_refused_on_cluster_up_and_teardown(
    harness: MicroShiftHarness, tmp_path: Path
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    cache_dir = harness.root / ".cache"
    cache_dir.mkdir(parents=True)
    (cache_dir / "microshift").symlink_to(outside)

    res_up = harness.run("cluster-up")
    assert res_up.returncode != 0
    assert "symlink" in res_up.stderr.lower()
    assert not any(c.startswith("run ") for c in harness.docker_commands)

    # Also verify symlink refusal during teardown on a marker path.
    (cache_dir / "microshift").unlink()
    assert harness.run("cluster-up").returncode == 0
    marker = harness.root / ".cache" / "microshift" / "ci-unit.json"
    real_marker = tmp_path / "real-marker.json"
    shutil.move(str(marker), str(real_marker))
    marker.symlink_to(real_marker)

    res_down = harness.run("teardown", "ci-unit")
    assert res_down.returncode != 0
    assert "symlink" in res_down.stderr.lower()
    assert (harness.state_dir / "containers" / "microshift-ci-unit").exists()


def test_teardown_cleans_only_owned_cluster_and_preserves_unrelated_clusters(
    harness: MicroShiftHarness,
) -> None:
    harness.seed_foreign_cluster("microshift-foreign", "microshift-foreign-storage")
    harness.seed_foreign_cluster("kind-dev-control-plane", "kind-dev-vol")

    assert harness.run("cluster-up").returncode == 0
    assert (harness.state_dir / "containers" / "microshift-ci-unit").exists()

    res = harness.run("teardown", "ci-unit")
    assert res.returncode == 0, res.stderr
    assert harness.temp_files_under_cache() == []
    assert "rm -f cid-microshift-ci-unit-1234567890" in harness.docker_commands

    # Owned container, volume, marker, and kubeconfig are gone.
    assert not (harness.state_dir / "containers" / "microshift-ci-unit").exists()
    assert not (harness.state_dir / "volumes" / "microshift-ci-unit-storage").exists()
    assert not (harness.root / ".cache" / "microshift" / "ci-unit.json").exists()
    assert not (
        harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
    ).exists()

    # Unrelated clusters survive untouched and no prune command was ever issued.
    assert (harness.state_dir / "containers" / "microshift-foreign").exists()
    assert (harness.state_dir / "volumes" / "microshift-foreign-storage").exists()
    assert (harness.state_dir / "containers" / "kind-dev-control-plane").exists()
    assert (harness.state_dir / "volumes" / "kind-dev-vol").exists()
    assert not any("prune" in c for c in harness.docker_commands)


@pytest.mark.parametrize("crash_state", ["stopped", "unreachable_api", "interrupted"])
def test_teardown_cleans_crashed_or_stopped_owned_container(
    harness: MicroShiftHarness, crash_state: str
) -> None:
    harness.seed_foreign_cluster("microshift-foreign", "microshift-foreign-storage")
    assert harness.run("cluster-up").returncode == 0

    env_override: dict[str, str] = {}
    if crash_state == "stopped":
        (
            harness.state_dir / "containers" / "microshift-ci-unit" / "running"
        ).write_text("false\n", encoding="utf-8")
    elif crash_state == "unreachable_api":
        env_override["FAKE_LIVE_KUBE_FAIL"] = "true"
    else:
        marker_path = harness.root / ".cache" / "microshift" / "ci-unit.json"
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        marker["created"] = False
        marker["uid"] = ""
        marker["server"] = ""
        marker_path.write_text(json.dumps(marker) + "\n", encoding="utf-8")

    res = harness.run("teardown", "ci-unit", env_override=env_override)
    assert res.returncode == 0, res.stderr
    assert "WARNING:" in res.stderr
    assert harness.temp_files_under_cache() == []
    assert not (harness.state_dir / "containers" / "microshift-ci-unit").exists()
    assert not (harness.state_dir / "volumes" / "microshift-ci-unit-storage").exists()
    assert not (harness.root / ".cache" / "microshift" / "ci-unit.json").exists()
    assert (harness.state_dir / "containers" / "microshift-foreign").exists()
    assert (harness.state_dir / "volumes" / "microshift-foreign-storage").exists()


@pytest.mark.parametrize(
    "tamper",
    [
        "container_id",
        "uid",
        "container_label",
        "volume_label",
        "server",
        "missing_marker",
        "malformed_marker",
    ],
)
def test_teardown_refuses_mismatched_identity_label_or_marker(
    harness: MicroShiftHarness, tamper: str
) -> None:
    assert harness.run("cluster-up").returncode == 0
    env_override: dict[str, str] = {}
    marker_path = harness.root / ".cache" / "microshift" / "ci-unit.json"

    if tamper == "container_id":
        (harness.state_dir / "containers" / "microshift-ci-unit" / "id").write_text(
            "different-cid\n", encoding="utf-8"
        )
    elif tamper == "uid":
        env_override["FAKE_LIVE_UID"] = "different-uid"
    elif tamper == "container_label":
        (harness.state_dir / "containers" / "microshift-ci-unit" / "labels").write_text(
            "agent-director.io/microshift-cluster=ci-unit\nagent-director.io/root=/foreign\n",
            encoding="utf-8",
        )
    elif tamper == "volume_label":
        (
            harness.state_dir / "volumes" / "microshift-ci-unit-storage" / "labels"
        ).write_text(
            "agent-director.io/microshift-cluster=ci-unit\nagent-director.io/root=/foreign\n",
            encoding="utf-8",
        )
    elif tamper == "server":
        (harness.state_dir / "containers" / "microshift-ci-unit" / "port").write_text(
            "127.0.0.1:26443\n", encoding="utf-8"
        )
    elif tamper == "missing_marker":
        marker_path.unlink()
    else:
        marker_path.write_text('{"created":true,"name":"wrong"}\n', encoding="utf-8")

    res = harness.run("teardown", "ci-unit", env_override=env_override)
    assert res.returncode != 0
    assert (harness.state_dir / "containers" / "microshift-ci-unit").exists()
    assert (harness.state_dir / "volumes" / "microshift-ci-unit-storage").exists()


def test_kubeconfig_tls_ca_and_loopback_guards(harness: MicroShiftHarness) -> None:
    missing_ca = FAKE_RAW_KUBECONFIG.replace(
        "    certificate-authority-data: Q0EtREFUQQ==\n", ""
    )
    res_ca = harness.run(
        "cluster-up", env_override={"FAKE_RAW_KUBECONFIG_CONTENT": missing_ca}
    )
    assert res_ca.returncode != 0
    assert "certificate-authority-data" in res_ca.stderr
    assert harness.temp_files_under_cache() == []

    insecure_kc = FAKE_RAW_KUBECONFIG.replace(
        "    server: https://localhost:6443\n",
        "    insecure-skip-tls-verify: true\n    server: https://localhost:6443\n",
    )
    res_ins = harness.run(
        "cluster-up", env_override={"FAKE_RAW_KUBECONFIG_CONTENT": insecure_kc}
    )
    assert res_ins.returncode != 0
    assert "insecure-skip-tls-verify" in res_ins.stderr
    assert harness.temp_files_under_cache() == []

    # Non-loopback container port fails check-cluster.
    assert harness.run("cluster-up").returncode == 0
    (harness.state_dir / "containers" / "microshift-ci-unit" / "port").write_text(
        "0.0.0.0:16443\n", encoding="utf-8"
    )
    res_port = harness.run("check-cluster")
    assert res_port.returncode != 0
    assert "127.0.0.1" in res_port.stderr

    # Non-loopback cached kubeconfig server fails check-cluster.
    (harness.state_dir / "containers" / "microshift-ci-unit" / "port").write_text(
        "127.0.0.1:16443\n", encoding="utf-8"
    )
    kc_path = harness.root / ".cache" / "clusters" / "ci-unit" / "kubeconfig"
    kc_path.write_text(
        kc_path.read_text(encoding="utf-8").replace(
            "https://127.0.0.1:16443", "https://10.0.0.5:16443"
        ),
        encoding="utf-8",
    )
    res_srv = harness.run("check-cluster")
    assert res_srv.returncode != 0
    assert "127.0.0.1" in res_srv.stderr


@pytest.mark.parametrize(
    ("args", "env_override", "expected_rc"),
    [
        ((), {}, 1),
        (("--help",), {}, 0),
        (("bogus",), {}, 1),
        (("cluster-up", "extra"), {}, 1),
        (("teardown", "ci-unit", "extra"), {}, 1),
        (("cluster-up",), {"CLUSTER_NAME": ""}, 1),
        (("cluster-up",), {"CLUSTER_NAME": "Bad_Name"}, 1),
        (("cluster-up",), {"CLUSTER_NAME": "a" * 64}, 1),
        (("cluster-up",), {"KUBE_CONTEXT": "kind-ci-unit"}, 1),
        (("cluster-up",), {"MICROSHIFT_API_PORT": "80"}, 1),
        (("cluster-up",), {"MICROSHIFT_API_PORT": "notaport"}, 1),
        (("cluster-up",), {"WAIT_ATTEMPTS": "0"}, 1),
        (("check-cluster",), {}, 1),
        (("load-images",), {}, 1),
    ],
)
def test_cli_and_input_validation_guards(
    harness: MicroShiftHarness,
    args: tuple[str, ...],
    env_override: dict[str, str],
    expected_rc: int,
) -> None:
    res = harness.run(*args, env_override=env_override)
    assert res.returncode == expected_rc
    assert not any(c.startswith("run ") for c in harness.docker_commands)


def test_check_cluster_and_load_images(harness: MicroShiftHarness) -> None:
    assert harness.run("cluster-up").returncode == 0
    assert harness.run("check-cluster").returncode == 0
    assert harness.temp_files_under_cache() == []

    bad = harness.run("check-cluster", env_override={"FAKE_LIVE_UID": "other-uid"})
    assert bad.returncode != 0

    load = harness.run(
        "load-images",
        "ghcr.io/agent-director/unified-api:local",
        "ghcr.io/agent-director/platform-worker:local",
    )
    assert load.returncode == 0, load.stderr
    assert (
        "SAVED:-- ghcr.io/agent-director/unified-api:local ghcr.io/agent-director/platform-worker:local"
        in harness.podman_load_in.read_text(encoding="utf-8")
    )


def test_node_images_normalizes_crio_json_for_release_py(
    harness: MicroShiftHarness, tmp_path: Path
) -> None:
    assert harness.run("cluster-up").returncode == 0
    bare_hex = "a" * 64
    prefixed = "sha256:" + ("b" * 64)
    raw: dict[str, Any] = {
        "images": [
            {
                "id": bare_hex,
                "repoTags": [
                    "ghcr.io/agent-director/unified-api:local",
                    "localhost/probe-unqualified:local",
                ],
                "repoDigests": [
                    f"ghcr.io/agent-director/unified-api@sha256:{'c' * 64}"
                ],
            },
            {
                "id": prefixed,
                "repoTags": None,
                "repoDigests": [],
            },
        ]
    }
    res = harness.run("node-images", env_override={"FAKE_CRICTL_JSON": json.dumps(raw)})
    assert res.returncode == 0, res.stderr
    normalized = json.loads(res.stdout)
    assert normalized["images"][0]["id"] == f"sha256:{bare_hex}"
    assert normalized["images"][0]["repoTags"] == [
        "ghcr.io/agent-director/unified-api:local",
        "docker.io/library/probe-unqualified:local",
    ]
    assert normalized["images"][1]["id"] == prefixed
    assert normalized["images"][1]["repoTags"] is None

    # Normalized output is accepted directly by release.node_config_digests.
    out_file = tmp_path / "node-images.json"
    out_file.write_text(res.stdout, encoding="utf-8")
    digests = release.node_config_digests([out_file])
    assert digests[f"sha256:{bare_hex}"] == f"sha256:{bare_hex}"
    assert (
        digests[f"ghcr.io/agent-director/unified-api@sha256:{'c' * 64}"]
        == f"sha256:{bare_hex}"
    )


def test_renovate_tracks_microshift_pinned_images_without_double_match() -> None:
    renovate: dict[str, Any] = json.loads(
        (REPO_ROOT / "renovate.json").read_text(encoding="utf-8")
    )
    script_text = SCRIPT_SOURCE.read_text(encoding="utf-8")
    rel_path = "tools/scripts/microshift.sh"

    # Generic # renovate: manager (found by pattern, not index) must not double-match.
    generic_managers = [
        m
        for m in renovate["customManagers"]
        if any("# renovate: datasource=" in s for s in m.get("matchStrings", []))
    ]
    assert len(generic_managers) == 1
    generic_pattern = generic_managers[0]["matchStrings"][0].replace("(?<", "(?P<")
    assert re.findall(generic_pattern, script_text) == []

    # Dedicated microshift.sh manager extracts all 3 digest-pinned images.
    (manager,) = [
        m
        for m in renovate["customManagers"]
        if m is not generic_managers[0]
        and any(re.search(p.strip("/"), rel_path) for p in m["managerFilePatterns"])
    ]
    assert manager["datasourceTemplate"] == "docker"
    (pattern,) = manager["matchStrings"]
    matches = list(re.finditer(pattern.replace("(?<", "(?P<"), script_text))
    by_dep = {m["depName"]: m for m in matches}
    assert set(by_dep) == {
        "quay.io/minc-org/minc",
        "docker.io/rancher/local-path-provisioner",
        "docker.io/library/busybox",
    }
    for m in matches:
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", m["currentDigest"])

    # Both microshift-ci packageRules group cleanly and disable automerge.
    ms_rules = [
        r
        for r in renovate["packageRules"]
        if "tools/scripts/microshift.sh" in r.get("matchFileNames", [])
    ]
    assert len(ms_rules) == 2
    for rule in ms_rules:
        assert rule["groupName"] == "microshift-ci"
        assert rule["automerge"] is False
        assert rule["matchManagers"] == ["custom.regex"]

    (minc_rule,) = [
        r for r in ms_rules if "quay.io/minc-org/minc" in r.get("matchPackageNames", [])
    ]
    assert minc_rule["minimumReleaseAgeBehaviour"] == "timestamp-optional"
    versioning = minc_rule["versioning"]
    assert versioning.startswith("regex:")
    vpat = re.compile(versioning.removeprefix("regex:").replace("(?<", "(?P<"))
    assert vpat.search(by_dep["quay.io/minc-org/minc"]["currentValue"]) is not None

    def parse(tag: str) -> tuple[int, int, int, int, tuple[int, ...]]:
        m = vpat.search(tag)
        assert m is not None, tag
        prerelease = m["prerelease"]
        if prerelease is None:
            return (
                int(m["major"]),
                int(m["minor"]),
                int(m["patch"]),
                1,
                (int(m["build"]),),
            )
        tail = tuple(int(p) for p in prerelease.split(".")[1:])
        return (int(m["major"]), int(m["minor"]), int(m["patch"]), 0, tail)

    assert (
        parse("4.22.0-okd-scos.ec.9-amd64")
        < parse("4.22.0-okd-scos.ec.10-amd64")
        < parse("4.22.0-okd-scos.ec.11-amd64")
        < parse("4.22.0-okd-scos.0-amd64")
        < parse("4.22.0-okd-scos.1-amd64")
        < parse("4.23.0-okd-scos.0-amd64")
    )
    assert vpat.search("4.22.0-okd-scos.ec.10-arm64") is None
    assert vpat.search("latest") is None
