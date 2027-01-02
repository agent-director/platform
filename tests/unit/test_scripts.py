"""Lifecycle failure paths use fake tools only; they never touch a real cluster."""

import asyncio
import base64
import contextlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import time
import tomllib
from pathlib import Path
from typing import Any, NamedTuple, TextIO, cast

import pytest
import yaml

from scripts import image_policy
from scripts.mock_tailnet import CLIENT, IDENTITIES, ingress_values
from scripts.mock_tailnet import NAMESPACE as MOCK_NAMESPACE
from tests.integration import conftest as fixtures
from tests.integration.conftest import (
    REPO_ROOT,
    ClusterContract,
    ForwardManager,
    OwnedForward,
    discover_workloads,
    lifecycle_values,
    parse_resources,
)
from tests.unit.test_chart_contracts import helm_template

SUBSTRATE_USER_ANNOTATION = "agent-director.io/substrate-database-user"
SUBSTRATE_DATABASE_ANNOTATION = "agent-director.io/substrate-database"

FAKE_MISE = r"""#!/bin/bash
set -euo pipefail
[[ "$1" == exec && "$2" == -- ]] || exit 90
shift 2
# One write per entry, so that the other side of a pipe never lands in the middle of it. bash splits a line with a line
# break, and on macOS one of more than 1024 bytes, so those cost another process. The limit counts characters, and the
# entries are ASCII.
entry="$*"
if [[ ${#entry} -lt 800 && "$entry" != *$'\n'* ]]; then printf '%s\n' "$entry" >> "$FAKE_LOG"
else /usr/bin/perl -e 'syswrite STDOUT, "@ARGV\n"' -- "$entry" >> "$FAKE_LOG"; fi
command=$1
shift
if [[ "$command" == jq ]]; then exec "$FAKE_JQ" "$@"; fi
case "$command" in
  kind)
    case "$1 $2" in
      'get clusters')
        if [[ -n "${FAKE_DISCOVERY_PID_FILE:-}" ]]; then
          printf '%s' "$$" > "$FAKE_DISCOVERY_PID_FILE"
          exec sleep 30
        fi
        printf '%s\n' "${FAKE_CLUSTERS:-}"
        ;;
      'create cluster')
        [[ "${FAIL_STAGE:-}" != creation ]] || exit 42
        if [[ -n "${KUBECONFIG:-}" ]]; then
          mkdir -p "$(dirname "$KUBECONFIG")"
          printf '%s\n' 'apiVersion: v1' > "$KUBECONFIG"
        fi
        ;;
      'export kubeconfig')
        if [[ -n "${KUBECONFIG:-}" ]]; then
          mkdir -p "$(dirname "$KUBECONFIG")"
          printf '%s\n' 'apiVersion: v1' > "$KUBECONFIG"
        fi
        ;;
      'load docker-image') ;;
      'get kubeconfig') printf '%s' 'apiVersion: v1' ;;
      'delete cluster') [[ "${FAIL_STAGE:-}" != deletion ]] || exit 51 ;;
      *) exit 91 ;;
    esac
    ;;
  kubectl)
    args=" $* "
    case "$args" in
      *' config view '*) printf '%s' "${FAKE_SERVER:-https://127.0.0.1:6443}" ;;
      *' get namespace kube-system '*)
        if [[ "$args" == *'/verify.'* ]]; then printf '%s' "${FAKE_BACKEND_UID:-${FAKE_UID:-owned-uid}}";
        else printf '%s' "${FAKE_UID:-owned-uid}"; fi
        ;;
      *' get namespace mock-tailnet --ignore-not-found -o name '*)
        case "${FAKE_MOCK_NAMESPACE:-}" in
          installed) printf '%s\n' namespace/mock-tailnet ;;
          unknown) exit 47 ;;
        esac
        ;;
      *' get events '*)
        printf '%s\n' 'platform-unit FailedCreate replicaset/unit exceeded quota'
        exit "${FAKE_EVENTS_STATUS:-0}"
        ;;
      *' get configmap '*)
        if [[ "${FAIL_STAGE:-}" == ca ]]; then printf '%s' '{"data":{}}';
        elif [[ -n "${FAKE_SERVICE_CA:-}" && "$args" != *' kube-root-ca.crt '* ]]; then printf '%s' '{"data":{"service-ca.crt":"public-ca"}}';
        else printf '%s' '{"data":{"ca.crt":"public-ca"}}'; fi
        ;;
      *' get secret '*)
        if [[ -n "${FAKE_MISSING_SECRET:-}" && "$args" == *" $FAKE_MISSING_SECRET "* ]]; then
          printf '%s' '{"data":{}}'
        else printf '%s' '{"data":{"username":"cGxhdGZvcm1fdGVzdA==","password":"c3ludGhldGljLXRlc3QtdmFsdWU="},"metadata":{"name":"credential"}}'; fi # betterleaks:allow
        ;;
      *' get deployments '*) printf '%s' '{"items":[{"metadata":{"name":"controller-unit"}}]}' ;;
      *' get deployment '*)
        [[ "${FAKE_RUSTFS_TLS:-false}" == true ]] || { printf '%s' '{"spec":{"template":{"spec":{"containers":[{"env":[]}]}}}}'; exit 0; }
        printf '%s' '{"spec":{"template":{"spec":{"containers":[{"env":[{"name":"RUSTFS_TLS_PATH","value":"/opt/tls"}]}]}}}}'
        ;;
      *' logs '*--container\ vikunja-prepare\ --tail=-1*)
        printf '%s' "${FAKE_PREPARE_LOG:-}"
        [[ "${FAIL_STAGE:-}" != prepare-log ]] || { printf '%s\n' 'error: unit log failure' >&2; exit 46; }
        ;;
      *' logs '*) printf '%s\n' "log of ${args##*--container }" ;;
      *' get pods '*) printf '%s' '{"items":[{"metadata":{"name":"db-unit"},"status":{"phase":"Running"}}]}' ;;
      *' exec '*)
        IFS= read -r ignored || true
        [[ "${FAIL_STAGE:-}" != sql ]] || exit 43
        if [[ -n "${FAKE_FAIL_DATABASE:-}" && "$args" == *" $FAKE_FAIL_DATABASE "* ]]; then exit 43; fi
        if [[ -n "${FAKE_SQL_PID_FILE:-}" ]]; then
          printf '%s' "$$" > "$FAKE_SQL_PID_FILE"
          exec sleep 30
        fi
        printf '%s' 1
        ;;
      *' rollout status '*)
        [[ "${FAIL_STAGE:-}" != controller ]] || exit 44
        [[ "${FAIL_STAGE:-}" != substrate-rollout || "$args" != *' --namespace substrate-unit '* ]] || exit 44
        ;;
      *' wait '*Established*) [[ "${FAIL_STAGE:-}" != established ]] || exit 45 ;;
      *' wait '*) ;;
      *' get endpointslice '*)
        [[ "${FAIL_STAGE:-}" != endpointslice ]] || exit 59
        if [[ -n "${FAKE_KUBE_API_ENDPOINTSLICES:-}" ]]; then
          printf '%s' "$FAKE_KUBE_API_ENDPOINTSLICES"
        else
          printf '%s' '{"items":[{"endpoints":[{"addresses":["172.18.0.2"]}]}]}'
        fi
        ;;
      *' get validatingadmissionpolicy '*)
        [[ "${FAIL_STAGE:-}" != token-rule-live ]] || exit 60
        if [[ -f "$FAKE_ROOT/live-token-policy.json" ]]; then
          cat "$FAKE_ROOT/live-token-policy.json"
        fi
        ;;
      *' get validatingadmissionpolicybinding '*)
        [[ "${FAIL_STAGE:-}" != token-rule-live ]] || exit 60
        if [[ -f "$FAKE_ROOT/live-token-binding.json" ]]; then
          cat "$FAKE_ROOT/live-token-binding.json"
        fi
        ;;
      *' create --dry-run=client '*)
        exec "$FAKE_PYTHON" -c 'import json, sys, yaml
for doc in yaml.safe_load_all(sys.stdin):
    if isinstance(doc, dict):
        print(json.dumps(doc))'
        ;;
      *' create --dry-run=server '*)
        [[ "${FAIL_STAGE:-}" != token-rule-dryrun ]] || exit 61
        exec "$FAKE_PYTHON" -c 'import json, sys
for line in sys.stdin:
    if line.strip():
        print(json.dumps(json.loads(line)))'
        ;;
      *' create namespace '*|*' create secret '*) printf '%s' '{"metadata":{"name":"unit"}}' ;;
      *' apply '*) while IFS= read -r ignored; do :; done ;;
      *) exit 92 ;;
    esac
    ;;
  helm)
    case "$1" in
      template)
        if [[ "$3" == charts/image-policy ]]; then exec "$FAKE_REAL_HELM" "$@"; fi
        if [[ "$3" == charts/agent-substrate ]]; then
          tag=0.0.0
          if [[ " $* " != *' --show-only '* ]]; then
            # The first full render lists the images, the second is checked against the list.
            renders=first
            [[ ! -f "$FAKE_ROOT/substrate-rendered" ]] || renders=second
            printf '%s' x > "$FAKE_ROOT/substrate-rendered"
            if [[ "${FAIL_STAGE:-}" == "substrate-render-$renders" ]]; then exit 57; fi
          fi
          if [[ -n "${FAKE_HELM:-}" ]]; then exec "$FAKE_HELM" "$@"; fi
          if [[ " $* " == *' -f - '* ]]; then tag=$("$FAKE_JQ" -r .global.image.tag); fi
          # Each render starts a document, as helm's does, and the stream ends in a newline.
          printf '%s\n' '---' '{"kind":"Service","metadata":{"name":"ateapi"},"spec":{"selector":{"app.kubernetes.io/component":"ateapi"},"ports":[{"name":"grpc","port":50051}]}}' \
            '---' '{"kind":"Namespace","metadata":{"name":"agent-workloads"}}' \
            '---' '{"kind":"Namespace","metadata":{"name":"ate-system"}}' \
            '---' '{"kind":"Deployment","metadata":{"name":"ateapi"},"spec":{"template":{"spec":{"containers":[{"image":"ghcr.io/agent-director/unit:'"$tag"'"}]}}}}'
        elif [[ -n "${FAKE_PLATFORM_HELM:-}" ]]; then
          "$FAKE_PLATFORM_HELM" "$@" | tee "$FAKE_ROOT/last-platform-render.yaml"
        else
          # The second render of the platform chart is the one that lists the images.
          count=0
          [[ ! -f "$FAKE_ROOT/platform-renders" ]] || count=$(< "$FAKE_ROOT/platform-renders")
          count=$((count + 1))
          printf '%s' "$count" > "$FAKE_ROOT/platform-renders"
          if [[ "${FAIL_STAGE:-}" == platform-render && "$count" -ge 2 ]]; then exit 58; fi
          printf '%s\n' '---' "$(< "$FAKE_PLATFORM_MANIFEST")"
        fi
        ;;
      show)
        [[ "$2" == crds ]] || exit 93
        [[ "${FAIL_STAGE:-}" != crds ]] || exit 54
        printf '%s\n' 'apiVersion: apiextensions.k8s.io/v1'
        ;;
      get)
        if [[ "$2" == values ]]; then
          if [[ "${HELM_DEBUG:-}" == true ]]; then echo "diagnostic on stderr" >&2; fi
          if [[ "${FAIL_STAGE:-}" == installed-values ]]; then echo "release access denied" >&2; exit 1; fi
          if [[ -f "$FAKE_ROOT/installed-values.json" ]]; then
            cat "$FAKE_ROOT/installed-values.json"
            exit 0
          fi
          echo "Error: release: not found" >&2
          exit 1
        fi
        [[ "$2" == manifest ]] || exit 93
        revision=
        args=("$@")
        for ((i=0; i<${#args[@]}; i++)); do
          if [[ "${args[$i]}" == --revision && $((i + 1)) -lt ${#args[@]} ]]; then
            revision="${args[$((i + 1))]}"
          fi
        done
        if [[ "${FAIL_STAGE:-}" == installed-manifest && -z "$revision" ]]; then
          printf '%s\n' 'Error: API server unreachable' >&2
          exit 1
        fi
        if [[ -n "$revision" && -f "$FAKE_ROOT/platform-manifest-rev-$revision.yaml" ]]; then
          cat "$FAKE_ROOT/platform-manifest-rev-$revision.yaml"
        elif [[ -f "$FAKE_ROOT/installed-platform-manifest.yaml" ]]; then
          cat "$FAKE_ROOT/installed-platform-manifest.yaml"
        else
          printf '%s\n' 'Error: release: not found' >&2
          exit 1
        fi
        ;;
      history)
        if [[ "${FAIL_STAGE:-}" == token-rule-history ]]; then
          printf '%s\n' 'Error: cannot read history' >&2
          exit 1
        fi
        if [[ -f "$FAKE_ROOT/platform-history.json" ]]; then
          cat "$FAKE_ROOT/platform-history.json"
        else
          printf '%s\n' '[{"revision":1,"status":"deployed"}]'
        fi
        ;;
      upgrade)
        if [[ -n "${FAKE_DEPLOY_PID_FILE:-}" && " $* " == *' postgres-operator '* ]]; then
          printf '%s' "$$" > "$FAKE_DEPLOY_PID_FILE"
          exec sleep 30
        fi
        if [[ -n "${FAKE_SUBSTRATE_PID_FILE:-}" && " $* " == *' charts/agent-substrate '* ]]; then
          printf '%s' "$$" > "$FAKE_SUBSTRATE_PID_FILE"
          exec sleep 900
        fi
        if [[ -n "${FAKE_SUBSTRATE_VALUES_CAPTURE:-}" && " $* " == *' charts/agent-substrate '* ]]; then
          args=("$@")
          for ((i=${#args[@]}-2; i>=0; i--)); do
            if [[ "${args[$i]}" == -f ]]; then
              cp "${args[$((i + 1))]}" "$FAKE_SUBSTRATE_VALUES_CAPTURE"
              break
            fi
          done
        fi
        if [[ -n "${FAKE_PLATFORM_PID_FILE:-}" && " $* " == *' charts/platform '* ]]; then
          printf '%s' "$$" > "$FAKE_PLATFORM_PID_FILE"
          exec sleep 900
        fi
        if [[ " $* " == *' charts/platform '* && "${FAIL_STAGE:-}" == platform ]]; then
          if [[ -n "${FAKE_TOKEN_RULE_AFTER:-}" ]]; then
            "$FAKE_PYTHON" -c 'import json, os, pathlib, yaml
root = pathlib.Path(os.environ["FAKE_ROOT"])
mode = os.environ["FAKE_TOKEN_RULE_AFTER"]
if mode == "different":
    (root / "live-token-binding.json").unlink(missing_ok=True)
elif mode == "cannot-read":
    (root / "platform-history.json").write_text("not-json")'
          fi
          exit 48
        fi
        if [[ " $* " == *' charts/platform '* ]]; then
          "$FAKE_PYTHON" -c 'import json, os, pathlib, yaml
root = pathlib.Path(os.environ["FAKE_ROOT"])
last_render = root / "last-platform-render.yaml"
manifest_path = last_render if (os.environ.get("FAKE_PLATFORM_HELM") and last_render.exists()) else pathlib.Path(os.environ["FAKE_PLATFORM_MANIFEST"])
manifest_text = manifest_path.read_text()
(root / "installed-platform-manifest.yaml").write_text(manifest_text)
(root / "platform-manifest-rev-1.yaml").write_text(manifest_text)
(root / "platform-history.json").write_text(json.dumps([{"revision": 1, "status": "deployed"}]))
mode = os.environ.get("FAKE_TOKEN_RULE_AFTER", "same")
if mode == "same":
    for doc in yaml.safe_load_all(manifest_text):
        if not isinstance(doc, dict):
            continue
        if doc.get("kind") == "ValidatingAdmissionPolicy":
            (root / "live-token-policy.json").write_text(json.dumps(doc))
        elif doc.get("kind") == "ValidatingAdmissionPolicyBinding":
            (root / "live-token-binding.json").write_text(json.dumps(doc))
elif mode == "different":
    (root / "live-token-binding.json").unlink(missing_ok=True)
elif mode == "cannot-read":
    (root / "platform-history.json").write_text("not-json")'
        fi
        if [[ " $* " == *' charts/agent-substrate '* && "${FAIL_STAGE:-}" == substrate ]]; then exit 52; fi
        if [[ " $* " == *' charts/image-policy '* ]]; then
          step=upgrade
          [[ " $* " != *'/final-values.json '* ]] || step=final
          if [[ "${FAIL_STAGE:-}" == "image-policy-$step" ]]; then exit 56; fi
          # The policy that the cluster has from now on, and the one that each step installed.
          files=()
          while (($#)); do
            if [[ "$1" == -f ]]; then files+=(-f "$2"); fi
            shift
          done
          "$FAKE_REAL_HELM" template image-policy charts/image-policy "${files[@]}" > "$FAKE_ROOT/live-policy.yaml"
          cp "$FAKE_ROOT/live-policy.yaml" "$FAKE_ROOT/live-policy-$step.yaml"
        fi
        ;;
      *) exit 93 ;;
    esac
    ;;
  uv)
    case " $* " in
      *' tools/scripts/images.py '*)
        [[ "${FAIL_STAGE:-}" != discovery ]] || exit 53
        exec "$FAKE_PYTHON" "$FAKE_ROOT/tools/scripts/images.py" --format tsv
        ;;
      *' tools/scripts/image_policy.py '*)
        [[ "$1 $2 $3 $4" == 'run --locked python tools/scripts/image_policy.py' ]] || exit 94
        exec "$FAKE_PYTHON" "$FAKE_ROOT/bin/image_policy_stub.py" "${@:5}"
        ;;
      *' tools/scripts/mock_tailnet.py '*)
        [[ "$1 $2 $3 $4" == 'run --locked python tools/scripts/mock_tailnet.py' ]] || exit 94
        if [[ -n "${TAILSCALE_AUTH_KEY:-}${TAILSCALE_DOMAIN:-}" ]]; then exit 96; fi
        if [[ "$5" == check-render ]]; then exec "$FAKE_PYTHON" "$FAKE_ROOT/$4" "$5"; fi
        if [[ "$5" == diagnose ]]; then printf '%s\n' 'state of the mock'; exit "${FAKE_DIAGNOSE_STATUS:-0}"; fi
        if [[ "${FAIL_STAGE:-}" == "mock-$5" ]]; then
          printf '%s\n' "original error of $5" >&2
          exit 49
        fi
        ;;
      *' python -c '*)
        [[ "$1" == run && ( "$2" == --locked || "$2" == --no-project ) ]] || exit 94
        shift 2
        [[ "$1" != --no-sync ]] || shift
        [[ "$1" == python && "$2" == -c ]] || exit 94
        code=$3
        shift 3
        exec "$FAKE_PYTHON" -c "$code" "$@"
        ;;
      *' pytest '*)
        if [[ -n "${FAKE_ORPHAN_PID_FILE:-}" ]]; then
          if [[ "${FAKE_ORPHAN_IGNORE_TERM:-}" == 1 ]]; then
            trap '' TERM
          fi
          sleep 900 &
          printf '%s' "$!" > "$FAKE_ORPHAN_PID_FILE"
          exit "${FAKE_ORPHAN_STATUS:-0}"
        fi
        if [[ -n "${FAKE_TEST_PID_FILE:-}" ]]; then
          if [[ "${FAKE_TEST_IGNORE_TERM:-}" == 1 ]]; then
            trap '' TERM
          fi
          if [[ -n "${FAKE_TEST_GRANDCHILD_PID_FILE:-}" ]]; then
            sleep 900 &
            printf '%s' "$!" > "${FAKE_TEST_GRANDCHILD_PID_FILE}.tmp"
            mv "${FAKE_TEST_GRANDCHILD_PID_FILE}.tmp" "$FAKE_TEST_GRANDCHILD_PID_FILE"
          fi
          printf '%s' "$$" > "${FAKE_TEST_PID_FILE}.tmp"
          mv "${FAKE_TEST_PID_FILE}.tmp" "$FAKE_TEST_PID_FILE"
          exec sleep 900
        fi
        [[ "${FAIL_STAGE:-}" != pytest ]] || exit 50
        ;;
      *) exit 94 ;;
    esac
    ;;
  docker) ;;
  *) exit 95 ;;
esac
"""

# What `uv run python tools/scripts/image_policy.py` does here. Every command but `wait-active` runs
# for real, with a kubectl that reads the policy which the fake helm installed last. `wait-active`
# compares that policy with its --expect file and never runs kubectl. FAIL_STAGE names a command
# that fails instead.
FAKE_IMAGE_POLICY = r"""
import contextlib
import io
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(os.environ["FAKE_ROOT"]) / "tools/scripts"))
import image_policy  # noqa: E402

LIVE = Path(os.environ["FAKE_ROOT"]) / "live-policy.yaml"
# One ReplicaSet whose pod the policy refused.
DENIAL = image_policy.refusal_text("image-policy-approved-images", "0123456789ab", "refused.unit/x:1")
REFUSED = {
    "events": {"items": [{"message": DENIAL, "involvedObject": {"uid": "1"}}]},
    image_policy.POD_OWNERS: {
        "items": [
            {
                "kind": "ReplicaSet",
                "metadata": {"name": "refused-unit", "namespace": "platform-unit", "uid": "1"},
                "spec": {"replicas": 1},
                "status": {},
            }
        ]
    },
}


def stage_fails(stage: str) -> bool:
    return os.environ.get("FAIL_STAGE") == stage


def live_objects(argv, *, stdin, timeout):
    kind = argv[argv.index("get") + 1]
    if kind == "events" and os.environ.get("FAKE_EVENTS_STATUS", "0") != "0":
        return subprocess.CompletedProcess(argv, 1, "", "the fake events cannot be read")
    if kind in REFUSED:
        return subprocess.CompletedProcess(argv, 0, json.dumps(REFUSED[kind]), "")
    if kind.startswith("pods"):
        return subprocess.CompletedProcess(argv, 0, '{"items": []}', "")
    documents = yaml.safe_load_all(LIVE.read_text()) if LIVE.exists() else ()
    found = [item for item in documents if item["kind"].lower() == kind]
    return subprocess.CompletedProcess(argv, 0, json.dumps(found[0]) if found else "", "")


def local_list(argv: list[str]) -> int:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = image_policy.main(argv)
    if capture := os.environ.get("FAKE_IMAGE_POLICY_CAPTURE"):
        Path(capture).write_text(output.getvalue())
    sys.stdout.write(output.getvalue())
    return status


def check_upgrade(argv: list[str]) -> int:
    text = sys.stdin.read()
    if capture := os.environ.get("FAKE_IMAGE_POLICY_CHECK_CAPTURE"):
        Path(capture).write_text(text)
    if stage_fails("image-policy-check"):
        print("image-policy: the fake check refuses the upgrade", file=sys.stderr)
        return 55
    sys.stdin = io.StringIO(text)
    return image_policy.main(argv, runner=live_objects)


def wait_active(argv: list[str]) -> int:
    args = image_policy.build_parser().parse_args(argv)
    image_policy.check_arguments(args)
    expected = image_policy.read_render(args.expect, args.release)
    if expected != image_policy.read_render(LIVE, args.release):
        print("image-policy: the live policy is not the rendered one", file=sys.stderr)
        return 1
    if pid_file := os.environ.get("FAKE_IMAGE_POLICY_PID_FILE"):
        if not args.all:
            Path(pid_file).write_text(str(os.getpid()))
            time.sleep(900)
    if stage_fails("image-policy-all" if args.all else "image-policy"):
        print("image-policy: the fake policy is not active", file=sys.stderr)
        return 49
    return 0


def wait_unused(argv: list[str]) -> int:
    if stage_fails("image-policy-unused"):
        print("image-policy: a fake pod still uses an old image", file=sys.stderr)
        return 1
    return image_policy.main(argv, runner=live_objects)


COMMANDS = {
    "local-list": local_list,
    "wait-unused": wait_unused,
    "check-upgrade": check_upgrade,
    "wait-active": wait_active,
}
argv = sys.argv[1:]
if argv[0] in COMMANDS:
    sys.exit(COMMANDS[argv[0]](argv))
sys.exit(image_policy.main(argv, runner=live_objects))
"""

# A third-party image as the charts write it, with the tag in front of the digest.
_ENTRY = yaml.safe_load(
    (REPO_ROOT / "charts/image-policy/files/third-party-images.yaml").read_text()
)["images"][0]
LISTED_IMAGE = f"{_ENTRY['repository']}:{_ENTRY['version']}@{_ENTRY['digest']}"


class ScriptHarness:
    def __init__(self, directory: Path) -> None:
        self.root = directory
        scripts = directory / "tools/scripts"
        scripts.mkdir(parents=True)
        for name in (
            "deploy.sh",
            "teardown.sh",
            "test-integration.sh",
            "check-token-rule.sh",
            "images.py",
            "image_policy.py",
            "mock_tailnet.py",
        ):
            shutil.copy(REPO_ROOT / "tools/scripts" / name, scripts / name)
        mock_manifests = Path("tests/integration/tailnet")
        shutil.copytree(REPO_ROOT / mock_manifests, directory / mock_manifests)
        bin_dir = directory / "bin"
        bin_dir.mkdir()
        (bin_dir / "mise").write_text(FAKE_MISE, encoding="utf-8")
        (bin_dir / "mise").chmod(0o755)
        (bin_dir / "image_policy_stub.py").write_text(
            FAKE_IMAGE_POLICY, encoding="utf-8"
        )
        (directory / "charts").mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            REPO_ROOT / "charts/image-policy", directory / "charts/image-policy"
        )
        shutil.copy(
            REPO_ROOT / "charts/postgres-operator-values.yaml",
            directory / "charts/postgres-operator-values.yaml",
        )
        image = directory / "images" / "unit"
        image.mkdir(parents=True)
        (image / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
        jq = shutil.which("jq")
        helm = shutil.which("helm")
        assert jq is not None and helm is not None
        # Scaled for a busy machine, not replaced, so that an unusable default still fails.
        sql_probe_timeout = re.search(
            r"^SQL_PROBE_TIMEOUT=\$\{SQL_PROBE_TIMEOUT:-(.+)\}$",
            (scripts / "deploy.sh").read_text(),
            re.MULTILINE,
        )
        assert sql_probe_timeout is not None
        self.env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}",
            "FAKE_ROOT": str(directory),
            "FAKE_PYTHON": sys.executable,
            "FAKE_REAL_HELM": helm,
            "FAKE_LOG": str(directory / "commands.log"),
            "FAKE_JQ": jq,
            "CLUSTER_NAME": "owned-unit",
            "KUBE_CONTEXT": "kind-owned-unit",
            "NAMESPACE": "platform-unit",
            "RELEASE_NAME": "release-unit",
            "SUBSTRATE_NAMESPACE": "substrate-unit",
            "SUBSTRATE_RELEASE_NAME": "substrate-release-unit",
            "PROVIDER_NAMESPACE": "provider-unit",
            "PROVIDER_RELEASE_NAME": "provider-release-unit",
            "PROFILE": "full",
            "READINESS_ATTEMPTS": "1",
            "READINESS_INTERVAL": "0",
            "SQL_PROBE_TIMEOUT": str(10 * int(sql_probe_timeout[1])),
            "BUILD_IMAGES": "false",
            "FAKE_CLUSTERS": "owned-unit",
            "KUBECONFIG": str(directory / "global-kubeconfig"),
        }
        for key in (
            "GH_PAT",
            "TAILSCALE_AUTH_KEY",
            "TAILSCALE_DOMAIN",
            "MOCK_TAILNET",
            "LANGFUSE_SALT",
            "LANGFUSE_NEXTAUTH_SECRET",
            "KUBE_API_URL",
            "DEPLOY_VALUES",
            "SUBSTRATE_VALUES",
            "IMAGE_POLICY_VALUES",
            "IMAGE_POLICY_ALLOW_TAGS",
            "FAKE_IMAGE_POLICY_CAPTURE",
            "FAKE_IMAGE_POLICY_CHECK_CAPTURE",
            "FAKE_IMAGE_POLICY_PID_FILE",
            "FAKE_EVENTS_STATUS",
            "REUSE_CLUSTER",
            "FAIL_STAGE",
            "FAKE_HELM",
            "FAKE_PLATFORM_HELM",
            "FAKE_MOCK_NAMESPACE",
            "FAKE_DIAGNOSE_STATUS",
            "FAKE_TEST_PID_FILE",
            "FAKE_TEST_GRANDCHILD_PID_FILE",
            "FAKE_TEST_IGNORE_TERM",
            "FAKE_ORPHAN_PID_FILE",
            "FAKE_ORPHAN_STATUS",
            "FAKE_ORPHAN_IGNORE_TERM",
            "FAKE_SUBSTRATE_VALUES_CAPTURE",
            "FAKE_SUBSTRATE_PID_FILE",
            "FAKE_PLATFORM_PID_FILE",
            "FAKE_KUBE_API_ENDPOINTSLICES",
            "FAKE_TOKEN_RULE_AFTER",
            "FAKE_RUSTFS_TLS",
            "FAKE_SERVICE_CA",
            "FAKE_PREPARE_LOG",
            "MIGRATION_WAIT_TIMEOUT",
        ):
            self.env.pop(key, None)
        ingress = ingress_values()
        manifest_docs: list[dict[str, Any]] = [
            {
                "kind": "postgresql",
                "metadata": {
                    "name": "release-unit-db",
                    "annotations": {
                        SUBSTRATE_USER_ANNOTATION: "agent_substrate",
                        SUBSTRATE_DATABASE_ANNOTATION: "agent_substrate",
                    },
                },
                "spec": {
                    "users": {
                        "platform": (),
                        "langfuse": (),
                        "temporal": (),
                        # Listed before the substrate user, so that picking a user by position gives a wrong one.
                        "platform_app": (),
                        "platform_worker": (),
                        "platform_probe": (),
                        "vikunja": (),
                        "agent_substrate": (),
                    },
                    "databases": {
                        "platform": "platform",
                        "langfuse": "langfuse",
                        "temporal": "temporal",
                        "temporal_visibility": "temporal",
                        "vikunja": "vikunja",
                        "agent_substrate": "agent_substrate",
                    },
                },
            },
            {
                "kind": "ConfigMap",
                "metadata": {"name": "release-unit-db-trust"},
                "data": {"ca.crt": "cert"},
            },
            {
                "kind": "ConfigMap",
                "metadata": {"name": "release-unit-platform-rustfs-trust"},
                "data": {"ca.crt": "rustfs-cert"},
            },
            {
                "kind": "Secret",
                "metadata": {"name": "release-unit-platform-rustfs-auth"},
            },
            {
                "kind": "Service",
                "metadata": {"name": "release-unit-platform-rustfs"},
                "spec": {
                    "selector": {"app": "rustfs"},
                    "ports": [{"port": 19000}],
                },
            },
            {
                "kind": "Job",
                "metadata": {
                    "name": "release-unit-platform-rustfs-bucket-init",
                    "labels": {"app": "rustfs-bucket-init"},
                },
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "name": "create-bucket",
                                    "image": LISTED_IMAGE,
                                    "env": [
                                        {
                                            "name": "BUCKET",
                                            "value": "substrate-snapshots",
                                        },
                                        {
                                            "name": "DB_BACKUP_BUCKET",
                                            "value": "platform-db-backups",
                                        },
                                    ],
                                }
                            ]
                        }
                    }
                },
            },
            {
                "kind": "Service",
                "metadata": {"name": "release-unit-platform-unified-api"},
                "spec": {
                    "selector": {"app": "unified-api"},
                    "ports": [{"port": 18000}],
                },
            },
            {
                "kind": "Deployment",
                "metadata": {"name": "release-unit-platform-workers"},
                "spec": {
                    "selector": {"matchLabels": {"app": "workers"}},
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "image": LISTED_IMAGE,
                                    "env": [
                                        {
                                            "name": "TEMPORAL_URL",
                                            "value": "release-unit-temporal-frontend.platform-unit.svc.cluster.local:7233",
                                        },
                                        {
                                            "name": "TEMPORAL_NAMESPACE",
                                            "value": "namespace-unit",
                                        },
                                        {
                                            "name": "TEMPORAL_TASK_QUEUE",
                                            "value": "queue-unit",
                                        },
                                    ],
                                }
                            ]
                        }
                    },
                },
            },
            {
                "kind": "ConfigMap",
                "metadata": {"name": "release-unit-platform-caddy-config"},
                "data": {
                    "Caddyfile": (
                        "{\n    tailscale {\n"
                        f"        control_url {ingress['controlUrl']}\n"
                        "    }\n}\n"
                    )
                },
            },
            {
                "kind": "Deployment",
                "metadata": {
                    "name": "release-unit-platform-caddy-tailscale",
                    "labels": {"app": "caddy-tailscale"},
                },
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {
                                    "image": LISTED_IMAGE,
                                    "env": [
                                        {
                                            "name": "TS_AUTHKEY",
                                            "valueFrom": {
                                                "secretKeyRef": {
                                                    "name": ingress["secretName"],
                                                    "key": "TS_AUTHKEY",
                                                }
                                            },
                                        }
                                    ],
                                    "volumeMounts": [
                                        {
                                            "name": "tls",
                                            "mountPath": "/etc/caddy/tls",
                                        }
                                    ],
                                }
                            ],
                            "volumes": [
                                {
                                    "name": "tls",
                                    "secret": {
                                        "secretName": ingress["tls"]["secretName"]
                                    },
                                }
                            ],
                        }
                    }
                },
            },
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicy",
                "metadata": {
                    "name": "release-unit-temporal-tokens-0123456789",
                    "annotations": {
                        "agent-director.io/temporal-audience-prefix": "release-unit-temporal-frontend.platform-unit.svc/g1-0123456789abcdef0123456789abcdef",
                    },
                },
                "spec": {"failurePolicy": "Fail"},
            },
            {
                "apiVersion": "admissionregistration.k8s.io/v1",
                "kind": "ValidatingAdmissionPolicyBinding",
                "metadata": {"name": "release-unit-temporal-tokens-0123456789"},
                "spec": {
                    "policyName": "release-unit-temporal-tokens-0123456789",
                    "validationActions": ["Deny", "Audit"],
                },
            },
        ]
        manifest_path = directory / "FAKE_PLATFORM_MANIFEST.yaml"
        # Keep the order above: the database users are deliberately not in alphabetical order.
        manifest_path.write_text(
            yaml.safe_dump_all(manifest_docs, sort_keys=False), encoding="utf-8"
        )
        self.env["FAKE_PLATFORM_MANIFEST"] = str(manifest_path)
        kubeconfig = self.root / ".cache" / "clusters" / "owned-unit" / "kubeconfig"
        kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        kubeconfig.write_text("owned-local-config", encoding="utf-8")

    @property
    def marker(self) -> Path:
        return self.root / ".cache" / "kind" / "owned-unit.json"

    @property
    def commands(self) -> list[str]:
        log = self.root / "commands.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def add_own_images(self) -> None:
        """The Dockerfiles that images.py reads, so that the list holds what the charts run."""
        for path in (REPO_ROOT / "images").glob("*/Dockerfile"):
            directory = self.root / "images" / path.parent.name
            directory.mkdir()
            shutil.copy(path, directory)

    def run(self, name: str, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["/bin/bash", str(self.root / "tools/scripts" / name), *arguments],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def stub_deploy(self) -> None:
        """Replace deploy.sh, for tests of what test-integration.sh does around it."""
        (self.root / "tools/scripts/deploy.sh").write_text(
            '#!/bin/bash\nprintf "deploy.sh %s\\n" "$*" >> "$FAKE_LOG"\n',
            encoding="utf-8",
        )

    def own_cluster(self) -> None:
        self.marker.parent.mkdir(parents=True, exist_ok=True)
        kubeconfig = self.root / ".cache" / "clusters" / "owned-unit" / "kubeconfig"
        kubeconfig.parent.mkdir(parents=True, exist_ok=True)
        kubeconfig.write_text("owned-local-config", encoding="utf-8")
        self.marker.write_text(
            json.dumps(
                {
                    "name": "owned-unit",
                    "context": "kind-owned-unit",
                    "uid": "owned-uid",
                    "server": "https://127.0.0.1:6443",
                    "root": str(self.root),
                    "kubeconfig": str(kubeconfig),
                    "created": True,
                }
            ),
            encoding="utf-8",
        )


@pytest.fixture
def harness(tmp_path: Path) -> ScriptHarness:
    return ScriptHarness(tmp_path)


class Deployed(NamedTuple):
    """One successful deploy with the defaults, shared by the tests that only read it."""

    harness: ScriptHarness
    result: subprocess.CompletedProcess[str]
    substrate_values: Path
    policy_values: Path
    rendered_policy: Path


@pytest.fixture(scope="module")
def deployed(tmp_path_factory: pytest.TempPathFactory) -> Deployed:
    harness = ScriptHarness(tmp_path_factory.mktemp("deployed"))
    captures = {
        name: harness.root / name.lower()
        for name in (
            "FAKE_SUBSTRATE_VALUES_CAPTURE",
            "FAKE_IMAGE_POLICY_CAPTURE",
            "FAKE_IMAGE_POLICY_CHECK_CAPTURE",
        )
    }
    harness.env.update({name: str(path) for name, path in captures.items()})
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    return Deployed(harness, result, *captures.values())


@pytest.fixture
def substrate_chart_harness(harness: ScriptHarness) -> ScriptHarness:
    shutil.copytree(
        REPO_ROOT / "charts" / "agent-substrate",
        harness.root / "charts" / "agent-substrate",
    )
    helm = shutil.which("helm")
    assert helm is not None
    harness.env["FAKE_HELM"] = helm
    harness.add_own_images()
    return harness


def test_teardown_requires_ownership(harness: ScriptHarness) -> None:
    assert harness.run("teardown.sh").returncode != 0
    assert harness.run("teardown.sh", "owned-unit").returncode != 0
    assert not any("delete cluster" in command for command in harness.commands)


def test_existing_cluster_is_not_claimed_or_deleted(harness: ScriptHarness) -> None:
    result = harness.run("deploy.sh", "cluster-up")
    assert result.returncode != 0
    assert "already exists" in result.stderr
    assert not harness.marker.exists()


def test_reused_cluster_does_not_gain_creation_marker(harness: ScriptHarness) -> None:
    harness.env["REUSE_CLUSTER"] = "true"
    assert harness.run("deploy.sh", "cluster-up").returncode == 0
    assert not harness.marker.exists()
    assert harness.run("teardown.sh", "owned-unit").returncode != 0


def test_successful_creation_owns_only_dedicated_kubeconfig_and_binds_loopback(
    harness: ScriptHarness,
) -> None:
    harness.env["FAKE_CLUSTERS"] = ""
    global_config = Path(harness.env["KUBECONFIG"])
    global_config.write_text("global-context-unchanged", encoding="utf-8")
    result = harness.run("deploy.sh", "cluster-up")
    assert result.returncode == 0, result.stderr
    marker = json.loads(harness.marker.read_text())
    expected = harness.root / ".cache" / "clusters" / "owned-unit" / "kubeconfig"
    assert marker["kubeconfig"] == str(expected)
    assert marker["created"] is True
    assert global_config.read_text() == "global-context-unchanged"
    config = yaml.safe_load(
        (harness.root / ".cache/kind/owned-unit-config.yaml").read_text()
    )
    assert config["networking"]["apiServerAddress"] == "127.0.0.1"
    certs_dir = harness.root / ".cache/kind/owned-unit-certs.d/docker.io"
    hosts_toml = tomllib.loads((certs_dir / "hosts.toml").read_text(encoding="utf-8"))
    assert hosts_toml["server"] == "https://registry-1.docker.io"
    assert hosts_toml["host"]["https://mirror.gcr.io"]["capabilities"] == [
        "pull",
        "resolve",
    ]
    assert len(config["containerdConfigPatches"]) == 1
    containerd_patch = tomllib.loads(config["containerdConfigPatches"][0])
    assert (
        containerd_patch["plugins"]["io.containerd.grpc.v1.cri"]["registry"][
            "config_path"
        ]
        == "/etc/containerd/certs.d"
    )
    assert config["nodes"] == [
        {
            "role": "control-plane",
            "extraMounts": [
                {
                    "hostPath": str(certs_dir),
                    "containerPath": "/etc/containerd/certs.d/docker.io",
                    "readOnly": True,
                }
            ],
        }
    ]


def test_check_cluster_rejects_non_loopback_api_server(harness: ScriptHarness) -> None:
    harness.env["FAKE_SERVER"] = "https://0.0.0.0:6443"
    result = harness.run("deploy.sh", "check-cluster")
    assert result.returncode != 0
    assert "127.0.0.1" in result.stderr


def test_check_cluster_fails_clearly_when_kubeconfig_missing(
    harness: ScriptHarness,
) -> None:
    (harness.root / ".cache/clusters/owned-unit/kubeconfig").unlink()
    result = harness.run("deploy.sh", "check-cluster")
    assert result.returncode != 0
    assert "make cluster-up" in result.stderr


@pytest.mark.parametrize("change", ["identity", "root", "kubeconfig"])
def test_teardown_rejects_changed_or_foreign_cluster(
    harness: ScriptHarness, change: str
) -> None:
    harness.own_cluster()
    if change == "identity":
        harness.env["FAKE_UID"] = "replacement-cluster"
    else:
        marker = json.loads(harness.marker.read_text())
        marker[change] = "/foreign/path"
        harness.marker.write_text(json.dumps(marker), encoding="utf-8")
    assert harness.run("teardown.sh", "owned-unit").returncode != 0
    assert harness.marker.exists()


def test_teardown_deletes_only_the_named_owned_kind_cluster(
    harness: ScriptHarness,
) -> None:
    harness.own_cluster()
    certs_dir = harness.root / ".cache/kind/owned-unit-certs.d/docker.io"
    certs_dir.mkdir(parents=True, exist_ok=True)
    (certs_dir / "hosts.toml").write_text("", encoding="utf-8")
    sibling_hosts = (
        harness.root / ".cache/kind/other-cluster-certs.d/docker.io/hosts.toml"
    )
    sibling_hosts.parent.mkdir(parents=True, exist_ok=True)
    sibling_hosts.write_text("", encoding="utf-8")
    result = harness.run("teardown.sh", "owned-unit")
    assert result.returncode == 0, result.stderr
    assert not harness.marker.exists()
    assert not (harness.root / ".cache/kind/owned-unit-certs.d").exists()
    assert sibling_hosts.exists()
    deletions = [command for command in harness.commands if "delete cluster" in command]
    assert len(deletions) == 1
    assert "--name owned-unit" in deletions[0]


@pytest.mark.parametrize(
    "stage",
    [
        "established",
        "controller",
        "platform",
        "sql",
        "ca",
    ],
)
def test_failed_prerequisite_never_starts_substrate(
    harness: ScriptHarness, stage: str
) -> None:
    harness.env["FAIL_STAGE"] = stage
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert not any(
        "helm upgrade --install substrate-release-unit" in command
        for command in harness.commands
    )


def test_full_deploy_installs_direct_operator_platform_and_substrate(
    deployed: Deployed,
) -> None:
    commands = deployed.harness.commands
    platform_ns = next(
        index
        for index, command in enumerate(commands)
        if "create namespace platform-unit" in command
    )
    rbac = next(
        index
        for index, command in enumerate(commands)
        if "helm upgrade --install provider-release-unit-rbac charts/postgres-operator-rbac"
        in command
    )
    crds = next(
        index
        for index, command in enumerate(commands)
        if command.startswith("helm show crds postgres-operator")
    )
    operator = next(
        index
        for index, command in enumerate(commands)
        if "helm upgrade --install provider-release-unit postgres-operator" in command
    )
    platform = next(
        index
        for index, command in enumerate(commands)
        if "helm upgrade --install release-unit charts/platform" in command
    )
    substrate = next(
        index
        for index, command in enumerate(commands)
        if "helm upgrade --install substrate-release-unit charts/agent-substrate"
        in command
    )
    sql = [
        index
        for index, command in enumerate(commands)
        if command.startswith("kubectl ") and " exec " in command
    ]
    crd_apply = next(
        index
        for index, command in enumerate(commands)
        if "apply --server-side --force-conflicts -f -" in command
    )
    crd_wait = next(
        index
        for index, command in enumerate(commands)
        if "wait --for=condition=Established crd/operatorconfigurations.acid.zalan.do"
        in command
    )
    # `helm show crds | kube apply` runs both stages concurrently in a shell pipeline,
    # so either side may log first, while both complete before CRD wait and operator install.
    assert (
        platform_ns
        < rbac
        < min(crds, crd_apply)
        < max(crds, crd_apply)
        < crd_wait
        < operator
        < platform
        < min(sql)
        <= max(sql)
        < substrate
    )
    assert len(sql) == 4
    assert "--namespace provider-unit --create-namespace" in commands[rbac]
    assert "--set-string watchedNamespace=platform-unit" in commands[rbac]
    assert (
        "--repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator"
        in commands[crds]
    )
    assert (
        "--repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator"
        in commands[operator]
    )
    assert (
        "--set-string configKubernetes.watched_namespace=platform-unit"
        in commands[operator]
    )
    deploy_script = (REPO_ROOT / "tools/scripts/deploy.sh").read_text()
    version_match = re.search(
        r"^POSTGRES_OPERATOR_VERSION=(\S+)$", deploy_script, re.MULTILINE
    )
    assert version_match is not None
    assert f"--version {version_match.group(1)}" in commands[crds]
    assert f"--version {version_match.group(1)}" in commands[operator]
    for component in (
        "unifiedApi",
        "frontend",
        "workers",
        "caddyTailscale",
        "dbMigrator",
        "vikunja",
    ):
        assert f"--set {component}.image.pullPolicy=IfNotPresent" in commands[platform]
        assert f"--set {component}.image.tag=local" in commands[platform]
    # The Temporal schema and namespace Jobs are not hooks, so a failed Job must
    # fail the release instead of leaving it deployed without a namespace.
    assert "--wait --wait-for-jobs" in commands[platform]


def test_failed_crd_show_aborts_before_operator_upgrade(
    harness: ScriptHarness,
) -> None:
    harness.env["FAIL_STAGE"] = "crds"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert not any(
        "helm upgrade --install provider-release-unit postgres-operator" in command
        for command in harness.commands
    )


def deploy_leftovers(harness: ScriptHarness) -> list[str]:
    directory = harness.root / ".cache" / "deploy"
    return (
        sorted(path.name for path in directory.glob("*")) if directory.exists() else []
    )


def status_reads(harness: ScriptHarness) -> list[str]:
    return [
        command
        for command in harness.commands
        if " tools/scripts/image_policy.py status " in command
    ]


def substrate_upgrades(harness: ScriptHarness) -> list[str]:
    return [
        command
        for command in harness.commands
        if command.startswith("helm upgrade --install substrate-release-unit")
    ]


def test_platform_release_alone_uses_the_migration_wait_budget(
    harness: ScriptHarness,
) -> None:
    harness.env["MIGRATION_WAIT_TIMEOUT"] = "1200s"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    by_target = {
        "platform": "helm upgrade --install release-unit charts/platform",
        "provider-rbac": "helm upgrade --install provider-release-unit-rbac charts/postgres-operator-rbac",
        "provider": "helm upgrade --install provider-release-unit postgres-operator",
        "substrate": "helm upgrade --install substrate-release-unit",
    }
    for name, prefix in by_target.items():
        command = next(item for item in harness.commands if item.startswith(prefix))
        expected = "1200s" if name == "platform" else "600s"
        assert f"--timeout {expected}" in command, name
    rollouts = [item for item in harness.commands if " rollout status " in item]
    for namespace, expected in (
        ("platform-unit", "1200s"),
        ("provider-unit", "600s"),
        ("substrate-unit", "600s"),
    ):
        selected = [item for item in rollouts if f"--namespace {namespace} " in item]
        assert selected
        assert all(f"--timeout {expected}" in item for item in selected), namespace
    assert "--atomic" not in (REPO_ROOT / "tools/scripts/deploy.sh").read_text()
    assert not any("--atomic" in command for command in harness.commands)
    assert re.search(
        r"^MIGRATION_WAIT_TIMEOUT=\$\{MIGRATION_WAIT_TIMEOUT:-900s\}$",
        (REPO_ROOT / "tools/scripts/deploy.sh").read_text(),
        re.MULTILINE,
    )


@pytest.mark.parametrize("value", ["300s", "479s", "7m", "1m"])
def test_a_migration_wait_below_the_chart_budget_is_refused(
    harness: ScriptHarness, value: str
) -> None:
    harness.env["MIGRATION_WAIT_TIMEOUT"] = value
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "MIGRATION_WAIT_TIMEOUT must be at least 480s" in result.stderr
    assert not any(command.startswith("helm ") for command in harness.commands)


@pytest.mark.parametrize("value", ["480s", "8m", "1h"])
def test_a_migration_wait_at_or_above_the_chart_budget_is_accepted(
    harness: ScriptHarness, value: str
) -> None:
    harness.env["MIGRATION_WAIT_TIMEOUT"] = value
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr


def log_commands(harness: ScriptHarness) -> list[str]:
    return [
        command.partition(" logs ")[2]
        for command in harness.commands
        if command.startswith("kubectl ") and " logs " in command
    ]


def test_migration_logs_are_printed_when_the_platform_wait_fails(
    harness: ScriptHarness,
) -> None:
    harness.env["FAIL_STAGE"] = "platform"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 48
    containers = [
        ("unified-api", "db-migrate"),
        ("vikunja", "vikunja-prepare"),
        ("vikunja", "vikunja-migrate"),
        ("vikunja", "vikunja-provision"),
    ]
    assert log_commands(harness) == [
        (
            f"--namespace platform-unit --selector app={app},app.kubernetes.io/instance=release-unit"
            f" --container {container} --tail=200"
        )
        for app, container in containers
    ]
    positions = [
        result.stderr.index(f"log of {container} ") for _, container in containers
    ]
    assert positions == sorted(positions)


BACKUP_LINE = (
    "backup s3://db-backups/migration-backups/vikunja/unit.dump.age"
    f" sha256(cipher)={'a' * 64} sha256(plain)={'b' * 64}"
)
KEEP_BACKUP_LINE = "Keep this line off the cluster"


def test_a_backup_of_the_task_tracker_is_printed_after_the_rollout(
    harness: ScriptHarness,
) -> None:
    harness.env["FAKE_PREPARE_LOG"] = (
        "INFO vikunja schema state: status=BEHIND\n"
        f"{BACKUP_LINE}\n"
        "INFO backup stored key=migration-backups/vikunja/unit.dump.age\n"
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert lines[lines.index(BACKUP_LINE) - 1].startswith(KEEP_BACKUP_LINE)
    output = result.stdout + result.stderr
    assert "status=BEHIND" not in output
    assert "backup stored" not in output
    # The record must be out before a later step can stop the deploy.
    (read,) = [
        line for line in harness.commands if "--container vikunja-prepare" in line
    ]
    rollouts = [
        index
        for index, line in enumerate(harness.commands)
        if " rollout status " in line and "--namespace platform-unit" in line
    ]
    assert max(rollouts) < harness.commands.index(read)
    assert harness.commands.index(read) < harness.commands.index(
        substrate_upgrades(harness)[0]
    )


@pytest.mark.parametrize("log", ["", "INFO vikunja schema state: status=CURRENT\n"])
def test_no_task_tracker_backup_prints_nothing_and_does_not_fail_the_deploy(
    harness: ScriptHarness, log: str
) -> None:
    """An empty log is also what the selector gives for a release without the task tracker."""
    harness.env["FAKE_PREPARE_LOG"] = log
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    output = result.stdout + result.stderr
    assert "status=CURRENT" not in output
    assert KEEP_BACKUP_LINE not in output
    assert "vikunja-prepare" not in output


@pytest.mark.parametrize("log", ["", f"{BACKUP_LINE}\n"])
def test_an_unreadable_backup_log_warns_and_does_not_fail_the_deploy(
    harness: ScriptHarness, log: str
) -> None:
    harness.env.update({"FAIL_STAGE": "prepare-log", "FAKE_PREPARE_LOG": log})
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert "Could not read the whole log of vikunja-prepare" in result.stderr
    assert (BACKUP_LINE in result.stdout) == bool(log)


def test_deploy_keeps_a_single_exit_trap() -> None:
    script = (REPO_ROOT / "tools/scripts/deploy.sh").read_text()
    assert len(re.findall(r"^trap \S+ EXIT$", script, re.MULTILINE)) == 1
    assert "trap cleanup_private_values EXIT" in script


def test_kind_deploy_supplies_a_reused_throwaway_backup_recipient(
    harness: ScriptHarness,
) -> None:
    assert harness.run("deploy.sh", "deploy").returncode == 0
    identity = harness.root / ".cache/clusters/owned-unit/db-backup-age.key"
    assert identity.stat().st_mode & 0o777 == 0o600
    first = identity.read_text()
    assert first.startswith("AGE-SECRET-KEY-")
    flag = re.compile(
        r'--set-json dbMigrator\.backupEncryption\.recipients=\["(age1[0-9a-z]{58})"\]'
    )
    platform = next(
        command
        for command in harness.commands
        if command.startswith("helm upgrade --install release-unit charts/platform")
    )
    recipient = flag.search(platform)
    assert recipient is not None
    assert first.strip() not in platform
    (harness.root / "commands.log").unlink()
    assert harness.run("deploy.sh", "deploy").returncode == 0
    assert identity.read_text() == first
    again = flag.search(
        next(
            command
            for command in harness.commands
            if command.startswith("helm upgrade --install release-unit charts/platform")
        )
    )
    assert again is not None and again.group(1) == recipient.group(1)


def test_non_kind_deploy_never_generates_a_backup_identity(
    harness: ScriptHarness,
) -> None:
    harness.env["CLUSTER_NAME"] = ""
    harness.env["KUBE_CONTEXT"] = "prod-cluster"
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    assert harness.run("deploy.sh", "deploy").returncode == 0
    assert not list(harness.root.glob(".cache/clusters/*/db-backup-age.key"))
    platform = next(
        command
        for command in harness.commands
        if command.startswith("helm upgrade --install release-unit charts/platform")
    )
    assert "backupEncryption.recipients" not in platform


def test_substrate_receives_the_rustfs_trust_and_the_right_database_user(
    deployed: Deployed,
) -> None:
    harness = deployed.harness
    captured = json.loads(deployed.substrate_values.read_text(encoding="utf-8"))
    assert captured["database"]["user"] == "agent_substrate"
    assert captured["database"]["name"] == "agent_substrate"
    assert captured["rustfs"]["trustConfigMap"] == "release-unit-platform-rustfs-trust"
    assert captured["rustfs"]["trustKey"] == "ca.crt"
    copied = [
        command
        for command in harness.commands
        if " get configmap release-unit-platform-rustfs-trust " in command
    ]
    assert len(copied) >= 2  # waited for, then copied
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    ("annotation", "value", "message"),
    [
        (
            SUBSTRATE_USER_ANNOTATION,
            None,
            f"lacks the annotation {SUBSTRATE_USER_ANNOTATION}",
        ),
        (
            SUBSTRATE_DATABASE_ANNOTATION,
            None,
            f"lacks the annotation {SUBSTRATE_DATABASE_ANNOTATION}",
        ),
        (SUBSTRATE_USER_ANNOTATION, "ghost", "ghost, which is not in spec.users"),
        (
            SUBSTRATE_DATABASE_ANNOTATION,
            "ghost",
            "ghost, which is not in spec.databases",
        ),
    ],
)
def test_the_substrate_names_must_be_annotated_and_exist_in_the_database_spec(
    harness: ScriptHarness, annotation: str, value: str | None, message: str
) -> None:
    manifest = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    documents = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
    annotations = documents[0]["metadata"]["annotations"]
    if value is None:
        del annotations[annotation]
    else:
        annotations[annotation] = value
    manifest.write_text(
        yaml.safe_dump_all(documents, sort_keys=False), encoding="utf-8"
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert message in result.stderr
    assert not any(command.startswith("helm upgrade") for command in harness.commands)
    assert deploy_leftovers(harness) == []


def test_openshift_trust_bundles_are_read_from_the_service_ca_key(
    harness: ScriptHarness,
) -> None:
    capture = harness.root / "captured-substrate-values.json"
    harness.env["FAKE_SUBSTRATE_VALUES_CAPTURE"] = str(capture)
    harness.env["FAKE_SERVICE_CA"] = "true"
    manifest = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    documents = list(yaml.safe_load_all(manifest.read_text(encoding="utf-8")))
    for document in documents:
        if document["metadata"]["name"].endswith("-trust"):
            # The service CA fills the bundle in the cluster; the chart renders it empty.
            document["data"] = {}
            document["metadata"]["annotations"] = {
                "service.beta.openshift.io/inject-cabundle": "true"
            }
    manifest.write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    captured = json.loads(capture.read_text(encoding="utf-8"))
    assert captured["database"]["trustKey"] == "service-ca.crt"
    assert captured["rustfs"]["trustKey"] == "service-ca.crt"


@pytest.mark.parametrize("stage", ["platform", "sql"])
def test_failure_after_the_tls_rollout_still_upgrades_substrate_once(
    harness: ScriptHarness, stage: str
) -> None:
    harness.env["FAIL_STAGE"] = stage
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert len(substrate_upgrades(harness)) == 1
    # The namespaces are created before the policy, and not again by the catch-up.
    created = re.findall(r" create namespace (\S+)", "\n".join(harness.commands))
    assert created == ["platform-unit", "substrate-unit"]
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize("stage", ["mock-clients", "mock-probe"])
def test_a_failed_tailnet_step_after_the_tls_rollout_still_upgrades_substrate_once(
    mock_harness: ScriptHarness, stage: str
) -> None:
    mock_harness.env["FAIL_STAGE"] = stage
    mock_harness.env["FAKE_RUSTFS_TLS"] = "true"
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == 49
    assert len(substrate_upgrades(mock_harness)) == 1
    assert deploy_leftovers(mock_harness) == []


def test_a_failed_substrate_upgrade_is_not_repeated_by_the_catch_up(
    harness: ScriptHarness,
) -> None:
    harness.env["FAIL_STAGE"] = "substrate"
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    assert harness.run("deploy.sh", "deploy").returncode == 52
    assert len(substrate_upgrades(harness)) == 1
    assert deploy_leftovers(harness) == []


def test_failure_before_rustfs_serves_tls_leaves_substrate_untouched(
    harness: ScriptHarness,
) -> None:
    harness.env["FAIL_STAGE"] = "platform"
    harness.env["FAKE_RUSTFS_TLS"] = "false"
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []


def test_render_failure_leaves_substrate_and_platform_untouched(
    harness: ScriptHarness,
) -> None:
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    Path(harness.env["FAKE_PLATFORM_MANIFEST"]).write_text("[]", encoding="utf-8")
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert substrate_upgrades(harness) == []
    assert not any(
        command.startswith("helm upgrade --install release-unit")
        for command in harness.commands
    )
    assert deploy_leftovers(harness) == []


def test_contract_failure_after_the_platform_upgrade_leaves_substrate_untouched(
    harness: ScriptHarness,
) -> None:
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    manifest = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    documents = [
        document
        for document in yaml.safe_load_all(manifest.read_text(encoding="utf-8"))
        if document.get("kind") != "Job"
    ]
    manifest.write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []


# xdist workers start with SIGINT ignored, and bash cannot trap a signal that it inherits as ignored.
DEFAULT_SIGINT = (
    "import os, signal, sys;"
    "signal.signal(signal.SIGINT, signal.SIG_DFL);"
    "os.execv(sys.argv[1], sys.argv[1:])"
)


def started_child(process: subprocess.Popen[Any], pid_file: Path) -> int:
    """Wait until a fake tool of the script has written its process ID, and return it."""
    while not (pid_file.exists() and (text := pid_file.read_text())):
        assert process.poll() is None, "the script ended before its child started"
        time.sleep(0.05)
    return int(text)


def interrupt_deploy(
    harness: ScriptHarness,
    pid_file: Path,
    signum: signal.Signals,
    *,
    child_signum: signal.Signals,
) -> str:
    """Signal a deploy and the child that wrote ``pid_file``, and return the standard error."""
    errors = harness.root / "stderr"
    deploy = ["/bin/bash", str(harness.root / "tools/scripts/deploy.sh"), "deploy"]
    with errors.open("w") as stderr:
        process = subprocess.Popen(
            [sys.executable, "-c", DEFAULT_SIGINT, *deploy],
            cwd=harness.root,
            env=harness.env,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
        )
    try:
        child_pid = started_child(process, pid_file)
        process.send_signal(signum)
        os.kill(child_pid, child_signum)
        assert process.wait() == 128 + signum
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    return errors.read_text()


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_interrupted_platform_upgrade_skips_the_catch_up_and_the_status(
    harness: ScriptHarness, signum: signal.Signals
) -> None:
    seed_live_policy(harness, "1.0.0")
    harness.env["IMAGE_TAG"] = "2.0.0"
    pid_file = harness.root / "platform-helm.pid"
    harness.env["FAKE_PLATFORM_PID_FILE"] = str(pid_file)
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    # A terminal signals both. bash runs its trap once the foreground helm call ends, and its
    # INT trap only if that call ended by SIGINT too.
    errors = interrupt_deploy(harness, pid_file, signum, child_signum=signum)
    assert status_reads(harness) == []
    assert KEEPS_EARLIER in errors
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []


def test_non_kind_deploy_omits_local_pull_policy_overrides(
    harness: ScriptHarness,
) -> None:
    harness.env["CLUSTER_NAME"] = ""
    harness.env["KUBE_CONTEXT"] = "prod-cluster"
    harness.env["PROFILE"] = "full"
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    platform_cmd = next(
        cmd
        for cmd in harness.commands
        if "helm upgrade --install release-unit charts/platform" in cmd
    )
    substrate_cmd = next(
        cmd
        for cmd in harness.commands
        if "helm upgrade --install substrate-release-unit charts/agent-substrate" in cmd
    )
    assert "pullPolicy=IfNotPresent" not in platform_cmd
    assert "pullPolicy=IfNotPresent" not in substrate_cmd


def test_cluster_context_mismatch_fails_before_any_tool(harness: ScriptHarness) -> None:
    harness.env["KUBE_CONTEXT"] = "kind-unrelated"
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert harness.commands == []


def test_integration_preserves_cluster_after_pytest_failure(
    harness: ScriptHarness,
) -> None:
    harness.stub_deploy()
    harness.env["FAIL_STAGE"] = "pytest"
    result = harness.run("test-integration.sh", "owned-unit")
    # The status of the fake pytest; a later step would fail with another one.
    assert result.returncode == 50
    assert any(
        "pytest tests/integration/ -n 0" in command for command in harness.commands
    )
    assert not any("delete cluster" in command for command in harness.commands)


def integration_run_owned_leftovers(harness: ScriptHarness) -> list[Path]:
    return list((harness.root / ".cache/integration").glob("run-owned.*"))


def write_fake_perl(harness: ScriptHarness, body: str) -> None:
    fake_perl = harness.root / "bin" / "perl"
    fake_perl.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
    fake_perl.chmod(0o755)


def assert_process_gone(pid: int, *, timeout_s: float = 60.0) -> None:
    """Wait for an ended process (including an unreaped zombie) to disappear."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return
        if time.monotonic() >= deadline:
            pytest.fail(f"process {pid} is still present after {timeout_s}s")
        time.sleep(0.02)


def interrupt_integration(
    harness: ScriptHarness,
    pid_file: Path,
    sig: signal.Signals,
    expected_code: int,
    *,
    extra_pid_files: tuple[Path, ...] = (),
) -> None:
    errors = harness.root / "stderr"
    # Like the child, it runs longer than pytest lets the test run, so only a signal ends it.
    unrelated = subprocess.Popen(["sleep", "900"])
    child_pid = None
    extra_pids: list[int] = []
    with errors.open("w") as stderr:
        process = subprocess.Popen(
            [
                sys.executable,
                "-c",
                DEFAULT_SIGINT,
                "/bin/bash",
                str(harness.root / "tools/scripts" / "test-integration.sh"),
                "owned-unit",
            ],
            cwd=harness.root,
            env=harness.env,
            stdout=subprocess.DEVNULL,
            stderr=stderr,
        )
    try:
        child_pid = started_child(process, pid_file)
        for extra_file in extra_pid_files:
            extra_pids.append(started_child(process, extra_file))
        process.send_signal(sig)
        assert process.wait() == expected_code, errors.read_text(encoding="utf-8")
        assert_process_gone(child_pid)
        # The system can give the ID to another process now.
        child_pid = None
        for extra_pid in extra_pids:
            assert_process_gone(extra_pid)
        extra_pids.clear()
        assert unrelated.poll() is None
        assert not integration_run_owned_leftovers(harness)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        if child_pid is not None:
            with contextlib.suppress(ProcessLookupError):
                os.kill(child_pid, signal.SIGKILL)
        for extra_pid in extra_pids:
            with contextlib.suppress(ProcessLookupError):
                os.kill(extra_pid, signal.SIGKILL)
        unrelated.kill()
        unrelated.wait()


@pytest.mark.parametrize(
    ("sig", "expected_code"),
    [(signal.SIGTERM, 143), (signal.SIGINT, 130)],
)
def test_integration_signal_terminates_only_its_owned_child(
    harness: ScriptHarness,
    sig: signal.Signals,
    expected_code: int,
) -> None:
    harness.stub_deploy()
    pid_file = harness.root / "test-child.pid"
    grandchild_pid_file = harness.root / "test-grandchild.pid"
    harness.env["FAKE_TEST_PID_FILE"] = str(pid_file)
    harness.env["FAKE_TEST_GRANDCHILD_PID_FILE"] = str(grandchild_pid_file)
    interrupt_integration(
        harness,
        pid_file,
        sig,
        expected_code,
        extra_pid_files=(grandchild_pid_file,),
    )


def test_integration_signal_escalates_to_sigkill_when_child_ignores_sigterm(
    harness: ScriptHarness,
) -> None:
    harness.stub_deploy()
    pid_file = harness.root / "stubborn-child.pid"
    grandchild_pid_file = harness.root / "stubborn-grandchild.pid"
    harness.env["FAKE_TEST_PID_FILE"] = str(pid_file)
    harness.env["FAKE_TEST_GRANDCHILD_PID_FILE"] = str(grandchild_pid_file)
    harness.env["FAKE_TEST_IGNORE_TERM"] = "1"
    interrupt_integration(
        harness,
        pid_file,
        signal.SIGTERM,
        143,
        extra_pid_files=(grandchild_pid_file,),
    )


def test_integration_signal_teardown_succeeds_when_ps_fails(
    harness: ScriptHarness,
) -> None:
    harness.stub_deploy()
    fake_ps = harness.root / "bin" / "ps"
    fake_ps.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_ps.chmod(0o755)
    pid_file = harness.root / "ps-fail-child.pid"
    grandchild_pid_file = harness.root / "ps-fail-grandchild.pid"
    harness.env["FAKE_TEST_PID_FILE"] = str(pid_file)
    harness.env["FAKE_TEST_GRANDCHILD_PID_FILE"] = str(grandchild_pid_file)
    interrupt_integration(
        harness,
        pid_file,
        signal.SIGTERM,
        143,
        extra_pid_files=(grandchild_pid_file,),
    )


def test_integration_run_owned_does_not_rely_on_racy_ps_probe(
    harness: ScriptHarness,
) -> None:
    """Simulates ps observing a child before setpgid completes (parent PGID returned)."""
    harness.stub_deploy()
    fake_ps = harness.root / "bin" / "ps"
    fake_ps.write_text(
        f"#!/bin/sh\nprintf '%s\\n' '{os.getpgrp()}'\n", encoding="utf-8"
    )
    fake_ps.chmod(0o755)
    harness.env["FAIL_STAGE"] = "pytest"
    result = harness.run("test-integration.sh", "owned-unit")
    assert result.returncode == 50, result.stderr
    assert "Operational child was not isolated" not in result.stderr
    assert not integration_run_owned_leftovers(harness)


@pytest.mark.parametrize(
    "mode",
    [
        "no-handshake",
        "wrong-pgid",
        "self-isolated-wrong-pgid",
        "self-isolated-wrong-pgid-ps-fails",
    ],
)
def test_integration_run_owned_refuses_to_signal_unisolated_group(
    harness: ScriptHarness,
    mode: str,
) -> None:
    child_pid_file = harness.root / "unisolated-child.pid"
    grandchild_pid_file = harness.root / "unisolated-grandchild.pid"
    tracked_files: list[Path] = []
    if mode == "no-handshake":
        perl_body = "exit 1\n"
    elif mode == "wrong-pgid":
        tracked_files = [child_pid_file]
        perl_body = (
            f"printf '%s' \"$$\" > '{child_pid_file}.tmp'\n"
            f"mv '{child_pid_file}.tmp' '{child_pid_file}'\n"
            f"printf '%s\\n' '{os.getpgrp()}' >&9\n"
            "exec sleep 900\n"
        )
    else:
        if mode == "self-isolated-wrong-pgid-ps-fails":
            fake_ps = harness.root / "bin" / "ps"
            fake_ps.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            fake_ps.chmod(0o755)
        tracked_files = [child_pid_file, grandchild_pid_file]
        perl_body = (
            "exec /usr/bin/perl -e '\n"
            "  setpgrp(0, 0) or die;\n"
            "  my $gc = fork();\n"
            '  if (defined $gc && $gc == 0) { exec "sleep", "900"; exit 1; }\n'
            f'  open(my $g, ">", "{grandchild_pid_file}.tmp") or die;\n'
            "  print $g $gc; close $g;\n"
            f'  rename("{grandchild_pid_file}.tmp", "{grandchild_pid_file}") or die;\n'
            f'  open(my $c, ">", "{child_pid_file}.tmp") or die;\n'
            "  print $c $$; close $c;\n"
            f'  rename("{child_pid_file}.tmp", "{child_pid_file}") or die;\n'
            '  open(my $r, ">&=", 9) or die;\n'
            '  print $r "0\\n"; close $r;\n'
            '  exec "sleep", "900";\n'
            "'\n"
        )
    write_fake_perl(harness, perl_body)
    unrelated = subprocess.Popen(["sleep", "900"])
    verified_dead: set[Path] = set()
    try:
        result = harness.run("test-integration.sh", "owned-unit")
        assert result.returncode == 1
        assert "Operational child was not isolated in its own group." in result.stderr
        for pid_path in tracked_files:
            assert pid_path.exists()
            pid = int(pid_path.read_text())
            assert_process_gone(pid)
            verified_dead.add(pid_path)
        assert unrelated.poll() is None
        assert not integration_run_owned_leftovers(harness)
    finally:
        for pid_path in tracked_files:
            if pid_path not in verified_dead and pid_path.exists():
                with contextlib.suppress(ProcessLookupError, ValueError):
                    os.kill(int(pid_path.read_text()), signal.SIGKILL)
        unrelated.kill()
        unrelated.wait()


def test_integration_run_owned_stops_unisolated_child_on_pre_handshake_signal(
    harness: ScriptHarness,
) -> None:
    child_pid_file = harness.root / "pre-handshake-child.pid"
    write_fake_perl(
        harness,
        f"printf '%s' \"$$\" > '{child_pid_file}.tmp'\n"
        f"mv '{child_pid_file}.tmp' '{child_pid_file}'\n"
        "exec sleep 900\n",
    )
    interrupt_integration(harness, child_pid_file, signal.SIGTERM, 143)


@pytest.mark.parametrize("ignore_term", [False, True])
def test_integration_cleans_up_grandchild_when_child_exits_immediately(
    harness: ScriptHarness,
    ignore_term: bool,
) -> None:
    harness.stub_deploy()
    orphan_pid_file = harness.root / "orphan.pid"
    harness.env["FAKE_ORPHAN_PID_FILE"] = str(orphan_pid_file)
    harness.env["FAKE_ORPHAN_STATUS"] = "50"
    if ignore_term:
        harness.env["FAKE_ORPHAN_IGNORE_TERM"] = "1"
    orphan_verified_dead = False
    try:
        result = harness.run("test-integration.sh", "owned-unit")
        assert result.returncode == 50, result.stderr
        assert orphan_pid_file.exists()
        orphan_pid = int(orphan_pid_file.read_text())
        assert_process_gone(orphan_pid)
        orphan_verified_dead = True
        assert not integration_run_owned_leftovers(harness)
    finally:
        if not orphan_verified_dead and orphan_pid_file.exists():
            with contextlib.suppress(ProcessLookupError, ValueError):
                os.kill(int(orphan_pid_file.read_text()), signal.SIGKILL)


@pytest.mark.parametrize(
    ("mode", "expected_code"),
    [("missing", 127), ("not-executable", 126)],
)
def test_integration_run_owned_propagates_exec_failure_exit_codes(
    harness: ScriptHarness,
    mode: str,
    expected_code: int,
) -> None:
    deploy = harness.root / "tools/scripts/deploy.sh"
    if mode == "missing":
        deploy.unlink()
    else:
        deploy.chmod(0o644)
    result = harness.run("test-integration.sh", "owned-unit")
    assert result.returncode == expected_code, result.stderr
    assert not integration_run_owned_leftovers(harness)


@pytest.mark.parametrize(
    ("mode", "expected_code"),
    [
        ("split-write", 50),
        ("unterminated-line", 1),
    ],
)
def test_integration_run_owned_survives_a_timeout_inside_the_handshake(
    harness: ScriptHarness,
    mode: str,
    expected_code: int,
) -> None:
    """A split handshake write recovers cleanly; an unterminated line is never accepted."""
    real_perl = shutil.which("perl")
    assert real_perl is not None
    harness.stub_deploy()
    harness.env["FAIL_STAGE"] = "pytest"
    marker = harness.root / "handshake-split.done"
    # split-write pauses 1.5s mid-PID (which broke bash 3.2 `read -t 1` on a FIFO);
    # unterminated-line writes the exact PID without a trailing newline and exits,
    # proving partial values are never accepted even on bash 5.2+.
    wrapper = f"""\
import os, re, sys
from pathlib import Path

args = list(sys.argv[1:])
marker = Path({str(marker)!r})
mode = {mode!r}
if "-e" in args and not marker.exists():
    idx = args.index("-e")
    if idx + 1 >= len(args):
        raise SystemExit("missing -e script argument")
    if mode == "split-write":
        replacement = (
            'syswrite($fh, substr("$$", 0, 1)); '
            'select(undef, undef, undef, 1.5); '
            'syswrite($fh, substr("$$", 1) . "\\n")'
        )
    else:
        replacement = (
            'syswrite($fh, "$$") == length("$$") or die "ready write failed: $!\\n"; '
            'close($fh) or die "ready close failed: $!\\n"; '
            "exit 0"
        )
    updated, count = re.subn(
        r'print \\$fh "\\$\\$\\\\n[^"]*"',
        lambda _m: replacement,
        args[idx + 1],
        count=1,
    )
    if count != 1:
        raise SystemExit("handshake write not found in perl script")
    args[idx + 1] = updated
    marker.write_text("1", encoding="utf-8")
os.execv({real_perl!r}, [{real_perl!r}, *args])
"""
    script = harness.root / "bin" / "fake_perl.py"
    script.write_text(wrapper, encoding="utf-8")
    write_fake_perl(
        harness,
        f'exec {shlex.quote(sys.executable)} {shlex.quote(str(script))} "$@"\n',
    )
    result = harness.run("test-integration.sh", "owned-unit")
    assert marker.exists(), (
        f"perl wrapper never rewrote the handshake (rc={result.returncode}): {result.stderr}"
    )
    assert result.returncode == expected_code, result.stderr
    if expected_code == 1:
        assert "Operational child was not isolated in its own group." in result.stderr
    assert not integration_run_owned_leftovers(harness)


class FakeForwardProcess:
    def __init__(self, exit_code: int | None = None) -> None:
        self.exit_code = exit_code
        self.terminated = 0
        self.killed = 0

    def poll(self) -> int | None:
        return self.exit_code

    def terminate(self) -> None:
        self.terminated += 1
        self.exit_code = -signal.SIGTERM

    def kill(self) -> None:
        self.killed += 1
        self.exit_code = -signal.SIGKILL

    def wait(self, timeout: float | None = None) -> int:
        assert self.exit_code is not None
        return self.exit_code


def unit_contract() -> ClusterContract:
    return ClusterContract(
        "unique-unit",
        "kind-unique-unit",
        str(REPO_ROOT / ".cache/clusters/unique-unit/kubeconfig"),
        "custom-ns",
        "custom-release",
        "custom-substrate",
        "custom-substrate-release",
        "custom-provider",
        "custom-provider-release",
        "kind",
    )


@pytest.mark.parametrize("outcome", ["success", "failure", "timeout"])
def test_forward_manager_owns_random_bindings_and_cleans_all_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, outcome: str
) -> None:
    owned = FakeForwardProcess(1 if outcome == "failure" else None)
    unrelated = FakeForwardProcess()
    recorded: list[str] = []

    def launch(command: list[str], **kwargs: Any) -> Any:
        recorded.extend(command)
        log = cast(TextIO, kwargs["stdout"])
        if outcome == "success":
            log.write("Forwarding from 127.0.0.1:45678 -> 19000\n")
            log.flush()
        return owned

    monkeypatch.setattr(subprocess, "Popen", launch)
    manager = ForwardManager(unit_contract(), tmp_path)
    if outcome == "success":
        assert manager.start("custom-ns", "custom-service", "19000") == 45678
    elif outcome == "failure":
        with pytest.raises(RuntimeError, match="exited"):
            manager.start("custom-ns", "custom-service", "19000")
    else:
        with pytest.raises(TimeoutError, match="did not become ready"):
            manager.start("custom-ns", "custom-service", "19000", timeout=0.001)
    manager.close()
    assert ":19000" in recorded
    assert "45678:19000" not in recorded
    assert "kind-unique-unit" in recorded and "custom-ns" in recorded
    assert owned.terminated == (0 if outcome == "failure" else 1)
    assert all(forward.log.closed for forward in manager.forwards)
    assert unrelated.terminated == 0 and unrelated.killed == 0


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_forward_signal_handler_closes_only_its_own_processes(
    tmp_path: Path, signum: int
) -> None:
    manager = ForwardManager(unit_contract(), tmp_path)
    owned = FakeForwardProcess()
    unrelated = FakeForwardProcess()
    log = (tmp_path / "forward.log").open("w", encoding="utf-8")
    manager.forwards.append(
        OwnedForward(cast(subprocess.Popen[str], owned), log, tmp_path / "forward.log")
    )
    with pytest.raises((KeyboardInterrupt, SystemExit)):
        manager.handle_signal(signum, None)
    assert owned.terminated == 1
    assert unrelated.terminated == 0
    assert log.closed


def test_discovery_fails_loudly_instead_of_reducing_smoke_coverage() -> None:
    with pytest.raises(ValueError, match="empty"):
        parse_resources("")
    with pytest.raises(ValueError, match="No workloads"):
        discover_workloads([{"kind": "ConfigMap"}], "custom-ns")
    with pytest.raises(ValueError, match="no name or selector"):
        discover_workloads(
            [{"kind": "Deployment", "metadata": {"name": "broken"}, "spec": {}}],
            "custom-ns",
        )
    with pytest.raises(ValueError, match="Expected"):
        lifecycle_values([], "custom-release")


def test_integration_contract_requires_explicit_endpoints_and_dedicated_config() -> (
    None
):
    with pytest.raises(ValueError, match="missing"):
        ClusterContract.from_environment({})
    values = {
        "CLUSTER_NAME": "unique-unit",
        "KUBE_CONTEXT": "kind-unique-unit",
        "KUBECONFIG": str(REPO_ROOT / ".cache/clusters/unique-unit/kubeconfig"),
        "NAMESPACE": "custom-ns",
        "RELEASE_NAME": "custom-release",
        "SUBSTRATE_NAMESPACE": "custom-substrate",
        "SUBSTRATE_RELEASE_NAME": "custom-substrate-release",
        "PROVIDER_NAMESPACE": "custom-provider",
        "PROVIDER_RELEASE_NAME": "custom-provider-release",
        "PROFILE": "kind",
    }
    assert ClusterContract.from_environment(values) == unit_contract()
    values["KUBECONFIG"] = "/foreign/global-kubeconfig"
    with pytest.raises(ValueError, match="dedicated"):
        ClusterContract.from_environment(values)


@pytest.mark.parametrize(
    "option", ["--namespace", "--kubeconfig", "--kube-apiserver", "--post-renderer"]
)
def test_helm_destination_passthrough_is_rejected_before_tools(
    harness: ScriptHarness, option: str
) -> None:
    result = harness.run("deploy.sh", "deploy", "--", option, "unrelated")
    assert result.returncode != 0
    assert "destination/transport" in result.stderr
    assert harness.commands == []


def test_dotenv_cannot_replace_destination_or_execute_shell(
    harness: ScriptHarness,
) -> None:
    (harness.root / ".env").write_text(
        "KUBE_CONTEXT=production\nKUBECONFIG=/foreign/global\n", encoding="utf-8"
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "forbidden in .env" in result.stderr
    (harness.root / ".env").write_text(
        "UNRECOGNIZED=$(touch should-never-exist)\n", encoding="utf-8"
    )
    assert harness.run("deploy.sh", "deploy").returncode == 0
    assert not (harness.root / "should-never-exist").exists()


def only_command(harness: ScriptHarness, start: str) -> str:
    (command,) = (line for line in harness.commands if line.startswith(start))
    return command


def mock_commands(harness: ScriptHarness) -> list[str]:
    pattern = re.compile(r"mock[-_]tailnet|integration/tailnet")
    return [command for command in harness.commands if pattern.search(command)]


def cluster_changes(harness: ScriptHarness) -> list[str]:
    return [
        command
        for command in harness.commands
        if command.startswith(("helm upgrade", "kind create", "kind delete"))
        or re.match(r"kubectl .* (apply|create|delete|patch|scale) ", command)
        or re.search(r" mock_tailnet\.py (up|clients|probe|down)\b", command)
    ]


PLATFORM_UPGRADE = "helm upgrade --install release-unit charts/platform"
MOCK_COMMAND = "uv run --locked python tools/scripts/mock_tailnet.py"
MOCK_LOOKUP = "get namespace mock-tailnet --ignore-not-found -o name"
MOCK_OVERLAY = "-f tests/integration/tailnet/values.yaml"


@pytest.fixture
def mock_harness(harness: ScriptHarness) -> ScriptHarness:
    harness.env["MOCK_TAILNET"] = "true"
    return harness


@pytest.fixture
def platform_chart_harness(mock_harness: ScriptHarness) -> ScriptHarness:
    """Renders the real platform chart with the values that the script passes."""
    shutil.copytree(
        REPO_ROOT / "charts/platform", mock_harness.root / "charts/platform"
    )
    helm = shutil.which("helm")
    assert helm is not None
    mock_harness.env["FAKE_PLATFORM_HELM"] = helm
    mock_harness.add_own_images()
    return mock_harness


def tool_commands(harness: ScriptHarness) -> list[str]:
    """The commands that reach a cluster or read a chart, without what differs between runs."""
    text = "\n".join(harness.commands).replace(str(harness.root), "ROOT")
    text = re.sub(
        r"(verify|private-values|substrate-values|image-policy)\.\w{8}",
        r"\1.TEMP",
        text,
    )
    text = re.sub(r"(?<= --version )\S+", "VERSION", text)
    # The kind backup identity is generated on the first deploy of each cluster.
    text = re.sub(r"\bage1[0-9a-z]{58}\b", "RECIPIENT", text)
    text = text.replace(
        "kubectl --context kind-owned-unit --request-timeout=15s ", "kubectl "
    )
    # Both sides of a pipe start at once, so the order in the log varies.
    return sorted(re.findall(r"(?m)^(?:kubectl|helm|kind) .*$", text))


def normal_deploy_commands() -> list[str]:
    """What ``tool_commands`` shows for a full deploy with a real tailnet and without the mock."""
    pull = "image.pullPolicy=IfNotPresent"
    kube = (
        " --kube-context kind-owned-unit"
        " --kubeconfig ROOT/.cache/clusters/owned-unit/kubeconfig"
    )
    cluster = "--timeout 600s" + kube
    # The platform release waits for the schema migration as well.
    migration = "--timeout 900s" + kube
    platform = " ".join(
        [
            "release-unit charts/platform --namespace platform-unit",
            *(
                f"--set {component}.image.tag=local"
                for component in (
                    "workers",
                    "unifiedApi",
                    "frontend",
                    "caddyTailscale",
                    "dbMigrator",
                    "vikunja",
                )
            ),
            "--set workers.substrateNamespace=substrate-unit",
            "--set rustfs.substrateNamespace=substrate-unit",
            "-f charts/platform/values-kind.yaml",
            *(
                f"--set {component}.{pull}"
                for component in (
                    "unifiedApi",
                    "frontend",
                    "workers",
                    "caddyTailscale",
                    "dbMigrator",
                    "vikunja",
                )
            ),
            '--set-json dbMigrator.backupEncryption.recipients=["RECIPIENT"]',
            '--set-json networkPolicy.kubeApiServer.cidrs=["172.18.0.2/32"]',
            "-f ROOT/.cache/deploy/private-values.TEMP",
            "--set-string caddyTailscale.tailnet=real.example.ts.net",
            "--set workers.substratePort=50051 --set temporal.enabled=true",
            "--set temporalDev.enabled=false --set workers.enabled=true",
        ]
    )
    substrate = "--namespace substrate-unit " + " ".join(
        f"--set {component}.{pull}"
        for component in ("ateapi", "atecontroller", "objectstorePlugin")
    )
    # Once with the images of the version before, and once without.
    policy_values = [
        "-f charts/image-policy/values-kind.yaml"
        f" -f ROOT/.cache/deploy/image-policy.TEMP/{step}-values.json"
        for step in ("upgrade", "final")
    ]
    psql = (
        "bash -c IFS= read -r PGPASSWORD; export PGPASSWORD PGSSLMODE=require"
        ' PGCONNECT_TIMEOUT=5; export PGOPTIONS="-c statement_timeout=5000 -c'
        ' lock_timeout=5000"; exec psql --host "$1" --port "$2" --username "$3" --dbname "$4"'
        ' --no-psqlrc --tuples-only --no-align --command "SELECT 1" readiness'
        " release-unit-db 5432 platform_test"
    )
    credentials = "release-unit-db.credentials.postgresql.acid.zalan.do"
    databases = [
        ("platform", "platform"),
        ("agent-substrate", "agent_substrate"),
        ("temporal", "temporal"),
        ("temporal", "temporal_visibility"),
    ]
    releases = [
        ("provider-unit", "provider-release-unit", "600s"),
        ("platform-unit", "release-unit", "900s"),
        ("substrate-unit", "substrate-release-unit", "600s"),
    ]
    verify = "kubectl --kubeconfig ROOT/.cache/clusters/owned-unit/verify.TEMP --context kind-owned-unit"
    return sorted(
        [
            "kubectl config view --minify -o jsonpath={.clusters[0].cluster.server}",
            "kubectl get namespace kube-system -o jsonpath={.metadata.uid}",
            "kind get kubeconfig --name owned-unit",
            f"{verify} --request-timeout=15s get namespace kube-system -o jsonpath={{.metadata.uid}}",
            f"{verify} config view --minify -o jsonpath={{.clusters[0].cluster.server}}",
            f"kubectl {MOCK_LOOKUP}",
            (
                "kubectl get endpointslice --namespace default"
                " --selector kubernetes.io/service-name=kubernetes -o json"
            ),
            (
                "helm get values release-unit --namespace platform-unit --all -o json"
                + kube
            ),
            (
                "helm get manifest release-unit --namespace platform-unit"
                " --kube-context kind-owned-unit"
                " --kubeconfig ROOT/.cache/clusters/owned-unit/kubeconfig"
            ),
            "helm get manifest --revision 1 release-unit --namespace platform-unit --kube-context kind-owned-unit",
            "helm history -o json release-unit --namespace platform-unit --kube-context kind-owned-unit",
            "kubectl get validatingadmissionpolicy release-unit-temporal-tokens-0123456789 --ignore-not-found -o json",
            "kubectl get validatingadmissionpolicybinding release-unit-temporal-tokens-0123456789 --ignore-not-found -o json",
            "kubectl create --dry-run=client -o json -f -",
            "kubectl create --dry-run=server -o json -f -",
            (
                f"helm template substrate-release-unit charts/agent-substrate {substrate}"
                " --set platformNamespace=platform-unit --show-only templates/deployment-ateapi.yaml"
            ),
            # Both charts are rendered again for the list, and again to compare them with it.
            *[f"helm template {platform}"] * 3,
            *[
                (
                    f"helm template substrate-release-unit charts/agent-substrate -f - {substrate}"
                    " --set ateapi.service.port=50051"
                )
            ]
            * 2,
            *(
                f"helm template image-policy charts/image-policy --namespace image-policy {values}"
                for values in policy_values
            ),
            *(
                (
                    "helm upgrade --install image-policy charts/image-policy"
                    f" --namespace image-policy --create-namespace {values} {cluster}"
                )
                for values in policy_values
            ),
            (
                "helm upgrade --install provider-release-unit-rbac charts/postgres-operator-rbac"
                " --namespace provider-unit --create-namespace"
                f" --set-string watchedNamespace=platform-unit --wait {cluster}"
            ),
            (
                "helm show crds postgres-operator"
                " --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator"
                " --version VERSION"
            ),
            "kubectl apply --server-side --force-conflicts -f -",
            (
                "helm upgrade --install provider-release-unit postgres-operator"
                " --repo https://opensource.zalando.com/postgres-operator/charts/postgres-operator"
                " --version VERSION --namespace provider-unit --create-namespace"
                " -f charts/postgres-operator-values.yaml"
                f" --set-string configKubernetes.watched_namespace=platform-unit --wait {cluster}"
            ),
            (
                "kubectl wait --for=condition=Established"
                " crd/operatorconfigurations.acid.zalan.do"
                " crd/postgresqls.acid.zalan.do"
                " crd/postgresteams.acid.zalan.do --timeout 600s"
            ),
            "kubectl create namespace platform-unit --dry-run=client -o json",
            # The two namespaces and the Secret tailscale-auth.
            *["kubectl apply -f -"] * 3,
            f"helm upgrade --install {platform} --wait --wait-for-jobs {migration}",
            (
                "kubectl wait --for=create postgresql/release-unit-db --namespace platform-unit"
                " --timeout 600s"
            ),
            *(
                command
                for user, database in databases
                for command in (
                    *[
                        f"kubectl get secret {user}.{credentials} --namespace platform-unit -o json"
                    ]
                    * 2,
                    (
                        "kubectl get pods --namespace platform-unit"
                        " --selector cluster-name=release-unit-db,spilo-role=master -o json"
                    ),
                    f"kubectl exec --namespace platform-unit -i db-unit -- {psql} {database}",
                )
            ),
            "kubectl get configmap kube-root-ca.crt --namespace platform-unit -o json",
            # For each trust bundle, the first reads its settings, the second copies them.
            *[
                "kubectl get configmap release-unit-db-trust --namespace platform-unit -o json"
            ]
            * 2,
            *[
                (
                    "kubectl get configmap release-unit-platform-rustfs-trust"
                    " --namespace platform-unit -o json"
                )
            ]
            * 2,
            (
                "kubectl logs --namespace platform-unit"
                " --selector app=vikunja,app.kubernetes.io/instance=release-unit"
                " --container vikunja-prepare --tail=-1"
            ),
            "kubectl create namespace substrate-unit --dry-run=client -o json",
            (
                "kubectl get secret release-unit-platform-rustfs-auth --namespace platform-unit"
                " -o json"
            ),
            f"kubectl get secret agent-substrate.{credentials} --namespace platform-unit -o json",
            *["kubectl apply --namespace substrate-unit -f -"] * 4,
            (
                "helm upgrade --install substrate-release-unit charts/agent-substrate"
                f" -f - {substrate} --set ateapi.service.port=50051"
                f" -f ROOT/.cache/deploy/substrate-values.TEMP --wait {cluster}"
            ),
            *(
                command
                for namespace, release, timeout in releases
                for command in (
                    (
                        f"kubectl get deployments --namespace {namespace}"
                        f" --selector app.kubernetes.io/instance={release} -o json"
                    ),
                    (
                        f"kubectl rollout status deployment/controller-unit --namespace {namespace}"
                        f" --timeout {timeout}"
                    ),
                )
            ),
        ]
    )


@pytest.mark.parametrize("value", [None, "", "false"])
def test_deploy_without_the_mock_only_looks_for_an_installed_one(
    harness: ScriptHarness, value: str | None
) -> None:
    if value is not None:
        harness.env["MOCK_TAILNET"] = value
    harness.env["TAILSCALE_DOMAIN"] = "real.example.ts.net"
    harness.env["TAILSCALE_AUTH_KEY"] = "synthetic-auth-value"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert mock_commands(harness) == [
        f"kubectl --context kind-owned-unit --request-timeout=15s {MOCK_LOOKUP}"
    ]
    assert tool_commands(harness) == normal_deploy_commands()
    assert any('name:"tailscale-auth"' in line for line in harness.commands)
    assert "synthetic-auth-value" not in "\n".join(
        [*harness.commands, result.stdout, result.stderr]
    )


def test_deploy_without_a_kind_cluster_knows_nothing_of_the_mock(
    harness: ScriptHarness,
) -> None:
    harness.env.update({"CLUSTER_NAME": "", "KUBE_CONTEXT": "prod-kind-cluster"})
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    harness.env["FAKE_MOCK_NAMESPACE"] = "installed"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert not mock_commands(harness)


@pytest.mark.parametrize("cluster_name", ["owned-unit", ""])
@pytest.mark.parametrize(
    ("state", "message"),
    [
        ("installed", "make mock-tailnet-down CLUSTER_NAME=owned-unit"),
        ("unknown", "Could not determine"),
    ],
)
def test_deploy_without_the_mock_stops_before_any_change_when_it_may_be_installed(
    harness: ScriptHarness, state: str, message: str, cluster_name: str
) -> None:
    harness.env["CLUSTER_NAME"] = cluster_name
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    harness.env["FAKE_MOCK_NAMESPACE"] = state
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert message in result.stderr
    assert cluster_changes(harness) == []


def test_mock_deploy_runs_the_mock_around_the_platform_upgrade(
    mock_harness: ScriptHarness,
) -> None:
    mock_harness.env["FAKE_MOCK_NAMESPACE"] = "installed"
    mock_harness.env["DEPLOY_VALUES"] = "caller-values.yaml"
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    context = "--context kind-owned-unit"
    api = "release-unit-platform-unified-api.platform-unit.svc.cluster.local:18000"
    steps = [
        "kubectl --context kind-owned-unit --request-timeout=15s create namespace platform-unit",
        "helm upgrade --install provider-release-unit-rbac charts/postgres-operator-rbac",
        "helm show crds postgres-operator",
        "helm upgrade --install provider-release-unit postgres-operator",
        f"{MOCK_COMMAND} up {context} --namespace platform-unit --release release-unit",
        PLATFORM_UPGRADE,
        f"{MOCK_COMMAND} clients {context} --image {LISTED_IMAGE} --api-address {api}",
        f"{MOCK_COMMAND} probe {context}",
        "helm upgrade --install substrate-release-unit",
    ]
    positions = [
        mock_harness.commands.index(only_command(mock_harness, step)) for step in steps
    ]
    assert positions == sorted(positions)
    checks = [
        index
        for index, command in enumerate(mock_harness.commands)
        if command == f"{MOCK_COMMAND} check-render"
    ]
    assert len(checks) == 2 and max(checks) < positions[0]
    assert not [line for line in mock_harness.commands if "diagnose" in line]
    assert not [line for line in mock_harness.commands if MOCK_LOOKUP in line]
    upgrade = only_command(mock_harness, PLATFORM_UPGRADE)
    assert (
        upgrade.index("-f charts/platform/values-kind.yaml")
        < upgrade.index(MOCK_OVERLAY)
        < upgrade.index("-f caller-values.yaml")
    )


def test_mock_deploy_applies_the_ingress_values_of_the_mock_last(
    mock_harness: ScriptHarness,
) -> None:
    mock_harness.env["DEPLOY_VALUES"] = "caller-values.yaml"
    result = mock_harness.run(
        "deploy.sh",
        "deploy",
        "--",
        "--set",
        "caddyTailscale.enabled=false",
        "--set-string=caddyTailscale.secretName=tailscale-auth",
    )
    assert result.returncode == 0, result.stderr
    words = shlex.split(only_command(mock_harness, PLATFORM_UPGRADE))
    expected = ingress_values()
    settings = {
        "enabled": str(expected["enabled"]).lower(),
        **{
            key: expected[key]
            for key in ("hostname", "tailnet", "controlUrl", "secretName")
        },
        "tls.secretName": expected["tls"]["secretName"],
    }
    options = [
        word
        for key, value in settings.items()
        for word in (
            "--set" if key == "enabled" else "--set-string",
            f"caddyTailscale.{key}={value}",
        )
    ]
    end = words.index("--wait")
    assert words[end - len(options) : end] == options


def test_mock_deploy_overrules_every_caller_value_in_the_real_chart(
    platform_chart_harness: ScriptHarness,
) -> None:
    harness = platform_chart_harness
    values = harness.root / "caller-values.yaml"
    caller = {
        "secretName": "tailscale-auth",
        "controlUrl": "https://control.example.com",
        "tls": {"secretName": "other-certificate"},
    }
    values.write_text(yaml.safe_dump({"caddyTailscale": caller}), encoding="utf-8")
    harness.env["DEPLOY_VALUES"] = str(values)
    options = [
        word
        for option in ("--set", "--set-string")
        for word in (
            option,
            "caddyTailscale.secretName=tailscale-auth",
            option,
            "caddyTailscale.controlUrl=https://control.example.com",
        )
    ]
    json_option = ["--set-json", f"caddyTailscale={json.dumps(caller)}"]
    result = harness.run("deploy.sh", "deploy", "--", *options, *json_option)
    assert result.returncode == 0, result.stderr
    clients = only_command(harness, f"{MOCK_COMMAND} clients")
    assert "--image ghcr.io/agent-director/caddy-tailscale:local " in clients
    assert "-platform-unified-api.platform-unit.svc.cluster.local:8000" in clients


@pytest.mark.parametrize(
    ("directive", "message"),
    [
        ("auth_key synthetic-auth-value", "auth_key"),
        (
            "{{ if .Release.IsUpgrade }}auth_key synthetic-auth-value{{ end }}",
            "auth_key",
        ),
        (
            "{{ if .Release.IsInstall }}auth_key synthetic-auth-value{{ end }}",
            "auth_key",
        ),
        ('"control_url" https://control.example.com', "control_url"),
    ],
)
def test_mock_deploy_checks_the_rendered_ingress_before_any_change(
    platform_chart_harness: ScriptHarness, directive: str, message: str
) -> None:
    harness = platform_chart_harness
    chart = yaml.safe_load((harness.root / "charts/platform/values.yaml").read_text())
    config = chart["caddyTailscale"]["caddyConfig"].replace(
        "tailscale {\n", f"tailscale {{\n        {directive}\n", 1
    )
    assert directive in config
    values = harness.root / "caller-values.yaml"
    values.write_text(
        yaml.safe_dump({"caddyTailscale": {"caddyConfig": config}}), encoding="utf-8"
    )
    harness.env["DEPLOY_VALUES"] = str(values)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert message in result.stderr
    assert "synthetic-auth-value" not in result.stdout + result.stderr
    assert cluster_changes(harness) == []


@pytest.mark.parametrize("source", ["environment", "dotenv"])
def test_mock_deploy_ignores_a_real_tailnet_and_says_so(
    mock_harness: ScriptHarness, source: str
) -> None:
    settings = {
        "TAILSCALE_AUTH_KEY": "synthetic-auth-value",
        "TAILSCALE_DOMAIN": "real.example.ts.net",
    }
    if source == "environment":
        mock_harness.env.update(settings)
    else:
        (mock_harness.root / ".env").write_text(
            "".join(f"{key}={value}\n" for key, value in settings.items()),
            encoding="utf-8",
        )
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert "ignoring TAILSCALE_AUTH_KEY and TAILSCALE_DOMAIN" in result.stdout
    assert not [line for line in mock_harness.commands if "tailscale-auth" in line]
    text = "\n".join([*mock_harness.commands, result.stdout, result.stderr])
    assert not [value for value in settings.values() if value in text]


def test_mock_deploy_without_a_real_tailnet_prints_no_notice(
    mock_harness: ScriptHarness,
) -> None:
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert "ignoring" not in result.stdout


def test_mock_deploy_explains_which_port_is_which_user(
    mock_harness: ScriptHarness,
) -> None:
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert re.findall(r"(?m)^  (\d+)  ([^\s,]+)", result.stdout) == [
        (str(identity.port), identity.tag or identity.login)
        for identity in IDENTITIES.values()
    ]
    kubeconfig = mock_harness.root / ".cache/clusters/owned-unit/kubeconfig"
    assert (
        f"kubectl --kubeconfig '{kubeconfig}' --context kind-owned-unit"
        f" --namespace {MOCK_NAMESPACE} port-forward --address 127.0.0.1"
        f" deployment/{CLIENT} {IDENTITIES['admin'].port}"
    ) in result.stdout
    assert "make mock-tailnet-down CLUSTER_NAME=owned-unit" in result.stdout


@pytest.mark.parametrize("diagnose_status", ["0", "1"])
@pytest.mark.parametrize(
    ("stage", "status", "error", "diagnosed"),
    [
        ("mock-up", 49, "original error of up", True),
        ("platform", 48, "The platform upgrade failed with status 48", True),
        ("mock-clients", 49, "original error of clients", True),
        # The probe prints the diagnosis itself.
        ("mock-probe", 49, "original error of probe", False),
    ],
)
def test_a_failed_mock_deploy_is_diagnosed_and_keeps_its_own_status(
    mock_harness: ScriptHarness,
    stage: str,
    status: int,
    error: str,
    diagnosed: bool,
    diagnose_status: str,
) -> None:
    mock_harness.env["FAIL_STAGE"] = stage
    mock_harness.env["FAKE_DIAGNOSE_STATUS"] = diagnose_status
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode == status
    assert error in result.stderr
    diagnoses = [line for line in mock_harness.commands if " diagnose " in line]
    assert diagnoses == [
        f"{MOCK_COMMAND} diagnose --context kind-owned-unit --namespace platform-unit"
    ] * int(diagnosed)
    assert ("state of the mock" in result.stderr) is diagnosed
    assert not [
        line
        for line in mock_harness.commands
        if line.startswith("helm upgrade --install substrate-release-unit")
    ]


def test_a_failed_platform_upgrade_without_the_mock_is_not_diagnosed(
    harness: ScriptHarness,
) -> None:
    harness.env["FAIL_STAGE"] = "platform"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 48
    assert not [line for line in harness.commands if "mock_tailnet.py" in line]


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"MOCK_TAILNET": "yes"}, "MOCK_TAILNET must be true or false"),
        ({"MOCK_TAILNET": "TRUE"}, "MOCK_TAILNET must be true or false"),
        (
            {
                "MOCK_TAILNET": "true",
                "CLUSTER_NAME": "",
                "KUBE_CONTEXT": "kind-owned-unit",
            },
            "requires a kind cluster",
        ),
    ],
)
def test_an_invalid_mock_setting_fails_before_any_tool(
    harness: ScriptHarness, env: dict[str, str], message: str
) -> None:
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    harness.env.update(env)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert message in result.stderr
    assert harness.commands == []


@pytest.mark.parametrize(
    "arguments",
    [
        ["--set-file", "caddyTailscale.secretName=name.txt"],
        ["--set-file=caddyTailscale.secretName=name.txt"],
        ["--set-file", r"caddy\Tailscale.secretName=name.txt"],
        ["--set", "a=b", "--set-file", "unrelated=name.txt"],
    ],
)
def test_mock_deploy_rejects_every_set_file(
    harness: ScriptHarness, arguments: list[str]
) -> None:
    (harness.root / "name.txt").write_text("tailscale-auth", encoding="utf-8")
    assert harness.run("deploy.sh", "deploy", "--", *arguments).returncode == 0
    (harness.root / "commands.log").unlink()
    harness.env["MOCK_TAILNET"] = "true"
    result = harness.run("deploy.sh", "deploy", "--", *arguments)
    assert result.returncode != 0
    assert "--set-file" in result.stderr
    assert harness.commands == []


@pytest.mark.parametrize("environment", ["true", "false", None])
def test_dotenv_cannot_choose_the_mock(
    harness: ScriptHarness, environment: str | None
) -> None:
    (harness.root / ".env").write_text("export MOCK_TAILNET=true\n", encoding="utf-8")
    if environment is not None:
        harness.env["MOCK_TAILNET"] = environment
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "forbidden in .env: MOCK_TAILNET" in result.stderr
    assert cluster_changes(harness) == []


@pytest.mark.parametrize("value", [None, "false"])
def test_integration_always_deploys_the_mock_and_uses_its_own_base_directory(
    harness: ScriptHarness, value: str | None
) -> None:
    if value is not None:
        harness.env["MOCK_TAILNET"] = value
    harness.env["FAIL_STAGE"] = "pytest"
    result = harness.run("test-integration.sh", "owned-unit", "--basetemp=caller")
    assert result.returncode == 50, result.stderr
    only_command(harness, f"{MOCK_COMMAND} up ")
    assert MOCK_OVERLAY in only_command(harness, PLATFORM_UPGRADE)
    # The caller's own option comes later and wins.
    assert only_command(harness, "uv run --locked pytest").endswith(
        " -n 0 --basetemp=.cache/pytest/tmp-integration --basetemp=caller"
    )


def test_make_pytest_integration_uses_the_base_directory_of_the_script() -> None:
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert (
        "pytest tests/integration/ -n 0"
        " --basetemp=.cache/pytest/tmp-integration $(PYTEST_ARGS)\n"
    ) in makefile


@pytest.mark.parametrize(
    ("target", "command"),
    [
        ("mock-tailnet-down", f"{MOCK_COMMAND} down --context"),
        (
            "image-policy-status",
            "uv run --locked python tools/scripts/image_policy.py status --kind --context",
        ),
    ],
)
def test_a_make_target_checks_the_cluster_and_uses_its_kubeconfig(
    target: str, command: str
) -> None:
    result = subprocess.run(
        ["make", "--dry-run", target, "CLUSTER_NAME=owned-unit"],
        cwd=REPO_ROOT,
        env={
            key: value
            for key, value in os.environ.items()
            if key not in {"KUBE_CONTEXT", "MAKEFLAGS", "MFLAGS", "MAKELEVEL"}
        },
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.splitlines() == [
        "./tools/scripts/deploy.sh check-cluster",
        f'mise exec -- {command} "kind-owned-unit"',
    ]
    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert re.search(r"(?m)^export .*\bMOCK_TAILNET\b", makefile)
    assert re.search(r"(?m)^export .*\bKUBECONFIG\b", makefile)


def test_make_image_policy_status_accepts_kind_switches_only_on_a_kind_cluster() -> (
    None
):
    result = subprocess.run(
        ["make", "--dry-run", "image-policy-status", "CLUSTER_NAME="],
        cwd=REPO_ROOT,
        env={
            **{
                key: value
                for key, value in os.environ.items()
                if key not in {"MAKEFLAGS", "MFLAGS", "MAKELEVEL"}
            },
            "KUBE_CONTEXT": "other",
        },
        capture_output=True,
        text=True,
        check=True,
    )
    assert "image_policy.py status" in result.stdout
    assert '--context "other"' in result.stdout
    assert "--kind" not in result.stdout


@pytest.mark.parametrize("port", [None, 51159])
def test_substrate_chart_port_owns_script_and_workers_egress(
    substrate_chart_harness: ScriptHarness, port: int | None
) -> None:
    harness = substrate_chart_harness
    assert harness.env["CLUSTER_NAME"]
    harness.env["PROFILE"] = "kind"
    capture = harness.root / "captured-substrate-values.json"
    harness.env["FAKE_SUBSTRATE_VALUES_CAPTURE"] = str(capture)
    expected_port = 50051 if port is None else port
    if port is not None:
        override = harness.root / "substrate-values.yaml"
        override.write_text(
            f"ateapi:\n  service:\n    port: {port}\n", encoding="utf-8"
        )
        harness.env["SUBSTRATE_VALUES"] = str(override)
    result = harness.run(
        "deploy.sh", "deploy", "--", "--set", "workers.health.port=18189"
    )
    assert result.returncode == 0, result.stderr
    commands = harness.commands
    final = [
        command
        for command in commands
        if command.startswith("helm upgrade --install release-unit")
    ][-1]
    assert f"workers.substratePort={expected_port}" in final
    substrate_upgrade = next(
        command
        for command in commands
        if command.startswith("helm upgrade --install substrate-release-unit")
    )
    assert f"ateapi.service.port={expected_port}" in substrate_upgrade
    for component in ("ateapi", "atecontroller", "objectstorePlugin"):
        assert f"--set {component}.image.pullPolicy=IfNotPresent" in substrate_upgrade
    captured = json.loads(capture.read_text(encoding="utf-8"))
    assert captured["ateapi"]["snapshotLocation"] == "s3://substrate-snapshots"


def test_substrate_deploy_propagates_custom_snapshot_bucket(
    substrate_chart_harness: ScriptHarness,
) -> None:
    harness = substrate_chart_harness
    harness.env["PROFILE"] = "kind"
    manifest_path = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    manifest_docs = list(yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")))
    for doc in manifest_docs:
        if (
            isinstance(doc, dict)
            and doc.get("kind") == "Job"
            and doc.get("metadata", {}).get("labels", {}).get("app")
            == "rustfs-bucket-init"
        ):
            doc["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"] = (
                "custom-snapshots"
            )
    manifest_path.write_text(yaml.safe_dump_all(manifest_docs), encoding="utf-8")
    capture = harness.root / "captured-substrate-values.json"
    harness.env["FAKE_SUBSTRATE_VALUES_CAPTURE"] = str(capture)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    captured = json.loads(capture.read_text(encoding="utf-8"))
    assert captured["ateapi"]["snapshotLocation"] == "s3://custom-snapshots"


def test_substrate_prerender_passes_platform_namespace(
    substrate_chart_harness: ScriptHarness,
) -> None:
    harness = substrate_chart_harness
    harness.env["PROFILE"] = "kind"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    template_cmd = next(
        command
        for command in harness.commands
        if command.startswith(
            "helm template substrate-release-unit charts/agent-substrate"
        )
    )
    assert f"--set platformNamespace={harness.env['NAMESPACE']}" in template_cmd


def test_substrate_deploy_rejects_missing_rustfs_bucket_init_job(
    harness: ScriptHarness,
) -> None:
    harness.env["PROFILE"] = "kind"
    manifest_path = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    manifest_docs = [
        doc
        for doc in yaml.safe_load_all(manifest_path.read_text(encoding="utf-8"))
        if not (
            isinstance(doc, dict)
            and doc.get("kind") == "Job"
            and doc.get("metadata", {}).get("labels", {}).get("app")
            == "rustfs-bucket-init"
        )
    ]
    manifest_path.write_text(yaml.safe_dump_all(manifest_docs), encoding="utf-8")
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "invalid rustfsSnapshotBucket" in result.stderr
    assert not any(
        command.startswith("helm upgrade") and "charts/agent-substrate" in command
        for command in harness.commands
    )


@pytest.mark.parametrize("bucket_value", ["INVALID_BUCKET!", ""])
def test_substrate_deploy_rejects_invalid_rustfs_bucket_env(
    harness: ScriptHarness, bucket_value: str
) -> None:
    harness.env["PROFILE"] = "kind"
    manifest_path = Path(harness.env["FAKE_PLATFORM_MANIFEST"])
    manifest_docs = list(yaml.safe_load_all(manifest_path.read_text(encoding="utf-8")))
    for doc in manifest_docs:
        if (
            isinstance(doc, dict)
            and doc.get("kind") == "Job"
            and doc.get("metadata", {}).get("labels", {}).get("app")
            == "rustfs-bucket-init"
        ):
            doc["spec"]["template"]["spec"]["containers"][0]["env"][0]["value"] = (
                bucket_value
            )
    manifest_path.write_text(yaml.safe_dump_all(manifest_docs), encoding="utf-8")
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "invalid rustfsSnapshotBucket" in result.stderr
    assert not any(
        command.startswith("helm upgrade") and "charts/agent-substrate" in command
        for command in harness.commands
    )


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("scoped", [False, True])
def test_signal_during_forward_spawn_is_deferred_until_child_is_registered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, signum: int, scoped: bool
) -> None:
    manager = ForwardManager(unit_contract(), tmp_path)
    owned = FakeForwardProcess()
    unrelated = FakeForwardProcess()
    previous = signal.getsignal(signum)
    signal.signal(signum, manager.handle_signal)

    def launch(_command: list[str], **_kwargs: Any) -> Any:
        handler = signal.getsignal(signum)
        assert callable(handler)
        handler(signum, None)
        return owned

    monkeypatch.setattr(subprocess, "Popen", launch)
    try:
        with pytest.raises((KeyboardInterrupt, SystemExit)):
            if scoped:
                with manager.scoped_forward("custom-ns", "custom-service", "19000"):
                    pytest.fail("Interrupted scoped forward must not yield")
            else:
                manager.start("custom-ns", "custom-service", "19000")
    finally:
        signal.signal(signum, previous)
    assert len(manager.forwards) == 1
    assert owned.terminated == 1
    assert unrelated.terminated == 0
    assert manager.forwards[0].log.closed


def test_scoped_forward_closes_only_its_child_in_shared_signal_registry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    processes: list[FakeForwardProcess] = []

    def launch(_command: list[str], **kwargs: Any) -> Any:
        process = FakeForwardProcess()
        processes.append(process)
        log = cast(TextIO, kwargs["stdout"])
        log.write(f"Forwarding from 127.0.0.1:{45000 + len(processes)} -> 19000\n")
        log.flush()
        return process

    monkeypatch.setattr(subprocess, "Popen", launch)
    manager = ForwardManager(unit_contract(), tmp_path)
    manager.start("custom-ns", "session-service", "19000")
    with manager.scoped_forward("custom-ns", "test-service", "19000") as port:
        assert port == 45002
        assert all(process.poll() is None for process in processes)
    assert processes[0].terminated == 0
    assert processes[1].terminated == 1
    manager.close()
    assert processes[0].terminated == 1
    assert processes[1].terminated == 1
    assert all(forward.log.closed for forward in manager.forwards)


def test_database_readiness_deadline_covers_a_stalled_query_and_closes_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class StalledConnection:
        closed = False

        async def close(self) -> None:
            self.closed = True

        async def execute(self, _query: str) -> Any:
            await asyncio.Event().wait()

    connection = StalledConnection()

    async def connect(_conninfo: str, **kwargs: Any) -> Any:
        assert kwargs["autocommit"] is True
        return connection

    monkeypatch.setattr(fixtures.psycopg.AsyncConnection, "connect", connect)
    endpoint = fixtures.DatabaseEndpoint(
        "127.0.0.1", 15432, "unit-user", "unit-value", "custom-db"
    )
    with pytest.raises(TimeoutError, match="Authenticated PostgreSQL"):
        fixtures.wait_database(endpoint, timeout=0.01)
    assert connection.closed


def test_relocated_tools_scripts_root_and_image_matrix_discovery() -> None:
    assert not (REPO_ROOT / "scripts").exists()
    result = subprocess.run(
        [
            "mise",
            "exec",
            "--",
            "uv",
            "run",
            "--no-project",
            str(REPO_ROOT / "tools/scripts/images.py"),
            "--format",
            "matrix",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    matrix = json.loads(result.stdout)
    assert "component" in matrix
    assert len(matrix["component"]) == 12
    names = {item["name"] for item in matrix["component"]}
    assert "objectstore-plugin" in names
    assert "vikunja" in names
    assert "db-migrator" in names


# --- The image policy comes first, and its activity is proven ----------------------------

POLICY_TEMPLATE = "helm template image-policy charts/image-policy"
POLICY_UPGRADE = "helm upgrade --install image-policy charts/image-policy"
POLICY_SCRIPT = "uv run --locked python tools/scripts/image_policy.py"
POLICY_CHECK = f"{POLICY_SCRIPT} check-upgrade"
POLICY_KEEP = f"{POLICY_SCRIPT} keep-live-list"
POLICY_UNUSED = f"{POLICY_SCRIPT} wait-unused"
POLICY_WAIT = f"{POLICY_SCRIPT} wait-active"
# Everything that installs or starts a workload, or its prerequisites.
WORKLOAD_STARTS = (
    "helm upgrade --install provider-release-unit",
    "helm show crds",
    "helm upgrade --install release-unit",
    "helm upgrade --install substrate-release-unit",
    f"{MOCK_COMMAND} up",
    f"{MOCK_COMMAND} clients",
    f"{MOCK_COMMAND} probe",
    "kubectl --context kind-owned-unit --request-timeout=15s apply --server-side",
)


def policy_lines(harness: ScriptHarness, start: str) -> list[str]:
    return [line for line in harness.commands if line.startswith(start)]


def first_index(harness: ScriptHarness, start: str) -> int:
    return harness.commands.index(policy_lines(harness, start)[0])


def waits(harness: ScriptHarness) -> list[list[str]]:
    return [line.split() for line in policy_lines(harness, POLICY_WAIT)]


def started_workloads(harness: ScriptHarness) -> list[str]:
    return [
        line
        for line in harness.commands
        if line.startswith(WORKLOAD_STARTS) or " rollout status " in line
    ]


def policy_files(command: str) -> list[str]:
    """The values files of a render or an upgrade of the policy, in order."""
    return re.findall(r" -f (\S+)", command)


def installed_list(harness: ScriptHarness, step: str = "") -> set[str]:
    """The approved list that the cluster has, or that ``step`` of the last deploy installed."""
    name = f"live-policy{f'-{step}' if step else ''}.yaml"
    policy = image_policy.read_render(harness.root / name, "image-policy")
    return set(policy.approved)


def test_the_policy_is_installed_and_proven_before_any_workload_and_again_at_the_end(
    deployed: Deployed,
) -> None:
    harness, result = deployed.harness, deployed.result
    commands = harness.commands
    namespace_commands = [
        index
        for index, command in enumerate(commands)
        if " create namespace " in command
    ]
    assert len(namespace_commands) == 2
    check = first_index(harness, POLICY_CHECK)
    keep = first_index(harness, POLICY_KEEP)
    final_render, wide_render = (
        commands.index(line) for line in policy_lines(harness, POLICY_TEMPLATE)
    )
    upgrade, trim = (
        commands.index(line) for line in policy_lines(harness, POLICY_UPGRADE)
    )
    unused = first_index(harness, POLICY_UNUSED)
    first_wait, final_wait = (
        commands.index(" ".join(words)) for words in waits(harness)
    )
    rbac = first_index(harness, "helm upgrade --install provider-release-unit-rbac")
    operator = first_index(harness, "helm upgrade --install provider-release-unit ")
    platform = first_index(harness, PLATFORM_UPGRADE)
    substrate = first_index(harness, "helm upgrade --install substrate-release-unit")
    rollout = max(
        index for index, line in enumerate(commands) if " rollout status " in line
    )
    # Nothing in the cluster changes before both renders and the check are done.
    assert final_render < check < keep < wide_render < min(namespace_commands)
    assert (
        max(namespace_commands)
        < upgrade
        < first_wait
        < rbac
        < operator
        < platform
        < substrate
        < rollout
        < unused
        < trim
        < final_wait
    )
    assert final_wait == len(commands) - 1
    assert "--all" not in commands[first_wait].split()
    assert "--all" in commands[final_wait].split()
    assert result.stdout.rstrip().splitlines()[-1].startswith("Deployed ")
    assert "kubectl --context kind-owned-unit" in commands[namespace_commands[0]]
    assert "create namespace platform-unit" in commands[namespace_commands[0]]
    assert "create namespace substrate-unit" in commands[namespace_commands[1]]


def test_the_first_wait_requires_both_release_namespaces_and_the_final_one_all(
    deployed: Deployed,
) -> None:
    harness = deployed.harness
    first, final = waits(harness)
    kubeconfig = f"{harness.root}/.cache/clusters/owned-unit/kubeconfig"
    for words in (first, final):
        assert words[5:12] == [
            "wait-active",
            "--context",
            "kind-owned-unit",
            "--kubeconfig",
            kubeconfig,
            "--release",
            "image-policy",
        ]
        assert "--allow-report" not in words
    assert [
        first[index + 1] for index, word in enumerate(first) if word == "--require"
    ] == ["platform-unit", "substrate-unit"]
    assert "--all" not in first
    assert "--all" in final
    (unused,) = policy_lines(harness, POLICY_UNUSED)
    assert unused.split()[-2:] == ["--final", final[final.index("--expect") + 1]]
    # Each wait compares the live policy with the render of the files of its own upgrade.
    for words, upgrade in zip((first, final), policy_lines(harness, POLICY_UPGRADE)):
        expected = words[words.index("--expect") + 1]
        assert expected.removesuffix(".yaml") == policy_files(upgrade)[-1].removesuffix(
            "-values.json"
        )


def test_the_policy_is_checked_before_it_is_changed_with_the_exact_files_of_the_upgrade(
    deployed: Deployed,
) -> None:
    harness = deployed.harness
    # The final list is rendered and checked first, and installed last.
    renders = policy_lines(harness, POLICY_TEMPLATE)
    upgrades = policy_lines(harness, POLICY_UPGRADE)
    (check,) = policy_lines(harness, POLICY_CHECK)
    assert [policy_files(line) for line in renders] == [
        policy_files(line) for line in reversed(upgrades)
    ]
    for render, upgrade in zip(renders, upgrades, strict=True):
        assert len(policy_files(upgrade)) == 2
        assert "--namespace image-policy" in render
        assert "--namespace image-policy --create-namespace" in upgrade
    assert check.split()[5:] == [
        "check-upgrade",
        "--context",
        "kind-owned-unit",
        "--kubeconfig",
        f"{harness.root}/.cache/clusters/owned-unit/kubeconfig",
        "--release",
        "image-policy",
    ]
    rendered = list(
        yaml.safe_load_all(deployed.rendered_policy.read_text(encoding="utf-8"))
    )
    assert [item["kind"] for item in rendered[:2]] == [
        "ValidatingAdmissionPolicy",
        "ValidatingAdmissionPolicyBinding",
    ]
    names = [item["metadata"]["name"] for item in rendered]
    # The platform render, and then the substrate render.
    assert names.index("release-unit-platform-workers") < names.index("ateapi")


def test_the_policy_release_takes_only_files_and_never_keeps_old_values(
    harness: ScriptHarness,
) -> None:
    (harness.root / "caller-policy.yaml").write_text("additionalImages: []\n")
    harness.env["IMAGE_POLICY_VALUES"] = str(harness.root / "caller-policy.yaml")
    assert harness.run("deploy.sh", "deploy").returncode == 0
    upgrades = policy_lines(harness, POLICY_UPGRADE)
    for command in (*policy_lines(harness, POLICY_TEMPLATE), *upgrades):
        assert not re.search(
            r" --(set|set-string|set-json|set-file|reuse-values|reset-then-reuse-values"
            r"|force-conflicts|force|atomic|dry-run)\b",
            command,
        ), command
    for upgrade in upgrades:
        assert " --timeout 600s " in upgrade
        assert not set(upgrade.split()) & {"--wait", "--atomic"}


def test_a_caller_file_comes_before_the_kind_values_and_the_generated_file(
    harness: ScriptHarness,
) -> None:
    caller = harness.root / "caller-policy.yaml"
    caller.write_text("additionalImages: [ghcr.io/example/worker:dev]\n")
    harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    capture = harness.root / "rendered-policy.yaml"
    harness.env["FAKE_IMAGE_POLICY_CHECK_CAPTURE"] = str(capture)
    assert harness.run("deploy.sh", "deploy").returncode == 0
    commands = [
        line
        for start in (POLICY_TEMPLATE, POLICY_UPGRADE)
        for line in policy_lines(harness, start)
    ]
    assert len(commands) == 4
    for command in commands:
        first, second, generated = policy_files(command)
        assert second == "charts/image-policy/values-kind.yaml"
        private = (
            rf"{re.escape(str(harness.root))}/\.cache/deploy/image-policy\.\w{{8}}"
        )
        # A copy, so that both lists come from the same file whatever happens to it meanwhile.
        assert re.fullmatch(rf"{private}/caller\.yaml", first)
        assert re.fullmatch(rf"{private}/(final|upgrade)-values\.json", generated)
    assert str(caller) not in "\n".join(harness.commands)
    assert "ghcr.io/example/worker:dev" in capture.read_text(encoding="utf-8")


def test_a_caller_file_cannot_replace_the_generated_list_or_namespaces(
    harness: ScriptHarness,
) -> None:
    caller = harness.root / "caller-policy.yaml"
    caller.write_text(
        'firstPartyImages: ["ghcr.io/agent-director/evil:x"]\n'
        'namespaces: [elsewhere]\npreviousImages: ["ghcr.io/agent-director/evil:y"]\n'
    )
    harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    capture = harness.root / "rendered-policy.yaml"
    harness.env["FAKE_IMAGE_POLICY_CHECK_CAPTURE"] = str(capture)
    assert harness.run("deploy.sh", "deploy").returncode == 0
    rendered = capture.read_text(encoding="utf-8")
    assert "evil" not in rendered
    assert "ghcr.io/agent-director/unit:local" in rendered
    binding = next(
        item
        for item in yaml.safe_load_all(rendered)
        if item["kind"] == "ValidatingAdmissionPolicyBinding"
    )
    (expression,) = binding["spec"]["matchResources"]["namespaceSelector"][
        "matchExpressions"
    ]
    assert "elsewhere" not in expression["values"]
    assert "platform-unit" in expression["values"]
    for step in ("upgrade", "final"):
        assert not [image for image in installed_list(harness, step) if "evil" in image]


@pytest.mark.parametrize(
    "setting", ["includeTestImages: false\n", "includeTestImages: true\n", ""]
)
def test_without_the_mock_only_a_caller_can_approve_the_test_images(
    harness: ScriptHarness, setting: str
) -> None:
    caller = harness.root / "caller-policy.yaml"
    caller.write_text(f"{setting}allowTagReferences: false\n")
    harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    listed = installed_list(harness, "final")
    headscale = [image for image in listed if "headscale/headscale@" in image]
    assert bool(headscale) is ("true" in setting)
    # The tags that kind needs stay, whatever the caller says.
    assert "ghcr.io/agent-director/unit:local" in listed


def test_the_mock_lists_its_image_and_a_caller_who_switches_it_off_stops_the_deploy(
    mock_harness: ScriptHarness,
) -> None:
    assert mock_harness.run("deploy.sh", "deploy").returncode == 0
    listed = installed_list(mock_harness, "final")
    assert [image for image in listed if "headscale/headscale@" in image]
    (mock_harness.root / "commands.log").unlink()
    caller = mock_harness.root / "caller-policy.yaml"
    caller.write_text("includeTestImages: false\n")
    mock_harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    result = mock_harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "docker.io/headscale/headscale@sha256:" in result.stderr
    assert "includeTestImages" in result.stderr
    assert cluster_changes(mock_harness) == []


@pytest.mark.parametrize(
    "variable", ["NAMESPACE", "SUBSTRATE_NAMESPACE", "PROVIDER_NAMESPACE"]
)
@pytest.mark.parametrize("name", ["kube-system", "default", "openshift-dns"])
def test_a_release_in_a_system_namespace_is_refused_before_any_change(
    harness: ScriptHarness, variable: str, name: str
) -> None:
    harness.env[variable] = name
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert f"image-policy: {variable} is {name}, a system namespace" in result.stderr
    assert cluster_changes(harness) == []


OLD_IMAGE = "ghcr.io/agent-director/unit:1.0.0"
NEW_IMAGE = "ghcr.io/agent-director/unit:2.0.0"
KEEPS_EARLIER = "The image policy still approves the images of earlier versions"
MAY_BE_TRIMMED = "The image policy may already approve only the new version"


def deploy_version(
    harness: ScriptHarness, version: str, stage: str = ""
) -> subprocess.CompletedProcess[str]:
    """One deploy with a log of its own."""
    (harness.root / "commands.log").unlink(missing_ok=True)
    for name in ("platform-renders", "substrate-rendered"):
        (harness.root / name).unlink(missing_ok=True)
    harness.env.update({"IMAGE_TAG": version, "FAIL_STAGE": stage})
    return harness.run("deploy.sh", "deploy")


def seed_live_policy(harness: ScriptHarness, version: str, *previous: str) -> None:
    """The policy that a finished deploy of ``version`` left, or one that still has ``previous``."""
    values = harness.root / "seed.json"
    namespaces = ["agent-workloads", "ate-system"]
    namespaces += [f"{name}-unit" for name in ("platform", "provider", "substrate")]
    values.write_text(
        json.dumps(
            {
                "firstPartyImages": [f"ghcr.io/agent-director/unit:{version}"],
                "namespaces": namespaces,
                "previousImages": previous,
            }
        )
    )
    chart = harness.root / "charts/image-policy"
    rendered = subprocess.run(
        [
            *(harness.env["FAKE_REAL_HELM"], "template", "image-policy", str(chart)),
            *("-f", str(chart / "values-kind.yaml"), "-f", str(values)),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    (harness.root / "live-policy.yaml").write_text(rendered.stdout)


def test_a_first_install_approves_the_same_images_from_start_to_end(
    deployed: Deployed,
) -> None:
    # There is no earlier list to keep.
    assert installed_list(deployed.harness, "upgrade") == installed_list(
        deployed.harness, "final"
    )


def test_the_seeded_policy_is_the_one_that_a_finished_deploy_leaves(
    harness: ScriptHarness, deployed: Deployed
) -> None:
    """The upgrade tests start from this seed instead of running a first deploy."""
    seed_live_policy(harness, "local")
    seeded = (harness.root / "live-policy.yaml").read_text()
    assert seeded == (deployed.harness.root / "live-policy.yaml").read_text()


def test_an_upgrade_approves_both_versions_until_it_is_finished(
    harness: ScriptHarness,
) -> None:
    seed_live_policy(harness, "1.0.0")
    result = deploy_version(harness, "2.0.0")
    assert result.returncode == 0, result.stderr
    assert {OLD_IMAGE, NEW_IMAGE} <= installed_list(harness, "upgrade")
    assert NEW_IMAGE in installed_list(harness, "final")
    assert OLD_IMAGE not in installed_list(harness, "final")
    assert "The image policy" not in result.stderr


@pytest.mark.parametrize(
    "earlier", ["", "2.0.0"], ids=["first-install", "same-version"]
)
@pytest.mark.parametrize("stage", ["platform", "image-policy-final"])
def test_a_failed_deploy_that_kept_no_image_says_nothing_about_earlier_versions(
    harness: ScriptHarness, stage: str, earlier: str
) -> None:
    if earlier:
        seed_live_policy(harness, earlier)
    result = deploy_version(harness, "2.0.0", stage)
    assert result.returncode != 0
    assert "The image policy" not in result.stderr


@pytest.mark.parametrize(
    ("stage", "status", "approved"),
    [
        ("image-policy-final", 56, {OLD_IMAGE, NEW_IMAGE}),
        ("image-policy-all", 1, {NEW_IMAGE}),
    ],
)
def test_a_failure_of_the_last_policy_step_says_that_the_list_may_be_trimmed(
    harness: ScriptHarness, stage: str, status: int, approved: set[str]
) -> None:
    seed_live_policy(harness, "1.0.0")
    result = deploy_version(harness, "2.0.0", stage)
    assert result.returncode == status
    assert installed_list(harness) & {OLD_IMAGE, NEW_IMAGE} == approved
    last = result.stderr.splitlines()[-1]
    assert last.startswith(MAY_BE_TRIMMED)
    assert "run the deploy again" in last
    assert KEEPS_EARLIER not in result.stderr
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    "stage",
    [
        "controller",
        "platform",
        "sql",
        "substrate",
        "substrate-rollout",
        "image-policy-unused",
    ],
)
def test_an_unfinished_deploy_leaves_the_earlier_versions_approved(
    harness: ScriptHarness, stage: str
) -> None:
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    seed_live_policy(harness, "1.0.0")
    result = deploy_version(harness, "2.0.0", stage)
    assert result.returncode != 0
    assert len(policy_lines(harness, POLICY_UPGRADE)) == 1
    assert {OLD_IMAGE, NEW_IMAGE} <= installed_list(harness)
    line = result.stderr.splitlines()[-1]
    assert line.startswith(KEEPS_EARLIER)
    assert "run the deploy again to finish" in line
    assert "deploy the previous version to go back" in line
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    ("next_version", "kept", "dropped"),
    [("2.0.0", NEW_IMAGE, OLD_IMAGE), ("1.0.0", OLD_IMAGE, NEW_IMAGE)],
    ids=["finish", "go-back"],
)
def test_the_deploy_after_an_unfinished_one_trims_the_list_at_its_end(
    harness: ScriptHarness, next_version: str, kept: str, dropped: str
) -> None:
    seed_live_policy(harness, "2.0.0", OLD_IMAGE)
    assert deploy_version(harness, next_version, "platform").returncode == 48
    assert {OLD_IMAGE, NEW_IMAGE} <= installed_list(harness)
    assert deploy_version(harness, next_version).returncode == 0
    assert {OLD_IMAGE, NEW_IMAGE} <= installed_list(harness, "upgrade")
    assert kept in installed_list(harness)
    assert dropped not in installed_list(harness)


def test_a_live_list_that_cannot_be_read_stops_the_deploy_before_any_change(
    harness: ScriptHarness,
) -> None:
    seed_live_policy(harness, "1.0.0")
    live = harness.root / "live-policy.yaml"
    text = live.read_text()
    assert text.count("expression: \"['") == 1
    live.write_text(text.replace("expression: \"['", "expression: \"['x'] + ['"))
    result = deploy_version(harness, "2.0.0")
    assert result.returncode != 0
    assert "Repairing a manual change" in result.stderr
    assert cluster_changes(harness) == []
    assert deploy_leftovers(harness) == []


def test_the_generated_values_hold_the_tags_of_the_images_and_the_namespaces(
    deployed: Deployed,
) -> None:
    harness, capture = deployed.harness, deployed.policy_values
    assert yaml.safe_load(capture.read_text(encoding="utf-8")) == {
        "firstPartyImages": ["ghcr.io/agent-director/unit:local"],
        "namespaces": [
            "agent-workloads",
            "ate-system",
            "platform-unit",
            "provider-unit",
            "substrate-unit",
        ],
        "previousImages": [],
    }
    (local_list,) = policy_lines(harness, f"{POLICY_SCRIPT} local-list")
    assert local_list.split()[5:] == [
        "local-list",
        "--tag",
        "local",
        "--platform-namespace",
        "platform-unit",
        "--substrate-namespace",
        "substrate-unit",
        "--operator-namespace",
        "provider-unit",
    ]


def test_the_mock_namespace_is_covered_when_the_mock_is_on(
    mock_harness: ScriptHarness,
) -> None:
    capture = mock_harness.root / "generated-values.yaml"
    mock_harness.env["FAKE_IMAGE_POLICY_CAPTURE"] = str(capture)
    assert mock_harness.run("deploy.sh", "deploy").returncode == 0
    (local_list,) = policy_lines(mock_harness, f"{POLICY_SCRIPT} local-list")
    assert local_list.endswith(" --namespace mock-tailnet")
    listed = yaml.safe_load(capture.read_text(encoding="utf-8"))["namespaces"]
    assert "mock-tailnet" in listed


def test_the_real_charts_give_a_policy_that_covers_every_namespace_they_use(
    platform_chart_harness: ScriptHarness,
) -> None:
    harness = platform_chart_harness
    shutil.copytree(
        REPO_ROOT / "charts/agent-substrate", harness.root / "charts/agent-substrate"
    )
    harness.env["FAKE_HELM"] = harness.env["FAKE_REAL_HELM"]
    capture = harness.root / "generated-values.yaml"
    harness.env["FAKE_IMAGE_POLICY_CAPTURE"] = str(capture)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    listed = yaml.safe_load(capture.read_text(encoding="utf-8"))["namespaces"]
    assert listed == sorted(set(listed))
    assert set(listed) >= {
        "platform-unit",
        "substrate-unit",
        "provider-unit",
        "agent-workloads",
        "ate-system",
        "mock-tailnet",
    }
    assert "openshift-sandboxed-containers-operator" not in listed


@pytest.mark.parametrize("mock", ["false", "true"])
def test_a_failed_first_wait_stops_before_any_workload_command(
    harness: ScriptHarness, mock: str
) -> None:
    harness.env.update(
        {"FAIL_STAGE": "image-policy", "FAKE_RUSTFS_TLS": "true", "MOCK_TAILNET": mock}
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 1
    assert "the fake policy is not active" in result.stderr
    assert "image policy is not active" in result.stderr
    assert started_workloads(harness) == []
    # Only the reads that explain the failure come after the wait.
    after = harness.commands[harness.commands.index(" ".join(waits(harness)[0])) + 1 :]
    assert after[0] == status_reads(harness)[0]
    assert [line for line in after[1:] if " get events " not in line] == []
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []
    assert "Deployed" not in result.stdout
    assert "The image policy still" not in result.stderr


@pytest.mark.parametrize("events_status", ["0", "1"])
@pytest.mark.parametrize(
    ("stage", "status"),
    [("controller", 1), ("platform", 48), ("substrate", 52), ("image-policy-all", 1)],
)
def test_a_deploy_that_fails_after_the_first_wait_prints_the_status_of_the_policy(
    harness: ScriptHarness, stage: str, status: int, events_status: str
) -> None:
    harness.env.update(
        {
            "FAIL_STAGE": stage,
            "FAKE_RUSTFS_TLS": "true",
            "FAKE_EVENTS_STATUS": events_status,
        }
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == status
    (read,) = status_reads(harness)
    assert read == (
        "uv run --locked python tools/scripts/image_policy.py status --context kind-owned-unit"
        f" --kubeconfig {harness.root}/.cache/clusters/owned-unit/kubeconfig"
        " --release image-policy --kind"
    )
    explanation = result.stderr.index("The status of the image policy follows")
    assert explanation < result.stderr.index("approved-images: enforcing [Audit, Deny]")
    refused = "ReplicaSet refused-unit in namespace platform-unit lacks 1 pods"
    unread = "refused pods were not looked up"
    assert (refused in result.stderr) == (events_status == "0")
    assert (unread in result.stderr) == (events_status == "1")
    assert "enforcing [" not in result.stdout
    # The status is about the policy alone, so the events of other refusals come after it.
    events = result.stderr.index("replicaset/unit exceeded quota")
    assert result.stderr.index("covered namespaces: ") < events
    if stage == "platform":
        # The catch-up comes after it.
        (catch_up,) = substrate_upgrades(harness)
        assert harness.commands.index(read) < harness.commands.index(catch_up)
    assert deploy_leftovers(harness) == []


def test_a_successful_deploy_reads_no_status(deployed: Deployed) -> None:
    assert status_reads(deployed.harness) == []


def test_a_failed_policy_upgrade_stops_before_the_wait_and_any_workload(
    harness: ScriptHarness,
) -> None:
    harness.env.update(
        {"FAIL_STAGE": "image-policy-upgrade", "FAKE_RUSTFS_TLS": "true"}
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 56
    assert started_workloads(harness) == []
    assert not policy_lines(harness, POLICY_WAIT)
    # The status names a manual change, which is what makes such an upgrade fail.
    assert len(status_reads(harness)) == 1
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []


def test_a_failed_final_wait_fails_the_deploy_without_a_second_substrate_upgrade(
    harness: ScriptHarness,
) -> None:
    harness.env.update({"FAIL_STAGE": "image-policy-all", "FAKE_RUSTFS_TLS": "true"})
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 1
    assert "the fake policy is not active" in result.stderr
    assert "Deployed" not in result.stdout
    assert len(substrate_upgrades(harness)) == 1
    assert "--all" in waits(harness)[-1]
    # Everything runs the new version by now, and the list is already trimmed.
    assert len(policy_lines(harness, POLICY_UPGRADE)) == 2
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    "stage",
    [
        "image-policy-check",
        "platform-render",
        "substrate-render-first",
        "substrate-render-second",
    ],
)
def test_a_failed_check_or_render_changes_nothing_in_the_cluster(
    harness: ScriptHarness, stage: str
) -> None:
    harness.env.update({"FAIL_STAGE": stage, "FAKE_RUSTFS_TLS": "true"})
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert cluster_changes(harness) == []
    assert not policy_lines(harness, POLICY_WAIT)
    assert deploy_leftovers(harness) == []
    assert substrate_upgrades(harness) == []


def test_an_own_image_with_another_tag_is_refused_before_any_change(
    platform_chart_harness: ScriptHarness,
) -> None:
    harness = platform_chart_harness
    old = "ghcr.io/agent-director/vikunja:old"
    deploy = ("deploy.sh", "deploy", "--", "--set", "vikunja.image.tag=old")
    result = harness.run(*deploy)
    assert result.returncode != 0
    assert f"not on the list: {old};" in result.stderr
    assert cluster_changes(harness) == []
    assert deploy_leftovers(harness) == []
    caller = harness.root / "caller-policy.yaml"
    caller.write_text(f"additionalImages: [{old}]\n")
    harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    result = harness.run(*deploy)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("tag", ["global", "ateapi"])
def test_a_substrate_tag_of_the_caller_is_checked_as_the_upgrade_uses_it(
    substrate_chart_harness: ScriptHarness, tag: str
) -> None:
    """The caller's file comes after the generated one in the upgrade, so its tag counts."""
    harness = substrate_chart_harness
    values = harness.root / "substrate-values.yaml"
    values.write_text(f"{tag}: {{image: {{tag: old}}}}\n")
    harness.env["SUBSTRATE_VALUES"] = str(values)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "ghcr.io/agent-director/ateapi:old" in result.stderr
    assert cluster_changes(harness) == []


def test_an_interrupted_first_wait_installs_nothing_else_and_removes_the_files(
    harness: ScriptHarness,
) -> None:
    pid_file = harness.root / "wait.pid"
    harness.env["FAKE_IMAGE_POLICY_PID_FILE"] = str(pid_file)
    harness.env["FAKE_RUSTFS_TLS"] = "true"
    interrupt_deploy(harness, pid_file, signal.SIGTERM, child_signum=signal.SIGKILL)
    assert status_reads(harness) == []
    assert started_workloads(harness) == []
    assert substrate_upgrades(harness) == []
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    "stage",
    ["image-policy", "image-policy-all", "image-policy-check", "platform", "sql"],
)
def test_the_generated_list_never_outlives_a_failed_deploy(
    harness: ScriptHarness, stage: str
) -> None:
    harness.env["FAIL_STAGE"] = stage
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert deploy_leftovers(harness) == []


@pytest.mark.parametrize(
    "path", ["caller.yaml", "./caller.yaml", "~/caller.yaml", "$HOME/caller.yaml"]
)
def test_a_relative_policy_values_path_is_refused_before_any_tool(
    harness: ScriptHarness, path: str
) -> None:
    (harness.root / "caller.yaml").write_text("additionalImages: []\n")
    harness.env["IMAGE_POLICY_VALUES"] = path
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "IMAGE_POLICY_VALUES must be an absolute path" in result.stderr
    assert harness.commands == []


def test_a_missing_or_unusable_policy_values_file_is_refused_before_any_tool(
    harness: ScriptHarness,
) -> None:
    directory = harness.root / "a-directory"
    directory.mkdir()
    for path in (harness.root / "missing.yaml", directory):
        harness.env["IMAGE_POLICY_VALUES"] = str(path)
        result = harness.run("deploy.sh", "deploy")
        assert result.returncode != 0
        assert "IMAGE_POLICY_VALUES must name a readable file" in result.stderr
        assert harness.commands == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_an_unreadable_policy_values_file_is_refused_before_any_tool(
    harness: ScriptHarness,
) -> None:
    caller = harness.root / "caller.yaml"
    caller.write_text("additionalImages: []\n")
    caller.chmod(0)
    harness.env["IMAGE_POLICY_VALUES"] = str(caller)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "IMAGE_POLICY_VALUES must name a readable file" in result.stderr
    assert harness.commands == []


@pytest.mark.parametrize("value", ["", "false"])
def test_a_deploy_without_a_cluster_name_needs_the_tag_switch(
    harness: ScriptHarness, value: str
) -> None:
    harness.env.update({"CLUSTER_NAME": "", "KUBE_CONTEXT": "prod-cluster"})
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = value
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "IMAGE_POLICY_ALLOW_TAGS=true" in result.stderr
    assert "mutable tags" in result.stderr
    assert harness.commands == []


def test_the_tag_switch_lets_a_deploy_without_a_cluster_name_go_on_and_warns(
    harness: ScriptHarness,
) -> None:
    harness.env.update({"CLUSTER_NAME": "", "KUBE_CONTEXT": "prod-cluster"})
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = "true"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert "holds mutable tags" in result.stderr
    assert policy_lines(harness, POLICY_UPGRADE)


def test_a_kind_cluster_needs_no_tag_switch_and_no_warning(deployed: Deployed) -> None:
    assert "mutable tags" not in deployed.result.stderr


@pytest.mark.parametrize("value", ["yes", "TRUE", "True", "1", "on", " true"])
def test_any_other_tag_switch_value_is_refused_before_any_tool(
    harness: ScriptHarness, value: str
) -> None:
    harness.env["IMAGE_POLICY_ALLOW_TAGS"] = value
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "IMAGE_POLICY_ALLOW_TAGS must be true or false" in result.stderr
    assert harness.commands == []


@pytest.mark.parametrize("name", ["IMAGE_POLICY_VALUES", "IMAGE_POLICY_ALLOW_TAGS"])
def test_dotenv_cannot_set_the_policy_variables(
    harness: ScriptHarness, name: str
) -> None:
    (harness.root / ".env").write_text(f"export {name}=true\n", encoding="utf-8")
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert f"forbidden in .env: {name}" in result.stderr
    assert cluster_changes(harness) == []


def test_help_names_the_policy_variables(harness: ScriptHarness) -> None:
    result = harness.run("deploy.sh", "--help")
    assert result.returncode == 0
    assert "IMAGE_POLICY_VALUES" in result.stdout
    assert "IMAGE_POLICY_ALLOW_TAGS" in result.stdout
    assert harness.commands == []


# --- Is the live rule for Temporal's tokens the installed one? ----------------------------

SAME, DIFFERENT, CANNOT_READ = 0, 10, 11
NO_DEPLOYED_REVISION = (
    "cannot read: no deployed revision in the history of release unit-release; "
    "after a failed rollback, deploy again first\n"
)
TOKEN_POLICY = "ValidatingAdmissionPolicy"
TOKEN_BINDING = "ValidatingAdmissionPolicyBinding"
# A cluster and its Helm release as one JSON file. Like the API server, `create --dry-run=server` fills in defaults and
# refuses a name that exists; like kubectl, every `create` fails for a kind that the cluster does not have.
FAKE_RULE_TOOLS = r"""
import json
import os
import subprocess
import sys

import yaml

assert sys.argv[1:3] == ["exec", "--"]
tool, *arguments = sys.argv[3:]
if tool == "jq":
    sys.exit(subprocess.run([tool, *arguments]).returncode)
with open(os.environ["FAKE_CLUSTER"]) as file:
    cluster = json.load(file)
with open(os.environ["FAKE_LOG"], "a") as file:
    file.write(json.dumps([tool, *arguments]) + "\n")
command = " ".join([tool, *arguments])
if any(text in command for text in cluster["fails"]):
    sys.exit("Unable to connect to the server: dial tcp 10.0.0.1:6443: i/o timeout")


def option(name):
    return arguments[arguments.index(name) + 1]


KINDS = ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")
if tool == "helm":
    assert option("--kube-context") == "unit-context"
    assert not [name for name in os.environ if name.startswith("HELM_KUBE")]
    assert option("--namespace") == "unit-namespace"
    assert "unit-release" in arguments
    if arguments[0] == "history":
        history = [
            {"revision": index, "status": item["status"]}
            for index, item in enumerate(cluster["revisions"], start=1)
        ]
        print(json.dumps(history))
    else:
        assert arguments[:2] == ["get", "manifest"]
        print(cluster["revisions"][int(option("--revision")) - 1]["manifest"])
    sys.exit()
assert tool == "kubectl" and option("--context") == "unit-context"
if "get" in arguments:
    assert "--ignore-not-found" in arguments
    kind = next(kind for kind in KINDS if kind.lower() == option("get"))
    found = cluster["live"].get(kind)
    if found is not None and found["metadata"]["name"] == arguments[arguments.index("get") + 2]:
        print(json.dumps(found))
    sys.exit()
assert "create" in arguments
dry_run = next(item for item in arguments if item.startswith("--dry-run="))
text = sys.stdin.read().strip()
# kubectl reads YAML documents, or JSON objects that follow each other without a separator, and prints such objects.
if text.startswith("{"):
    text = "\n---\n".join(text.splitlines())
documents = [item for item in yaml.safe_load_all(text) if item]
if not documents:
    sys.exit("error: no objects passed to create")
for document in documents:
    if document["kind"] not in KINDS:
        sys.exit(f'error: no matches for kind "{document["kind"]}"')
    if dry_run == "--dry-run=server":
        if any(item["metadata"]["name"] == document["metadata"]["name"] for item in cluster["live"].values()):
            sys.exit("Error from server (AlreadyExists)")
        document["spec"].setdefault("matchPolicyDefault", "Equivalent")
        document["metadata"]["uid"] = "made-by-the-server"
for document in documents:
    print(json.dumps(document, indent=4))
"""


class RuleCheck:
    """``check-token-rule.sh`` against a release of the real chart, whose rule is live and unchanged at first."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        scripts = directory / "tools/scripts"
        scripts.mkdir(parents=True)
        shutil.copy(REPO_ROOT / "tools/scripts/check-token-rule.sh", scripts)
        (directory / "bin").mkdir()
        fake = directory / "bin/mise"
        fake.write_text(f"#!{sys.executable}\n{FAKE_RULE_TOOLS}", encoding="utf-8")
        fake.chmod(0o755)
        self.manifest = self.render()
        self.name = self.rule(self.manifest)[TOKEN_POLICY]["metadata"]["name"]
        self.cluster: dict[str, Any] = {
            "fails": [],
            "revisions": [{"status": "deployed", "manifest": self.manifest}],
            "live": self.live(self.manifest),
        }

    @staticmethod
    def render(**settings: str | int | bool | None) -> str:
        result = helm_template(REPO_ROOT / "charts/platform", settings)
        assert result.returncode == 0, result.stderr
        # A kind that no cluster here knows, as a custom resource whose operator is gone, and a text that looks like a rule.
        # They come first, so that the manifest can also end with the rule.
        return (
            "---\napiVersion: example.dev/v1\nkind: Unknown\nmetadata:\n  name: x\n"
            "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
            "data:\n  text: |\n    ---\n    kind: ValidatingAdmissionPolicy\n"
        ) + result.stdout

    @staticmethod
    def rule(manifest: str) -> dict[str, dict[str, Any]]:
        return {
            item["kind"]: item
            for item in yaml.safe_load_all(manifest)
            if item and item["kind"] in (TOKEN_POLICY, TOKEN_BINDING)
        }

    @classmethod
    def live(cls, manifest: str) -> dict[str, dict[str, Any]]:
        rule = cls.rule(manifest)
        for item in rule.values():
            item["spec"]["matchPolicyDefault"] = "Equivalent"
            item["metadata"]["resourceVersion"] = "7"
        return rule

    def run(
        self, *arguments: str, **environment: str
    ) -> subprocess.CompletedProcess[str]:
        (self.directory / "cluster.json").write_text(json.dumps(self.cluster))
        return subprocess.run(
            [
                "/bin/bash",
                str(self.directory / "tools/scripts/check-token-rule.sh"),
                *(
                    arguments
                    or ("unit-context", "unit-release", "unit-namespace", self.name)
                ),
            ],
            env={
                **os.environ,
                "PATH": f"{self.directory / 'bin'}:{os.environ['PATH']}",
                **environment,
                "FAKE_CLUSTER": str(self.directory / "cluster.json"),
                "FAKE_LOG": str(self.directory / "log"),
            },
            capture_output=True,
            text=True,
            check=False,
        )

    @property
    def commands(self) -> list[list[str]]:
        log = self.directory / "log"
        return [json.loads(line) for line in log.read_text().splitlines()]


@pytest.fixture
def rule_check(tmp_path: Path) -> RuleCheck:
    return RuleCheck(tmp_path)


@pytest.mark.parametrize(
    "environment",
    [{}, {"HELM_KUBEAPISERVER": "https://other.example", "HELM_KUBETOKEN": "x"}],
    ids=["plain", "helm-variables"],
)
def test_token_rule_check_says_same_and_changes_nothing(
    rule_check: RuleCheck, environment: dict[str, str]
) -> None:
    result = rule_check.run(**environment)
    assert (result.returncode, result.stderr) == (SAME, "")
    assert result.stdout == (
        f"same: {rule_check.name} is the rule of revision 1 of release unit-release\n"
    )
    for command in rule_check.commands:
        # An API server that never answers must not hang the caller.
        assert command[0] == "helm" or "--request-timeout=15s" in command
        dry_run = {"--dry-run=client", "--dry-run=server"} & set(command)
        assert command[0] == "helm" or "get" in command or dry_run, command


@pytest.mark.parametrize(
    ("kind", "path", "value"),
    [
        (TOKEN_POLICY, "failurePolicy", "Ignore"),
        (TOKEN_POLICY, "matchConditions", []),
        (TOKEN_BINDING, "validationActions", ["Audit"]),
        (TOKEN_BINDING, "matchResources", {"namespaceSelector": {}}),
    ],
)
def test_token_rule_check_names_the_object_whose_spec_differs(
    rule_check: RuleCheck, kind: str, path: str, value: object
) -> None:
    rule_check.cluster["live"][kind]["spec"][path] = value
    result = rule_check.run()
    assert result.returncode == DIFFERENT, result.stderr
    assert result.stdout == (
        f"different: {kind}/{rule_check.name} is not the one of release unit-release\n"
    )


@pytest.mark.parametrize(
    "missing",
    [(TOKEN_POLICY,), (TOKEN_BINDING,), (TOKEN_POLICY, TOKEN_BINDING)],
    ids=["policy", "binding", "both"],
)
def test_token_rule_check_names_every_missing_object(
    rule_check: RuleCheck, missing: tuple[str, ...]
) -> None:
    for kind in missing:
        del rule_check.cluster["live"][kind]
    result = rule_check.run()
    assert result.returncode == DIFFERENT, result.stderr
    assert result.stdout.splitlines() == [
        f"different: {kind}/{rule_check.name} is missing" for kind in missing
    ]


@pytest.mark.parametrize(
    ("failing", "reason"),
    [
        ("get validatingadmissionpolicy ", "the policy {name} in the cluster"),
        ("get validatingadmissionpolicybinding ", "the binding {name} in the cluster"),
        ("helm history", "the history of release unit-release"),
        ("helm get manifest", "revision 1 of release unit-release"),
        ("--dry-run=client", "the rule in revision 1 of release unit-release"),
        (
            "--dry-run=server",
            "no dry run of the rule in revision 1 of release unit-release",
        ),
        ("", "the policy {name} in the cluster"),
    ],
)
def test_token_rule_check_never_calls_a_failed_read_a_difference(
    rule_check: RuleCheck, failing: str, reason: str
) -> None:
    # Both objects are gone as well, which is only known once the cluster has answered.
    rule_check.cluster |= {"fails": [failing], "live": {}}
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == f"cannot read: {reason.format(name=rule_check.name)}\n"
    assert "i/o timeout" in result.stderr


def test_token_rule_check_does_not_go_on_without_a_revision_that_it_cannot_read(
    rule_check: RuleCheck,
) -> None:
    """The live rule is that of the first revision, so a comparison with the second alone would call it different."""
    newer = RuleCheck.render(**{"temporal.access.generation": 2})
    rule_check.cluster["revisions"].append({"status": "failed", "manifest": newer})
    assert rule_check.run().returncode == SAME
    rule_check.cluster["fails"] = ["--revision 1"]
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == "cannot read: revision 1 of release unit-release\n"


def test_token_rule_check_cannot_read_an_empty_history(rule_check: RuleCheck) -> None:
    rule_check.cluster |= {"revisions": [], "live": {}}
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == NO_DEPLOYED_REVISION


def test_token_rule_check_cannot_compare_a_release_without_the_rule(
    rule_check: RuleCheck,
) -> None:
    reason = "cannot read: release unit-release holds no ValidatingAdmissionPolicy"
    without = RuleCheck.render(
        **{"temporal.enabled": False, "temporalDev.enabled": True}
    )
    rule_check.cluster |= {
        "revisions": [{"status": "deployed", "manifest": without}],
        "live": {},
    }
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == f"{reason} named {rule_check.name}\n"
    # Another rule in the release does not count.
    rule_check.cluster["revisions"][0]["manifest"] = rule_check.manifest
    result = rule_check.run("unit-context", "unit-release", "unit-namespace", "other")
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == f"{reason} named other\n"


@pytest.mark.parametrize("kind", [TOKEN_POLICY, TOKEN_BINDING])
def test_token_rule_check_needs_both_objects_in_the_release(
    rule_check: RuleCheck, kind: str
) -> None:
    """A release that lost one of them would otherwise agree with a cluster that lost it too."""
    documents = [
        item
        for item in yaml.safe_load_all(rule_check.manifest)
        if item and item["kind"] != kind
    ]
    rule_check.cluster["revisions"][0]["manifest"] = yaml.safe_dump_all(documents)
    del rule_check.cluster["live"][kind]
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert "does not hold exactly one policy and one binding" in result.stdout


@pytest.mark.parametrize("kind", [TOKEN_POLICY, TOKEN_BINDING])
def test_token_rule_check_refuses_duplicate_objects_in_the_release(
    rule_check: RuleCheck, kind: str
) -> None:
    """A revision with two policies or two bindings of the same name is ambiguous."""
    documents = [item for item in yaml.safe_load_all(rule_check.manifest) if item]
    duplicate = next(
        item
        for item in documents
        if item["kind"] == kind and item["metadata"]["name"] == rule_check.name
    )
    documents.append(duplicate)
    rule_check.cluster["revisions"][0]["manifest"] = yaml.safe_dump_all(documents)
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert "does not hold exactly one policy and one binding" in result.stdout


def test_token_rule_check_reads_a_rule_at_the_end_of_the_manifest(
    rule_check: RuleCheck,
) -> None:
    documents = [item for item in yaml.safe_load_all(rule_check.manifest) if item]
    # The binding comes first here, unlike in the chart.
    order = (TOKEN_BINDING, TOKEN_POLICY)
    documents.sort(
        key=lambda item: order.index(item["kind"]) if item["kind"] in order else -1
    )
    assert [item["kind"] for item in documents[-2:]] == list(order)
    rule_check.cluster["revisions"][0]["manifest"] = yaml.safe_dump_all(documents)
    assert rule_check.run().returncode == SAME


def test_token_rule_check_accepts_every_rule_since_the_last_successful_deploy(
    rule_check: RuleCheck,
) -> None:
    newer = RuleCheck.render(**{"temporal.access.generation": 2})
    newest = RuleCheck.render(**{"temporal.access.generation": 3})
    assert rule_check.name in newer and rule_check.name in newest
    rule_check.cluster["revisions"] = [
        {"status": "superseded", "manifest": RuleCheck.render()},
        {"status": "deployed", "manifest": rule_check.manifest},
        {"status": "failed", "manifest": newer},
        # An upgrade that was interrupted.
        {"status": "pending-upgrade", "manifest": newest},
    ]
    for manifest, revision in ((rule_check.manifest, 2), (newer, 3), (newest, 4)):
        rule_check.cluster["live"] = RuleCheck.live(manifest)
        result = rule_check.run()
        assert result.returncode == SAME, result.stdout
        assert f"revision {revision} " in result.stdout
    # An older revision than the deployed one does not count.
    superseded = rule_check.cluster["revisions"][0]["manifest"]
    rule_check.cluster["live"] = RuleCheck.live(superseded)
    assert rule_check.run().returncode == DIFFERENT
    # After a successful upgrade the older rule is a difference, even if Helm could not mark its revision as superseded.
    rule_check.cluster["revisions"][3]["status"] = "deployed"
    rule_check.cluster["live"] = RuleCheck.live(rule_check.manifest)
    for status in ("deployed", "superseded"):
        rule_check.cluster["revisions"][1]["status"] = status
        assert rule_check.run().returncode == DIFFERENT


@pytest.mark.parametrize(
    "statuses",
    [
        ("superseded", "superseded", "failed"),
        # A second failed rollback supersedes the first one, which never was installed.
        ("superseded", "superseded", "superseded", "failed"),
        ("failed", "superseded", "failed"),
    ],
    ids=["rollback", "two-rollbacks", "never-installed"],
)
def test_token_rule_check_gives_no_answer_after_a_failed_rollback(
    rule_check: RuleCheck, statuses: tuple[str, ...]
) -> None:
    """Helm may then mark no revision as deployed. A guess could blame a whole rule or accept an old one."""
    rule_check.cluster["revisions"] = [
        {"status": status, "manifest": rule_check.manifest} for status in statuses
    ]
    result = rule_check.run()
    assert result.returncode == CANNOT_READ, result.stderr
    assert result.stdout == NO_DEPLOYED_REVISION


def test_token_rule_check_accepts_every_failed_install(rule_check: RuleCheck) -> None:
    newer = RuleCheck.render(**{"temporal.access.generation": 2})
    rule_check.cluster["revisions"] = [
        {"status": "failed", "manifest": manifest}
        for manifest in (rule_check.manifest, newer)
    ]
    for manifest in (rule_check.manifest, newer):
        rule_check.cluster["live"] = RuleCheck.live(manifest)
        assert rule_check.run().returncode == SAME


def test_token_rule_check_never_blames_an_object_of_an_accepted_revision(
    rule_check: RuleCheck,
) -> None:
    documents = [item for item in yaml.safe_load_all(rule_check.manifest) if item]
    (binding,) = (item for item in documents if item["kind"] == TOKEN_BINDING)
    binding["spec"]["validationActions"] = ["Deny"]
    newer = yaml.safe_dump_all(documents).replace("/g1-", "/g2-")
    rule_check.cluster["revisions"].append({"status": "failed", "manifest": newer})
    # The policy is that of the deployed revision, and the binding that of the failed one.
    rule_check.cluster["live"][TOKEN_BINDING] = RuleCheck.live(newer)[TOKEN_BINDING]
    result = rule_check.run()
    assert result.returncode == DIFFERENT, result.stderr
    assert result.stdout == (
        f"different: the policy and the binding {rule_check.name} belong to different "
        "revisions of release unit-release\n"
    )
    del rule_check.cluster["live"][TOKEN_BINDING]
    result = rule_check.run()
    assert result.returncode == DIFFERENT, result.stderr
    assert result.stdout == f"different: {TOKEN_BINDING}/{rule_check.name} is missing\n"


def test_token_rule_check_compares_with_the_last_rule_when_a_later_release_has_none(
    rule_check: RuleCheck,
) -> None:
    without = RuleCheck.render(
        **{"temporal.enabled": False, "temporalDev.enabled": True}
    )
    rule_check.cluster["revisions"].append({"status": "failed", "manifest": without})
    assert rule_check.run().returncode == SAME
    del rule_check.cluster["live"][TOKEN_BINDING]
    result = rule_check.run()
    assert result.returncode == DIFFERENT, result.stderr
    assert result.stdout == f"different: {TOKEN_BINDING}/{rule_check.name} is missing\n"


def _secret_values(manifest: str) -> set[str]:
    candidates: list[str] = []
    for item in yaml.safe_load_all(manifest):
        if not item or item["kind"] != "Secret":
            continue
        for value in item.get("data", {}).values():
            raw = str(value)
            candidates.append(raw)
            candidates.append(base64.b64decode(raw).decode("utf-8", errors="ignore"))
        candidates.extend(str(value) for value in item.get("stringData", {}).values())
    return {value for value in candidates if len(value) > 8}


def test_token_rule_check_prints_nothing_else_of_the_release(
    rule_check: RuleCheck,
) -> None:
    """The manifest holds the release's Secrets."""
    secrets_of_release = _secret_values(rule_check.manifest)
    assert secrets_of_release
    # No fake command contains the first text.
    for failing, expected_code in (
        ("nothing fails", SAME),
        ("--dry-run=client", CANNOT_READ),
        ("--dry-run=server", CANNOT_READ),
    ):
        rule_check.cluster["fails"] = [failing]
        result = rule_check.run()
        assert result.returncode == expected_code, result.stdout + result.stderr
        if expected_code == CANNOT_READ:
            assert result.stdout.startswith("cannot read: "), result.stdout
        leaked = [
            value
            for value in secrets_of_release
            if value in result.stdout + result.stderr
        ]
        assert not leaked


@pytest.mark.parametrize(
    "arguments",
    [
        ("context",),
        ("a",) * 5,
        # kubectl takes an empty context for the current one.
        ("", "release", "namespace", "name"),
        ("context", "", "namespace", "name"),
        ("context", "release", "", "name"),
        ("context", "release", "namespace", ""),
        # Leading dashes would be parsed as flags by kubectl or helm.
        ("-context", "release", "namespace", "name"),
        ("context", "--release", "namespace", "name"),
        ("context", "release", "-n", "name"),
        ("context", "release", "namespace", "--all-namespaces"),
        # Help flags with extra arguments must not silently exit 0.
        ("--help", "extra"),
        ("-h", "release", "namespace", "name"),
        ("--help", "release", "namespace", "name"),
    ],
)
def test_token_rule_check_needs_an_explicit_target(
    rule_check: RuleCheck, arguments: tuple[str, ...]
) -> None:
    result = rule_check.run(*arguments)
    assert result.returncode == 2
    assert result.stderr.startswith("Usage: ")
    assert not (rule_check.directory / "log").exists()


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_token_rule_check_explains_itself(rule_check: RuleCheck, flag: str) -> None:
    result = rule_check.run(flag)
    assert (result.returncode, result.stderr) == (0, "")
    assert "(10)" in result.stdout and "(11)" in result.stdout
    assert not (rule_check.directory / "log").exists()


REMEMBERED_TOKEN_RULE_LINE = (
    "The token rule was not whole before this deploy: "
    "change temporal.access.generation in a second deploy."
)


def _seed_installed_token_rule(
    harness: ScriptHarness,
    *,
    rule_name: str = "release-unit-temporal-tokens-0123456789",
    live_policy_spec: dict[str, Any] | None = None,
    live_binding_spec: dict[str, Any] | None = None,
    include_policy_in_release: bool = True,
) -> None:
    docs = [
        doc
        for doc in yaml.safe_load_all(
            Path(harness.env["FAKE_PLATFORM_MANIFEST"]).read_text(encoding="utf-8")
        )
        if isinstance(doc, dict)
    ]
    if not include_policy_in_release:
        docs = [
            doc
            for doc in docs
            if doc.get("kind")
            not in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")
        ]
    else:
        for doc in docs:
            if doc.get("kind") == "ValidatingAdmissionPolicy":
                doc["metadata"]["name"] = rule_name
            elif doc.get("kind") == "ValidatingAdmissionPolicyBinding":
                doc["metadata"]["name"] = rule_name
                doc["spec"]["policyName"] = rule_name
    manifest = yaml.safe_dump_all(docs, sort_keys=False)
    (harness.root / "installed-platform-manifest.yaml").write_text(
        manifest, encoding="utf-8"
    )
    (harness.root / "platform-manifest-rev-1.yaml").write_text(
        manifest, encoding="utf-8"
    )
    (harness.root / "platform-history.json").write_text(
        json.dumps([{"revision": 1, "status": "deployed"}]), encoding="utf-8"
    )
    if live_policy_spec is not None:
        (harness.root / "live-token-policy.json").write_text(
            json.dumps(
                {
                    "kind": "ValidatingAdmissionPolicy",
                    "metadata": {"name": rule_name},
                    "spec": live_policy_spec,
                }
            ),
            encoding="utf-8",
        )
    if live_binding_spec is not None:
        (harness.root / "live-token-binding.json").write_text(
            json.dumps(
                {
                    "kind": "ValidatingAdmissionPolicyBinding",
                    "metadata": {"name": rule_name},
                    "spec": live_binding_spec,
                }
            ),
            encoding="utf-8",
        )


def _last_stderr_line(stderr: str) -> str:
    lines = [line for line in stderr.splitlines() if line.strip()]
    return lines[-1] if lines else ""


def _seed_healthy_token_rule(
    harness: ScriptHarness,
    *,
    rule_name: str = "release-unit-temporal-tokens-0123456789",
) -> None:
    _seed_installed_token_rule(
        harness,
        rule_name=rule_name,
        live_policy_spec={"failurePolicy": "Fail"},
        live_binding_spec={
            "policyName": rule_name,
            "validationActions": ["Deny", "Audit"],
        },
    )


def _run_deploy_and_sigterm(
    harness: ScriptHarness, pid_file: Path, extra_env: dict[str, str]
) -> tuple[int, str]:
    proc = subprocess.Popen(
        ["bash", str(harness.root / "tools/scripts/deploy.sh"), "deploy"],
        cwd=harness.root,
        env={**harness.env, **extra_env},
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        deadline = time.monotonic() + 60
        while (
            not pid_file.exists()
            and proc.poll() is None
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        if not pid_file.exists():
            os.killpg(proc.pid, signal.SIGKILL)
            _, stderr = proc.communicate(timeout=10)
            raise AssertionError(
                f"{pid_file.name} never appeared (rc={proc.returncode}): {stderr}"
            )
        os.killpg(proc.pid, signal.SIGTERM)
        _, stderr = proc.communicate(timeout=20)
        assert proc.returncode is not None
        return proc.returncode, stderr
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)


@pytest.mark.parametrize(
    ("slices", "expected_cidrs", "expected_port"),
    [
        ([{"endpoints": [{"addresses": ["172.18.0.2"]}]}], ["172.18.0.2/32"], None),
        (
            [{"endpoints": [{"addresses": ["172.18.0.2", "172.18.0.3"]}]}],
            ["172.18.0.2/32", "172.18.0.3/32"],
            None,
        ),
        (
            [
                {"endpoints": [{"addresses": ["172.18.0.2"]}]},
                {"endpoints": [{"addresses": ["172.18.0.2", "172.18.0.3"]}]},
            ],
            ["172.18.0.2/32", "172.18.0.3/32"],
            None,
        ),
        (
            [{"endpoints": [{"addresses": ["fd00:10:96::1"]}]}],
            ["fd00:10:96::1/128"],
            None,
        ),
        (
            [
                {
                    "ports": [{"name": "https", "port": 443, "protocol": "TCP"}],
                    "endpoints": [{"addresses": ["10.0.0.1"]}],
                }
            ],
            ["10.0.0.1/32"],
            443,
        ),
    ],
    ids=["one-ipv4", "two-ipv4", "dedup-across-slices", "ipv6", "custom-port-443"],
)
def test_deploy_kube_api_server_cidrs_discovery(
    harness: ScriptHarness,
    slices: list[dict[str, Any]],
    expected_cidrs: list[str],
    expected_port: int | None,
) -> None:
    harness.env["FAKE_KUBE_API_ENDPOINTSLICES"] = json.dumps({"items": slices})
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    compact = json.dumps(expected_cidrs, separators=(",", ":"))
    expected_arg = f"networkPolicy.kubeApiServer.cidrs={compact}"
    platform_upgrades = [
        cmd
        for cmd in harness.commands
        if cmd.startswith("helm upgrade --install release-unit charts/platform ")
    ]
    assert len(platform_upgrades) == 1
    assert expected_arg in platform_upgrades[0]
    if expected_port is not None:
        assert (
            f"networkPolicy.kubeApiServer.port={expected_port}" in platform_upgrades[0]
        )
    else:
        assert "networkPolicy.kubeApiServer.port=" not in platform_upgrades[0]


def test_deploy_respects_kube_api_server_cidrs_in_deploy_values(
    harness: ScriptHarness, tmp_path: Path
) -> None:
    override = tmp_path / "override.yaml"
    override.write_text(
        "---\nnetworkPolicy:\n  kubeApiServer:\n    cidrs:\n      - 10.20.30.40/32\n---\n",
        encoding="utf-8",
    )
    harness.env["DEPLOY_VALUES"] = str(override)
    harness.env["FAKE_KUBE_API_ENDPOINTSLICES"] = json.dumps(
        {
            "items": [
                {
                    "ports": [{"name": "https", "port": 443, "protocol": "TCP"}],
                    "endpoints": [{"addresses": ["10.0.0.1"]}],
                }
            ]
        }
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    platform_upgrades = [
        cmd
        for cmd in harness.commands
        if cmd.startswith("helm upgrade --install release-unit charts/platform ")
    ]
    assert len(platform_upgrades) == 1
    assert "networkPolicy.kubeApiServer.cidrs=" not in platform_upgrades[0]
    assert "networkPolicy.kubeApiServer.port=443" in platform_upgrades[0]
    assert f"-f {override}" in platform_upgrades[0]

    # When cidrs is provided, an EndpointSlice lookup failure falls back to default port 6443.
    harness.env["FAIL_STAGE"] = "endpointslice"
    fallback = harness.run("deploy.sh", "deploy")
    assert fallback.returncode == 0, fallback.stderr

    # Multi-doc last-document-wins: doc 2 clearing cidrs: [] re-enables discovery.
    harness.env.pop("FAIL_STAGE", None)
    override.write_text(
        "---\nnetworkPolicy:\n  kubeApiServer:\n    cidrs:\n      - 10.20.30.40/32\n"
        "---\nnetworkPolicy:\n  kubeApiServer:\n    cidrs: []\n",
        encoding="utf-8",
    )
    cleared = harness.run("deploy.sh", "deploy")
    assert cleared.returncode == 0, cleared.stderr
    cleared_upgrades = [
        cmd
        for cmd in harness.commands
        if cmd.startswith("helm upgrade --install release-unit charts/platform ")
    ]
    assert 'networkPolicy.kubeApiServer.cidrs=["10.0.0.1/32"]' in cleared_upgrades[-1]


@pytest.mark.parametrize(
    ("env_updates", "expected_error"),
    [
        (
            {"FAKE_KUBE_API_ENDPOINTSLICES": json.dumps({"items": []})},
            "networkPolicy.kubeApiServer.cidrs",
        ),
        (
            {
                "FAKE_KUBE_API_ENDPOINTSLICES": json.dumps(
                    {"items": [{"endpoints": [{"addresses": ["not-an-ip"]}]}]}
                )
            },
            "networkPolicy.kubeApiServer.cidrs",
        ),
        (
            {"FAIL_STAGE": "endpointslice"},
            "EndpointSlices of Service kubernetes",
        ),
    ],
    ids=["empty-slices", "malformed-ip", "kubectl-get-failure"],
)
def test_deploy_kube_api_server_cidrs_failure_cases(
    harness: ScriptHarness,
    env_updates: dict[str, str],
    expected_error: str,
) -> None:
    harness.env.update(env_updates)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert expected_error in result.stderr


def test_deploy_token_rule_no_release_and_no_rule_in_release(
    harness: ScriptHarness,
) -> None:
    first = harness.run("deploy.sh", "deploy")
    assert first.returncode == 0, first.stderr
    assert "First deploy with the token rule" in first.stderr

    _seed_installed_token_rule(harness, include_policy_in_release=False)
    second = harness.run("deploy.sh", "deploy")
    assert second.returncode == 0, second.stderr
    assert "First deploy with the token rule" in second.stderr


def test_deploy_token_rule_same_before_and_after(harness: ScriptHarness) -> None:
    _seed_healthy_token_rule(harness)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert REMEMBERED_TOKEN_RULE_LINE not in result.stderr


def test_deploy_token_rule_changed_name_override_is_not_different(
    harness: ScriptHarness,
) -> None:
    _seed_healthy_token_rule(harness, rule_name="custom-temporal-tokens-aaaaaaaaaa")
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    assert REMEMBERED_TOKEN_RULE_LINE not in result.stderr


@pytest.mark.parametrize(
    ("case", "live_policy", "live_binding", "fail_stage"),
    [
        ("different-before", {"failurePolicy": "Ignore"}, None, ""),
        ("both-deleted-before", None, None, ""),
        ("cannot-read-before", {"failurePolicy": "Fail"}, None, "installed-manifest"),
    ],
    ids=["different-before", "both-deleted-before", "cannot-read-before"],
)
def test_deploy_token_rule_broken_before_exits_nonzero_with_last_line(
    harness: ScriptHarness,
    case: str,
    live_policy: dict[str, Any] | None,
    live_binding: dict[str, Any] | None,
    fail_stage: str,
) -> None:
    _seed_installed_token_rule(
        harness, live_policy_spec=live_policy, live_binding_spec=live_binding
    )
    if fail_stage:
        harness.env["FAIL_STAGE"] = fail_stage
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 1, case
    assert _last_stderr_line(result.stderr) == REMEMBERED_TOKEN_RULE_LINE
    assert "The status of the image policy follows" not in result.stderr


def test_deploy_token_rule_broken_before_clears_image_policy_note(
    harness: ScriptHarness,
) -> None:
    seed_live_policy(harness, "old-version")
    _seed_installed_token_rule(harness, live_policy_spec=None, live_binding_spec=None)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 1
    assert "run the deploy again to settle it" not in result.stderr
    assert "The status of the image policy follows" not in result.stderr
    assert _last_stderr_line(result.stderr) == REMEMBERED_TOKEN_RULE_LINE


def test_deploy_token_rule_broken_before_and_later_step_fails(
    harness: ScriptHarness,
) -> None:
    _seed_installed_token_rule(harness, live_policy_spec=None, live_binding_spec=None)
    harness.env["FAIL_STAGE"] = "substrate"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert _last_stderr_line(result.stderr) == REMEMBERED_TOKEN_RULE_LINE


def test_deploy_token_rule_different_after_stops_with_repair(
    harness: ScriptHarness,
) -> None:
    _seed_healthy_token_rule(harness)
    harness.env["FAKE_TOKEN_RULE_AFTER"] = "different"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "Restoring the rule" in result.stderr
    assert "Delete both" in result.stderr


def test_deploy_token_rule_cannot_read_after_does_not_ask_for_new_generation(
    harness: ScriptHarness,
) -> None:
    _seed_healthy_token_rule(harness)
    harness.env["FAKE_TOKEN_RULE_AFTER"] = "cannot-read"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "not known; run tools/scripts/check-token-rule.sh again" in result.stderr
    assert REMEMBERED_TOKEN_RULE_LINE not in result.stderr


def test_deploy_token_rule_failed_upgrade_distinguishes_intact_different_and_unknown(
    harness: ScriptHarness,
) -> None:
    _seed_healthy_token_rule(harness)
    harness.env["FAIL_STAGE"] = "platform"
    intact = harness.run("deploy.sh", "deploy")
    assert intact.returncode != 0
    assert "The live token rule is intact" in intact.stderr
    assert "delete both" not in intact.stderr.lower()

    harness.env["FAKE_TOKEN_RULE_AFTER"] = "different"
    broken = harness.run("deploy.sh", "deploy")
    assert broken.returncode != 0
    assert "delete both" in broken.stderr.lower()

    harness.env["FAKE_TOKEN_RULE_AFTER"] = "cannot-read"
    unknown = harness.run("deploy.sh", "deploy")
    assert unknown.returncode != 0
    assert "not known; run tools/scripts/check-token-rule.sh again" in unknown.stderr


def test_deploy_token_rule_signal_during_upgrade_and_catchup_prints_last_line(
    harness: ScriptHarness,
) -> None:
    _seed_installed_token_rule(harness, live_policy_spec=None, live_binding_spec=None)

    pid_file = harness.root / "platform.pid"
    rc1, stderr1 = _run_deploy_and_sigterm(
        harness, pid_file, {"FAKE_PLATFORM_PID_FILE": str(pid_file)}
    )
    assert rc1 == 143
    assert _last_stderr_line(stderr1) == REMEMBERED_TOKEN_RULE_LINE

    sub_pid_file = harness.root / "substrate.pid"
    rc2, stderr2 = _run_deploy_and_sigterm(
        harness,
        sub_pid_file,
        {
            "FAIL_STAGE": "platform",
            "FAKE_RUSTFS_TLS": "true",
            "FAKE_SUBSTRATE_PID_FILE": str(sub_pid_file),
        },
    )
    assert rc2 == 143
    assert _last_stderr_line(stderr2) == REMEMBERED_TOKEN_RULE_LINE


def test_generated_substrate_storage_wins_over_overrides(
    substrate_chart_harness: ScriptHarness,
) -> None:
    harness = substrate_chart_harness
    override = harness.root / "conflicting-values.yaml"
    override.write_text(
        "database: {user: other, name: other}\n"
        "ateapi: {snapshotLocation: 's3://platform-db-backups'}\n"
    )
    harness.env["SUBSTRATE_VALUES"] = str(override)
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0, result.stderr
    (command,) = substrate_upgrades(harness)
    assert command.index(str(override)) < command.index("/substrate-values.")


@pytest.mark.parametrize(
    ("setting", "proposed"),
    [
        ("snapshotBucket", "substrate-snapshots"),
        ("dbBackupBucket", "platform-db-backups"),
    ],
)
def test_bucket_change_refused_before_migrations(
    harness: ScriptHarness, setting: str, proposed: str
) -> None:
    buckets = {
        "snapshotBucket": "substrate-snapshots",
        "dbBackupBucket": "platform-db-backups",
    }
    buckets[setting] = "old-bucket"
    (harness.root / "installed-values.json").write_text(json.dumps({"rustfs": buckets}))
    result = harness.run("deploy.sh", "deploy")
    assert cluster_changes(harness) == []
    assert result.returncode != 0
    assert "old-bucket" in result.stderr and proposed in result.stderr
    assert "charts/platform/README.md" in result.stderr


def test_deploy_allows_unchanged_buckets_and_refuses_unknown_values(
    harness: ScriptHarness,
) -> None:
    installed = harness.root / "installed-values.json"
    harness.env["HELM_DEBUG"] = "true"
    installed.write_text("{}")
    assert harness.run("deploy.sh", "deploy").returncode != 0
    assert cluster_changes(harness) == []
    installed.write_text(
        json.dumps(
            {
                "rustfs": {
                    "snapshotBucket": "substrate-snapshots",
                    "dbBackupBucket": "platform-db-backups",
                }
            }
        )
    )
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode == 0
    assert "diagnostic on stderr" not in result.stderr


def test_failed_bucket_lookup_shows_helm_diagnostic(harness: ScriptHarness) -> None:
    harness.env["FAIL_STAGE"] = "installed-values"
    result = harness.run("deploy.sh", "deploy")
    assert result.returncode != 0
    assert "release access denied" in result.stderr
    assert cluster_changes(harness) == []
