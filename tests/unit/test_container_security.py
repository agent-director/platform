"""Docker flags derived from a rendered workload's security settings."""

import copy
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from tests.integration import container_security
from tests.integration.conftest import Resource
from tests.integration.container_security import (
    docker_flags,
    run_hardened,
    tmpfs_flags,
)
from tests.unit.test_chart_contracts import render

CHART_CONTAINER_SECURITY = {
    "readOnlyRootFilesystem": True,
    "allowPrivilegeEscalation": False,
    "capabilities": {"drop": ["ALL"]},
}
CHART_POD_SECURITY = {
    "fsGroup": 10001,
    "runAsNonRoot": True,
    "runAsUser": 10001,
    "runAsGroup": 10001,
    "seccompProfile": {"type": "RuntimeDefault"},
}


def workload(
    pod_security: dict[str, Any] | None = None,
    container_security: dict[str, Any] | None = None,
    mounts: list[dict[str, Any]] | None = None,
    volumes: list[dict[str, Any]] | None = None,
) -> Resource:
    container: dict[str, Any] = {"name": "app", "image": "example"}
    if container_security is not None:
        container["securityContext"] = container_security
    if mounts is not None:
        container["volumeMounts"] = mounts
    pod: dict[str, Any] = {
        "containers": [container, {"name": "other", "image": "other"}]
    }
    if pod_security is not None:
        pod["securityContext"] = pod_security
    if volumes is not None:
        pod["volumes"] = volumes
    return {
        "kind": "Deployment",
        "metadata": {"name": "demo"},
        "spec": {"template": {"spec": pod}},
    }


def test_chart_settings_map_to_docker_flags() -> None:
    flags = docker_flags(
        workload(copy.deepcopy(CHART_POD_SECURITY), CHART_CONTAINER_SECURITY), "app"
    )
    assert flags == [
        "--user",
        "10001:10001",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
    ]


def test_settings_that_need_no_flag_produce_none() -> None:
    pod = {
        "fsGroup": 7,
        "runAsNonRoot": False,
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    assert docker_flags(workload(pod, {}), "app") == []
    assert docker_flags(workload(), "app") == []


@pytest.mark.parametrize(
    ("pod_security", "container_security"),
    [
        ({"runAsNonRoot": True, "runAsUser": 0}, None),
        ({"runAsNonRoot": True}, None),
        ({"runAsNonRoot": True}, {}),
        (None, {"runAsNonRoot": True}),
        ({"runAsNonRoot": True, "runAsUser": 5}, {"runAsUser": 0}),
        ({"runAsUser": 0}, {"runAsNonRoot": True}),
    ],
)
def test_non_root_without_a_non_root_user_is_rejected(
    pod_security: dict[str, Any] | None, container_security: dict[str, Any] | None
) -> None:
    document = workload(pod_security, container_security)
    with pytest.raises(ValueError, match="runAsNonRoot"):
        docker_flags(document, "app")
    with pytest.raises(ValueError, match="runAsNonRoot"):
        tmpfs_flags(document, "app")


def test_non_root_with_a_pod_user_survives_a_null_container_user() -> None:
    document = workload({"runAsNonRoot": True, "runAsUser": 5}, {"runAsUser": None})
    assert docker_flags(document, "app") == ["--user", "5"]


def test_capabilities_add_and_every_drop_become_flags() -> None:
    container = {"capabilities": {"drop": ["ALL", "NET_RAW"], "add": ["CHOWN"]}}
    assert docker_flags(workload(None, container), "app") == [
        "--cap-drop",
        "ALL",
        "--cap-drop",
        "NET_RAW",
        "--cap-add",
        "CHOWN",
    ]


def test_user_without_group_sets_only_the_user() -> None:
    assert docker_flags(workload({"runAsUser": 5}, {}), "app") == ["--user", "5"]


def test_container_values_win_over_pod_values() -> None:
    pod = {"runAsUser": 1, "runAsGroup": 2}
    container = {
        "runAsUser": 3,
        "runAsGroup": 4,
        "readOnlyRootFilesystem": False,
        "allowPrivilegeEscalation": True,
    }
    assert docker_flags(workload(pod, container), "app") == ["--user", "3:4"]


def test_explicit_null_in_the_container_leaves_the_pod_value() -> None:
    pod = {"runAsUser": 10001, "runAsGroup": 10002}
    container: dict[str, Any] = {
        "runAsUser": None,
        "runAsGroup": None,
        "readOnlyRootFilesystem": None,
    }
    assert docker_flags(workload(pod, container), "app") == ["--user", "10001:10002"]
    document = workload(
        pod,
        container,
        mounts=[{"name": "scratch", "mountPath": "/tmp"}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    assert tmpfs_flags(document, "app") == ["--tmpfs", "/tmp:uid=10001,gid=10002"]


def test_container_group_combines_with_pod_user() -> None:
    assert docker_flags(
        workload({"runAsUser": 1, "runAsGroup": 2}, {"runAsGroup": 9}), "app"
    ) == ["--user", "1:9"]


def test_other_containers_settings_are_not_used() -> None:
    document = workload(None, {"readOnlyRootFilesystem": True})
    document["spec"]["template"]["spec"]["containers"][1]["securityContext"] = {
        "capabilities": {"drop": ["ALL"]}
    }
    assert docker_flags(document, "app") == ["--read-only"]


def test_init_containers_are_found() -> None:
    document = workload()
    document["spec"]["template"]["spec"]["initContainers"] = [
        {"name": "setup", "securityContext": {"readOnlyRootFilesystem": True}}
    ]
    assert docker_flags(document, "setup") == ["--read-only"]


@pytest.mark.parametrize(
    ("pod_security", "container_security", "name"),
    [
        (None, {"privileged": True}, "privileged"),
        (None, {"procMount": "Unmasked"}, "procMount"),
        ({"supplementalGroups": [1]}, None, "supplementalGroups"),
        ({"sysctls": []}, None, "sysctls"),
        ({"seLinuxOptions": {"level": "s0"}}, None, "seLinuxOptions"),
        ({"readOnlyRootFilesystem": True}, None, "readOnlyRootFilesystem"),
        ({"capabilities": {"drop": ["ALL"]}}, None, "capabilities"),
        (None, {"capabilities": {"drop": ["ALL"], "keep": []}}, "keep"),
        ({"seccompProfile": {"type": "Unconfined"}}, None, "Unconfined"),
        (None, {"seccompProfile": {"type": "Localhost"}}, "Localhost"),
        (
            None,
            {"seccompProfile": {"type": "RuntimeDefault", "extraKey": 1}},
            "extraKey",
        ),
        ({"fsGroupChangePolicy": "Always"}, None, "fsGroupChangePolicy"),
    ],
)
def test_unmapped_settings_raise_with_their_name(
    pod_security: dict[str, Any] | None,
    container_security: dict[str, Any] | None,
    name: str,
) -> None:
    with pytest.raises(ValueError, match=name):
        docker_flags(workload(pod_security, container_security), "app")


@pytest.mark.parametrize(
    ("container_security", "name"),
    [
        ({"readOnlyRootFilesystem": "yes"}, "readOnlyRootFilesystem"),
        ({"allowPrivilegeEscalation": "no"}, "allowPrivilegeEscalation"),
        ({"runAsUser": "root"}, "runAsUser"),
        ({"runAsGroup": True}, "runAsGroup"),
        ({"capabilities": {"drop": "ALL"}}, "capabilities"),
        ({"capabilities": {"add": [1]}}, "capabilities"),
        ({"runAsNonRoot": "true"}, "runAsNonRoot"),
    ],
)
def test_malformed_values_raise_with_their_name(
    container_security: dict[str, Any], name: str
) -> None:
    with pytest.raises(ValueError, match=name):
        docker_flags(workload(None, container_security), "app")


def test_group_without_user_is_rejected() -> None:
    with pytest.raises(ValueError, match="runAsGroup"):
        docker_flags(workload({"runAsGroup": 3}, {}), "app")


def test_unknown_container_is_rejected() -> None:
    with pytest.raises(ValueError, match="missing"):
        docker_flags(workload(), "missing")
    with pytest.raises(ValueError, match="missing"):
        tmpfs_flags(workload(), "missing")


def test_scratch_and_data_mounts_become_tmpfs() -> None:
    document = workload(
        {"runAsUser": 10001, "runAsGroup": 10001},
        {},
        mounts=[
            {"name": "caddy-config", "mountPath": "/etc/caddy/Caddyfile"},
            {"name": "scratch", "mountPath": "/tmp"},
            {"name": "data", "mountPath": "/data"},
            {"name": "token", "mountPath": "/var/run/token"},
        ],
        volumes=[
            {"name": "data", "persistentVolumeClaim": {"claimName": "claim"}},
            {"name": "caddy-config", "configMap": {"name": "config"}},
            {"name": "scratch", "emptyDir": {}},
            {"name": "token", "secret": {"secretName": "token"}},
        ],
    )
    assert tmpfs_flags(document, "app") == [
        "--tmpfs",
        "/tmp:uid=10001,gid=10001",
        "--tmpfs",
        "/data:uid=10001,gid=10001",
    ]


def test_read_only_scratch_mounts_get_a_read_only_tmpfs() -> None:
    document = workload(
        {"runAsUser": 10001, "runAsGroup": 10001},
        {},
        mounts=[
            {"name": "scratch", "mountPath": "/tmp", "readOnly": True},
            {"name": "data", "mountPath": "/data", "readOnly": True},
            {"name": "writable", "mountPath": "/work", "readOnly": False},
            {"name": "config", "mountPath": "/etc/app", "readOnly": True},
        ],
        volumes=[
            {"name": "scratch", "emptyDir": {}},
            {"name": "data", "persistentVolumeClaim": {"claimName": "claim"}},
            {"name": "writable", "emptyDir": {}},
            {"name": "config", "configMap": {"name": "config"}},
        ],
    )
    assert tmpfs_flags(document, "app") == [
        "--tmpfs",
        "/tmp:uid=10001,gid=10001,ro",
        "--tmpfs",
        "/data:uid=10001,gid=10001,ro",
        "--tmpfs",
        "/work:uid=10001,gid=10001",
    ]


def test_read_only_tmpfs_without_user_is_only_read_only() -> None:
    document = workload(
        mounts=[{"name": "scratch", "mountPath": "/tmp", "readOnly": True}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    assert tmpfs_flags(document, "app") == ["--tmpfs", "/tmp:ro"]


@pytest.mark.parametrize("key", ["subPath", "subPathExpr"])
@pytest.mark.parametrize(
    "volume",
    [{"emptyDir": {}}, {"persistentVolumeClaim": {"claimName": "claim"}}],
)
def test_sub_path_on_a_read_only_scratch_mount_raises(
    key: str, volume: dict[str, Any]
) -> None:
    document = workload(
        mounts=[
            {"name": "odd", "mountPath": "/odd", "readOnly": True, key: "sub"},
        ],
        volumes=[{"name": "odd", **volume}],
    )
    with pytest.raises(ValueError, match=key):
        tmpfs_flags(document, "app")


def test_non_boolean_read_only_on_a_mount_raises() -> None:
    document = workload(
        mounts=[{"name": "scratch", "mountPath": "/tmp", "readOnly": "true"}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    with pytest.raises(ValueError, match="readOnly"):
        tmpfs_flags(document, "app")


def test_sub_path_on_a_read_only_input_mount_is_accepted() -> None:
    document = workload(
        mounts=[
            {
                "name": "config",
                "mountPath": "/etc/Caddyfile",
                "subPath": "Caddyfile",
                "readOnly": True,
            }
        ],
        volumes=[{"name": "config", "configMap": {"name": "config"}}],
    )
    assert tmpfs_flags(document, "app") == []


def test_tmpfs_without_user_has_no_ownership_options() -> None:
    document = workload(
        mounts=[{"name": "scratch", "mountPath": "/tmp"}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    assert tmpfs_flags(document, "app") == ["--tmpfs", "/tmp"]


def test_tmpfs_user_without_group_sets_only_the_user() -> None:
    document = workload(
        {"runAsUser": 4},
        {},
        mounts=[{"name": "scratch", "mountPath": "/tmp"}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    assert tmpfs_flags(document, "app") == ["--tmpfs", "/tmp:uid=4"]


def test_container_without_mounts_has_no_tmpfs() -> None:
    assert tmpfs_flags(workload(), "app") == []


@pytest.mark.parametrize(
    "volume",
    [{"hostPath": {"path": "/"}}, {}],
)
def test_unsupported_volume_sources_raise(volume: dict[str, Any]) -> None:
    document = workload(
        mounts=[{"name": "odd", "mountPath": "/odd"}],
        volumes=[{"name": "odd", **volume}],
    )
    with pytest.raises(ValueError, match="odd"):
        tmpfs_flags(document, "app")


def test_mount_without_volume_raises() -> None:
    document = workload(mounts=[{"name": "lost", "mountPath": "/lost"}])
    with pytest.raises(ValueError, match="lost"):
        tmpfs_flags(document, "app")


def test_run_hardened_places_flags_before_the_image(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, ...]] = []

    def fake_run_tool(
        *arguments: str, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        calls.append(arguments)
        assert check
        return subprocess.CompletedProcess(arguments, 0, "out", "")

    monkeypatch.setattr(container_security, "run_tool", fake_run_tool)
    document = workload(
        {"runAsUser": 1, "runAsGroup": 2},
        {"readOnlyRootFilesystem": True},
        mounts=[{"name": "scratch", "mountPath": "/tmp"}],
        volumes=[{"name": "scratch", "emptyDir": {}}],
    )
    result = run_hardened(
        document,
        "app",
        "example:tag",
        "validate",
        "--config",
        "/etc/caddy/Caddyfile",
        options=("--rm", "--network", "none"),
    )
    assert result.stdout == "out"
    assert calls == [
        (
            "docker",
            "run",
            "--user",
            "1:2",
            "--read-only",
            "--tmpfs",
            "/tmp:uid=1,gid=2",
            "--rm",
            "--network",
            "none",
            "example:tag",
            "validate",
            "--config",
            "/etc/caddy/Caddyfile",
        )
    ]


def test_run_hardened_prints_stderr_of_a_failed_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def failing_run_tool(
        *arguments: str, check: bool = True
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.CalledProcessError(255, arguments, "", "exec: refused")

    monkeypatch.setattr(container_security, "run_tool", failing_run_tool)
    with pytest.raises(subprocess.CalledProcessError):
        run_hardened(workload(), "app", "example")
    assert "exec: refused" in capsys.readouterr().out


@pytest.fixture(name="render_ingress_workload")
def render_ingress_workload_fixture(chart_dir: str) -> Callable[[], Resource]:
    def render_workload() -> Resource:
        documents = render(
            Path(chart_dir),
            {
                "caddyTailscale.enabled": True,
                "caddyTailscale.tailnet": "integration.invalid",
            },
        )
        found = [
            document
            for document in documents
            if document["kind"] == "Deployment"
            and any(
                container["name"] == "caddy"
                for container in document["spec"]["template"]["spec"]["containers"]
            )
        ]
        assert len(found) == 1
        return found[0]

    return render_workload


def test_rendered_ingress_maps_to_the_chart_security_settings(
    render_ingress_workload: Callable[[], Resource],
) -> None:
    ingress = render_ingress_workload()
    assert docker_flags(ingress, "caddy") == [
        "--user",
        "10001:10001",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
    ]
    assert tmpfs_flags(ingress, "caddy") == [
        "--tmpfs",
        "/tmp:uid=10001,gid=10001",
        "--tmpfs",
        "/data:uid=10001,gid=10001",
    ]
