"""Run a rendered workload's image under the security settings the chart gives it.

``docker run`` defaults differ from a pod: a container started without these
flags can pass although the same image fails under the chart's settings. Every
Docker run of a first-party image in the integration tests goes through
``run_hardened``.
"""

import subprocess
from typing import Any

from tests.integration.conftest import Resource, run_tool

POD_KEYS = frozenset(
    {"fsGroup", "runAsGroup", "runAsNonRoot", "runAsUser", "seccompProfile"}
)
CONTAINER_KEYS = frozenset(
    {
        "allowPrivilegeEscalation",
        "capabilities",
        "readOnlyRootFilesystem",
        "runAsGroup",
        "runAsNonRoot",
        "runAsUser",
        "seccompProfile",
    }
)
# Volume sources that need no Docker flag: they are read-only inputs.
INPUT_VOLUME_SOURCES = frozenset({"configMap", "secret"})
# Volume sources that are writable and empty at start: tmpfs stands in for them.
SCRATCH_VOLUME_SOURCES = frozenset({"emptyDir", "persistentVolumeClaim"})


def _pod_spec(workload: Resource) -> dict[str, Any]:
    return workload["spec"]["template"]["spec"]


def _container(workload: Resource, container: str) -> dict[str, Any]:
    pod = _pod_spec(workload)
    for candidate in [*pod.get("containers", []), *pod.get("initContainers", [])]:
        if candidate.get("name") == container:
            return candidate
    raise ValueError(f"container {container!r} not found in the workload")


def _check_keys(settings: dict[str, Any], allowed: frozenset[str], scope: str) -> None:
    for key in settings:
        if key not in allowed:
            raise ValueError(f"unsupported {scope} security setting {key!r}")


def _flag(settings: dict[str, Any], key: str, kind: type) -> Any:
    value = settings.get(key)
    if value is not None and (
        not isinstance(value, kind) or (kind is int and isinstance(value, bool))
    ):
        raise ValueError(f"security setting {key!r} must be {kind.__name__}")
    return value


def _check_seccomp(settings: dict[str, Any]) -> None:
    profile = settings.get("seccompProfile")
    if profile is None:
        return
    if set(profile) != {"type"}:
        extra = sorted(set(profile) - {"type"}) or ["type"]
        raise ValueError(f"unsupported seccompProfile setting {extra[0]!r}")
    if profile["type"] != "RuntimeDefault":
        raise ValueError(
            f"unsupported seccompProfile type {profile['type']!r}: "
            "Docker applies only its default profile"
        )


def _security(workload: Resource, container: str) -> dict[str, Any]:
    """Pod settings overlaid with the container's; the container wins."""
    spec = _container(workload, container)
    pod = _pod_spec(workload).get("securityContext") or {}
    own = spec.get("securityContext") or {}
    _check_keys(pod, POD_KEYS, "pod")
    _check_keys(own, CONTAINER_KEYS, "container")
    for settings in (pod, own):
        _check_seccomp(settings)
        _flag(settings, "runAsUser", int)
        _flag(settings, "runAsGroup", int)
        _flag(settings, "runAsNonRoot", bool)
        _flag(settings, "fsGroup", int)
    # Kubernetes treats an explicit null like an absent field, so it keeps the pod value.
    merged = {
        **{key: value for key, value in pod.items() if value is not None},
        **{key: value for key, value in own.items() if value is not None},
    }
    if merged.get("runAsGroup") is not None and merged.get("runAsUser") is None:
        raise ValueError("security setting 'runAsGroup' needs 'runAsUser'")
    if merged.get("runAsNonRoot") is True and merged.get("runAsUser") in (None, 0):
        raise ValueError(
            "security setting 'runAsNonRoot' needs a non-zero 'runAsUser': "
            "Docker cannot check the image's own user"
        )
    return merged


def _owner(security: dict[str, Any]) -> tuple[int | None, int | None]:
    return security.get("runAsUser"), security.get("runAsGroup")


def docker_flags(workload: Resource, container: str) -> list[str]:
    """Docker flags equal to the container's pod and container security context."""
    security = _security(workload, container)
    flags: list[str] = []
    user, group = _owner(security)
    if user is not None:
        flags += ["--user", str(user) if group is None else f"{user}:{group}"]
    if _flag(security, "readOnlyRootFilesystem", bool):
        flags.append("--read-only")
    capabilities = security.get("capabilities") or {}
    _check_keys(capabilities, frozenset({"add", "drop"}), "capabilities")
    for key, option in (("drop", "--cap-drop"), ("add", "--cap-add")):
        names = capabilities.get(key, [])
        if not isinstance(names, list) or not all(
            isinstance(name, str) for name in names
        ):
            raise ValueError(f"security setting 'capabilities' {key} must be strings")
        for name in names:
            flags += [option, name]
    if _flag(security, "allowPrivilegeEscalation", bool) is False:
        flags += ["--security-opt", "no-new-privileges"]
    return flags


def tmpfs_flags(workload: Resource, container: str) -> list[str]:
    """One tmpfs per writable emptyDir or PVC mount, owned like the pod runs it."""
    user, group = _owner(_security(workload, container))
    options = [
        f"{name}={value}"
        for name, value in (("uid", user), ("gid", group))
        if value is not None
    ]
    sources = {
        volume["name"]: volume for volume in _pod_spec(workload).get("volumes", [])
    }
    flags: list[str] = []
    for mount in _container(workload, container).get("volumeMounts", []):
        name = mount["name"]
        volume = sources.get(name)
        if volume is None:
            raise ValueError(f"volume {name!r} is not defined in the pod")
        kinds = (set(volume) - {"name"}) & (
            SCRATCH_VOLUME_SOURCES | INPUT_VOLUME_SOURCES
        )
        if len(kinds) != 1:
            raise ValueError(f"volume {name!r} has an unsupported source")
        if kinds & SCRATCH_VOLUME_SOURCES:
            read_only = mount.get("readOnly", False)
            if not isinstance(read_only, bool):
                raise ValueError(f"volume mount {name!r} readOnly must be bool")
            if read_only:
                for key in ("subPath", "subPathExpr"):
                    if mount.get(key):
                        raise ValueError(
                            f"volume mount {name!r} sets {key} on a read-only "
                            "scratch volume, which a tmpfs cannot model"
                        )
            mount_options = [*options, "ro"] if read_only else options
            target = mount["mountPath"]
            flags += [
                "--tmpfs",
                f"{target}:{','.join(mount_options)}" if mount_options else target,
            ]
    return flags


def run_hardened(
    workload: Resource,
    container: str,
    image: str,
    *arguments: str,
    options: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    """``docker run`` of ``image`` with the container's security flags and tmpfs mounts.

    ``options`` carries only what the test needs on top (network, env, volumes).
    A failed run prints Docker's stderr, which ``CalledProcessError`` omits.
    """
    try:
        return run_tool(
            "docker",
            "run",
            *docker_flags(workload, container),
            *tmpfs_flags(workload, container),
            *options,
            image,
            *arguments,
        )
    except subprocess.CalledProcessError as error:
        print(error.stderr)
        raise
