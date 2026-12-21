"""Contracts for release-managed artifacts: image tags, image labels and workflows."""

import re
import shlex
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.images import image_definitions
from tests.unit.test_chart_contracts import (
    Manifest,
    chart_path,
    pod_containers,
    pod_templates,
    render,
)

ROOT = Path(__file__).absolute().parents[2]
FIRST_PARTY = "ghcr.io/agent-director/"
STATUS_KEY = "io.agent-director.status"
UPSTREAM_VERSION_KEY = "io.agent-director.upstream-version"
UPSTREAM_VERSION_LABEL = f'LABEL {UPSTREAM_VERSION_KEY}="${{AGENT_SUBSTRATE_VERSION}}"'
PLACEHOLDER_LABEL = f'LABEL {STATUS_KEY}="placeholder"'
PLATFORM_KIND_PROFILE = "values-kind.yaml"


def chart_values(chart: Path) -> dict[str, Any]:
    values = yaml.safe_load((chart / "values.yaml").read_text())
    assert isinstance(values, dict)
    return values


def first_party_mappings(node: object, path: str = "") -> Iterator[tuple[str, Any]]:
    """Yield every mapping whose repository is a first-party image, with its path."""
    if isinstance(node, dict):
        repository = node.get("repository")
        if isinstance(repository, str) and repository.startswith(FIRST_PARTY):
            yield path, node
        for key, child in node.items():
            yield from first_party_mappings(child, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from first_party_mappings(child, f"{path}[{index}]")


def all_pod_templates(documents: list[Manifest]) -> list[Manifest]:
    """Pod templates of every workload kind; the shared helper covers only Deployment and Job."""
    templates = list(pod_templates(documents).values())
    for document in documents:
        if document["kind"] in ("StatefulSet", "DaemonSet"):
            templates.append(document["spec"]["template"])
        elif document["kind"] == "CronJob":
            templates.append(document["spec"]["jobTemplate"]["spec"]["template"])
    return templates


def rendered_images(documents: list[Manifest]) -> list[str]:
    return [
        container["image"]
        for template in all_pod_templates(documents)
        for container in pod_containers(template)
    ]


def app_version(chart: Path) -> str:
    metadata = yaml.safe_load((chart / "Chart.yaml").read_text())
    return str(metadata["appVersion"])


@pytest.mark.parametrize("name", ["platform", "agent-substrate"])
def test_first_party_images_default_to_app_version(chart_dir: str, name: str) -> None:
    chart = chart_path(chart_dir, name)
    values = chart_values(chart)
    images = dict(first_party_mappings(values))
    assert images, f"no first-party image in {name} values"
    # Substrate images have no tag key and inherit global.image.tag.
    explicit = {path: image["tag"] for path, image in images.items() if "tag" in image}
    assert {path: tag for path, tag in explicit.items() if tag != ""} == {}
    if name == "agent-substrate":
        assert values["global"]["image"]["tag"] == ""


@pytest.mark.parametrize(
    ("name", "profiles"),
    [
        ("platform", ()),
        ("platform", (PLATFORM_KIND_PROFILE,)),
        ("agent-substrate", ()),
    ],
)
def test_rendered_first_party_images_use_the_chart_app_version(
    chart_dir: str, name: str, profiles: tuple[str, ...]
) -> None:
    chart = chart_path(chart_dir, name)
    documents = render(chart, values_files=[chart / profile for profile in profiles])
    images = rendered_images(documents)
    version = app_version(chart)
    first_party = [image for image in images if image.startswith(FIRST_PARTY)]
    assert first_party, f"no first-party image rendered for {name} {profiles}"
    wrong = [image for image in first_party if not image.endswith(f":{version}")]
    assert wrong == []
    assert [image for image in images if image.endswith((":latest", ":"))] == []


def enabling_settings(values: dict[str, Any], paths: list[str]) -> dict[str, bool]:
    """Settings that switch on every component on the way to the given image paths."""
    settings: dict[str, bool] = {}
    for path in paths:
        node: Any = values
        parts = path.split(".")
        for depth, part in enumerate(parts, start=1):
            node = node[part]
            if isinstance(node, dict) and node.get("enabled") is False:
                settings[".".join(parts[:depth]) + ".enabled"] = True
    return settings


def test_every_declared_platform_image_defaults_to_app_version_once_enabled(
    chart_dir: str,
) -> None:
    """A component that is off by default must not hide an empty or stale tag."""
    platform = chart_path(chart_dir, "platform")
    values = chart_values(platform)
    paths = [path for path, _ in first_party_mappings(values)]
    declared = {image["repository"] for _, image in first_party_mappings(values)}
    first_party = [
        image
        for image in rendered_images(render(platform, enabling_settings(values, paths)))
        if image.startswith(FIRST_PARTY)
    ]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    version = app_version(platform)
    assert [image for image in first_party if not image.endswith(f":{version}")] == []


def test_platform_image_tag_override_reaches_every_first_party_image(
    chart_dir: str,
) -> None:
    """deploy.sh and CI pin images through <component>.image.tag, so no image may ignore it."""
    platform = chart_path(chart_dir, "platform")
    values = chart_values(platform)
    paths = [path for path, _ in first_party_mappings(values)]
    declared = {image["repository"] for _, image in first_party_mappings(values)}
    settings = {
        **enabling_settings(values, paths),
        **{f"{path}.tag": "override" for path in paths},
    }
    first_party = [
        image
        for image in rendered_images(render(platform, settings))
        if image.startswith(FIRST_PARTY)
    ]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    assert [image for image in first_party if not image.endswith(":override")] == []


def test_substrate_image_tag_override_reaches_every_first_party_image(
    chart_dir: str,
) -> None:
    substrate = chart_path(chart_dir, "agent-substrate")
    declared = {
        image["repository"]
        for _, image in first_party_mappings(chart_values(substrate))
    }
    images = rendered_images(render(substrate, {"global.image.tag": "override"}))
    first_party = [image for image in images if image.startswith(FIRST_PARTY)]
    assert {image.rpartition(":")[0] for image in first_party} == declared
    assert [image for image in first_party if not image.endswith(":override")] == []


def stage_blocks(dockerfile: str) -> dict[str, str]:
    """Map each stage alias (empty for an unnamed stage) to its instructions."""
    blocks: dict[str, str] = {}
    for block in re.split(r"^(?=FROM )", dockerfile, flags=re.MULTILINE)[1:]:
        alias = re.match(r"FROM .*? AS (\S+)", block)
        blocks[alias[1] if alias else ""] = block
    return blocks


def exported_stage(image: dict[str, str]) -> str:
    """Instructions of the stage an image is built from (an unnamed one is the last)."""
    blocks = stage_blocks((ROOT / image["path"]).read_text())
    return blocks[image["target"]] if image["target"] else list(blocks.values())[-1]


def logical_lines(text: str) -> list[str]:
    """Dockerfile instructions with line continuations joined and comments dropped."""
    lines: list[str] = []
    pending = ""
    for raw in text.splitlines():
        if not pending and (not raw.strip() or raw.lstrip().startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            pending += raw.rstrip()[:-1] + " "
            continue
        lines.append((pending + raw).strip())
        pending = ""
    return lines


def labels(text: str) -> list[tuple[str, str]]:
    """Every key=value pair of every LABEL instruction, in any quoting or grouping."""
    pairs: list[tuple[str, str]] = []
    for line in logical_lines(text):
        if line.upper().startswith("LABEL "):
            for token in shlex.split(line[len("LABEL ") :]):
                key, _, value = token.partition("=")
                pairs.append((key, value))
    return pairs


def mentioning(text: str, key: str) -> list[str]:
    return [line for line in logical_lines(text) if key in line]


def test_label_parser_reads_every_spelling() -> None:
    text = (
        "FROM scratch\n"
        "LABEL a=b\n"
        'LABEL a="b c" k=v\n'
        "LABEL x=y \\\n  z='w'\n"
        "# LABEL ignored=yes\n"
    )
    assert labels(text) == [
        ("a", "b"),
        ("a", "b c"),
        ("k", "v"),
        ("x", "y"),
        ("z", "w"),
    ]


def test_substrate_exports_label_upstream_version() -> None:
    images = [
        image
        for image in image_definitions(ROOT)
        if image["path"] == "images/agent-substrate/Dockerfile"
    ]
    assert images
    for image in images:
        stage = exported_stage(image)
        assert "ARG AGENT_SUBSTRATE_VERSION" in stage.splitlines(), image["name"]
        # Exactly one line, in the canonical spelling: the last label would win, and a
        # hardcoded value would break the single source of the upstream version.
        assert mentioning(stage, UPSTREAM_VERSION_KEY) == [UPSTREAM_VERSION_LABEL], (
            image["name"]
        )


def test_placeholder_labels() -> None:
    dockerfiles = {
        image["name"]: (ROOT / image["path"]).read_text()
        for image in image_definitions(ROOT)
    }
    placeholders = {
        image["name"]
        for image in image_definitions(ROOT)
        if (STATUS_KEY, "placeholder") in labels(exported_stage(image))
    }
    # When a placeholder graduates to a real image, update this set deliberately.
    assert placeholders == {"mcp-server", "relay"}
    statuses = {
        value
        for text in dockerfiles.values()
        for key, value in labels(text)
        if key == STATUS_KEY
    }
    assert statuses == {"placeholder"}
    for name, text in dockerfiles.items():
        assert set(mentioning(text, STATUS_KEY)) <= {PLACEHOLDER_LABEL}, name
