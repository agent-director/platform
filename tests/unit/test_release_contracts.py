"""Contracts for release-managed artifacts: image tags, image labels and workflows."""

import re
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
UPSTREAM_VERSION_LABEL = (
    'LABEL io.agent-director.upstream-version="${AGENT_SUBSTRATE_VERSION}"'
)
STATUS_LABEL = re.compile(r'^LABEL io\.agent-director\.status="([^"]*)"$', re.MULTILINE)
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


def test_image_tag_override_still_wins(chart_dir: str) -> None:
    platform = chart_path(chart_dir, "platform")
    api_images = [
        image
        for image in rendered_images(
            render(platform, {"unifiedApi.image.tag": "local"})
        )
        if image.startswith(f"{FIRST_PARTY}unified-api:")
    ]
    assert api_images == [f"{FIRST_PARTY}unified-api:local"]

    substrate = chart_path(chart_dir, "agent-substrate")
    images = rendered_images(render(substrate, {"global.image.tag": "local"}))
    first_party = [image for image in images if image.startswith(FIRST_PARTY)]
    assert first_party
    assert [image for image in first_party if not image.endswith(":local")] == []
    # Every first-party repository the substrate values declare is rendered.
    declared = {
        image["repository"]
        for _, image in first_party_mappings(chart_values(substrate))
    }
    assert {image.rpartition(":")[0] for image in first_party} == declared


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


def test_substrate_exports_label_upstream_version() -> None:
    images = [
        image
        for image in image_definitions(ROOT)
        if image["path"] == "images/agent-substrate/Dockerfile"
    ]
    assert images
    for image in images:
        stage = exported_stage(image)
        lines = stage.splitlines()
        assert "ARG AGENT_SUBSTRATE_VERSION" in lines, image["name"]
        assert UPSTREAM_VERSION_LABEL in lines, image["name"]


def test_placeholder_labels() -> None:
    placeholders = {
        image["name"]
        for image in image_definitions(ROOT)
        if STATUS_LABEL.findall(exported_stage(image)) == ["placeholder"]
    }
    # When a placeholder graduates to a real image, update this set deliberately.
    assert placeholders == {"mcp-server", "relay"}
    statuses = {
        status
        for dockerfile in (ROOT / "images").glob("*/Dockerfile")
        for status in STATUS_LABEL.findall(dockerfile.read_text())
    }
    assert statuses == {"placeholder"}
