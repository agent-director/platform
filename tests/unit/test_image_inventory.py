"""The third-party image inventory: its format, its parity with the charts, its evidence."""

import http.server
import json
import os
import re
import subprocess
import threading
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any, override

import pytest
import yaml

from contracts.definitions import IMAGE_REPOSITORY_PATTERN
from scripts.image_inventory import (
    MAX_REFERRER_PAGES,
    REPOSITORY,
    Exemption,
    Image,
    InventoryError,
    Response,
    Verified,
    has_bundle_referrer,
    http_get,
    load_inventory,
    main,
    newest_version,
    parse_inventory,
    run_tool,
    version_key,
)
from tests.unit.test_chart_contracts import (
    FIRST_PARTY_IMAGES,
    Manifest,
    chart_path,
    image_references,
    render,
)

ROOT = Path(__file__).absolute().parents[2]
INVENTORY_FILE = "charts/image-policy/files/third-party-images.yaml"
OPERATOR_VALUES = "postgres-operator-values.yaml"
INTEGRATION_SOURCES = {".py", ".yaml", ".yml", ".sh", ".json"}
DIGEST = f"sha256:{'a' * 64}"
OTHER_DIGEST = f"sha256:{'b' * 64}"
TAG_PATTERN = "^refs/tags/v[0-9]+[.][0-9]+[.][0-9]+$"
Lines = Mapping[str, str | None]


def lines(indent: int, defaults: Lines, overrides: Lines) -> str:
    """YAML lines of `defaults` changed by `overrides`; a `None` value drops the key."""
    merged = {**defaults, **overrides}
    return "".join(
        f"{' ' * indent}{key}: {value}\n"
        for key, value in merged.items()
        if value is not None
    )


def exception(**overrides: str | None) -> str:
    defaults = {
        "reason": "The publisher does not sign this image.",
        "upstream": "null",
        "probe_tag": "latest",
        "review_by": "2027-06-30",
    }
    return f"      exception:\n{lines(8, defaults, overrides)}"


def verified(**overrides: str | None) -> str:
    defaults = {
        "repository": "example/signed",
        "signer_workflow": "example/signed/.github/workflows/release.yml",
        "source_ref": "refs/heads/main",
        "trigger": "push",
    }
    return f"      verified:\n{lines(8, defaults, overrides)}"


def entry(trust: str | None = None, **overrides: str | None) -> str:
    defaults = {
        "repository": "docker.io/example/plain",
        "version": '"1.2.3"',
        "digest": DIGEST,
        "scope": "platform",
    }
    text = lines(4, defaults, overrides)
    return f"  - {text[4:]}    trust:\n{exception() if trust is None else trust}"


def inventory(*entries: str) -> str:
    return "images:\n" + "".join(entries)


def parsed(text: str) -> list[Image]:
    return parse_inventory(text, "test.yaml")


def test_a_valid_inventory_with_every_kind_of_entry_is_parsed() -> None:
    text = inventory(
        entry(),
        entry(
            repository="docker.io/example/floating",
            version='"latest"',
            scope="test",
            trust=verified(),
        ),
        entry(
            repository="ghcr.io/example/signed",
            scope="runtime",
            note="Started by the substrate controller.",
            trust=verified(source_ref=None, source_ref_pattern=TAG_PATTERN),
        ),
        entry(
            repository="docker.io/example/old",
            digest=OTHER_DIGEST,
            trust=exception(
                upstream="https://example.org/issues/1",
                probe_tag="null",
                review_by="1999-01-01",
            ),
        ),
    )
    plain, floating, runtime, old = parsed(text)
    assert plain == Image(
        repository="docker.io/example/plain",
        version="1.2.3",
        digest=DIGEST,
        scope="platform",
        trust=Exemption(
            reason="The publisher does not sign this image.",
            upstream=None,
            probe_tag="latest",
            review_by=date(2027, 6, 30),
        ),
        note=None,
    )
    assert plain.name == f"docker.io/example/plain@{DIGEST}"
    assert plain.reference == f"docker.io/example/plain:1.2.3@{DIGEST}"
    assert floating.reference == f"docker.io/example/floating:latest@{DIGEST}"
    assert floating.trust == Verified(
        repository="example/signed",
        signer_workflow="example/signed/.github/workflows/release.yml",
        trigger="push",
        source_ref="refs/heads/main",
        source_ref_pattern=None,
    )
    assert isinstance(runtime.trust, Verified)
    assert runtime.trust.source_ref is None
    assert runtime.trust.source_ref_pattern == TAG_PATTERN
    assert (runtime.scope, runtime.note) == (
        "runtime",
        "Started by the substrate controller.",
    )
    assert isinstance(old.trust, Exemption)
    assert old.trust.upstream == "https://example.org/issues/1"
    assert old.trust.probe_tag is None
    assert old.trust.review_by == date(1999, 1, 1)


@pytest.mark.parametrize(
    "ref",
    [
        {"source_ref": "refs/tags/pkg@1.2.3"},
        {"source_ref": None, "source_ref_pattern": "^refs/tags/pkg@[0-9]+$"},
    ],
    ids=["tag", "pattern"],
)
def test_a_tag_that_names_a_package_is_accepted(ref: dict[str, str | None]) -> None:
    assert parsed(inventory(entry(trust=verified(**ref))))


def with_line(text: str, old: str, new: str) -> str:
    assert old in text
    return text.replace(old, new)


ALIASED_TRUST = inventory(
    with_line(entry(), "    trust:\n", "    trust: &shared\n"),
    with_line(
        entry(repository="docker.io/example/other", trust=""),
        "    trust:\n",
        "    trust: *shared\n",
    ),
)
SOURCE_REFS = {
    "pattern-wildcard": "^refs/tags/.*$",
    "pattern-group": "^refs/tags/([a-z]+)+$",
    "pattern-bare-dot": "^refs/tags/v1.2$",
    "pattern-alternation": "^refs/tags/a|b$",
    "pattern-not-a-tag": "^refs/heads/main$",
    "pattern-unanchored-start": "refs/tags/v[0-9]+$",
    "pattern-unanchored-end": "^refs/tags/v[0-9]+",
}
SINGLE_SOURCE_REF = "exactly one of source_ref and source_ref_pattern"
ONE_TRUST_KIND = "exactly one of verified or exception"
PRINTABLE_ASCII = "only printable ASCII"

REFUSED_FORMATS = [
    # What the file may hold at all.
    pytest.param(
        f"# note\u2028 more\n{inventory(entry())}", PRINTABLE_ASCII, id="line-separator"
    ),
    pytest.param(
        f"# note\x85 more\n{inventory(entry())}", PRINTABLE_ASCII, id="next-line"
    ),
    pytest.param(f"# note\tmore\n{inventory(entry())}", PRINTABLE_ASCII, id="tab"),
    pytest.param(f"\ufeff{inventory(entry())}", PRINTABLE_ASCII, id="bom"),
    pytest.param(
        inventory(entry(trust=exception(reason="Not signed, see #12."))),
        "line 8 holds .* on their own line",
        id="trailing-comment",
    ),
    # What YAML may do.
    pytest.param(ALIASED_TRUST, "line 16: .* not an alias", id="alias"),
    pytest.param(
        inventory(entry(scope="!!str platform")), "line 5: .* without a tag", id="tag"
    ),
    pytest.param(
        with_line(
            inventory(entry()),
            "    scope: platform\n",
            "    scope: platform\n    scope: test\n",
        ),
        "line 6: repeats the key scope",
        id="duplicate-key",
    ),
    pytest.param(
        with_line(
            inventory(entry()), "    scope: platform\n", "    <<: {scope: test}\n"
        ),
        "keys must be plain strings",
        id="merge-key",
    ),
    pytest.param(
        with_line(inventory(entry()), "    scope: platform\n", "    1: platform\n"),
        "keys must be plain strings",
        id="integer-key",
    ),
    pytest.param(
        f"{inventory(entry())}---\nimages: []\n",
        "single document",
        id="second-document",
    ),
    pytest.param(f"images: {'[' * 5000}", "recursion", id="deep-nesting"),
    *(
        pytest.param(
            inventory(entry(version=value)),
            f"line 3: put {value} in quotes",
            id=f"unquoted-{value}",
        )
        for value in ("1e3", "0o14", "y", "1.2.3")
    ),
    pytest.param(
        inventory(entry(trust=exception(probe_tag="12e45"))),
        "put 12e45 in quotes",
        id="unquoted-probe-tag",
    ),
    pytest.param(
        inventory(entry(trust=exception(review_by="2027-6-30"))),
        "write it as 2027-06-30 if it is a date",
        id="short-date",
    ),
    pytest.param("images: []\n", "non-empty list", id="empty-list"),
    pytest.param("images:\n", "non-empty list", id="no-list"),
    pytest.param("", "must be a mapping", id="empty-file"),
    pytest.param("- a\n", "must be a mapping", id="top-level-list"),
    pytest.param(f"{inventory(entry())}other: 1\n", "unknown key other", id="top-key"),
    # The keys of an entry.
    pytest.param(
        inventory(entry(colour="red")), "unknown key colour", id="unknown-key"
    ),
    pytest.param(inventory(entry(digest=None)), "missing digest", id="missing-key"),
    pytest.param(inventory(entry(), entry()), "repeats", id="duplicate-image"),
    # The values of an entry.
    pytest.param(
        inventory(entry(repository="rustfs/rustfs")),
        r"images\[0\]\.repository",
        id="no-registry-host",
    ),
    pytest.param(
        inventory(entry(repository="docker.io/Example/Plain")),
        r"images\[0\]\.repository",
        id="uppercase-repository",
    ),
    pytest.param(
        inventory(entry(repository="docker.io/example/plain:1")),
        r"images\[0\]\.repository",
        id="tag-in-repository",
    ),
    pytest.param(
        inventory(entry(repository="ghcr.io:443/agent-director/x")),
        r"images\[0\]\.repository",
        id="port",
    ),
    pytest.param(
        inventory(entry(repository="ghcr.io/agent-director/unified-api")),
        "built here",
        id="first-party",
    ),
    pytest.param(
        inventory(entry(version="1.32")),
        "put a number such as 1.32 in quotes",
        id="float",
    ),
    pytest.param(
        inventory(entry(version='"1.0 x"')), r"images\[0\]\.version", id="version-text"
    ),
    pytest.param(
        inventory(entry(version='"-1"')), r"images\[0\]\.version", id="version-dash"
    ),
    pytest.param(
        inventory(entry(version='""')), r"images\[0\]\.version", id="version-empty"
    ),
    pytest.param(
        inventory(entry(digest="sha256:abc")), r"images\[0\]\.digest", id="short-digest"
    ),
    pytest.param(
        inventory(entry(digest=f"sha256:{'A' * 64}")),
        r"images\[0\]\.digest",
        id="uppercase-digest",
    ),
    pytest.param(
        inventory(entry(digest=f'"{DIGEST}\\n"')),
        r"images\[0\]\.digest",
        id="trailing-newline",
    ),
    pytest.param(
        inventory(entry(digest=f"{DIGEST}a")),
        r"images\[0\]\.digest",
        id="trailing-character",
    ),
    pytest.param(
        inventory(entry(scope="cluster")), "one of platform, runtime, test", id="scope"
    ),
    pytest.param(
        inventory(entry(scope="runtime")),
        r"images\[0\]\.note",
        id="runtime-without-note",
    ),
    pytest.param(
        inventory(entry(note="Started by a controller.")),
        r"images\[0\]\.note",
        id="note-on-platform",
    ),
    # The trust of an entry.
    pytest.param(
        inventory(entry(trust="      {}\n")), ONE_TRUST_KIND, id="no-trust-kind"
    ),
    pytest.param(
        inventory(entry(trust=exception() + verified())),
        ONE_TRUST_KIND,
        id="both-trust-kinds",
    ),
    pytest.param(
        inventory(entry(trust=exception(review_by='"2027-06-30"'))),
        "unquoted date",
        id="quoted-date",
    ),
    pytest.param(
        inventory(entry(trust=exception(review_by="2027-06-30T10:00:00"))),
        "unquoted date",
        id="datetime",
    ),
    pytest.param(
        inventory(entry(trust=exception(review_by="2027-02-30"))),
        r"test\.yaml: day",
        id="impossible-date",
    ),
    pytest.param(
        inventory(entry(trust=exception(review_by=None))),
        "missing review_by",
        id="no-date",
    ),
    pytest.param(
        inventory(entry(trust=exception(upstream="not a url"))),
        r"exception\.upstream",
        id="upstream",
    ),
    pytest.param(
        inventory(entry(trust=exception(probe_tag="not a tag"))),
        r"exception\.probe_tag",
        id="probe-tag",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason="It's not signed."))),
        r"exception\.reason",
        id="quote",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason='Say "no" to it.'))),
        r"exception\.reason",
        id="double-quote",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason="C:\\path"))),
        r"exception\.reason",
        id="backslash",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason='"one\\ntwo"'))),
        r"exception\.reason",
        id="newline-in-reason",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason='"caf\\u00e9"'))),
        r"exception\.reason",
        id="non-ascii-reason",
    ),
    pytest.param(
        inventory(entry(trust=exception(reason='" "'))),
        r"exception\.reason",
        id="blank-reason",
    ),
    pytest.param(
        inventory(entry(trust=verified(trigger="pull_request_target"))),
        "one of push, release, schedule, workflow_dispatch",
        id="trigger",
    ),
    pytest.param(
        inventory(entry(trust=verified(repository="not a repository"))),
        r"verified\.repository",
        id="publisher-repository",
    ),
    pytest.param(
        inventory(entry(trust=verified(signer_workflow="example/signed/release.yml"))),
        r"verified\.signer_workflow",
        id="signer-workflow",
    ),
    pytest.param(
        inventory(entry(trust=verified(source_ref="main"))),
        r"verified\.source_ref",
        id="source-ref",
    ),
    *(
        pytest.param(
            inventory(entry(trust=verified(source_ref=ref))),
            r"verified\.source_ref",
            id=f"source-ref-{ref}",
        )
        for ref in ("refs/heads//", "refs/heads/../x")
    ),
    pytest.param(
        inventory(entry(trust=verified(repository="example/.."))),
        r"verified\.repository",
        id="publisher-parent",
    ),
    pytest.param(
        inventory(entry(trust=verified(source_ref="null"))),
        r"verified\.source_ref",
        id="null-source-ref",
    ),
    pytest.param(
        inventory(entry(trust=verified(source_ref_pattern=TAG_PATTERN))),
        SINGLE_SOURCE_REF,
        id="both-source-refs",
    ),
    pytest.param(
        inventory(entry(trust=verified(source_ref=None))),
        SINGLE_SOURCE_REF,
        id="no-source-ref",
    ),
    *(
        pytest.param(
            inventory(
                entry(
                    trust=verified(source_ref=None, source_ref_pattern=f'"{pattern}"')
                )
            ),
            r"verified\.source_ref_pattern",
            id=name,
        )
        for name, pattern in SOURCE_REFS.items()
    ),
]


@pytest.mark.parametrize(("text", "message"), REFUSED_FORMATS)
def test_a_malformed_inventory_is_refused(text: str, message: str) -> None:
    with pytest.raises(InventoryError, match=message):
        parsed(text)


def test_carriage_returns_are_refused_when_the_file_is_read(tmp_path: Path) -> None:
    path = tmp_path / "inventory.yaml"
    path.write_bytes(inventory(entry()).replace("\n", "\r\n").encode())
    with pytest.raises(InventoryError, match=PRINTABLE_ASCII):
        load_inventory(path)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        pytest.param(None, "No such file", id="missing-file"),
        pytest.param(
            inventory(entry(scope="cluster")), r"images\[0\]\.scope", id="bad"
        ),
    ],
)
def test_main_reports_one_line_on_stderr_and_exits_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    text: str | None,
    message: str,
) -> None:
    path = tmp_path / "inventory.yaml"
    if text is not None:
        path.write_text(text)
    assert main(["check"], inventory=path) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert len(captured.err.splitlines()) == 1
    assert re.search(message, captured.err)


def test_the_real_inventory_is_well_formed(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["check"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert len(captured.out.splitlines()) == 1
    assert "verified" not in captured.out


def test_the_contributing_examples_are_valid_entries() -> None:
    text = (ROOT / "CONTRIBUTING.md").read_text()
    section = re.search(
        r"^### Adding or updating a third-party image\n(.*?)(?=^#{2,3} |\Z)",
        text,
        re.DOTALL | re.MULTILINE,
    )
    assert section is not None
    blocks = re.findall(r"```yaml\n(.*?)```", section[1], re.DOTALL)
    kinds = {type(image.trust) for block in blocks for image in parsed(block)}
    assert kinds == {Verified, Exemption}


# The images that the charts run, as the parity test collects them.


def pod_images(node: Any) -> set[str]:
    """The images that the pod specs in a rendered tree start, whatever the kind."""
    images: set[str] = set()
    if isinstance(node, list):
        for item in node:
            images |= pod_images(item)
    if not isinstance(node, dict):
        return images
    for child in node.values():
        images |= pod_images(child)
    if isinstance(node.get("containers"), list):
        for key in ("containers", "initContainers", "ephemeralContainers"):
            for container in node.get(key, []):
                if "image" not in container:
                    raise ValueError(
                        f"container {container.get('name')!r} has no image"
                    )
                images.add(container["image"])
        images |= {
            volume["image"]["reference"]
            for volume in node.get("volumes", [])
            if "image" in volume
        }
    return images


def operator_image(operator: Mapping[str, str], key: str) -> str:
    if key not in operator:
        raise ValueError(
            f"a postgresql resource needs {key}: set it to an image with a digest in "
            f"charts/{OPERATOR_VALUES} and list the image in {INVENTORY_FILE}"
        )
    return operator[key]


def operator_defaults(spec: Mapping[str, Any], operator: Mapping[str, str]) -> set[str]:
    """The default images of the features that a postgresql resource enables."""
    images: set[str] = set()
    pooler = spec.get("connectionPooler")
    pooler_enabled = spec.get("enableConnectionPooler", pooler is not None)
    if (pooler_enabled or spec.get("enableReplicaConnectionPooler")) and not (
        pooler or {}
    ).get("dockerImage"):
        key = "configConnectionPooler.connection_pooler_image"
        images.add(operator_image(operator, key))
    if spec.get("enableLogicalBackup"):
        key = "configLogicalBackup.logical_backup_docker_image"
        images.add(operator_image(operator, key))
    return images


def pod(**spec: Any) -> Manifest:
    containers = [{"name": "app", "image": "app"}]
    return {"kind": "Pod", "spec": {"containers": containers, **spec}}


@pytest.mark.parametrize(
    ("document", "images"),
    [
        pytest.param(pod(), {"app"}, id="container"),
        pytest.param(
            pod(initContainers=[{"name": "i", "image": "init"}]),
            {"app", "init"},
            id="init-container",
        ),
        pytest.param(
            pod(ephemeralContainers=[{"name": "e", "image": "debug"}]),
            {"app", "debug"},
            id="ephemeral-container",
        ),
        pytest.param(
            pod(
                volumes=[
                    {"name": "d", "emptyDir": {}},
                    {"name": "v", "image": {"reference": "data"}},
                ]
            ),
            {"app", "data"},
            id="image-volume",
        ),
        pytest.param(
            {"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": pod()}}}},
            {"app"},
            id="cron-job",
        ),
        pytest.param(
            {"kind": "Mystery", "spec": {"deep": [{"template": pod()}]}},
            {"app"},
            id="unknown-kind",
        ),
        pytest.param(
            {"kind": "ConfigMap", "data": {"image": "text"}}, set(), id="no-pod"
        ),
    ],
)
def test_pod_images_finds_every_image_a_pod_starts(
    document: Manifest, images: set[str]
) -> None:
    assert pod_images(document) == images


def test_a_container_without_an_image_is_an_error() -> None:
    with pytest.raises(ValueError, match="container 'app' has no image"):
        pod_images(pod(containers=[{"name": "app"}]))


POOLER = f"ghcr.io/zalando/pgbouncer:1@{DIGEST}"
BACKUP = f"ghcr.io/zalando/logical-backup:1@{DIGEST}"
OWN = f"ghcr.io/example/pooler:1@{DIGEST}"
POOLER_KEY = "configConnectionPooler.connection_pooler_image"
BACKUP_KEY = "configLogicalBackup.logical_backup_docker_image"


@pytest.mark.parametrize(
    ("spec", "images"),
    [
        pytest.param({}, set(), id="nothing-enabled"),
        pytest.param({"enableConnectionPooler": True}, {POOLER}, id="pooler"),
        pytest.param({"connectionPooler": {}}, {POOLER}, id="pooler-section"),
        pytest.param(
            {"connectionPooler": {"dockerImage": OWN}}, set(), id="pooler-own-image"
        ),
        pytest.param(
            {"enableConnectionPooler": False, "connectionPooler": {}},
            set(),
            id="pooler-switched-off",
        ),
        pytest.param(
            {"enableReplicaConnectionPooler": True}, {POOLER}, id="replica-pooler"
        ),
        pytest.param({"enableLogicalBackup": True}, {BACKUP}, id="logical-backup"),
        pytest.param({"enableLogicalBackup": False}, set(), id="backup-switched-off"),
    ],
)
def test_operator_defaults_are_the_images_of_enabled_features(
    spec: dict[str, Any], images: set[str]
) -> None:
    operator = {POOLER_KEY: POOLER, BACKUP_KEY: BACKUP}
    assert operator_defaults(spec, operator) == images


@pytest.mark.parametrize(
    ("spec", "key"),
    [
        pytest.param({"enableConnectionPooler": True}, POOLER_KEY, id="pooler"),
        pytest.param({"enableLogicalBackup": True}, BACKUP_KEY, id="logical-backup"),
    ],
)
def test_an_enabled_feature_without_a_pinned_image_is_an_error(
    spec: dict[str, Any], key: str
) -> None:
    with pytest.raises(ValueError, match=re.escape(key)):
        operator_defaults(spec, {})


# The comparison of the inventory with those images.


def parity_errors(
    images: Sequence[Image], used: set[str], integration_files: Mapping[str, str]
) -> list[str]:
    """What differs between the inventory and the images that the charts run."""
    errors = [
        f"{reference} is run by a chart and has no entry: add its repository, version "
        f"and digest to {INVENTORY_FILE} and its repository to the 'third-party-images' "
        "rule in renovate.json (or to another rule there that has a groupName)"
        for reference in sorted(used - {image.reference for image in images})
    ]
    for image in images:
        reference = image.reference
        if image.scope == "platform" and reference not in used:
            errors.append(
                f"{reference} is a platform entry that no chart runs: remove the entry, "
                "or set its scope to runtime if a controller starts it"
            )
        if image.scope != "platform" and reference in used:
            errors.append(
                f"{reference} has scope {image.scope} but a chart runs it: "
                "set its scope to platform"
            )
        if image.scope == "test" and not any(
            reference in text for text in integration_files.values()
        ):
            errors.append(
                f"{reference} has scope test but no file below tests/integration names it"
            )
    return errors


def make_image(
    version: str = "1.2.3", digest: str = DIGEST, scope: str = "platform"
) -> Image:
    return Image(
        repository="docker.io/example/plain",
        version=version,
        digest=digest,
        scope=scope,
        trust=Exemption("Not signed.", None, None, date(2027, 6, 30)),
        note="Started by a controller." if scope == "runtime" else None,
    )


def make_reference(version: str = "1.2.3", digest: str = DIGEST) -> str:
    return make_image(version, digest).reference


@pytest.mark.parametrize(
    ("images", "used", "files"),
    [
        pytest.param([make_image()], {make_reference()}, {}, id="equal"),
        pytest.param(
            [make_image("latest")], {make_reference("latest")}, {}, id="floating-tag"
        ),
        pytest.param([make_image(scope="runtime")], set(), {}, id="runtime-not-run"),
        pytest.param(
            [make_image(scope="test")],
            set(),
            {"tests/integration/a.py": f"x {make_reference()} y"},
            id="test-image-in-a-test",
        ),
    ],
)
def test_parity_accepts_an_inventory_that_matches(
    images: list[Image], used: set[str], files: dict[str, str]
) -> None:
    assert parity_errors(images, used, files) == []


@pytest.mark.parametrize(
    ("images", "used", "files", "names"),
    [
        pytest.param(
            [],
            {make_reference()},
            {},
            [make_reference(), INVENTORY_FILE, "1.2.3", DIGEST, "third-party-images"],
            id="missing",
        ),
        pytest.param(
            [make_image()], set(), {}, [make_reference(), "no chart runs"], id="unused"
        ),
        pytest.param(
            [make_image(digest=OTHER_DIGEST)],
            {make_reference()},
            {},
            [make_reference(), make_reference(digest=OTHER_DIGEST)],
            id="changed-digest",
        ),
        pytest.param(
            [make_image("1.2.4")],
            {make_reference()},
            {},
            [make_reference(), make_reference("1.2.4")],
            id="changed-version",
        ),
        pytest.param(
            [make_image(scope="test")],
            {make_reference()},
            {"tests/integration/a.py": make_reference()},
            [make_reference(), "scope test"],
            id="test-image-rendered",
        ),
        pytest.param(
            [make_image(scope="test")],
            set(),
            {"tests/integration/a.py": "nothing"},
            [make_reference(), "tests/integration"],
            id="test-image-not-in-a-test",
        ),
        pytest.param(
            [make_image(scope="runtime")],
            {make_reference()},
            {},
            [make_reference(), "scope runtime"],
            id="runtime-image-rendered",
        ),
    ],
)
def test_parity_names_every_difference(
    images: list[Image], used: set[str], files: dict[str, str], names: list[str]
) -> None:
    message = "\n".join(parity_errors(images, used, files))
    for name in names:
        assert name in message


# The real charts and the real inventory.


def third_party(images: set[str]) -> set[str]:
    return {image for image in images if not image.startswith(FIRST_PARTY_IMAGES)}


def document_images(document: Manifest, operator: Mapping[str, str]) -> set[str]:
    """The images that a rendered document starts, in a pod or through a controller."""
    images = pod_images(document) | set(image_references(document).values())
    if document["kind"] == "postgresql":
        images |= operator_defaults(document["spec"], operator)
    return images


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(
            {"kind": "postgresql", "spec": {"dockerImage": OWN}}, id="database"
        ),
        pytest.param(
            {"kind": "WorkerPool", "spec": {"workerImage": OWN}}, id="custom-resource"
        ),
        pytest.param(
            {
                "kind": "postgresql",
                "spec": {"sidecars": [{"name": "s", "image": OWN}]},
            },
            id="sidecar",
        ),
    ],
)
def test_an_image_that_a_custom_resource_names_is_found(document: Manifest) -> None:
    assert document_images(document, {}) == {OWN}


def integration_sources() -> dict[str, str]:
    return {
        str(path): path.read_text()
        for path in (ROOT / "tests/integration").rglob("*")
        if path.suffix in INTEGRATION_SOURCES
    }


def test_the_inventory_matches_the_images_the_charts_run(chart_dir: str) -> None:
    chart = Path(chart_dir)
    operator = image_references(
        yaml.safe_load((chart.parent / OPERATOR_VALUES).read_text())
    )
    used = set(operator.values())
    for document in [
        *render(chart),
        *render(chart, values_files=[chart / "values-kind.yaml"]),
        *render(chart, {"temporal.enabled": False, "temporalDev.enabled": True}),
        *render(chart, {"litellm.enabled": True}),
        *render(chart_path(chart_dir, "agent-substrate")),
    ]:
        used |= document_images(document, operator)
    used = third_party(used)
    errors = parity_errors(load_inventory(), used, integration_sources())
    assert not errors, "\n".join(errors)

    named: set[str] = set()
    for file in chart.parent.glob("*/values*.yaml"):
        named |= set(image_references(yaml.safe_load(file.read_text())).values())
    unrendered = sorted(third_party(named) - used)
    assert not unrendered, (
        f"no render in this test starts {unrendered}: add one that does"
    )


def literal_image(line: str) -> bool:
    """Whether a template line writes a part of an image name itself."""
    match = re.search(r"^[^#]*\b\w*[iI]mage: *(.+)", line)
    if match is None:
        return False
    outside = re.sub(r"\{\{.*?\}\}", "", match[1])
    return bool(re.search(r'/|\bdefault +"[^"]', match[1]) or re.search(r"\w", outside))


@pytest.mark.parametrize(
    ("line", "literal"),
    [
        ('image: "{{ .Values.a.repository }}:{{ .Values.a.tag }}"', False),
        ('image: {{ include "firstPartyImage" . | quote }}', False),
        ("imagePullPolicy: Always", False),
        ("# the image: see the values", False),
        ("image: busybox", True),
        ('image: {{ .Values.image | default "busybox:1" }}', True),
        ('dockerImage: "docker.io/a/b:{{ .Values.tag }}"', True),
        ('image: {{ .Values.image | default "docker.io/a/b:1" }}', True),
    ],
)
def test_literal_image_reads_a_template_line(line: str, literal: bool) -> None:
    assert literal_image(line) is literal


def test_chart_templates_take_every_image_from_the_values(chart_dir: str) -> None:
    """A literal image in a branch that is off by default would be in no render."""
    literals = [
        f"{path.name}: {line.strip()}"
        for path in Path(chart_dir).parent.glob("*/templates/**/*.*")
        for line in path.read_text().splitlines()
        if literal_image(line)
    ]
    assert literals == []


# verify-publisher, check --changed-since and review-exceptions. gh, crane and Trivy
# are fakes, and so is the registry's HTTP API.

SIGNED = "ghcr.io/example/signed"
PLAIN = "docker.io/example/plain"
PROVENANCE = "https://slsa.dev/provenance/v1"
TODAY = date(2026, 12, 24)
SIG_TAG = f"sha256-{'b' * 64}.sig"
REFERRERS_TAG = f"sha256-{'b' * 64}"
Reply = tuple[int, str, str]


def attestation(
    *,
    name: str = SIGNED,
    digest: str = DIGEST,
    predicate: str = PROVENANCE,
    **certificate: str,
) -> dict[str, Any]:
    """One result of `gh attestation verify --format json`."""
    return {
        "verificationResult": {
            "statement": {
                "predicateType": predicate,
                "subject": [
                    {"name": name, "digest": {"sha256": digest.removeprefix("sha256:")}}
                ],
            },
            "signature": {
                "certificate": {
                    "sourceRepositoryURI": "https://github.com/example/signed",
                    "sourceRepositoryRef": "refs/heads/main",
                    "githubWorkflowTrigger": "push",
                    "buildSignerURI": "https://github.com/example/signed/"
                    ".github/workflows/release.yml@refs/heads/main",
                    **certificate,
                }
            },
        }
    }


class FakeTools:
    """gh, crane, Trivy and the scan script; `digests` holds the registry's tags."""

    def __init__(
        self,
        *results: dict[str, Any],
        gh: Reply | None = None,
        digests: Mapping[str, str] | None = None,
        tags: Sequence[str] = (),
        broken: str | None = None,
        scan: Reply = (0, "", ""),
        trivy: Reply = (0, '{"SchemaVersion": 2}', ""),
        database: Reply = (0, "", ""),
    ) -> None:
        self.gh = gh or (0, json.dumps(results), "")
        self.digests = digests or {}
        self.tags = tags
        self.broken = broken
        self.scan = scan
        self.trivy = trivy
        self.database = database
        self.calls: list[list[str]] = []

    def reply(self, argv: list[str]) -> Reply:
        if argv[0] == "gh":
            return self.gh
        if argv[0] == "env":
            return self.scan
        if argv[0] == "trivy":
            if "--download-db-only" in argv or "--download-java-db-only" in argv:
                return self.database
            return self.trivy
        assert argv[0] == "crane"
        if argv[-1] == self.broken:
            return 1, "", "TOOMANYREQUESTS: slow down"
        if argv[1] == "ls":
            return 0, "".join(f"{tag}\n" for tag in self.tags), ""
        assert argv[1] == "digest"
        if argv[2] in self.digests:
            return 0, f"{self.digests[argv[2]]}\n", ""
        return 1, "", "MANIFEST_UNKNOWN: manifest unknown"

    def __call__(self, argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, *self.reply(list(argv)))

    def named(self, tool: str) -> list[list[str]]:
        return [call for call in self.calls if call[0] == tool]


def publishers(trust: str, *repositories: str) -> str:
    names = "".join(f"      - {name}\n" for name in repositories or (SIGNED,))
    return f"publishers:\n  - repositories:\n{names}    trust:\n{trust}"


def run_verify(
    tmp_path: Path,
    tools: FakeTools,
    text: str | None = None,
    image: str = f"{SIGNED}@{DIGEST}",
    *flags: str,
) -> int:
    file = tmp_path / "publishers.yaml"
    file.write_text(publishers(verified()) if text is None else text)
    argv = ["verify-publisher", "--image", image, "--publishers", str(file), *flags]
    return main(argv, runner=tools)


def test_verify_publisher_accepts_good_evidence(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tools = FakeTools(attestation())
    assert run_verify(tmp_path, tools) == 0
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert json.loads(out) == {
        "image": f"{SIGNED}@{DIGEST}",
        "status": "verified",
        "publisher": "example/signed",
        "source_ref": "refs/heads/main",
    }
    assert tools.calls == [
        [
            *("gh", "attestation", "verify", f"oci://{SIGNED}@{DIGEST}"),
            *("--repo", "example/signed"),
            *("--signer-workflow", "example/signed/.github/workflows/release.yml"),
            *("--source-ref", "refs/heads/main"),
            "--deny-self-hosted-runners",
            *("--predicate-type", PROVENANCE),
            *("--format", "json"),
        ]
    ]


def test_verify_publisher_checks_a_ref_pattern_on_the_result(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = publishers(verified(source_ref=None, source_ref_pattern=TAG_PATTERN))
    good = FakeTools(attestation(sourceRepositoryRef="refs/tags/v1.2.3"))
    assert run_verify(tmp_path, good, text) == 0
    assert "--source-ref" not in good.calls[0]
    capsys.readouterr()
    for ref in ("refs/heads/main", "refs/tags/v1.2.3-rc1", "refs/tags/v1.2.3\n"):
        bad = FakeTools(attestation(sourceRepositoryRef=ref))
        assert run_verify(tmp_path, bad, text) == 1
        out, err = capsys.readouterr()
        assert out == ""
        assert "source ref" in err


def test_verify_publisher_knows_the_other_name_of_docker_hub(tmp_path: Path) -> None:
    tools = FakeTools(attestation(name="index.docker.io/example/plain"))
    text = publishers(verified(), PLAIN)
    assert run_verify(tmp_path, tools, text, f"{PLAIN}@{DIGEST}") == 0


BAD_RESULTS = [
    pytest.param(attestation(name=f"{SIGNED}-other"), "subject", id="subject-name"),
    pytest.param(attestation(digest=OTHER_DIGEST), "subject", id="subject-digest"),
    pytest.param(
        attestation(sourceRepositoryURI="https://github.com/example/fork"),
        "source repository",
        id="source-repository",
    ),
    pytest.param(
        attestation(sourceRepositoryRef="refs/heads/dev"), "source ref", id="source-ref"
    ),
    pytest.param(
        attestation(githubWorkflowTrigger="workflow_dispatch"), "trigger", id="trigger"
    ),
    pytest.param(
        attestation(predicate="https://spdx.dev/Document"),
        "predicate type",
        id="predicate-type",
    ),
    pytest.param(
        attestation(
            buildSignerURI="https://github.com/example/signed/"
            ".github/workflows/release.yml.yml@refs/heads/main"
        ),
        "signer workflow",
        id="signer-workflow",
    ),
    pytest.param(
        {
            "verificationResult": {
                "statement": {
                    "predicateType": PROVENANCE,
                    "subject": [
                        {
                            "name": SIGNED,
                            "digest": {"sha256": OTHER_DIGEST.removeprefix("sha256:")},
                        },
                        {
                            "name": f"{SIGNED}-other",
                            "digest": {"sha256": DIGEST.removeprefix("sha256:")},
                        },
                    ],
                },
                "signature": attestation()["verificationResult"]["signature"],
            }
        },
        "subject",
        id="split-subject",
    ),
    pytest.param({}, "subject", id="no-fields"),
]


@pytest.mark.parametrize(("result", "problem"), BAD_RESULTS)
def test_verify_publisher_refuses_a_result_that_fails_one_check(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    result: dict[str, Any],
    problem: str,
) -> None:
    assert run_verify(tmp_path, FakeTools(result)) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert problem in err
    assert err.count("\n") == 1


def test_verify_publisher_applies_every_check_to_the_same_result(
    tmp_path: Path,
) -> None:
    bad = attestation(name="ghcr.io/example/other")
    also_bad = attestation(githubWorkflowTrigger="schedule")
    assert run_verify(tmp_path, FakeTools(bad, also_bad)) == 1
    assert run_verify(tmp_path, FakeTools(bad, attestation())) == 0


@pytest.mark.parametrize(
    ("reply", "problem"),
    [
        pytest.param(
            (1, json.dumps([attestation()]), "no attestation\n"), "failed", id="failed"
        ),
        pytest.param((0, "[]", ""), "no attestation", id="empty-list"),
        pytest.param((0, "", ""), "is not JSON", id="no-output"),
        pytest.param((0, "{}", ""), "no attestation", id="not-a-list"),
    ],
)
def test_verify_publisher_refuses_a_failed_or_empty_result(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    reply: Reply,
    problem: str,
) -> None:
    assert run_verify(tmp_path, FakeTools(gh=reply)) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert problem in err


@pytest.mark.parametrize(
    "image",
    [
        SIGNED,
        f"{SIGNED}:1.2.3",
        f"{SIGNED}:1.2.3@{DIGEST}",
        f"{SIGNED}@sha256:abc",
        f"{SIGNED}-other@{DIGEST}",
        f"{SIGNED}/nested@{DIGEST}",
    ],
)
def test_verify_publisher_refuses_an_unpinned_or_unlisted_image(
    tmp_path: Path, image: str
) -> None:
    tools = FakeTools(attestation())
    assert run_verify(tmp_path, tools, None, image, "--scan") == 1
    assert tools.calls == []


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(publishers(verified(), "ghcr.io/example/*"), id="wildcard"),
        pytest.param(publishers(verified(), SIGNED, SIGNED), id="listed-twice"),
        pytest.param(
            f"publishers:\n  - repositories: []\n    trust:\n{verified()}",
            id="no-repository",
        ),
        pytest.param("publishers: []\n", id="no-publisher"),
        pytest.param(publishers(verified(trigger="any")), id="bad-trust"),
        pytest.param(publishers(verified()) + "    extra: x\n", id="unknown-key"),
    ],
)
def test_verify_publisher_refuses_a_malformed_publishers_file(
    tmp_path: Path, text: str
) -> None:
    tools = FakeTools(attestation())
    assert run_verify(tmp_path, tools, text) == 1
    assert tools.calls == []


def test_verify_publisher_stops_at_an_exception(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tools = FakeTools()
    assert run_verify(tmp_path, tools, publishers(exception())) == 3
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert json.loads(out) == {
        "image": f"{SIGNED}@{DIGEST}",
        "status": "exception",
        "reason": "The publisher does not sign this image.",
    }
    assert tools.calls == []


@pytest.mark.parametrize(("trust", "code"), [(verified(), 0), (exception(), 3)])
def test_verify_publisher_scans_with_the_existing_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], trust: str, code: int
) -> None:
    image = f"{SIGNED}@{DIGEST}"
    clean = FakeTools(attestation(), scan=(0, "a table\n", ""))
    assert run_verify(tmp_path, clean, publishers(trust), image, "--scan") == code
    out, err = capsys.readouterr()
    assert out.count("\n") == 1
    assert "a table" in err
    script = str(ROOT / "tools/scripts/scan-images.sh")
    assert clean.named("env") == [["env", f"IMAGE_REF={image}", script, "scan-image"]]

    finding = FakeTools(attestation(), scan=(1, "CVE-1\n", ""))
    assert run_verify(tmp_path, finding, publishers(trust), image, "--scan") == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert "CVE-1" in err


def test_verify_publisher_does_not_scan_when_attestation_fails(
    tmp_path: Path,
) -> None:
    image = f"{SIGNED}@{DIGEST}"
    tools = FakeTools(gh=(1, "", "no attestation"), scan=(0, "", ""))
    assert run_verify(tmp_path, tools, publishers(verified()), image, "--scan") == 1
    assert tools.named("env") == []


def git(repository: Path, *args: str) -> None:
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.com"]
    subprocess.run(
        ["git", *identity, "-c", "commit.gpgsign=false", *args],
        cwd=repository,
        check=True,
        capture_output=True,
        env={
            "PATH": os.environ["PATH"],
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
        },
    )


def run_changed(
    tmp_path: Path, tools: FakeTools, before: str | None, after: str, ref: str = "HEAD"
) -> int:
    """`check --changed-since` in a repository whose only commit holds `before`."""
    file = tmp_path / "repository/charts/images.yaml"
    file.parent.mkdir(parents=True)
    git(tmp_path, "init", "repository")
    if before is not None:
        file.write_text(before)
        git(file.parent, "add", ".")
    git(file.parent, "commit", "--allow-empty", "-m", "base")
    file.write_text(after)
    return main(["check", "--changed-since", ref], inventory=file, runner=tools)


def test_check_without_a_ref_looks_nothing_up(tmp_path: Path) -> None:
    file = tmp_path / "images.yaml"
    file.write_text(inventory(entry()))
    tools = FakeTools()
    assert main(["check"], inventory=file, runner=tools) == 0
    assert tools.calls == []


def test_changed_since_looks_up_only_changed_entries(tmp_path: Path) -> None:
    """Neither a retag of an unchanged image nor a later review date is looked up."""
    old = entry(repository="docker.io/example/old")
    before = inventory(old, entry())
    after = inventory(
        entry(
            repository="docker.io/example/old",
            trust=exception(review_by="2028-01-01"),
        ),
        entry(version='"1.2.4"', digest=OTHER_DIGEST),
    )
    tools = FakeTools(digests={f"{PLAIN}:1.2.4": OTHER_DIGEST})
    assert run_changed(tmp_path, tools, before, after) == 0
    assert tools.calls == [["crane", "digest", f"{PLAIN}:1.2.4"]]


@pytest.mark.parametrize(
    "digests",
    [
        pytest.param({f"{PLAIN}:1.2.3": DIGEST}, id="another-digest"),
        pytest.param({}, id="no-tag"),
        pytest.param({f"{PLAIN}:1.2.3": "not-a-digest"}, id="malformed-digest"),
    ],
)
def test_changed_since_refuses_a_digest_that_the_tag_does_not_have(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], digests: dict[str, str]
) -> None:
    after = inventory(entry(digest=OTHER_DIGEST))
    tools = FakeTools(digests=digests)
    assert run_changed(tmp_path, tools, inventory(entry()), after) == 1
    assert f"{PLAIN}:1.2.3" in capsys.readouterr().err


@pytest.mark.parametrize(
    "before",
    [
        pytest.param(None, id="no-inventory"),
        pytest.param("images: []\n", id="unreadable-inventory"),
        pytest.param(
            inventory(entry(repository=SIGNED, digest=OTHER_DIGEST, trust=verified())),
            id="new-digest",
        ),
        # The digest is the same, but the claim that it is verified is new.
        pytest.param(inventory(entry(repository=SIGNED)), id="exception-before"),
        # The digest and verified status are the same, but a trust field changed.
        pytest.param(
            inventory(
                entry(
                    repository=SIGNED,
                    trust=verified(source_ref="refs/heads/old"),
                )
            ),
            id="trust-field-changed",
        ),
    ],
)
def test_changed_since_verifies_a_new_verified_entry(
    tmp_path: Path, before: str | None
) -> None:
    after = inventory(entry(repository=SIGNED, trust=verified()))
    digests = {f"{SIGNED}:1.2.3": DIGEST}
    good = FakeTools(attestation(), digests=digests)
    (tmp_path / "good").mkdir()
    assert run_changed(tmp_path / "good", good, before, after) == 0
    assert len(good.named("gh")) == 1
    bad = FakeTools(gh=(1, "", "no attestations"), digests=digests)
    (tmp_path / "bad").mkdir()
    assert run_changed(tmp_path / "bad", bad, before, after) == 1


def test_changed_since_does_not_look_up_the_tag_of_an_unchanged_pin(
    tmp_path: Path,
) -> None:
    """A new claim is about the digest; the weekly review reports a retag."""
    before = inventory(entry(repository=SIGNED))
    after = inventory(entry(repository=SIGNED, trust=verified()))
    tools = FakeTools(attestation(), digests={f"{SIGNED}:1.2.3": OTHER_DIGEST})
    assert run_changed(tmp_path, tools, before, after) == 0
    assert [call[0] for call in tools.calls] == ["gh"]


def test_changed_since_verifies_a_digest_that_another_entry_had(tmp_path: Path) -> None:
    before = inventory(
        entry(repository=SIGNED, trust=verified()),
        entry(
            repository=SIGNED,
            version='"1.2.4"',
            digest=OTHER_DIGEST,
            trust=verified(),
        ),
    )
    after = inventory(entry(repository=SIGNED, digest=OTHER_DIGEST, trust=verified()))
    tools = FakeTools(
        gh=(1, "", "no attestations"), digests={f"{SIGNED}:1.2.3": OTHER_DIGEST}
    )
    assert run_changed(tmp_path, tools, before, after) == 1
    assert len(tools.named("gh")) == 1


@pytest.mark.parametrize("ref", ["", "missing", "--all"])
def test_changed_since_refuses_an_unknown_ref(tmp_path: Path, ref: str) -> None:
    text = inventory(entry())
    file = tmp_path / "repository/charts/images.yaml"
    file.parent.mkdir(parents=True)
    git(tmp_path, "init", "repository")
    file.write_text(text)
    argv = ["check", f"--changed-since={ref}"]
    assert main(argv, inventory=file, runner=FakeTools()) == 1


class FakeRegistry:
    """The registry's HTTP API: one answer to every referrers request."""

    def __init__(self, status: int = 404, body: object = None, link: str = "") -> None:
        self.response = Response(status, {"link": link}, json.dumps(body).encode())
        self.urls: list[str] = []

    def __call__(self, url: str, headers: Mapping[str, str]) -> Response:
        self.urls.append(url)
        return self.response


def referrers(*types: str) -> dict[str, Any]:
    return {"manifests": [{"digest": DIGEST, "artifactType": kind} for kind in types]}


def run_review(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    text: str,
    tools: FakeTools,
    registry: FakeRegistry | None = None,
) -> dict[str, Any]:
    file = tmp_path / "images.yaml"
    file.write_text(text)
    code = main(
        ["review-exceptions", "--issue", str(tmp_path / "issue.md")],
        inventory=file,
        runner=tools,
        fetch=registry or FakeRegistry(),
        today=TODAY,
    )
    assert code == 0
    return json.loads(capsys.readouterr().out)


def kinds(report: dict[str, Any]) -> list[str]:
    return [finding["kind"] for finding in report["findings"]]


PINNED = {f"{PLAIN}:1.2.3": DIGEST, f"{PLAIN}:latest": OTHER_DIGEST}
BUNDLE = "application/vnd.dev.sigstore.bundle.v0.3+json"


def test_review_with_nothing_to_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = inventory(
        entry(trust=exception(review_by="2026-12-24")),
        entry(repository=SIGNED, trust=verified()),
    )
    tools = FakeTools(attestation(), digests={**PINNED, f"{SIGNED}:1.2.3": DIGEST})
    # A referrer of another type, such as an SBOM, is no signature.
    registry = FakeRegistry(200, referrers("application/spdx+json"))
    assert run_review(tmp_path, capsys, text, tools, registry) == {
        "findings": [],
        "images": [
            {"image": f"{PLAIN}:1.2.3@{DIGEST}", "critical": 0, "high": 0},
            {"image": f"{SIGNED}:1.2.3@{DIGEST}", "critical": 0, "high": 0},
        ],
    }
    assert registry.urls == [
        f"https://registry-1.docker.io/v2/example/plain/referrers/{OTHER_DIGEST}"
    ]


@pytest.mark.parametrize(
    ("registry", "tag"),
    [
        pytest.param(FakeRegistry(200, referrers("a/b", BUNDLE)), None, id="referrer"),
        pytest.param(FakeRegistry(404), REFERRERS_TAG, id="fallback-tag"),
        pytest.param(FakeRegistry(200, referrers()), SIG_TAG, id="sig-tag"),
        # An error of one lookup does not hide what another one found.
        pytest.param(FakeRegistry(500), SIG_TAG, id="sig-tag-after-an-error"),
    ],
)
def test_review_reports_an_upstream_that_signs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    registry: FakeRegistry,
    tag: str | None,
) -> None:
    digests = PINNED if tag is None else {**PINNED, f"{PLAIN}:{tag}": DIGEST}
    tools = FakeTools(digests=digests)
    report = run_review(tmp_path, capsys, inventory(entry()), tools, registry)
    assert kinds(report) == ["upstream now signs"]
    assert f"{PLAIN}:latest" in report["findings"][0]["detail"]


def test_review_reports_a_passed_review_date(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = inventory(entry(trust=exception(review_by="2026-12-23")))
    report = run_review(tmp_path, capsys, text, FakeTools(digests=PINNED))
    assert kinds(report) == ["review due"]


def test_an_expired_exception_does_not_fail_the_check(tmp_path: Path) -> None:
    text = inventory(entry(trust=exception(review_by="1999-01-01")))
    assert run_changed(tmp_path, FakeTools(), text, text) == 0


def test_review_reports_a_retagged_version(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tools = FakeTools(digests={**PINNED, f"{PLAIN}:1.2.3": OTHER_DIGEST})
    report = run_review(tmp_path, capsys, inventory(entry()), tools)
    assert kinds(report) == ["version was retagged"]
    assert OTHER_DIGEST in report["findings"][0]["detail"]


def test_review_reports_a_verified_entry_that_no_longer_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = inventory(entry(repository=SIGNED, trust=verified()))
    tools = FakeTools(
        gh=(1, "", "no attestations"), digests={f"{SIGNED}:1.2.3": DIGEST}
    )
    report = run_review(tmp_path, capsys, text, tools)
    assert kinds(report) == ["verification failed"]


@pytest.mark.parametrize(
    ("broken", "registry"),
    [
        pytest.param(f"{PLAIN}:1.2.3", FakeRegistry(), id="version"),
        pytest.param(f"{PLAIN}:latest", FakeRegistry(), id="probe-tag"),
        pytest.param(f"{PLAIN}:{REFERRERS_TAG}", FakeRegistry(), id="fallback-tag"),
        pytest.param(f"{PLAIN}:{SIG_TAG}", FakeRegistry(), id="sig-tag"),
        pytest.param(None, FakeRegistry(503), id="referrers"),
        pytest.param(None, FakeRegistry(200, []), id="malformed-referrers"),
        *(
            pytest.param(None, FakeRegistry(200, {"manifests": [item]}), id=name)
            for name, item in (
                ("null-referrer", None),
                ("text-referrer", "sha256"),
                ("empty-referrer", dict[str, str]()),
                ("referrer-type-is-no-text", {"digest": DIGEST, "artifactType": 1}),
            )
        ),
        pytest.param(
            None,
            FakeRegistry(200, referrers(), '</v2/next>; rel="next"'),
            id="endless-referrers",
        ),
        pytest.param(
            None,
            FakeRegistry(200, referrers(), "unreadable"),
            id="unreadable-link",
        ),
    ],
)
def test_review_never_reads_a_registry_error_as_unsigned(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    broken: str | None,
    registry: FakeRegistry,
) -> None:
    tools = FakeTools(digests=PINNED, broken=broken)
    report = run_review(tmp_path, capsys, inventory(entry()), tools, registry)
    assert kinds(report) == ["could not check"]


OPERATOR = "ghcr.io/zalando/postgres-operator"
SPILO = "ghcr.io/zalando/spilo-18"


@pytest.mark.parametrize(
    ("repository", "version", "tags", "newest"),
    [
        pytest.param(
            OPERATOR,
            "v2.0.3",
            ["v2.0.3", "v2.0.10", "v2.0.9", "v3.0.0-4-gabc", "v9", "latest", SIG_TAG],
            "v2.0.10",
            id="docker-versioning",
        ),
        pytest.param(
            SPILO,
            "4.1-p2",
            ["4.1-p2", "4.1-p10", "4.1-p9", "5.0", "4.2-p1-rc", "latest"],
            "4.1-p10",
            id="versioning-of-renovate-json",
        ),
    ],
)
def test_review_probes_the_newest_release_when_no_tag_follows_it(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    repository: str,
    version: str,
    tags: list[str],
    newest: str,
) -> None:
    text = inventory(
        entry(
            repository=repository,
            version=f'"{version}"',
            trust=exception(probe_tag="null"),
        )
    )
    digests = {
        f"{repository}:{version}": DIGEST,
        f"{repository}:{newest}": OTHER_DIGEST,
        f"{repository}:{SIG_TAG}": DIGEST,
    }
    tools = FakeTools(digests=digests, tags=tags)
    report = run_review(tmp_path, capsys, text, tools)
    assert kinds(report) == ["upstream now signs"]
    assert f"{repository}:{newest}" in report["findings"][0]["detail"]


@pytest.mark.parametrize(
    ("tags", "broken"), [(["latest"], None), (["v2.0.3"], OPERATOR)]
)
def test_review_reports_a_newest_release_it_cannot_find(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    tags: list[str],
    broken: str | None,
) -> None:
    text = inventory(
        entry(
            repository=OPERATOR,
            version='"v2.0.3"',
            trust=exception(probe_tag="null"),
        )
    )
    tools = FakeTools(digests={f"{OPERATOR}:v2.0.3": DIGEST}, tags=tags, broken=broken)
    assert kinds(run_review(tmp_path, capsys, text, tools)) == ["could not check"]


def test_review_finds_the_version_form_of_every_real_entry_without_a_probe_tag() -> (
    None
):
    images = [
        image
        for image in load_inventory()
        if isinstance(image.trust, Exemption) and image.trust.probe_tag is None
    ]
    assert {image.repository for image in images} == {OPERATOR, SPILO}
    for image in images:
        tools = FakeTools(tags=[image.version, "latest"])
        assert newest_version(image, tools) == image.version


def test_review_counts_fixable_findings_as_information(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    found = [
        {"Severity": "CRITICAL", "FixedVersion": "2"},
        {"Severity": "HIGH", "FixedVersion": "2"},
        {"Severity": "HIGH", "FixedVersion": "3"},
        {"Severity": "HIGH"},
    ]
    results: list[dict[str, object]] = [
        {"Vulnerabilities": found},
        {"Vulnerabilities": None},
        {"Class": "secret"},
    ]
    trivy = (0, json.dumps({"SchemaVersion": 2, "Results": results}), "")
    other = entry(repository="docker.io/example/other", trust=exception())
    digests = {**PINNED, **{k.replace("plain", "other"): v for k, v in PINNED.items()}}
    tools = FakeTools(digests=digests, trivy=trivy)
    report = run_review(tmp_path, capsys, inventory(entry(), other), tools)
    assert report["findings"] == []
    assert [(i["critical"], i["high"]) for i in report["images"]] == [(1, 2), (1, 2)]
    database, java_database, *scans = tools.named("trivy")
    assert "--download-db-only" in database
    assert "--download-java-db-only" in java_database
    assert [scan[-1] for scan in scans] == [
        f"{PLAIN}@{DIGEST}",
        f"docker.io/example/other@{DIGEST}",
    ]
    for scan in scans:
        line = " ".join(scan)
        assert "--config trivy.yaml" in line
        assert "--severity HIGH,CRITICAL --exit-code 0 --format json" in line
        assert "--skip-db-update" in scan
        assert "--skip-java-db-update" in scan


COMMIT = "1" * 40
COMMIT_SHA256 = "a" * 64
OTHER_COMMIT = "2" * 40


@pytest.mark.parametrize(
    "commit",
    [
        pytest.param(COMMIT, id="sha1-40"),
        pytest.param(COMMIT_SHA256, id="sha256-64"),
    ],
)
def test_verify_publisher_source_commit_accepts_matching_attestation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], commit: str
) -> None:
    tools = FakeTools(attestation(sourceRepositoryDigest=commit))
    assert (
        run_verify(
            tmp_path, tools, None, f"{SIGNED}@{DIGEST}", "--source-commit", commit
        )
        == 0
    )
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert json.loads(out) == {
        "image": f"{SIGNED}@{DIGEST}",
        "status": "verified",
        "publisher": "example/signed",
        "source_ref": "refs/heads/main",
        "signer_workflow": "example/signed/.github/workflows/release.yml",
        "source_commit": commit,
    }


@pytest.mark.parametrize(
    "results",
    [
        pytest.param(
            [attestation(sourceRepositoryDigest=OTHER_COMMIT)], id="wrong-commit"
        ),
        pytest.param([attestation()], id="missing-commit"),
        pytest.param(
            [
                attestation(
                    sourceRepositoryDigest=COMMIT, githubWorkflowTrigger="schedule"
                ),
                attestation(sourceRepositoryDigest=OTHER_COMMIT),
            ],
            id="split-across-two-results",
        ),
    ],
)
def test_verify_publisher_source_commit_refuses_mismatch_or_split(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    results: list[dict[str, Any]],
) -> None:
    tools = FakeTools(*results)
    assert (
        run_verify(
            tmp_path, tools, None, f"{SIGNED}@{DIGEST}", "--source-commit", COMMIT
        )
        == 1
    )
    out, err = capsys.readouterr()
    assert out == ""
    assert "source commit" in err or "trigger" in err


@pytest.mark.parametrize(
    "bad_sha",
    [
        pytest.param("not-a-sha", id="non-hex"),
        pytest.param("A" * 40, id="uppercase"),
        pytest.param("1" * 39, id="too-short"),
        pytest.param("1" * 41, id="mid-length"),
        pytest.param("1" * 65, id="too-long"),
    ],
)
def test_verify_publisher_source_commit_refuses_bad_sha(
    tmp_path: Path, bad_sha: str
) -> None:
    tools = FakeTools(attestation(sourceRepositoryDigest=COMMIT))
    assert (
        run_verify(
            tmp_path, tools, None, f"{SIGNED}@{DIGEST}", "--source-commit", bad_sha
        )
        == 1
    )
    assert tools.calls == []


def test_verify_publisher_source_commit_with_exception_proves_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tools = FakeTools()
    assert (
        run_verify(
            tmp_path,
            tools,
            publishers(exception()),
            f"{SIGNED}@{DIGEST}",
            "--source-commit",
            COMMIT,
        )
        == 3
    )
    out = capsys.readouterr().out
    assert json.loads(out) == {
        "image": f"{SIGNED}@{DIGEST}",
        "status": "exception",
        "reason": "The publisher does not sign this image.",
    }
    assert tools.calls == []


@pytest.mark.parametrize(
    "tools",
    [
        pytest.param(FakeTools(digests=PINNED, trivy=(1, "", "denied")), id="scan"),
        pytest.param(FakeTools(digests=PINNED, trivy=(0, "", "")), id="no-report"),
        pytest.param(FakeTools(digests=PINNED, trivy=(0, "{}", "")), id="not-a-report"),
        pytest.param(
            FakeTools(digests=PINNED, database=(1, "", "denied")), id="database"
        ),
    ],
)
def test_review_reports_a_failed_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], tools: FakeTools
) -> None:
    report = run_review(tmp_path, capsys, inventory(entry()), tools)
    assert kinds(report) == ["could not check"]
    assert report["images"] == [
        {"image": f"{PLAIN}:1.2.3@{DIGEST}", "critical": None, "high": None}
    ]


def test_review_writes_untrusted_text_as_code_in_the_issue(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    text = inventory(entry(repository=SIGNED, trust=verified()))
    tools = FakeTools(
        gh=(1, "", "a`b\n@someone " + "x" * 5000),
        digests={f"{SIGNED}:1.2.3": DIGEST},
        trivy=(1, "", "denied"),
    )
    run_review(tmp_path, capsys, text, tools)
    body = (tmp_path / "issue.md").read_text()
    (line,) = [line for line in body.splitlines() if "@someone" in line]
    assert line.startswith("- verification failed: `")
    assert line.count("`") == 2
    assert len(line) < 600
    assert f"| `{SIGNED}:1.2.3@{DIGEST}` | could not check | could not check |" in body


def test_referrers_are_read_with_an_anonymous_token() -> None:
    asked: list[tuple[str, str | None]] = []

    def fetch(url: str, headers: Mapping[str, str]) -> Response:
        asked.append((url, headers.get("Authorization")))
        if url.startswith("https://auth.example.org/"):
            return Response(200, {}, b'{"token": "anonymous"}')
        if "Authorization" not in headers:
            challenge = 'Bearer realm="https://auth.example.org/token",service="r"'
            return Response(401, {"www-authenticate": challenge}, b"")
        return Response(200, {}, json.dumps(referrers(BUNDLE)).encode())

    assert has_bundle_referrer(SIGNED, DIGEST, fetch)
    url = f"https://ghcr.io/v2/example/signed/referrers/{DIGEST}"
    scope = "scope=repository%3Aexample%2Fsigned%3Apull"
    assert asked == [
        (url, None),
        (f"https://auth.example.org/token?service=r&{scope}", None),
        (url, "Bearer anonymous"),
    ]


@pytest.mark.parametrize(
    ("challenge", "token_reply"),
    [
        pytest.param('Basic realm="r"', None, id="basic-auth"),
        pytest.param(
            'Bearer realm="http://auth.example.org/token",service="r"',
            None,
            id="http-realm",
        ),
        pytest.param(
            'Bearer realm="https://auth.example.org/token",service="r"',
            Response(403, {}, b""),
            id="token-http-error",
        ),
        pytest.param(
            'Bearer realm="https://auth.example.org/token",service="r"',
            Response(200, {}, b"{}"),
            id="token-missing",
        ),
    ],
)
def test_referrers_that_need_a_login_are_an_error(
    challenge: str, token_reply: Response | None
) -> None:
    def fetch(url: str, headers: Mapping[str, str]) -> Response:
        if url.startswith("https://auth.example.org/") and token_reply is not None:
            return token_reply
        return Response(401, {"www-authenticate": challenge}, b"")

    with pytest.raises(InventoryError):
        has_bundle_referrer(SIGNED, DIGEST, fetch)


REFERRERS_URL = f"https://ghcr.io/v2/example/signed/referrers/{DIGEST}"


@pytest.mark.parametrize(
    ("last", "signs"),
    [
        pytest.param(Response(200, {}, json.dumps(referrers(BUNDLE)).encode()), True),
        pytest.param(Response(200, {}, json.dumps(referrers("a/b")).encode()), False),
        # The registry has the API, so this is an error and not an empty list.
        pytest.param(Response(404, {}, b""), None),
    ],
    ids=["bundle", "no-bundle", "failed-page"],
)
def test_every_page_of_the_referrers_is_read(
    last: Response, signs: bool | None
) -> None:
    link = f'</v2/example/signed/referrers/{DIGEST}?last=a,b>; rel="next"'
    first = Response(200, {"link": link}, json.dumps(referrers("a/b")).encode())
    asked: list[tuple[str, str | None]] = []

    def fetch(url: str, headers: Mapping[str, str]) -> Response:
        asked.append((url, headers.get("Authorization")))
        if url.startswith("https://auth.example.org/"):
            return Response(200, {}, b'{"token": "anonymous"}')
        if "Authorization" not in headers:
            challenge = 'Bearer realm="https://auth.example.org/token",service="r"'
            return Response(401, {"www-authenticate": challenge}, b"")
        return first if url == REFERRERS_URL else last

    if signs is None:
        with pytest.raises(InventoryError, match="HTTP 404"):
            has_bundle_referrer(SIGNED, DIGEST, fetch)
    else:
        assert has_bundle_referrer(SIGNED, DIGEST, fetch) is signs
    assert asked[2:] == [
        (REFERRERS_URL, "Bearer anonymous"),
        (f"{REFERRERS_URL}?last=a,b", "Bearer anonymous"),
    ]


@pytest.mark.parametrize(
    "target", ["https://other.example.org/v2/next", "http://ghcr.io/v2/next"]
)
def test_the_next_page_of_another_host_is_not_read(target: str) -> None:
    registry = FakeRegistry(200, referrers(), f'<{target}>; rel="next"')
    with pytest.raises(InventoryError):
        has_bundle_referrer(SIGNED, DIGEST, registry)
    assert registry.urls == [REFERRERS_URL]


def test_referrer_pagination_stops_at_page_limit() -> None:
    link = f'</v2/example/signed/referrers/{DIGEST}?last=more>; rel="next"'
    registry = FakeRegistry(200, referrers("a/b"), link)
    with pytest.raises(InventoryError, match="more than"):
        has_bundle_referrer(SIGNED, DIGEST, registry)
    assert len(registry.urls) == MAX_REFERRER_PAGES


def test_http_get_does_not_follow_redirects() -> None:
    seen: list[tuple[str, str | None]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append((self.path, self.headers.get("Authorization")))
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/secret")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"leaked")

        @override
        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        reply = http_get(
            f"http://127.0.0.1:{server.server_port}/start",
            {"Authorization": "Bearer top-secret"},
        )
    finally:
        server.shutdown()
        server.server_close()
    assert reply.status == 302
    assert seen == [("/start", "Bearer top-secret")]


@pytest.mark.parametrize(
    "versioning", ["semver[1", "regex:(", "regex:(?<major>[0-9]+)"]
)
def test_version_key_refuses_unsupported_or_malformed_versioning(
    versioning: str,
) -> None:
    with pytest.raises(InventoryError, match="cannot order tags"):
        version_key("1.2.3", "1.2.3", versioning)


def test_run_tool_returns_timeout_error_instead_of_hanging(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timed_out(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=["crane"], timeout=5)

    monkeypatch.setattr(subprocess, "run", timed_out)
    result = run_tool(["crane", "digest", "example.com/a:1"], timeout=5)
    assert result.returncode == 124
    assert "timed out" in result.stderr


# The contracts pattern for `transport.image` and REPOSITORY must give the same answer.
IMAGE_NAMES = {
    "ghcr.io/agent-director/toolkit-core-mcp": True,
    "registry.example.com/a/b/c": True,
    "a.b/c": True,
    "ghcr.io/a--b/c": True,
    "ghcr.io/a__b/c.d_e-f": True,
    "ghcr.io/octo_acme/x": True,
    "127.0.0.1/x": True,
    "ghcr.io/a:1": False,
    "ghcr.io/a@sha256:" + "0" * 64: False,
    "ghcr.io:443/a/b": False,
    "ghcr.io/Agent/b": False,
    "GHCR.io/a/b": False,
    "https://ghcr.io/a/b": False,
    "library/nginx": False,
    "localhost/x": False,
    "ghcr.io": False,
    "ghcr.io/": False,
    "ghcr.io/a/b/": False,
    "ghcr.io/a./b": False,
    "ghcr.io/a_/b": False,
    "ghcr.io/a-/b": False,
    "ghcr.io/a..b/c": False,
    "ghcr.io/a___b/c": False,
    "ghcr.io/a_.b/c": False,
    "ghcr.io/a/b\n": False,
    "ghcr-.io/a/b": False,
    "": False,
}


def test_the_definitions_and_the_inventory_agree_on_image_names() -> None:
    assert IMAGE_REPOSITORY_PATTERN == f"^{REPOSITORY.pattern}$"
    for name, accepted in IMAGE_NAMES.items():
        assert bool(re.fullmatch(IMAGE_REPOSITORY_PATTERN, name)) is accepted, name
        assert bool(REPOSITORY.fullmatch(name)) is accepted, name
