"""The third-party image inventory: its format, and its parity with what the charts run."""

import re
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts.image_inventory import (
    Exemption,
    Image,
    InventoryError,
    Verified,
    load_inventory,
    main,
    parse_inventory,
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
