"""The image-policy chart: what it renders, what it refuses and the rights no chart may grant."""

import ast
import fnmatch
import functools
import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

from scripts import image_policy
from tests.unit.test_chart_contracts import SCHEMA_ERROR, Manifest, chart_path, render

ROOT = Path(__file__).absolute().parents[2]
RELEASE_NAME = "image-policy"
# The namespaces that the policy covers by default.
COVERED = yaml.safe_load((ROOT / "charts/image-policy/values.yaml").read_text())[
    "namespaces"
]
DIGEST = f"sha256:{'a' * 64}"
OTHER_DIGEST = f"sha256:{'b' * 64}"
FIRST = f"ghcr.io/agent-director/unified-api@{DIGEST}"
FIRST_TAG = "ghcr.io/agent-director/unified-api:local"
THIRD = f"registry.example.com/team/tool@{OTHER_DIGEST}"
THIRD_TAG = "registry.example.com/team/tool:1.2.3"
EMERGENCY: Manifest = {
    "image": THIRD,
    "reason": "The signing service is down",
    "added": "2026-12-01",
    "review_by": "2026-12-15",
}
LISTED: Manifest = {"firstPartyImages": [FIRST]}
PORT = f"registry.example.com:5000/team/tool@{OTHER_DIGEST}"
PORT_TAG = "registry.example.com:5000/team/tool:dev"
# The one first-party digest that a checked-in file may name. No image has it.
FAKE = f"ghcr.io/agent-director/example@sha256:{'0' * 64}"
TEST_IMAGES = "ci/test-images-values.yaml"

# The expressions that the policy must hold, with the whitespace collapsed. They were proven on a real
# API server, so a change to any of them needs the same proof.
IMAGES_CHANGED = (
    "request.operation == 'CREATE' || "
    "object.spec.containers.map(c, c.image) != oldObject.spec.containers.map(c, c.image) || "
    "object.spec.?initContainers.orValue([]).map(c, c.image) != "
    "oldObject.spec.?initContainers.orValue([]).map(c, c.image) || "
    "object.spec.?ephemeralContainers.orValue([]).map(c, c.image) != "
    "oldObject.spec.?ephemeralContainers.orValue([]).map(c, c.image)"
)
RAW = (
    "object.spec.containers.map(c, c.image) + "
    "object.spec.?initContainers.orValue([]).map(c, c.image) + "
    "object.spec.?ephemeralContainers.orValue([]).map(c, c.image) + "
    "object.spec.?volumes.orValue([]).filter(v, has(v.image)).map(v, v.image.?reference.orValue(''))"
)
REFS = (
    "variables.raw.map(r, !r.contains('@') ? r : "
    "(r.split('@')[0].lastIndexOf(':') > r.split('@')[0].lastIndexOf('/') "
    "? r.substring(0, r.split('@')[0].lastIndexOf(':')) : r.split('@')[0]) "
    "+ '@' + r.split('@')[1])"
)
ONE_DIGEST = "variables.raw.all(r, r.split('@').size() <= 2)"
ALL_APPROVED = "variables.refs.all(r, r in variables.approved)"
ONE_DIGEST_MESSAGE = "an image reference holds more than one digest"
EMPTY_MESSAGE = "firstPartyImages is empty; pass the generated values file"
ANNOTATION = "agent-director.io/"


def collapse(text: str) -> str:
    return " ".join(text.split())


def revision(images: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(images).encode()).hexdigest()[:12]


def message_expression(list_revision: str) -> str:
    return (
        f"'image not approved (list {list_revision}): ' + "
        "variables.refs.filter(r, !(r in variables.approved)).join(', ') "
        "+ '; see CONTRIBUTING.md'"
    )


@pytest.fixture
def chart(chart_dir: str) -> Path:
    return chart_path(chart_dir, "image-policy")


def helm(
    chart: Path,
    values: Mapping[str, Any] | None = None,
    *,
    files: Sequence[Path] = (),
    skip_schema: bool = False,
    args: Sequence[str] = (),
    release: str = RELEASE_NAME,
    test_images: bool = True,
) -> subprocess.CompletedProcess[str]:
    command = ["helm", "template", release, str(chart), "--namespace", RELEASE_NAME]
    # The chart refuses an empty list. The test list comes first, so that a case can replace it.
    for file in ([chart / TEST_IMAGES] if test_images else []) + list(files):
        command.extend(["--values", str(file)])
    for key, value in (values or {}).items():
        command.extend(["--set-json", f"{key}={json.dumps(value)}"])
    if skip_schema:
        command.append("--skip-schema-validation")
    command.extend(args)
    return subprocess.run(command, text=True, capture_output=True, check=False)


def objects(
    chart: Path, values: Mapping[str, Any] | None = None, **options: Any
) -> list[Manifest]:
    result = helm(chart, values, **options)
    assert result.returncode == 0, result.stderr
    return [document for document in yaml.safe_load_all(result.stdout) if document]


def pair(
    chart: Path, values: Mapping[str, Any] | None = None, **options: Any
) -> tuple[Manifest, Manifest]:
    policy, binding = objects(chart, values, **options)
    assert policy["kind"] == "ValidatingAdmissionPolicy"
    assert binding["kind"] == "ValidatingAdmissionPolicyBinding"
    return policy, binding


def variables(policy: Manifest) -> dict[str, str]:
    return {
        item["name"]: collapse(item["expression"])
        for item in policy["spec"]["variables"]
    }


def approved(policy: Manifest) -> list[str]:
    return ast.literal_eval(variables(policy)["approved"])


def inventory(*scopes: str) -> list[str]:
    entries = yaml.safe_load(
        (ROOT / "charts/image-policy/files/third-party-images.yaml").read_text()
    )
    return [
        f"{entry['repository']}@{entry['digest']}"
        for entry in entries["images"]
        if entry["scope"] in scopes
    ]


# ---------------------------------------------------------------------------
# What the chart renders
# ---------------------------------------------------------------------------


def test_the_default_render_is_one_policy_and_one_binding(chart: Path) -> None:
    documents = objects(chart)
    assert [
        (document["kind"], document["metadata"]["name"]) for document in documents
    ] == [
        ("ValidatingAdmissionPolicy", "image-policy-approved-images"),
        ("ValidatingAdmissionPolicyBinding", "image-policy-approved-images"),
    ]
    assert all(
        document["apiVersion"] == "admissionregistration.k8s.io/v1"
        for document in documents
    )
    assert not any(
        "helm.sh/hook" in (document["metadata"].get("annotations") or {})
        for document in documents
    )


def test_the_policy_fails_closed_and_matches_pod_creation_and_updates(
    chart: Path,
) -> None:
    policy, binding = pair(chart)
    spec = policy["spec"]
    assert set(spec) == {
        "failurePolicy",
        "matchConstraints",
        "matchConditions",
        "variables",
        "validations",
    }
    assert spec["failurePolicy"] == "Fail"
    assert spec["matchConstraints"] == {
        "resourceRules": [
            {
                "apiGroups": [""],
                "apiVersions": ["v1"],
                "operations": ["CREATE", "UPDATE"],
                "resources": ["pods", "pods/ephemeralcontainers"],
            }
        ]
    }
    assert set(binding["spec"]) == {"policyName", "validationActions", "matchResources"}
    assert set(binding["spec"]["matchResources"]) == {"namespaceSelector"}
    assert set(binding["spec"]["matchResources"]["namespaceSelector"]) == {
        "matchExpressions"
    }


def test_the_policy_holds_exactly_the_expected_expressions(chart: Path) -> None:
    policy, _ = pair(chart, LISTED)
    spec = policy["spec"]
    assert [
        (item["name"], collapse(item["expression"])) for item in spec["matchConditions"]
    ] == [("images-changed", IMAGES_CHANGED)]
    assert [name for name in variables(policy)] == ["approved", "raw", "refs"]
    assert variables(policy)["raw"] == RAW
    assert variables(policy)["refs"] == REFS
    list_revision = revision(approved(policy))
    assert spec["validations"] == [
        {"expression": ONE_DIGEST, "message": ONE_DIGEST_MESSAGE},
        {
            "expression": ALL_APPROVED,
            "messageExpression": message_expression(list_revision),
        },
    ]


def test_the_binding_selects_the_listed_namespaces_and_denies(chart: Path) -> None:
    policy, binding = pair(chart)
    assert binding["spec"]["policyName"] == policy["metadata"]["name"]
    assert binding["spec"]["validationActions"] == ["Deny", "Audit"]
    assert binding["spec"]["matchResources"]["namespaceSelector"][
        "matchExpressions"
    ] == [
        {
            "key": "kubernetes.io/metadata.name",
            "operator": "In",
            "values": COVERED,
        }
    ]


def test_the_policy_has_no_parameters_selectors_or_exclusions(chart: Path) -> None:
    text = helm(chart).stdout
    for forbidden in (
        "paramKind",
        "paramRef",
        "objectSelector",
        "excludeResourceRules",
        "matchPolicy",
        "helm.sh/hook",
    ):
        assert forbidden not in text
    policy, binding = pair(chart)
    assert "namespaceSelector" not in policy["spec"]["matchConstraints"]
    assert "annotations" not in binding["metadata"]


def test_the_list_is_the_inventory_and_the_given_images_sorted_and_unique(
    chart: Path,
) -> None:
    values = {
        "firstPartyImages": [FIRST, FIRST],
        "additionalImages": [THIRD, inventory("platform")[0]],
        "emergencyImages": [
            {**EMERGENCY, "image": f"registry.example.com/other/tool@{DIGEST}"}
        ],
    }
    expected = sorted(
        {
            FIRST,
            THIRD,
            f"registry.example.com/other/tool@{DIGEST}",
            *inventory("platform", "runtime"),
        }
    )
    assert approved(pair(chart, values)[0]) == expected
    assert approved(pair(chart, LISTED)[0]) == sorted(
        {FIRST, *inventory("platform", "runtime")}
    )


def test_the_default_list_holds_no_test_image_and_includeTestImages_adds_them(
    chart: Path,
) -> None:
    headscale = [image for image in inventory("test") if "headscale" in image]
    assert len(headscale) == 1
    assert headscale[0] not in approved(pair(chart, LISTED)[0])
    with_tests = approved(pair(chart, {**LISTED, "includeTestImages": True})[0])
    assert headscale[0] in with_tests
    assert with_tests == sorted({FIRST, *inventory("platform", "runtime", "test")})


def test_tag_references_render_only_with_allowTagReferences(chart: Path) -> None:
    values = {"firstPartyImages": [FIRST_TAG], "additionalImages": [THIRD_TAG]}
    assert helm(chart, values).returncode != 0
    policy, _ = pair(chart, {**values, "allowTagReferences": True})
    assert {FIRST_TAG, THIRD_TAG} <= set(approved(policy))


def test_each_kind_values_file_is_only_its_switch() -> None:
    chart = ROOT / "charts/image-policy"
    for name, switch in (
        ("values-kind.yaml", "allowTagReferences"),
        ("values-mock-tailnet.yaml", "includeTestImages"),
    ):
        assert yaml.safe_load((chart / name).read_text()) == {switch: True}


def test_no_checked_in_file_names_a_first_party_digest_or_a_list() -> None:
    values = yaml.safe_load((ROOT / "charts/image-policy/values.yaml").read_text())
    del values["namespaces"]
    assert values == {
        "firstPartyImages": [],
        "additionalImages": [],
        "previousImages": [],
        "emergencyImages": [],
        "allowTagReferences": False,
        "includeTestImages": False,
        "enforcement": {"mode": "enforce", "reason": ""},
    }
    first_party_digest = re.compile(r"ghcr\.io/agent-director/\S*@sha256:[0-9a-f]{64}")
    found = {
        str(path.relative_to(ROOT / "charts/image-policy")): images
        for path in sorted((ROOT / "charts/image-policy").rglob("*"))
        if path.is_file() and (images := first_party_digest.findall(path.read_text()))
    }
    assert found == {TEST_IMAGES: [FAKE]}
    test_values = (ROOT / "charts/image-policy" / TEST_IMAGES).read_text()
    assert yaml.safe_load(test_values) == {"firstPartyImages": [FAKE]}


def test_the_revision_follows_the_list_and_not_its_order(chart: Path) -> None:
    def annotated(first_party: list[str]) -> tuple[str, str]:
        policy, _ = pair(chart, {"firstPartyImages": first_party})
        return policy["metadata"]["annotations"][
            f"{ANNOTATION}image-list-revision"
        ], variables(policy)["approved"]

    forward = annotated(
        [
            FIRST,
            THIRD.replace("registry.example.com/team/tool", "ghcr.io/agent-director/b"),
        ]
    )
    backward = annotated(
        [
            THIRD.replace("registry.example.com/team/tool", "ghcr.io/agent-director/b"),
            FIRST,
        ]
    )
    assert forward == backward
    other = annotated([FIRST])
    assert other[0] != forward[0]
    policy, _ = pair(chart, LISTED)
    assert policy["metadata"]["annotations"][
        f"{ANNOTATION}image-list-revision"
    ] == revision(approved(policy))
    assert (
        message_expression(revision(approved(policy)))
        == policy["spec"]["validations"][1]["messageExpression"]
    )


def test_the_policy_carries_the_mode_the_reason_and_both_switches(chart: Path) -> None:
    policy, binding = pair(chart, LISTED)
    assert policy["metadata"]["annotations"] == {
        f"{ANNOTATION}image-list-revision": revision(approved(policy)),
        f"{ANNOTATION}image-policy-mode": "enforce",
        f"{ANNOTATION}image-policy-reason": "",
        f"{ANNOTATION}image-policy-allows-tags": "false",
        f"{ANNOTATION}image-policy-includes-test-images": "false",
        f"{ANNOTATION}image-policy-emergency-images": "[]",
        f"{ANNOTATION}image-policy-namespaces": json.dumps(
            sorted(COVERED), separators=(",", ":")
        ),
        f"{ANNOTATION}image-policy-previous-images": "0",
    }
    # A delete character and a line separator are not printable in a YAML scalar.
    reason = (
        "Signing is down.\nSecond line: 'quoted' \"double\" \\ # not a comment <&>"
        "\x7f  {{ not a template }}"
    )
    policy, binding = pair(
        chart,
        {
            **LISTED,
            "allowTagReferences": True,
            "includeTestImages": True,
            "enforcement": {"mode": "report", "reason": reason},
        },
    )
    annotations = policy["metadata"]["annotations"]
    assert annotations[f"{ANNOTATION}image-policy-mode"] == "report"
    assert annotations[f"{ANNOTATION}image-policy-reason"] == reason
    assert annotations[f"{ANNOTATION}image-policy-allows-tags"] == "true"
    assert annotations[f"{ANNOTATION}image-policy-includes-test-images"] == "true"
    assert binding["spec"]["validationActions"] == ["Warn", "Audit"]


def test_the_policy_records_its_emergency_images_and_counts_the_earlier_ones(
    chart: Path,
) -> None:
    reason = "Line one.\nLine 'two' \"three\" \\ <&> {{ not a template }}"
    emergency = {**EMERGENCY, "reason": reason}
    # Only the last entry is approved for no other reason than an earlier deploy.
    values = {
        **LISTED,
        "emergencyImages": [emergency],
        "previousImages": [FIRST, THIRD, FAKE, FAKE],
    }
    policy, _ = pair(chart, values)
    annotations = policy["metadata"]["annotations"]
    recorded = annotations[f"{ANNOTATION}image-policy-emergency-images"]
    assert json.loads(recorded) == [emergency]
    assert annotations[f"{ANNOTATION}image-policy-previous-images"] == "1"
    assert {FIRST, THIRD, FAKE} <= set(approved(policy))


def test_report_mode_prints_a_warning_with_the_reason(
    tmp_path: Path, chart: Path
) -> None:
    """helm template never prints NOTES.txt, so a copy shows the text that it names."""
    copy = tmp_path / "image-policy"
    shutil.copytree(chart, copy)
    assert (
        copy / "templates/NOTES.txt"
    ).read_text().strip() == '{{- include "image-policy.notes" . -}}'
    (copy / "templates/notes.yaml").write_text(
        'text: {{ include "image-policy.notes" . | toJson }}\n'
    )

    def notes(values: Mapping[str, Any]) -> str:
        documents = objects(copy, values)
        return next(document["text"] for document in documents if "text" in document)

    text = notes(
        {**LISTED, "enforcement": {"mode": "report", "reason": "Signing is down"}}
    )
    assert "WARNING" in text
    assert "Signing is down" in text
    assert "image-policy-approved-images" in text
    assert notes(LISTED) == ""


@pytest.mark.parametrize("text", ["null", "true", "123", "1e3"])
def test_namespaces_reasons_and_names_stay_strings(chart: Path, text: str) -> None:
    values = {
        **LISTED,
        "namespaces": ["null", "true", "123", "1e3"],
        "enforcement": {"mode": "report", "reason": text},
    }
    result = helm(chart, values)
    assert result.returncode == 0, result.stderr
    for raw in ('"null"', '"true"', '"123"', '"1e3"'):
        assert raw in result.stdout
    _, binding = pair(chart, values)
    selected = binding["spec"]["matchResources"]["namespaceSelector"][
        "matchExpressions"
    ][0]["values"]
    assert selected == ["null", "true", "123", "1e3"]
    assert all(isinstance(item, str) for item in selected)
    policy, _ = pair(chart, values)
    assert policy["metadata"]["annotations"][f"{ANNOTATION}image-policy-reason"] == text


def test_policy_names_stay_within_63_characters(chart: Path) -> None:
    release = "a" * 53
    policy, binding = pair(chart, release=release)
    assert (
        policy["metadata"]["name"]
        == binding["metadata"]["name"]
        == binding["spec"]["policyName"]
    )
    assert len(policy["metadata"]["name"]) <= 63
    trailing = f"{'a' * 46}-bbbbbb"
    policy, binding = pair(chart, release=trailing)
    assert policy["metadata"]["name"] == f"{'a' * 46}-approved-images"
    assert binding["spec"]["policyName"] == policy["metadata"]["name"]
    assert pair(chart, release="true")[0]["metadata"]["name"] == "true-approved-images"


def test_an_empty_list_is_refused_on_an_install_and_on_an_upgrade(chart: Path) -> None:
    for args in ((), ("--is-upgrade",)):
        for skip_schema in (False, True):
            result = helm(chart, args=args, test_images=False, skip_schema=skip_schema)
            assert result.returncode != 0
            assert EMPTY_MESSAGE in result.stderr, result.stderr
        assert objects(chart, LISTED, args=args)


def test_previous_images_join_the_list(chart: Path) -> None:
    old = f"ghcr.io/agent-director/unified-api@{OTHER_DIGEST}"
    values = {**LISTED, "previousImages": [THIRD, old, FIRST]}
    assert approved(pair(chart, values)[0]) == sorted(
        {FIRST, THIRD, old, *inventory("platform", "runtime")}
    )


@pytest.mark.parametrize("key", ["additionalImages", "previousImages"])
def test_a_registry_with_a_port_is_accepted(chart: Path, key: str) -> None:
    assert PORT in approved(pair(chart, {**LISTED, key: [PORT]})[0])
    tagged = {**LISTED, "allowTagReferences": True, key: [PORT_TAG]}
    assert PORT_TAG in approved(pair(chart, tagged)[0])


def test_an_emergency_image_of_a_registry_with_a_port_is_accepted(chart: Path) -> None:
    values = {**LISTED, "emergencyImages": [{**EMERGENCY, "image": PORT}]}
    assert PORT in approved(pair(chart, values)[0])


def test_a_namespace_that_only_resembles_a_system_namespace_is_accepted(
    chart: Path,
) -> None:
    names = ["defaults", "kubernetes", "my-kube-system", "openshifts", "my-openshift"]
    _, binding = pair(chart, {**LISTED, "namespaces": names})
    (expression,) = binding["spec"]["matchResources"]["namespaceSelector"][
        "matchExpressions"
    ]
    assert expression["values"] == names


# ---------------------------------------------------------------------------
# What the chart refuses
# ---------------------------------------------------------------------------


class Refusal(NamedTuple):
    values: Mapping[str, Any]
    message: str
    in_schema: bool = True


ENDINGS = {
    "newline": "\n",
    "space": " ",
    "quote": "'",
    "double-quote": '"',
    "backslash": "\\",
    "second-reference": f"\nghcr.io/agent-director/evil@{OTHER_DIGEST}",
}


# The tail of each of these is a valid value, so only the start anchor refuses them. The second one
# would put a foreign image on the approved list if it reached the policy text.
BEGINNINGS = {
    "leading-newline": "\n",
    "leading-space": " ",
    "leading-quote": "'",
    "leading-backslash": "\\",
    "leading-list-break": "x', 'docker.io/evil@{digest}', '",
}


def spoiled(value: str) -> list[tuple[str, str]]:
    ends = [(name, f"{value}{ending}") for name, ending in ENDINGS.items()]
    starts = [
        (name, f"{beginning.replace('{digest}', OTHER_DIGEST)}{value}")
        for name, beginning in BEGINNINGS.items()
    ]
    return ends + starts


def with_added(**changes: Any) -> list[dict[str, Any]]:
    return [{**EMERGENCY, **changes}]


REFUSALS: dict[str, Refusal] = {}
for name, bad in spoiled(FIRST):
    REFUSALS[f"first-party-{name}"] = Refusal(
        {"firstPartyImages": [bad]}, "firstPartyImages entry"
    )
for name, bad in spoiled(THIRD):
    for key in ("additionalImages", "previousImages"):
        REFUSALS[f"{key}-{name}"] = Refusal({**LISTED, key: [bad]}, f"{key} entry")
    REFUSALS[f"emergency-{name}"] = Refusal(
        {**LISTED, "emergencyImages": with_added(image=bad)}, "emergencyImages image"
    )
for name, bad in spoiled("platform"):
    REFUSALS[f"namespace-{name}"] = Refusal({"namespaces": [bad]}, "namespaces entry")
for name, bad in spoiled("2026-12-01"):
    REFUSALS[f"added-{name}"] = Refusal(
        {**LISTED, "emergencyImages": with_added(added=bad)}, "emergencyImages added"
    )
    REFUSALS[f"review-by-{name}"] = Refusal(
        {**LISTED, "emergencyImages": with_added(review_by=bad)},
        "emergencyImages review_by",
    )
for name, bad in {
    "port-without-digits": PORT.replace("5000", ""),
    "port-with-letters": PORT.replace("5000", "http"),
    "port-of-six-digits": PORT.replace("5000", "500000"),
    "port-on-a-host-without-a-dot": f"localhost:5000/team/tool@{DIGEST}",
}.items():
    REFUSALS[f"emergency-{name}"] = Refusal(
        {**LISTED, "emergencyImages": with_added(image=bad)}, "emergencyImages image"
    )
    for key in ("additionalImages", "previousImages"):
        for tags in (False, True):
            REFUSALS[f"{key}-{name}-{'tags' if tags else 'digests'}"] = Refusal(
                {**LISTED, "allowTagReferences": tags, key: [bad]}, f"{key} entry"
            )
for name in ("default", "kube-system", "kube-x", "openshift", "openshift-dns"):
    REFUSALS[f"namespaces-{name}"] = Refusal(
        {"namespaces": ["platform", name]}, f'namespaces entry "{name}" is a system'
    )
REFUSALS |= {
    "previous-not-a-list": Refusal(
        {**LISTED, "previousImages": 3}, "previousImages must be a list"
    ),
    "previous-not-a-string": Refusal(
        {**LISTED, "previousImages": [3]}, "previousImages entry 3 is not a string"
    ),
    "previous-tag-without-allowTagReferences": Refusal(
        {**LISTED, "previousImages": [THIRD_TAG]}, "previousImages entry"
    ),
    "values-unknown-key": Refusal({"surprise": 1}, 'unknown value "surprise"'),
    "enforcement-unknown-key": Refusal(
        {"enforcement": {"surprise": 1}}, 'unknown value "enforcement.surprise"'
    ),
    "switch-allow-tags-not-a-bool": Refusal(
        {"allowTagReferences": "yes"}, "allowTagReferences must be true or false"
    ),
    "switch-test-images-not-a-bool": Refusal(
        {"includeTestImages": 1}, "includeTestImages must be true or false"
    ),
    "namespaces-not-a-list": Refusal({"namespaces": 3}, "namespaces must be a list"),
    "namespaces-null": Refusal({"namespaces": None}, "namespaces must be a list"),
    "namespaces-empty": Refusal({"namespaces": []}, "namespaces must not be empty"),
    "namespaces-not-a-string": Refusal(
        {"namespaces": [1]}, "namespaces entry 1 is not a string"
    ),
    "namespaces-uppercase": Refusal({"namespaces": ["Bad_Name"]}, "namespaces entry"),
    "namespaces-leading-dash": Refusal({"namespaces": ["-a"]}, "namespaces entry"),
    "namespaces-trailing-dash": Refusal({"namespaces": ["a-"]}, "namespaces entry"),
    "namespaces-blank": Refusal({"namespaces": [""]}, "namespaces entry"),
    "namespaces-64-characters": Refusal(
        {"namespaces": ["a" * 64]}, "is longer than 63 characters"
    ),
    "namespaces-twice": Refusal(
        {"namespaces": ["a", "b", "a"]}, 'namespaces entry "a" is listed twice'
    ),
    "first-party-not-a-list": Refusal(
        {"firstPartyImages": 3}, "firstPartyImages must be a list"
    ),
    "first-party-null": Refusal(
        {"firstPartyImages": None}, "firstPartyImages must be a list"
    ),
    "first-party-not-a-string": Refusal(
        {"firstPartyImages": [3]}, "firstPartyImages entry 3 is not a string"
    ),
    "first-party-other-registry": Refusal(
        {"firstPartyImages": [f"docker.io/agent-director/unified-api@{DIGEST}"]},
        "firstPartyImages entry",
    ),
    "first-party-without-digest": Refusal(
        {"firstPartyImages": ["ghcr.io/agent-director/unified-api"]},
        "firstPartyImages entry",
    ),
    "first-party-short-digest": Refusal(
        {"firstPartyImages": ["ghcr.io/agent-director/unified-api@sha256:abc"]},
        "firstPartyImages entry",
    ),
    "first-party-tag-without-allowTagReferences": Refusal(
        {"firstPartyImages": [FIRST_TAG]}, "firstPartyImages entry"
    ),
    "first-party-tag-and-digest": Refusal(
        {"allowTagReferences": True, "firstPartyImages": [f"{FIRST_TAG}@{DIGEST}"]},
        "firstPartyImages entry",
    ),
    "additional-not-a-list": Refusal(
        {**LISTED, "additionalImages": 3}, "additionalImages must be a list"
    ),
    "additional-not-a-string": Refusal(
        {**LISTED, "additionalImages": [3]}, "additionalImages entry 3 is not a string"
    ),
    "additional-without-digest": Refusal(
        {**LISTED, "additionalImages": ["docker.io/library/nginx"]},
        "additionalImages entry",
    ),
    "additional-without-a-registry-host": Refusal(
        {**LISTED, "additionalImages": [f"nginx@{DIGEST}"]}, "additionalImages entry"
    ),
    "additional-tag-without-allowTagReferences": Refusal(
        {**LISTED, "additionalImages": [THIRD_TAG]}, "additionalImages entry"
    ),
    "additional-tag-and-digest": Refusal(
        {
            **LISTED,
            "allowTagReferences": True,
            "additionalImages": [f"{THIRD_TAG}@{OTHER_DIGEST}"],
        },
        "additionalImages entry",
    ),
    "emergency-not-a-list": Refusal(
        {**LISTED, "emergencyImages": 3}, "emergencyImages must be a list"
    ),
    "emergency-not-a-map": Refusal(
        {**LISTED, "emergencyImages": ["x"]}, "emergencyImages entry"
    ),
    "emergency-a-string-of-four-characters": Refusal(
        {**LISTED, "emergencyImages": ["abcd"]}, "emergencyImages entry"
    ),
    "emergency-key-missing": Refusal(
        {
            **LISTED,
            "emergencyImages": [
                {key: value for key, value in EMERGENCY.items() if key != "reason"}
            ],
        },
        "emergencyImages entry",
    ),
    "emergency-extra-key": Refusal(
        {**LISTED, "emergencyImages": [{**EMERGENCY, "extra": "x"}]},
        "emergencyImages entry",
    ),
    "emergency-not-a-string": Refusal(
        {**LISTED, "emergencyImages": with_added(reason=5)}, "emergencyImages entry"
    ),
    "emergency-without-digest": Refusal(
        {**LISTED, "emergencyImages": with_added(image=THIRD_TAG)},
        "emergencyImages image",
    ),
    "emergency-tag-even-with-allowTagReferences": Refusal(
        {
            **LISTED,
            "allowTagReferences": True,
            "emergencyImages": with_added(image=THIRD_TAG),
        },
        "emergencyImages image",
    ),
    "emergency-blank-reason": Refusal(
        {**LISTED, "emergencyImages": with_added(reason="  ")}, "emergencyImages reason"
    ),
    "emergency-bad-month": Refusal(
        {**LISTED, "emergencyImages": with_added(added="2026-13-01")},
        "emergencyImages added",
    ),
    "emergency-short-date": Refusal(
        {**LISTED, "emergencyImages": with_added(review_by="2026-1-1")},
        "emergencyImages review_by",
    ),
    "mode-unknown": Refusal(
        {**LISTED, "enforcement": {"mode": "audit"}},
        "enforcement.mode must be enforce or report",
    ),
    "enforcement-not-a-map": Refusal(
        {**LISTED, "enforcement": "report"}, "enforcement must be a map"
    ),
    "reason-not-a-string": Refusal(
        {**LISTED, "enforcement": {"reason": 5}}, "enforcement.reason must be a string"
    ),
    "report-without-reason": Refusal(
        {**LISTED, "enforcement": {"mode": "report"}},
        "enforcement.reason is required in report mode",
    ),
    "report-with-a-blank-reason": Refusal(
        {**LISTED, "enforcement": {"mode": "report", "reason": " \n"}},
        "enforcement.reason is required in report mode",
    ),
    "report-with-a-non-breaking-space": Refusal(
        {**LISTED, "enforcement": {"mode": "report", "reason": " "}},
        "enforcement.reason is required in report mode",
        in_schema=False,
    ),
}


@pytest.mark.parametrize("case", REFUSALS)
def test_a_refusal_comes_from_the_template_when_the_schema_check_is_off(
    chart: Path, case: str
) -> None:
    refusal = REFUSALS[case]
    result = helm(chart, refusal.values, skip_schema=True)
    assert result.returncode != 0, result.stdout
    assert refusal.message in result.stderr, result.stderr


@pytest.mark.parametrize("case", REFUSALS)
def test_a_refusal_comes_from_the_schema_first_when_it_covers_the_rule(
    chart: Path, case: str
) -> None:
    refusal = REFUSALS[case]
    result = helm(chart, refusal.values)
    assert result.returncode != 0, result.stdout
    if refusal.in_schema:
        assert SCHEMA_ERROR in result.stderr, result.stderr
    else:
        assert refusal.message in result.stderr, result.stderr


INVENTORY = "files/third-party-images.yaml"
GOOD_ENTRY = f"  - repository: registry.example.com/team/tool\n    version: '1'\n    digest: {OTHER_DIGEST}\n    scope: platform\n"
GOOD_FILE = f"images:\n{GOOD_ENTRY}"


def broken_inventory(tmp_path: Path, chart: Path, text: str | None) -> Path:
    copy = tmp_path / "image-policy"
    shutil.copytree(chart, copy)
    if text is None:
        (copy / INVENTORY).unlink()
    else:
        (copy / INVENTORY).write_text(text)
    return copy


INVENTORY_REFUSALS = {
    "missing": (None, "inventory has no images"),
    "empty": ("", "inventory has no images"),
    "malformed": ("images: [unclosed\n", "inventory is not valid YAML"),
    "not-a-mapping": ("- a\n- b\n", "inventory is not valid YAML"),
    "no-images": ("images: []\n", "inventory has no images"),
    "images-not-a-list": ("images: text\n", "inventory has no images"),
    "entry-not-a-mapping": ("images:\n  - text\n", "inventory entry"),
    "entry-without-a-scope": (
        f"images:\n  - repository: registry.example.com/team/tool\n    digest: {OTHER_DIGEST}\n",
        "inventory entry",
    ),
    "quote-in-the-repository": (
        GOOD_FILE.replace("team/tool", "team/to'ol"),
        "inventory repository",
    ),
    "newline-in-the-repository": (
        GOOD_FILE.replace(
            "registry.example.com/team/tool", '"registry.example.com/team/tool\\n"'
        ),
        "inventory repository",
    ),
    "text-before-the-repository": (
        GOOD_FILE.replace(
            "registry.example.com/team/tool",
            '"junk\\n\'\\nregistry.example.com/team/tool"',
        ),
        "inventory repository",
    ),
    "text-before-the-digest": (
        GOOD_FILE.replace(OTHER_DIGEST, f'"junk\\n{OTHER_DIGEST}"'),
        "inventory digest",
    ),
    "text-after-the-digest": (
        GOOD_FILE.replace(OTHER_DIGEST, f'"{OTHER_DIGEST}\\n"'),
        "inventory digest",
    ),
    "repository-without-a-host": (
        GOOD_FILE.replace("registry.example.com/team/tool", "tool"),
        "inventory repository",
    ),
    "short-digest": (GOOD_FILE.replace(OTHER_DIGEST, "sha256:abc"), "inventory digest"),
    "tag-instead-of-a-digest": (
        GOOD_FILE.replace(OTHER_DIGEST, "latest"),
        "inventory digest",
    ),
    "unknown-scope": (GOOD_FILE.replace("platform", "prod"), "inventory scope"),
    "scope-with-a-typo": (GOOD_FILE.replace("platform", "platfrom"), "inventory scope"),
}


@pytest.mark.parametrize("case", INVENTORY_REFUSALS)
def test_a_broken_inventory_is_refused(tmp_path: Path, chart: Path, case: str) -> None:
    text, message = INVENTORY_REFUSALS[case]
    copy = broken_inventory(tmp_path, chart, text)
    for skip_schema in (False, True):
        result = helm(copy, LISTED, skip_schema=skip_schema)
        assert result.returncode != 0
        assert message in result.stderr, result.stderr


def test_an_inventory_with_only_good_entries_renders_those_entries(
    tmp_path: Path, chart: Path
) -> None:
    copy = broken_inventory(tmp_path, chart, GOOD_FILE)
    policy, _ = pair(copy, LISTED)
    assert approved(policy) == sorted([FIRST, THIRD])


# ---------------------------------------------------------------------------
# The shape of the chart
# ---------------------------------------------------------------------------


def template_files() -> list[Path]:
    return sorted(
        path
        for path in (ROOT / "charts/image-policy/templates").rglob("*")
        if path.is_file()
    )


def test_no_template_asks_the_cluster_or_is_a_hook() -> None:
    for path in template_files():
        for forbidden in (".Capabilities", ".Release.Is", "lookup", "helm.sh/hook"):
            assert forbidden not in path.read_text(), path.name


def test_no_template_line_writes_an_image_name_after_a_key() -> None:
    for path in template_files():
        for line in path.read_text().splitlines():
            assert not re.search(r"\w*[iI]mage: *\S", line), (path.name, line)


def test_the_schema_closes_every_object_and_names_every_value() -> None:
    schema = json.loads((ROOT / "charts/image-policy/values.schema.json").read_text())
    values = yaml.safe_load((ROOT / "charts/image-policy/values.yaml").read_text())
    assert schema["additionalProperties"] is False
    assert set(schema["properties"]) == set(values) == set(schema["required"])
    enforcement = schema["properties"]["enforcement"]
    assert enforcement["additionalProperties"] is False
    assert (
        set(enforcement["properties"])
        == set(values["enforcement"])
        == set(enforcement["required"])
    )
    emergency = schema["properties"]["emergencyImages"]["items"]
    assert emergency["additionalProperties"] is False
    assert set(emergency["required"]) == {"image", "reason", "added", "review_by"}


def test_the_chart_is_an_application_named_for_its_directory() -> None:
    metadata = yaml.safe_load((ROOT / "charts/image-policy/Chart.yaml").read_text())
    assert metadata["name"] == "image-policy"
    assert metadata["type"] == "application"
    assert set(metadata) == {
        "apiVersion",
        "name",
        "description",
        "type",
        "version",
        "appVersion",
    }


ACCEPTED_LIMITS = (
    "Pods admitted before the policy",
    "Static pods",
    "atelet",
    "Only listed namespaces",
    "openshift-sandboxed-containers-operator",
    "Uninstalling the release",
    "allowTagReferences",
    "review_by",
    "rights that already exist in the cluster",
)


def test_the_readme_names_every_value_and_every_accepted_limit() -> None:
    readme = (ROOT / "charts/image-policy/README.md").read_text()
    for key in yaml.safe_load((ROOT / "charts/image-policy/values.yaml").read_text()):
        assert f"`{key}" in readme, key
    for limit in ACCEPTED_LIMITS:
        assert limit in readme, limit


# ---------------------------------------------------------------------------
# The rights that no chart may grant
# ---------------------------------------------------------------------------

WRITES = {"create", "update", "patch"}
ADMISSION_WRITES = WRITES | {"delete", "deletecollection"}
WORKLOADS = {
    "pods",
    "pods/ephemeralcontainers",
    "replicationcontrollers",
    "deployments",
    "statefulsets",
    "daemonsets",
    "replicasets",
    "jobs",
    "cronjobs",
}
EXEC = {"pods/exec", "pods/attach", "nodes/proxy"}
FORBIDDEN_ROLES = {"cluster-admin", "admin", "edit"}
AGGREGATE_LABELS = {
    f"rbac.authorization.k8s.io/aggregate-to-{name}"
    for name in ("admin", "edit", "view")
}


def grants(
    role: Manifest, resources: Iterable[str], verbs: Iterable[str] | None = None
) -> bool:
    """Whether a rule names one of the resources with one of the verbs (any verb when None).

    A resource entry is a pattern: `*/exec` names the exec subresource of every resource.
    """
    wanted_resources = set(resources)
    for rule in role.get("rules") or ():
        have_verbs = set(rule.get("verbs") or ())
        if verbs is not None:
            have_verbs = (have_verbs & set(verbs)) or (have_verbs & {"*"})
        if have_verbs and any(
            fnmatch.fnmatchcase(resource, pattern)
            for pattern in rule.get("resources") or ()
            for resource in wanted_resources
        ):
            return True
    return False


def role_problems(role: Manifest) -> list[str]:
    name = f"{role['kind']} {role['metadata']['name']}"
    problems = []
    for rule in role.get("rules") or ():
        for field in ("apiGroups", "resources", "verbs"):
            # A pattern such as `*/exec` or `pods/*` is as wide as it reads.
            if any("*" in entry for entry in rule.get(field) or ()):
                problems.append(f"{name} uses * in {field}")
        for verb in sorted(
            {"escalate", "bind", "impersonate"} & set(rule.get("verbs") or ())
        ):
            problems.append(f"{name} grants {verb}")
        groups, verbs = set(rule.get("apiGroups") or ()), set(rule.get("verbs") or ())
        if ("admissionregistration.k8s.io" in groups or "*" in groups) and (
            ADMISSION_WRITES & verbs or "*" in verbs
        ):
            problems.append(f"{name} writes admissionregistration.k8s.io")
    if grants(role, {"clusterroles", "clusterrolebindings"}, WRITES):
        problems.append(f"{name} writes clusterroles or clusterrolebindings")
    # A signed client certificate can name any user or group.
    if grants(role, {"certificatesigningrequests/approval"}, WRITES) or grants(
        role, {"signers"}, {"approve", "sign"}
    ):
        problems.append(f"{name} approves or signs certificates")
    if role["kind"] == "ClusterRole" and role.get("aggregationRule"):
        problems.append(f"{name} has an aggregationRule")
    if AGGREGATE_LABELS & set(role["metadata"].get("labels") or ()):
        problems.append(f"{name} has an aggregate-to label")
    return problems


def reach_problems(role: Manifest, reach: str) -> list[str]:
    """The rights that no role may give where the policy does not check the pods they lead to."""
    name = f"{role['kind']} {role['metadata']['name']} ({reach})"
    checks = [
        (WORKLOADS, WRITES, "creates or changes workloads"),
        ({"secrets"}, {"get", "list", "watch"}, "reads secrets"),
        ({"secrets"}, WRITES, "writes secrets"),
        (EXEC, None, "reaches into pods or nodes"),
        ({"serviceaccounts/token"}, {"create"}, "creates service account tokens"),
        ({"roles", "rolebindings"}, WRITES, "writes roles or rolebindings"),
    ]
    return [
        f"{name} {text}"
        for resources, verbs, text in checks
        if grants(role, resources, verbs)
    ]


def rbac_problems(
    documents: Iterable[Manifest], covered: Sequence[str] = COVERED
) -> list[str]:
    """Every grant that would let a pod or an admission change get past the policy.

    The documents are those of one deployment: a role has one definition in it.
    """
    documents = list(image_policy.rendered_objects(documents))
    roles: dict[tuple[str, str, str], Manifest] = {}
    for document in documents:
        if document["kind"] in {"Role", "ClusterRole"}:
            metadata = document["metadata"]
            key = (document["kind"], metadata.get("namespace", ""), metadata["name"])
            assert key not in roles, f"two renders of {key}; check them one by one"
            roles[key] = document
    problems = [
        problem for document in roles.values() for problem in role_problems(document)
    ]
    for binding in (
        document for document in documents if document["kind"].endswith("RoleBinding")
    ):
        label = f"{binding['kind']} {binding['metadata']['name']}"
        role_ref = binding["roleRef"]
        if role_ref["name"] in FORBIDDEN_ROLES:
            problems.append(f"{label} binds {role_ref['name']}")
            continue
        namespace = binding["metadata"].get("namespace", "")
        if binding["kind"] == "ClusterRoleBinding":
            reach = f"bound cluster-wide by {label}"
        elif namespace in covered:
            continue
        else:
            reach = (
                f"bound by {label} in {namespace!r}, which the policy does not cover"
            )
        role = roles.get(
            (
                role_ref["kind"],
                namespace if role_ref["kind"] == "Role" else "",
                role_ref["name"],
            )
        )
        if role is None:
            problems.append(
                f"{role_ref['name']} ({reach}) is a role which no render defines"
            )
        else:
            problems.extend(reach_problems(role, reach))
    return problems


def deployment_problems(deployments: Iterable[Iterable[Manifest]]) -> list[str]:
    """The problems of each deployment on its own, so that a role of one cannot hide its
    namesake in another."""
    return sorted(
        {problem for documents in deployments for problem in rbac_problems(documents)}
    )


def cluster_role(name: str, rules: list[Manifest], **extra: Any) -> Manifest:
    metadata = {"name": name, **extra.pop("metadata", {})}
    return {"kind": "ClusterRole", "metadata": metadata, "rules": rules, **extra}


def role(name: str, rules: list[Manifest], namespace: str = "platform") -> Manifest:
    return {
        "kind": "Role",
        "metadata": {"name": name, "namespace": namespace},
        "rules": rules,
    }


def rule(
    resources: list[str], verbs: list[str], groups: list[str] | None = None
) -> Manifest:
    return {
        "apiGroups": [""] if groups is None else groups,
        "resources": resources,
        "verbs": verbs,
    }


def bind(
    kind: str, role_kind: str, role_name: str, namespace: str | None = None
) -> Manifest:
    metadata = {
        "name": f"bind-{role_name}",
        **({"namespace": namespace} if namespace else {}),
    }
    return {
        "kind": kind,
        "metadata": metadata,
        "roleRef": {"kind": role_kind, "name": role_name},
    }


def cluster_wide(rules: list[Manifest]) -> list[Manifest]:
    return [
        cluster_role("planted", rules),
        bind("ClusterRoleBinding", "ClusterRole", "planted"),
    ]


def outside(rules: list[Manifest]) -> list[Manifest]:
    """A role that is bound in a namespace that the policy does not cover."""
    return [
        role("planted", rules, "other"),
        bind("RoleBinding", "Role", "planted", "other"),
    ]


PLANTED: dict[str, tuple[list[Manifest], str]] = {
    "wildcard-group": (
        [role("planted", [rule(["pods"], ["get"], ["*"])])],
        "uses * in apiGroups",
    ),
    "wildcard-resource": (
        [role("planted", [rule(["*"], ["get"])])],
        "uses * in resources",
    ),
    "wildcard-verb": ([role("planted", [rule(["pods"], ["*"])])], "uses * in verbs"),
    "escalate": (
        [
            role(
                "planted",
                [rule(["roles"], ["escalate"], ["rbac.authorization.k8s.io"])],
            )
        ],
        "grants escalate",
    ),
    "bind": (
        [role("planted", [rule(["roles"], ["bind"], ["rbac.authorization.k8s.io"])])],
        "grants bind",
    ),
    "impersonate": (
        [role("planted", [rule(["users"], ["impersonate"])])],
        "grants impersonate",
    ),
    **{
        f"admissionregistration-{verb}": (
            [
                role(
                    "planted",
                    [
                        rule(
                            ["validatingadmissionpolicies"],
                            [verb],
                            ["admissionregistration.k8s.io"],
                        )
                    ],
                )
            ],
            "writes admissionregistration.k8s.io",
        )
        for verb in sorted(ADMISSION_WRITES)
    },
    **{
        f"{kind}-to-{name}": (
            [
                bind(
                    kind,
                    "ClusterRole",
                    name,
                    "platform" if kind == "RoleBinding" else None,
                )
            ],
            f"binds {name}",
        )
        for name in sorted(FORBIDDEN_ROLES)
        for kind in ("RoleBinding", "ClusterRoleBinding")
    },
    "cluster-binding-to-an-unknown-role": (
        [bind("ClusterRoleBinding", "ClusterRole", "nowhere")],
        "which no render defines",
    ),
    **{
        f"cluster-wide-{resource}-{verb}": (
            cluster_wide([rule([resource], [verb])]),
            "creates or changes workloads",
        )
        for resource in (
            "pods",
            "pods/ephemeralcontainers",
            "deployments",
            "statefulsets",
            "daemonsets",
            "jobs",
            "cronjobs",
            "replicasets",
            "replicationcontrollers",
        )
        for verb in sorted(WRITES)
    },
    **{
        f"cluster-wide-secrets-{verb}": (
            cluster_wide([rule(["secrets"], [verb])]),
            "reads secrets",
        )
        for verb in ("get", "list", "watch")
    },
    **{
        f"cluster-wide-{resource}": (
            cluster_wide([rule([resource], ["get"])]),
            "reaches into pods or nodes",
        )
        for resource in sorted(EXEC)
    },
    **{
        f"cluster-wide-{resource}-with-a-{verb}-verb": (
            cluster_wide([rule([resource], [verb])]),
            "reaches into pods or nodes",
        )
        for resource in ("pods/exec", "pods/attach", "nodes/proxy", "*/exec", "pods/*")
        for verb in ("list", "delete", "watch")
    },
    "cluster-wide-subresource-wildcard": (
        cluster_wide([rule(["*/exec"], ["create"])]),
        "reaches into pods or nodes",
    ),
    "subresource-wildcard-in-a-role": (
        [role("planted", [rule(["*/exec"], ["create"])])],
        "uses * in resources",
    ),
    "role-binding-to-a-subresource-wildcard-outside-the-policy": (
        [
            role("planted", [rule(["*/exec"], ["create"])], "other"),
            bind("RoleBinding", "Role", "planted", "other"),
        ],
        "does not cover",
    ),
    **{
        f"cluster-wide-secrets-{verb}-write": (
            cluster_wide([rule(["secrets"], [verb])]),
            "writes secrets",
        )
        for verb in sorted(WRITES)
    },
    "cluster-wide-token": (
        cluster_wide([rule(["serviceaccounts/token"], ["create"])]),
        "creates service account tokens",
    ),
    **{
        f"cluster-wide-{resource}-{verb}": (
            cluster_wide([rule([resource], [verb], ["rbac.authorization.k8s.io"])]),
            "writes roles or rolebindings",
        )
        for resource in ("roles", "rolebindings")
        for verb in sorted(WRITES)
    },
    "aggregation-rule": (
        [
            cluster_role(
                "planted",
                [],
                aggregationRule={"clusterRoleSelectors": [{"matchLabels": {"a": "b"}}]},
            )
        ],
        "has an aggregationRule",
    ),
    **{
        f"aggregate-label-{name}": (
            [
                cluster_role(
                    "planted",
                    [],
                    metadata={
                        "labels": {
                            f"rbac.authorization.k8s.io/aggregate-to-{name}": "true"
                        }
                    },
                )
            ],
            "has an aggregate-to label",
        )
        for name in ("admin", "edit", "view")
    },
    "role-binding-to-pod-writes-outside-the-policy": (
        [
            role("planted", [rule(["pods"], ["patch"])], "kube-system"),
            bind("RoleBinding", "Role", "planted", "kube-system"),
        ],
        "does not cover",
    ),
    "role-binding-to-a-cluster-role-with-workload-writes": (
        [
            cluster_role("planted", [rule(["deployments"], ["create"], ["apps"])]),
            bind("RoleBinding", "ClusterRole", "planted", "other"),
        ],
        "does not cover",
    ),
    **{
        f"outside-the-policy-{resource}-{verb}": (
            outside([rule([resource], [verb])]),
            f"which the policy does not cover) {text}",
        )
        for resource, verb, text in (
            ("cronjobs", "update", "creates or changes workloads"),
            ("pods/exec", "create", "reaches into pods or nodes"),
            ("pods/attach", "create", "reaches into pods or nodes"),
            ("nodes/proxy", "get", "reaches into pods or nodes"),
            ("secrets", "get", "reads secrets"),
            ("secrets", "create", "writes secrets"),
            ("serviceaccounts/token", "create", "creates service account tokens"),
            ("roles", "update", "writes roles or rolebindings"),
            ("rolebindings", "create", "writes roles or rolebindings"),
        )
    },
    "role-binding-to-an-unknown-role-outside-the-policy": (
        [bind("RoleBinding", "Role", "nowhere", "other")],
        "which no render defines",
    ),
    "role-in-a-list": (
        [
            {
                "kind": "List",
                "items": [
                    {
                        "kind": "List",
                        "items": cluster_wide([rule(["pods"], ["create"])]),
                    }
                ],
            }
        ],
        "creates or changes workloads",
    ),
    **{
        f"approval-{verb}": (
            [
                role(
                    "planted",
                    [
                        rule(
                            ["certificatesigningrequests/approval"],
                            [verb],
                            ["certificates.k8s.io"],
                        )
                    ],
                )
            ],
            "approves or signs certificates",
        )
        for verb in sorted(WRITES)
    },
    **{
        f"signers-{verb}": (
            cluster_wide([rule(["signers"], [verb], ["certificates.k8s.io"])]),
            "approves or signs certificates",
        )
        for verb in ("approve", "sign")
    },
    **{
        f"{resource}-{verb}-by-a-namespaced-role": (
            [
                role(
                    "planted", [rule([resource], [verb], ["rbac.authorization.k8s.io"])]
                )
            ],
            "writes clusterroles or clusterrolebindings",
        )
        for resource in ("clusterroles", "clusterrolebindings")
        for verb in sorted(WRITES)
    },
}


@pytest.mark.parametrize("case", PLANTED)
def test_the_guard_reports_each_planted_violation(case: str) -> None:
    documents, expected = PLANTED[case]
    problems = rbac_problems(documents)
    assert any(expected in problem for problem in problems), problems


@pytest.mark.parametrize("production_first", [True, False])
def test_a_harmless_render_does_not_hide_the_same_role_of_another_deployment(
    production_first: bool,
) -> None:
    production = cluster_wide([rule(["pods"], ["create"])])
    kind = cluster_wide([rule(["pods"], ["get"])])
    deployments = [production, kind] if production_first else [kind, production]
    (problem,) = deployment_problems(deployments)
    assert "creates or changes workloads" in problem
    with pytest.raises(AssertionError, match="one by one"):
        rbac_problems([*production, *kind])


PERMITTED: dict[str, list[Manifest]] = {
    "the operator's own binding rights": [
        role(
            "operator",
            [
                rule(
                    ["rolebindings"], ["get", "create"], ["rbac.authorization.k8s.io"]
                ),
                rule(["pods"], ["patch", "update"]),
            ],
        ),
        bind("RoleBinding", "Role", "operator", "platform"),
    ],
    "pod rights that only a role binding in a covered namespace uses": [
        cluster_role("pod-role", [rule(["pods"], ["get", "patch", "update"])]),
        bind("RoleBinding", "ClusterRole", "pod-role", "agent-workloads"),
    ],
    "pod rights in a role that nothing binds": [
        cluster_role("pod-role", [rule(["pods"], ["patch", "update"])])
    ],
    "attesting a trust bundle of an own signer": cluster_wide(
        [rule(["signers"], ["attest"], ["certificates.k8s.io"])]
    ),
    "read-only cluster rights": cluster_wide(
        [rule(["nodes", "namespaces", "persistentvolumes"], ["get", "list", "watch"])]
    ),
    "writes in a covered namespace only": [
        role(
            "workloads",
            [rule(["pods", "deployments"], ["create", "update", "patch"])],
            "ate-system",
        ),
        bind("RoleBinding", "Role", "workloads", "ate-system"),
    ],
    "role binding in a covered namespace to a role that no render defines": [
        bind("RoleBinding", "ClusterRole", "elsewhere", "platform")
    ],
    "role binding to a role that only reads pods elsewhere": [
        role("reader", [rule(["pods"], ["get", "list"])], "other"),
        bind("RoleBinding", "Role", "reader", "other"),
    ],
}


@pytest.mark.parametrize("case", PERMITTED)
def test_the_guard_allows_what_the_charts_need(case: str) -> None:
    assert rbac_problems(PERMITTED[case]) == []


def test_the_guard_does_not_treat_every_cluster_role_as_cluster_wide() -> None:
    near_miss = cluster_role(
        "platform-postgres-pod", [rule(["pods"], ["patch", "update"])]
    )
    assert rbac_problems([near_miss]) == []
    assert (
        rbac_problems(
            [
                near_miss,
                bind("ClusterRoleBinding", "ClusterRole", "platform-postgres-pod"),
            ]
        )
        != []
    )


# The vendor operator chart is outside this guard. test_provider_spilo_identity_can_read_group_owned_tls in
# test_chart_contracts.py asserts that its own rbac.create is false, so the rights above are the only ones it has.
class Render(NamedTuple):
    chart: str
    namespace: str
    files: tuple[str, ...] = ()


# What is installed together: each profile of the platform with the operator in each namespace.
DEPLOYMENTS = {
    f"{profile}, operator in {operator}": (
        Render("platform", "platform", files),
        Render("agent-substrate", "agent-substrate"),
        Render("postgres-operator-rbac", operator),
        Render("image-policy", "image-policy", (TEST_IMAGES,)),
    )
    for profile, files in (("production", ()), ("kind", ("values-kind.yaml",)))
    for operator in ("platform", "operators")
}


@pytest.fixture(scope="module")
def deployments(chart_dir: str) -> dict[str, list[Manifest]]:
    charts = Path(chart_dir).parent

    @functools.cache
    def objects_of(item: Render) -> list[Manifest]:
        documents = render(
            charts / item.chart,
            release=item.chart,
            namespace=item.namespace,
            values_files=[charts / item.chart / file for file in item.files],
        )
        found = list(image_policy.rendered_objects(documents))
        for document in found:
            if document["kind"] in {"Role", "RoleBinding"}:
                document["metadata"].setdefault("namespace", item.namespace)
        return found

    return {
        name: [document for item in items for document in objects_of(item)]
        for name, items in DEPLOYMENTS.items()
    }


def test_the_guard_renders_every_chart_of_the_repository(chart_dir: str) -> None:
    directories = {
        path.parent.name for path in (Path(chart_dir).parent).glob("*/Chart.yaml")
    }
    for name, items in DEPLOYMENTS.items():
        assert directories == {item.chart for item in items}, name


def test_no_chart_of_the_repository_grants_a_forbidden_right(
    deployments: dict[str, list[Manifest]],
) -> None:
    for name, documents in deployments.items():
        kinds = {document["kind"] for document in documents}
        assert {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} <= kinds, (
            name
        )
    assert deployment_problems(deployments.values()) == []
