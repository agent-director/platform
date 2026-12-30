"""Tests for the JSON Schema exporter and the committed schemas."""

import inspect
import json
import re
from pathlib import Path
from typing import Any

import pytest

import contracts.definitions
import contracts.enums
from contracts.definitions import ENDPOINT_IP_HOST_PATTERN, ENDPOINT_URL_PATTERN
from contracts.export_schemas import ID_BASE, SCHEMA_DIALECT, main, render

COMMITTED = Path(__file__).resolve().parents[2] / "schemas" / "v1"
FILE_NAMES = {
    "agent.json",
    "block.json",
    "instruction-profile.json",
    "integration.json",
    "logical-model.json",
    "requires.json",
    "variant.json",
    "workflow.json",
}

# Patterns for context that must never be published, assembled from fragments
# so that this file does not match itself.
LEAK_PATTERNS = [
    re.compile("ha" + "ck/"),
    re.compile("agent-director-" + "context"),
    re.compile("wgordon" + "17"),
    re.compile("/Us" + "ers/"),
    re.compile("ROAD" + "MAP"),
    re.compile("Tier [0-9]"),
]


def _load(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((COMMITTED / name).read_text(encoding="utf-8"))
    return loaded


def _listing(directory: Path) -> dict[str, bytes]:
    return {p.name: p.read_bytes() for p in sorted(directory.iterdir())}


@pytest.fixture
def exported(tmp_path: Path) -> Path:
    out = tmp_path / "out"
    assert main(["--out", str(out)]) == 0
    return out


def test_export_matches_the_committed_schemas_byte_for_byte(exported: Path) -> None:
    assert {p.name for p in COMMITTED.iterdir()} == FILE_NAMES
    assert _listing(exported) == _listing(COMMITTED)


def test_render_is_deterministic_and_covers_every_file() -> None:
    first = render()
    assert set(first) == FILE_NAMES
    assert first == render()


@pytest.mark.parametrize("name", sorted(FILE_NAMES))
def test_files_are_sorted_indented_json_with_a_trailing_newline(name: str) -> None:
    raw = (COMMITTED / name).read_bytes()
    text = raw.decode("utf-8")
    assert text.endswith("}\n")
    assert not text.endswith("\n\n")
    assert "\r" not in text
    assert text == json.dumps(json.loads(text), indent=2, sort_keys=True) + "\n"


@pytest.mark.parametrize("name", sorted(FILE_NAMES))
def test_id_matches_the_file_name_and_dialect_is_2020_12(name: str) -> None:
    schema = _load(name)
    assert schema["$id"] == ID_BASE + name
    assert (
        schema["$id"] == f"https://agent-director.github.io/platform/schemas/v1/{name}"
    )
    assert schema["$schema"] == SCHEMA_DIALECT
    assert SCHEMA_DIALECT == "https://json-schema.org/draft/2020-12/schema"


def test_block_schema_has_both_if_then_rules_at_the_top_level() -> None:
    rules = _load("block.json")["allOf"]
    assert len(rules) == 2
    llm, deterministic = rules
    assert llm == {
        "if": {
            "properties": {"block_kind": {"const": "llm"}},
            "required": ["block_kind"],
        },
        "then": {
            "properties": {"agent": {"not": {"type": "null"}}},
            "required": ["agent"],
        },
    }
    assert deterministic == {
        "if": {
            "properties": {"block_kind": {"const": "deterministic"}},
            "required": ["block_kind"],
        },
        "then": {
            "properties": {"command": {"not": {"type": "null"}}},
            "required": ["command"],
        },
        "else": {"properties": {"command": {"type": "null"}}},
    }


def test_one_of_sits_on_the_node_and_transport_definitions() -> None:
    workflow = _load("workflow.json")
    assert "oneOf" not in workflow
    node = workflow["$defs"]["WorkflowNode"]["oneOf"]
    assert [branch["properties"]["kind"] for branch in node] == [
        {"const": "block"},
        {"const": "workflow"},
    ]
    assert node[0]["required"] == ["kind", "block"]
    assert node[0]["properties"]["workflow"] == {"type": "null"}
    assert node[1]["required"] == ["kind", "workflow"]

    integration = _load("integration.json")
    assert "oneOf" not in integration
    transport = integration["$defs"]["IntegrationTransport"]["oneOf"]
    assert [branch["properties"]["kind"] for branch in transport] == [
        {"const": "stdio"},
        {"const": "http"},
    ]
    assert transport[0]["required"] == ["kind", "command"]
    assert transport[0]["properties"]["query_params"] == {"maxProperties": 0}
    assert "query_params" not in transport[1]["properties"]
    assert transport[1]["properties"]["command"] == {"type": "null"}
    assert transport[1]["properties"]["image"] == {"type": "null"}


def test_integration_schema_allows_a_provider_only_on_the_platform() -> None:
    integration = _load("integration.json")
    assert integration["if"] == {
        "properties": {"provider": {"not": {"type": "null"}}},
        "required": ["provider"],
    }
    assert integration["then"] == {"properties": {"kind": {"const": "platform_mcp"}}}


def test_deployment_schema_requires_api_base_with_query_params() -> None:
    deployment = _load("logical-model.json")["$defs"]["ModelDeployment"]
    assert deployment["if"] == {
        "properties": {"query_params": {"minProperties": 1}},
        "required": ["query_params"],
    }
    assert deployment["then"] == {
        "properties": {"api_base": {"not": {"type": "null"}}},
        "required": ["api_base"],
    }


def test_both_query_params_fields_export_the_same_limits() -> None:
    deployment = _load("logical-model.json")["$defs"]["ModelDeployment"]
    transport = _load("integration.json")["$defs"]["IntegrationTransport"]
    for owner in (deployment, transport):
        assert owner["properties"]["query_params"] == {
            "additionalProperties": {"maxLength": 2048, "type": "string"},
            "default": {},
            "maxProperties": 64,
            "propertyNames": {"maxLength": 256, "pattern": r"[^ \t\r\n]"},
            "title": "Query Params",
            "type": "object",
        }


def test_workflow_edge_property_is_named_from() -> None:
    edge = _load("workflow.json")["$defs"]["WorkflowEdge"]
    assert "from" in edge["properties"]
    assert "from_" not in edge["properties"]
    assert "from" in edge["required"]


def _patterns(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        if isinstance(node.get("pattern"), str):
            found.append(node["pattern"])
        for value in node.values():
            found += _patterns(value)
    elif isinstance(node, list):
        for value in node:
            found += _patterns(value)
    return found


def test_endpoint_url_pattern_is_anchored_in_the_schema_only() -> None:
    api_base = _load("logical-model.json")["$defs"]["ModelDeployment"]["properties"][
        "api_base"
    ]
    url = _load("integration.json")["$defs"]["IntegrationTransport"]["properties"][
        "url"
    ]
    expected = f"^{ENDPOINT_URL_PATTERN}$"
    for field in (api_base, url):
        branch = field["anyOf"][0]
        assert branch["pattern"] == expected
        assert branch["pattern"].startswith("^")
        assert branch["pattern"].endswith("$")
        assert sorted(_patterns(field)) == sorted(
            [expected, f"^{ENDPOINT_IP_HOST_PATTERN}"]
        )
    assert not ENDPOINT_URL_PATTERN.startswith("^")


def test_ip_host_rule_is_exported_as_a_not_pattern_on_both_url_fields() -> None:
    api_base = _load("logical-model.json")["$defs"]["ModelDeployment"]["properties"][
        "api_base"
    ]
    url = _load("integration.json")["$defs"]["IntegrationTransport"]["properties"][
        "url"
    ]
    for field in (api_base, url):
        assert field["anyOf"][0]["not"] == {"pattern": f"^{ENDPOINT_IP_HOST_PATTERN}"}


def test_length_caps_are_exported() -> None:
    variant = _load("variant.json")["properties"]
    assert variant["prompt_prefix"]["maxLength"] == 65536
    assert variant["description"]["anyOf"][0]["maxLength"] == 2048
    block = _load("block.json")
    assert block["properties"]["command"]["anyOf"][0]["maxItems"] == 64
    assert block["properties"]["command"]["anyOf"][0]["items"]["maxLength"] == 4096


def test_strict_scalars_are_exported_as_integer_and_boolean_types() -> None:
    model = _load("logical-model.json")
    assert model["properties"]["cache_enabled"]["type"] == "boolean"
    profile = _load("agent.json")["$defs"]["AgentInstructionProfile"]
    assert profile["properties"]["priority"]["type"] == "integer"
    for name in sorted(FILE_NAMES):
        version = _load(name)["properties"]["schema_version"]
        assert (version["const"], version["type"]) == (1, "integer")


# --check


def test_check_passes_on_fresh_output_and_writes_nothing(
    capsys: pytest.CaptureFixture[str], exported: Path
) -> None:
    before = _listing(exported)
    assert main(["--out", str(exported), "--check"]) == 0
    assert capsys.readouterr().out == ""
    assert _listing(exported) == before


def test_check_passes_on_the_committed_schemas(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--out", str(COMMITTED), "--check"]) == 0
    assert capsys.readouterr().out == ""


def test_check_fails_for_a_changed_file(
    capsys: pytest.CaptureFixture[str], exported: Path
) -> None:
    changed = exported / "block.json"
    changed.write_bytes(changed.read_bytes() + b" ")
    assert main(["--out", str(exported), "--check"]) == 1
    assert capsys.readouterr().out.splitlines() == [
        f"{exported}/block.json: differs from the models"
    ]


def test_check_fails_for_a_missing_file(
    capsys: pytest.CaptureFixture[str], exported: Path
) -> None:
    (exported / "variant.json").unlink()
    assert main(["--out", str(exported), "--check"]) == 1
    assert capsys.readouterr().out.splitlines() == [f"{exported}/variant.json: missing"]


def test_check_fails_for_an_extra_file(
    capsys: pytest.CaptureFixture[str], exported: Path
) -> None:
    (exported / "stale.json").write_text("{}\n")
    assert main(["--out", str(exported), "--check"]) == 1
    assert capsys.readouterr().out.splitlines() == [
        f"{exported}/stale.json: unexpected file"
    ]
    assert (exported / "stale.json").exists()


def test_check_reports_one_line_per_problem(
    capsys: pytest.CaptureFixture[str], exported: Path
) -> None:
    (exported / "agent.json").unlink()
    (exported / "block.json").write_text("{}\n")
    (exported / "extra.txt").write_text("x")
    assert main(["--out", str(exported), "--check"]) == 1
    assert len(capsys.readouterr().out.splitlines()) == 3


def test_check_fails_for_a_missing_directory_without_creating_it(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    missing = tmp_path / "nope"
    assert main(["--out", str(missing), "--check"]) == 1
    assert len(capsys.readouterr().out.splitlines()) == len(FILE_NAMES)
    assert not missing.exists()


def test_writing_creates_nested_directories_and_replaces_stale_content(
    tmp_path: Path,
) -> None:
    out = tmp_path / "a" / "b"
    assert main(["--out", str(out)]) == 0
    (out / "block.json").write_text("stale")
    assert main(["--out", str(out)]) == 0
    assert _listing(out) == render()


# Nothing private reaches the published files


def _docstrings() -> dict[str, str]:
    found: dict[str, str] = {}
    for module in (contracts.definitions, contracts.enums):
        found[module.__name__] = module.__doc__ or ""
        for name, member in vars(module).items():
            if getattr(member, "__module__", None) != module.__name__:
                continue
            if inspect.isclass(member) or inspect.isfunction(member):
                found[f"{module.__name__}.{name}"] = inspect.getdoc(member) or ""
    return found


def test_docstrings_were_collected() -> None:
    docs = _docstrings()
    assert docs["contracts.definitions.BlockDefinition"]
    assert docs["contracts.enums.BlockKind"]
    assert len(docs) > 30


@pytest.mark.parametrize("pattern", LEAK_PATTERNS, ids=lambda p: p.pattern[:3])
def test_no_leakage_pattern_matches_a_schema_file_or_a_docstring(
    pattern: re.Pattern[str],
) -> None:
    for path in sorted(COMMITTED.iterdir()):
        assert pattern.search(path.read_text(encoding="utf-8")) is None, path.name
    for name, doc in _docstrings().items():
        assert pattern.search(doc) is None, name


def test_leakage_patterns_do_match_what_they_are_meant_to_catch() -> None:
    samples = ["see ha" + "ck/plans", "agent-director-" + "context", "wgordon" + "17"]
    samples += ["/Us" + "ers/x", "ROAD" + "MAP.md", "Tier 1"]
    for sample, pattern in zip(samples, LEAK_PATTERNS, strict=True):
        assert pattern.search(sample)
