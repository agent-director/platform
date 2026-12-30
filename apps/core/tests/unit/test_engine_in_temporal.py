"""Tests for what the run engine passes through Temporal, and for its sandbox."""

import ast
import dataclasses
import importlib
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from _engine_support import graph as _graph
from _engine_support import nested as _nested
from _engine_support import node as _node
from pydantic import TypeAdapter, ValidationError
from temporalio.api.common.v1 import Payload
from temporalio.contrib.pydantic import pydantic_data_converter
from temporalio.worker.workflow_sandbox import SandboxRestrictions
from temporalio.worker.workflow_sandbox._importer import Importer
from temporalio.worker.workflow_sandbox._restrictions import RestrictionContext

import orchestrator.engine
import orchestrator.engine.planner
from contracts.enums import BlockKind
from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import ObjectRef, RunRequest
from orchestrator.engine.outline import EdgeOutline, GraphOutline, NodeOutline
from orchestrator.engine.planner import Actions, Settled

# Temporal's Pydantic converter

_CONVERTER = pydantic_data_converter.payload_converter


def _round_trip(value: object, hint: Any) -> object:
    return _CONVERTER.from_payloads(_CONVERTER.to_payloads([value]), [hint])[0]


def _json_payload(value: object) -> Payload:
    return Payload(
        metadata={"encoding": b"json/plain"}, data=json.dumps(value).encode()
    )


def _node_json(key: str, **change: object) -> dict[str, object]:
    return {
        "key": key,
        "kind": "llm",
        "runner": "activity",
        "timeout_seconds": 1.0,
        "child": None,
    } | change


def test_an_outline_survives_the_converter_unchanged() -> None:
    inner = GraphOutline(
        (_node("x"), NodeOutline("y", BlockKind.llm, "agent_graph")),
        (EdgeOutline(0, "x", "y"), EdgeOutline(1, "x", "y")),
    )
    outer = GraphOutline(
        (_node("a"), _nested("n", inner), _nested("m", inner)),
        (EdgeOutline(0, "a", "n"), EdgeOutline(1, "n", "m")),
    )
    assert _round_trip(outer, GraphOutline) == outer
    assert _round_trip(GraphOutline(()), GraphOutline) == GraphOutline(())


def test_the_settled_nodes_of_a_graph_survive_the_converter_unchanged() -> None:
    settled = {
        "a": Settled(
            "succeeded", (0, 1), ObjectRef("runs/a", "k:" + "0" * 64, 7), 7, 2
        ),
        "b": Settled(
            "failed",
            (),
            None,
            0,
            0,
            RunError(code=RunErrorCode.outcome_unknown, nodes=("a",)),
        ),
        "c": Settled("skipped"),
    }
    result = _round_trip(settled, dict[str, Settled])
    assert result == settled
    assert isinstance(result, dict)
    assert all(isinstance(value, Settled) for value in result.values())
    assert isinstance(result["b"].error, RunError)


def test_a_run_request_survives_the_converter_unchanged() -> None:
    body = "a" + "1" * 23
    request = RunRequest.model_validate(
        {
            "run_id": "run-" + body,
            "owner_id": "user-" + body,
            "project_id": "project-" + body,
            "workflow_id": "workflow-" + body,
            "workflow_version": 7,
            "task_id": "task-" + body,
            "input": {"token": "x", "list": [1, 2.5, None, {"deep": True}]},
        }
    )
    assert _round_trip(request, RunRequest) == request


_REF = ObjectRef("k", "k:" + "0" * 64, 1)


def _decode(value: object, hint: Any) -> object:
    return _CONVERTER.from_payloads([_json_payload(value)], [hint])[0]


def _nested_json(key: str, child: object) -> dict[str, object]:
    return _node_json(
        key, runner="nested", kind=None, timeout_seconds=None, child=child
    )


_EDGE = {"index": 0, "source": "a", "target": "b"}
_BAD_GRAPHS: dict[str, dict[str, object]] = {
    "duplicate-key": {"nodes": [_node_json("a"), _node_json("a")], "edges": []},
    "child-on-an-activity": {
        "nodes": [_node_json("a", child={"nodes": [], "edges": []})],
        "edges": [],
    },
    "index-that-is-not-a-number": {
        "nodes": [_node_json("a"), _node_json("b")],
        "edges": [_EDGE | {"index": False}],
    },
    "unknown-runner": {"nodes": [_node_json("a", runner="bogus")]},
    "bad-grandchild": {
        "nodes": [
            _nested_json(
                "a",
                {
                    "nodes": [
                        _nested_json(
                            "b",
                            {"nodes": [_node_json("x")], "edges": [_EDGE]},
                        )
                    ],
                    "edges": [],
                },
            )
        ],
        "edges": [],
    },
}


def test_a_good_outline_decodes() -> None:
    good = {"nodes": [_node_json("a"), _node_json("b")], "edges": [_EDGE]}
    decoded = _decode(good, GraphOutline)
    assert isinstance(decoded, GraphOutline)
    assert decoded.edges == (EdgeOutline(0, "a", "b"),)


@pytest.mark.parametrize("name", sorted(_BAD_GRAPHS))
def test_decoding_refuses_a_bad_outline(name: str) -> None:
    with pytest.raises(ValueError):
        _decode(_BAD_GRAPHS[name], GraphOutline)


_BAD_SETTLED: dict[str, dict[str, object]] = {
    "failed-without-error": {"status": "failed"},
    "unknown-status": {"status": "paused"},
    "output-of-a-negative-size": {
        "status": "succeeded",
        "output_ref": {"key": "k", "mac": "k:" + "0" * 64, "size": -1},
    },
}


@pytest.mark.parametrize("name", sorted(_BAD_SETTLED))
def test_decoding_refuses_a_bad_settled_node(name: str) -> None:
    with pytest.raises(ValueError):
        _decode({"a": _BAD_SETTLED[name]}, dict[str, Settled])


@pytest.mark.parametrize(
    "value",
    [
        _node("a"),
        EdgeOutline(0, "a", "b"),
        GraphOutline(()),
        _REF,
        Settled("succeeded"),
    ],
    ids=lambda value: type(value).__name__,
)
def test_decoding_refuses_an_unknown_field(value: Any) -> None:
    fields = TypeAdapter(type(value)).dump_python(value, mode="json")
    assert _decode(fields, type(value)) == value
    with pytest.raises(ValidationError, match="unexpected"):
        _decode(fields | {"extra": 1}, type(value))


# Frozen types


@pytest.mark.parametrize(
    "value",
    [
        _node("a"),
        EdgeOutline(0, "a", "b"),
        GraphOutline(()),
        _REF,
        Settled("succeeded"),
        Actions((), ()),
    ],
    ids=lambda value: type(value).__name__,
)
def test_every_engine_type_but_the_state_is_frozen(value: Any) -> None:
    for field in dataclasses.fields(value):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, field.name, None)


# Imports of the engine modules


def test_the_planner_loads_and_runs_inside_the_temporal_sandbox() -> None:
    # `Importer` and `RestrictionContext` are internal: the public classes of the SDK
    # run only whole workflows.
    # After an upgrade of the SDK, look here first.
    context = RestrictionContext()
    sandbox = Importer(SandboxRestrictions.default, context)
    with sandbox.applied():
        planner = importlib.import_module("orchestrator.engine.planner")
        assert planner is not orchestrator.engine.planner
        # As in a running workflow, where the clock and the like are refused.
        context.is_runtime = True
        actions = planner.next_actions(_graph("a b", ("a", "b")), planner.State())
    assert (actions.start, actions.skip) == (("a",), ())


_ALLOWED_NON_STANDARD = {
    "orchestrator.engine",
    "orchestrator.engine.outline",
    "orchestrator.engine.planner",
}


def _foreign_imports(source: str) -> list[str]:
    """Return every imported module that is not standard, `contracts` or the engine."""
    found: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = ["." * node.level + (node.module or "")]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            if top in sys.stdlib_module_names or top == "contracts":
                continue
            if name not in _ALLOWED_NON_STANDARD:
                found.append(name)
    return found


def test_the_import_check_names_what_it_refuses() -> None:
    source = (
        "import os\n"
        "import temporalio\n"
        "from contracts.enums import BlockKind\n"
        "from orchestrator.workflows import pm_standup\n"
        "from . import planner\n"
        "def late() -> None:\n"
        "    import yaml\n"
        "    from pydantic import BaseModel\n"
    )
    assert _foreign_imports(source) == [
        "temporalio",
        "orchestrator.workflows",
        ".",
        "yaml",
        "pydantic",
    ]


@pytest.mark.parametrize("name", ["__init__.py", "outline.py", "planner.py"])
def test_the_engine_imports_only_itself_contracts_and_the_standard_library(
    name: str,
) -> None:
    source = Path(orchestrator.engine.__path__[0]) / name
    assert _foreign_imports(source.read_text()) == []
