"""Tests for the graph outline and the search for a cycle."""

from datetime import timedelta
from typing import Any

import pytest
from _engine_support import graph as _graph
from _engine_support import nested as _nested
from _engine_support import node as _node

from contracts.enums import BlockKind
from orchestrator.engine.outline import (
    EdgeOutline,
    GraphOutline,
    NodeOutline,
    NodeRunner,
    find_cycle,
)


def _rotation_of(cycle: tuple[str, ...] | None, expected: tuple[str, ...]) -> bool:
    if cycle is None or len(cycle) != len(expected):
        return False
    doubled = expected + expected
    return any(doubled[i : i + len(expected)] == cycle for i in range(len(expected)))


# NodeOutline

_TIMEOUT_KINDS: dict[str, tuple[NodeRunner, BlockKind | None, float | None, bool]] = {
    "activity": ("activity", BlockKind.llm, 30.0, True),
    "agent-graph-without-timeout": ("agent_graph", BlockKind.llm, None, True),
    "agent-graph-with-timeout": ("agent_graph", BlockKind.llm, 5.0, True),
    "activity-nan-timeout": ("activity", BlockKind.llm, float("nan"), False),
    "plain-node-without-kind": ("activity", None, 30.0, False),
    "agent-graph-without-kind": ("agent_graph", None, 30.0, False),
}


@pytest.mark.parametrize("name", sorted(_TIMEOUT_KINDS))
def test_a_node_is_valid_exactly_when_its_runner_kind_and_timeout_agree(
    name: str,
) -> None:
    runner, kind, timeout, valid = _TIMEOUT_KINDS[name]
    if valid:
        node = NodeOutline("a", kind, runner, timeout)
        assert (node.key, node.kind, node.runner, node.timeout_seconds) == (
            "a",
            kind,
            runner,
            timeout,
        )
        assert node.child is None
    else:
        with pytest.raises(ValueError):
            NodeOutline("a", kind, runner, timeout)


def test_a_nested_node_has_a_child_and_no_kind_and_no_timeout() -> None:
    child = _graph("x")
    node = NodeOutline("n", None, "nested", child=child)
    assert node.child is child
    assert (node.kind, node.timeout_seconds) == (None, None)
    with pytest.raises(ValueError, match="a nested node has a child and no kind"):
        NodeOutline("n", None, "nested")
    with pytest.raises(ValueError, match="a nested node has a child and no kind"):
        NodeOutline("n", BlockKind.llm, "nested", child=child)
    with pytest.raises(ValueError, match="a nested node has no timeout"):
        NodeOutline("n", None, "nested", 5.0, child)
    with pytest.raises(ValueError, match="a nested node has a child and no kind"):
        NodeOutline("n", BlockKind.llm, "activity", 5.0, child)


def test_a_node_refusal_names_the_node_and_the_rule() -> None:
    with pytest.raises(ValueError, match="'a'.*needs a timeout"):
        NodeOutline("a", BlockKind.llm, "activity")
    with pytest.raises(ValueError, match="'b'.*the timeout must be from"):
        NodeOutline("b", BlockKind.llm, "agent_graph", 0.0)


@pytest.mark.parametrize("runner", ["Activity", "", None])
def test_a_node_built_in_code_refuses_an_unknown_runner(runner: Any) -> None:
    with pytest.raises(ValueError, match="'a': unknown runner"):
        NodeOutline("a", BlockKind.llm, runner)


@pytest.mark.parametrize("seconds", [1e-9, 0.0009, 31_536_001.0, 1e300])
def test_a_timeout_outside_its_limits_is_refused(seconds: float) -> None:
    with pytest.raises(ValueError, match="the timeout must be from"):
        NodeOutline("a", BlockKind.llm, "activity", seconds)


@pytest.mark.parametrize("seconds", [0.001, 31_536_000.0])
def test_a_timeout_at_its_limits_is_a_duration(seconds: float) -> None:
    node = NodeOutline("a", BlockKind.llm, "activity", seconds)
    assert node.timeout_seconds is not None
    assert timedelta(seconds=node.timeout_seconds).total_seconds() == seconds


# GraphOutline


@pytest.mark.parametrize(
    ("nodes", "edges", "message"),
    [
        (["a", "a"], [], "unique"),
        (["a", "b", "a"], [], "unique"),
        (["a"], [(0, "a", "z")], "does not exist"),
        (["a"], [(0, "z", "a")], "does not exist"),
        (["a", "b"], [(1, "a", "b")], "has index 1"),
        (["a", "b"], [(0, "a", "b"), (0, "a", "b")], "edge 1 has index 0"),
        (["a", "b"], [(0, "a", "b"), (2, "a", "b")], "edge 1 has index 2"),
        (["a", "b"], [(-1, "a", "b")], "has index -1"),
    ],
)
def test_a_malformed_graph_is_refused(
    nodes: list[str], edges: list[tuple[int, str, str]], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        GraphOutline(
            tuple(_node(key) for key in nodes),
            tuple(EdgeOutline(*edge) for edge in edges),
        )


# find_cycle


@pytest.mark.parametrize(
    "graph",
    [
        GraphOutline(()),
        _graph("a"),
        _graph("a b c", ("a", "b"), ("b", "c")),
        _graph("a b c d", ("a", "b"), ("a", "c"), ("b", "d"), ("c", "d")),
        _graph("a b", ("a", "b"), ("a", "b")),
        _graph("a b c d", ("a", "b"), ("c", "d")),
        _graph("c b a", ("a", "b"), ("b", "c")),
    ],
    ids=["empty", "single", "chain", "diamond", "parallel", "two-chains", "reversed"],
)
def test_an_acyclic_graph_has_no_cycle(graph: GraphOutline) -> None:
    assert find_cycle(graph) is None


@pytest.mark.parametrize(
    ("graph", "expected"),
    [
        (_graph("a", ("a", "a")), ("a",)),
        (_graph("a b", ("a", "b"), ("b", "a")), ("a", "b")),
        (_graph("a b c", ("a", "b"), ("b", "c"), ("c", "a")), ("a", "b", "c")),
        (_graph("a b c", ("c", "b"), ("b", "a"), ("a", "c")), ("c", "b", "a")),
        (_graph("a b c", ("a", "b"), ("b", "c"), ("c", "b")), ("b", "c")),
        (
            _graph(
                "r a b c d", ("r", "a"), ("a", "b"), ("b", "c"), ("c", "d"), ("d", "b")
            ),
            ("b", "c", "d"),
        ),
        (_graph("a b c", ("a", "b"), ("b", "c"), ("c", "c")), ("c",)),
    ],
    ids=[
        "self-loop",
        "two",
        "three",
        "three-backwards",
        "behind-a-root",
        "behind-a-path",
        "self-loop-at-the-end",
    ],
)
def test_a_cycle_is_named_in_the_direction_of_its_edges(
    graph: GraphOutline, expected: tuple[str, ...]
) -> None:
    assert _rotation_of(find_cycle(graph), expected)


def test_a_cycle_in_a_workflow_nested_twice_names_both_nodes() -> None:
    inner = _graph("x y z", ("x", "y"), ("y", "z"), ("z", "x"))
    middle = GraphOutline((_nested("b", inner),))
    outer = GraphOutline((_node("s"), _nested("a", middle)))
    assert _rotation_of(find_cycle(outer), ("a/b/x", "a/b/y", "a/b/z"))


def test_the_outer_graph_is_searched_before_the_graphs_below_it() -> None:
    inner = _graph("x y", ("x", "y"), ("y", "x"))
    outer = GraphOutline(
        (_nested("n", inner), _node("p"), _node("q")),
        (EdgeOutline(0, "p", "q"), EdgeOutline(1, "q", "p")),
    )
    assert _rotation_of(find_cycle(outer), ("p", "q"))


def test_a_cycle_is_found_in_a_later_child_and_the_first_cyclic_child_is_named() -> (
    None
):
    clean = _graph("x y", ("x", "y"))
    cyclic_a = _graph("x y", ("x", "y"), ("y", "x"))
    cyclic_b = _graph("m n", ("m", "n"), ("n", "m"))
    later = GraphOutline((_nested("one", clean), _nested("two", cyclic_a)))
    assert _rotation_of(find_cycle(later), ("two/x", "two/y"))
    both = GraphOutline((_nested("one", cyclic_b), _nested("two", cyclic_a)))
    assert _rotation_of(find_cycle(both), ("one/m", "one/n"))
    reverse = GraphOutline((_nested("two", cyclic_a), _nested("one", cyclic_b)))
    assert _rotation_of(find_cycle(reverse), ("two/x", "two/y"))


def test_keys_of_a_child_do_not_join_the_keys_of_the_outer_graph() -> None:
    # `x -> y` outside and `y -> x` inside are two separate graphs, not a cycle.
    inner = _graph("x y", ("y", "x"))
    outer = GraphOutline(
        (_node("x"), _node("y"), _nested("n", inner)), (EdgeOutline(0, "x", "y"),)
    )
    assert find_cycle(outer) is None


def test_a_long_ring_and_a_deeply_nested_graph_are_searched_without_recursion() -> None:
    keys = [f"k{i}" for i in range(500)]
    ring = _graph(" ".join(keys), *((keys[i], keys[(i + 1) % 500]) for i in range(500)))
    assert _rotation_of(find_cycle(ring), tuple(keys))
    graph = _graph("x y", ("x", "y"), ("y", "x"))
    # Far more levels than Python allows frames.
    for level in range(2000):
        graph = GraphOutline((_nested(f"n{level}", graph),))
    found = find_cycle(graph)
    assert found is not None
    assert len(found) == 2
    assert found[0].count("/") == 2000
    chain = _graph(" ".join(keys), *((keys[i], keys[i + 1]) for i in range(499)))
    assert find_cycle(chain) is None
