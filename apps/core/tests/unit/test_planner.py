"""Tests for the planner of which node starts or is skipped next."""

import copy
import random
from collections import Counter
from collections.abc import Callable
from typing import Any

import pytest
from _engine_support import graph as _graph
from _engine_support import node as _node
from pydantic import TypeAdapter, ValidationError

from contracts.run_events import RunError, RunErrorCode
from orchestrator.engine.outline import EdgeOutline, GraphOutline, find_cycle
from orchestrator.engine.planner import (
    Actions,
    Settled,
    State,
    is_unhandled_failure,
    next_actions,
)


def _ok(*taken: int) -> Settled:
    return Settled("succeeded", taken)


def _failed(*taken: int, code: RunErrorCode = RunErrorCode.step_failed) -> Settled:
    return Settled("failed", taken, error=RunError(code=code))


def _skipped() -> Settled:
    return Settled("skipped")


# The planner: which nodes start and which are skipped

_CHAIN = _graph("a b c", ("a", "b"), ("b", "c"))
_DIAMOND = _graph("a b c d", ("a", "b"), ("a", "c"), ("b", "d"), ("c", "d"))
_TWO_CHAINS = _graph("a b c d", ("a", "b"), ("c", "d"))
_PARALLEL = _graph("a b", ("a", "b"), ("a", "b"))
_FAN = _graph("a b c", ("a", "b"), ("a", "c"))

# name: (graph, settled, running, start, skip)
_ACTIONS: dict[
    str,
    tuple[GraphOutline, dict[str, Settled], set[str], tuple[str, ...], tuple[str, ...]],
] = {
    "chain-at-the-start": (_CHAIN, {}, set(), ("a",), ()),
    "chain-root-running": (_CHAIN, {}, {"a"}, (), ()),
    "chain-edge-taken": (_CHAIN, {"a": _ok(0)}, set(), ("b",), ()),
    "chain-edge-not-taken": (_CHAIN, {"a": _ok()}, set(), (), ("b",)),
    "chain-next-not-ready-while-running": (_CHAIN, {"a": _ok(0)}, {"b"}, (), ()),
    "chain-last-starts": (_CHAIN, {"a": _ok(0), "b": _ok(1)}, set(), ("c",), ()),
    "chain-skipped-source-skips-the-next": (
        _CHAIN,
        {"a": _ok(), "b": _skipped()},
        set(),
        (),
        ("c",),
    ),
    "chain-handled-failure": (_CHAIN, {"a": _failed(0)}, set(), ("b",), ()),
    "chain-unhandled-failure": (_CHAIN, {"a": _failed()}, set(), (), ("b",)),
    "chain-everything-settled": (
        _CHAIN,
        {"a": _ok(0), "b": _ok(1), "c": _ok()},
        set(),
        (),
        (),
    ),
    "chain-settled-node-is-not-offered-again": (
        _CHAIN,
        {"a": _ok(0), "b": _ok(1)},
        {"c"},
        (),
        (),
    ),
    "single-node": (_graph("a"), {}, set(), ("a",), ()),
    "single-node-done": (_graph("a"), {"a": _ok()}, set(), (), ()),
    "empty-graph": (GraphOutline(()), {}, set(), (), ()),
    "loop-never-starts": (_graph("a b", ("a", "b"), ("b", "a")), {}, set(), (), ()),
    "loop-to-itself-never-starts": (_graph("a", ("a", "a")), {}, set(), (), ()),
    "two-roots-start-together": (_TWO_CHAINS, {}, set(), ("a", "c"), ()),
    "two-roots-one-settled": (_TWO_CHAINS, {"a": _ok(0)}, set(), ("b", "c"), ()),
    "two-roots-one-running": (_TWO_CHAINS, {}, {"a"}, ("c",), ()),
    "two-roots-that-take-no-edge": (
        _TWO_CHAINS,
        {"a": _ok(), "c": _ok()},
        set(),
        (),
        ("b", "d"),
    ),
    "branch-takes-one-side": (_DIAMOND, {"a": _ok(0)}, set(), ("b",), ("c",)),
    "branch-takes-both-sides": (_DIAMOND, {"a": _ok(0, 1)}, set(), ("b", "c"), ()),
    "branch-takes-no-side": (_DIAMOND, {"a": _ok()}, set(), (), ("b", "c")),
    "rejoin-waits-for-every-source": (
        _DIAMOND,
        {"a": _ok(0), "b": _ok(2)},
        set(),
        (),
        ("c",),
    ),
    "rejoin-waits-while-a-source-runs": (
        _DIAMOND,
        {"a": _ok(0, 1), "b": _ok(2)},
        {"c"},
        (),
        (),
    ),
    "rejoin-starts-on-any-taken-edge": (
        _DIAMOND,
        {"a": _ok(0, 1), "b": _ok(2), "c": _ok()},
        set(),
        ("d",),
        (),
    ),
    "rejoin-starts-after-the-other-branch-is-skipped": (
        _DIAMOND,
        {"a": _ok(0), "b": _ok(2), "c": _skipped()},
        set(),
        ("d",),
        (),
    ),
    "rejoin-skips-when-no-edge-is-taken": (
        _DIAMOND,
        {"a": _ok(0, 1), "b": _ok(), "c": _ok()},
        set(),
        (),
        ("d",),
    ),
    "rejoin-skips-when-both-branches-are-skipped": (
        _DIAMOND,
        {"a": _ok(), "b": _skipped(), "c": _skipped()},
        set(),
        (),
        ("d",),
    ),
    "rejoin-after-a-handled-failure": (
        _DIAMOND,
        {"a": _ok(0, 1), "b": _failed(2), "c": _ok()},
        set(),
        ("d",),
        (),
    ),
    "parallel-edges-one-taken": (_PARALLEL, {"a": _ok(1)}, set(), ("b",), ()),
    "parallel-edges-none-taken": (_PARALLEL, {"a": _ok()}, set(), (), ("b",)),
    "edge-indexes-are-not-mixed-up": (
        _FAN,
        {"a": _ok(1)},
        set(),
        ("c",),
        ("b",),
    ),
    "unknown-edge-indexes-are-ignored": (
        _FAN,
        {"a": _ok(7, 99)},
        set(),
        (),
        ("b", "c"),
    ),
    "definition-order-wins-over-the-names": (
        _graph("c a b", ("a", "b")),
        {},
        set(),
        ("c", "a"),
        (),
    ),
    "definition-order-with-a-root-settled": (
        _graph("z y x"),
        {"y": _ok()},
        set(),
        ("z", "x"),
        (),
    ),
    "definition-order-of-skips": (
        _graph("z y x w", ("w", "z"), ("w", "y"), ("w", "x")),
        {"w": _ok()},
        set(),
        (),
        ("z", "y", "x"),
    ),
}


@pytest.mark.parametrize("name", sorted(_ACTIONS))
def test_next_actions_for_a_known_state_changes_nothing(name: str) -> None:
    graph, settled, running, start, skip = _ACTIONS[name]
    state = State(dict(settled), set(running))
    before = copy.deepcopy(state)
    assert next_actions(graph, state) == Actions(start, skip)
    assert state == before
    assert next_actions(graph, state) == Actions(start, skip)


def test_a_skipped_chain_settles_one_node_per_call() -> None:
    keys = [f"n{i}" for i in range(50)]
    graph = _graph(
        " ".join(keys), *((keys[i], keys[i + 1]) for i in range(len(keys) - 1))
    )
    state = State({keys[0]: _ok()})
    calls = 0
    while True:
        actions = next_actions(graph, state)
        if not actions.skip:
            break
        assert actions.start == ()
        assert len(actions.skip) == 1
        calls += 1
        for key in actions.skip:
            state.settled[key] = _skipped()
    assert calls == len(keys) - 1
    assert sorted(state.settled) == sorted(keys)


# Settled and the failure rule


@pytest.mark.parametrize(
    "build",
    [
        lambda: Settled("failed"),
        lambda: Settled("failed", (0,)),
        lambda: Settled("succeeded", error=RunError(code=RunErrorCode.cycle)),
        lambda: Settled("skipped", error=RunError(code=RunErrorCode.cycle)),
        lambda: Settled("skipped", (0,)),
    ],
    ids=[
        "failure-without-error",
        "failure-with-edge-without-error",
        "success-with-error",
        "skip-with-error",
        "skip-with-edge",
    ],
)
def test_a_settled_node_that_contradicts_itself_is_refused(
    build: Callable[[], Settled],
) -> None:
    with pytest.raises(ValueError):
        build()


@pytest.mark.parametrize(
    "change",
    [
        {"taken": [False]},
        {"taken": ["0"]},
        {"taken": [-1]},
        {"attempts": -1},
        {"attempts": True},
        {"output_bytes": -1},
        {"output_bytes": 2**53},
        {"taken": [2**53]},
    ],
    ids=repr,
)
def test_a_result_refuses_an_index_or_a_count_that_is_not_one(
    change: dict[str, Any],
) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(Settled).validate_python({"status": "succeeded"} | change)
    fields: dict[str, Any] = {
        k: tuple(v) if isinstance(v, list) else v for k, v in change.items()
    }
    with pytest.raises(ValueError, match="not an integer in range"):
        Settled("succeeded", **fields)


def test_a_result_accepts_the_largest_index_and_counts() -> None:
    largest = 2**53 - 1
    result = Settled(
        "succeeded", taken=(largest,), output_bytes=largest, attempts=largest
    )
    decoded = TypeAdapter(Settled).validate_json(TypeAdapter(Settled).dump_json(result))
    assert decoded == result


def test_a_skipped_node_needs_only_its_status() -> None:
    skipped = Settled("skipped")
    assert (skipped.taken, skipped.output_ref, skipped.error) == ((), None, None)
    assert (skipped.output_bytes, skipped.attempts) == (0, 0)


@pytest.mark.parametrize("status", ["paused", "running", "", None])
def test_a_result_built_in_code_refuses_an_unknown_status(status: Any) -> None:
    with pytest.raises(ValueError, match="succeeded, failed or was skipped"):
        Settled(status)


@pytest.mark.parametrize(
    "settled",
    [_ok(), _ok(0), _skipped()],
    ids=["success", "success-with-edge", "skip"],
)
def test_a_node_that_did_not_fail_is_never_an_unhandled_failure(
    settled: Settled,
) -> None:
    assert is_unhandled_failure(settled) is False


def test_every_error_code_but_one_is_handled_by_a_taken_edge() -> None:
    for code in RunErrorCode:
        assert is_unhandled_failure(_failed(0, code=code)) is (
            code == RunErrorCode.outcome_unknown
        )
        assert is_unhandled_failure(_failed(code=code)) is True


# 200 random graphs


def _random_graph(rng: random.Random) -> tuple[GraphOutline, list[str]]:
    """Return an acyclic graph, defined in a random order, and a topological order."""
    count = rng.randint(1, 12)
    keys = [f"n{i}" for i in range(count)]
    topological = rng.sample(keys, count)
    density = rng.choice([0.0, 0.15, 0.3, 0.6, 0.9])
    pairs: list[tuple[str, str]] = []
    for i, source in enumerate(topological):
        for target in topological[i + 1 :]:
            if rng.random() < density:
                pairs.append((source, target))
                if rng.random() < 0.15:
                    pairs.append((source, target))
    rng.shuffle(pairs)
    defined = rng.sample(keys, count)
    graph = GraphOutline(
        tuple(_node(key) for key in defined),
        tuple(EdgeOutline(i, s, t) for i, (s, t) in enumerate(pairs)),
    )
    return graph, topological


def _run_to_the_end(
    graph: GraphOutline, rng: random.Random
) -> tuple[State, list[tuple[str, str]]]:
    """Run a graph to the end, finishing running nodes in a random order."""
    order = [node.key for node in graph.nodes]
    outgoing = {key: [e.index for e in graph.edges if e.source == key] for key in order}
    state = State()
    log: list[tuple[str, str]] = []
    for _ in range(10_000):
        actions = next_actions(graph, state)
        busy = set(state.settled) | state.running
        assert not (set(actions.start) | set(actions.skip)) & busy
        assert not set(actions.start) & set(actions.skip)
        assert list(actions.start) == sorted(actions.start, key=order.index)
        assert list(actions.skip) == sorted(actions.skip, key=order.index)
        for key in actions.skip:
            state.settled[key] = _skipped()
            log.append(("skip", key))
        for key in actions.start:
            state.running.add(key)
            log.append(("start", key))
        changed = bool(actions.start or actions.skip)
        if state.running and (not changed or rng.random() < 0.5):
            key = rng.choice(sorted(state.running))
            taken = tuple(
                sorted(rng.sample(outgoing[key], rng.randint(0, len(outgoing[key]))))
            )
            if rng.random() < 0.3:
                state.settled[key] = _failed(*taken)
            else:
                state.settled[key] = _ok(*taken)
            state.running.discard(key)
            log.append(("settle", key))
        elif not changed:
            return state, log
    raise AssertionError("the run did not end")


def _expected_verdicts(
    graph: GraphOutline, topological: list[str], state: State
) -> dict[str, str]:
    """Decide start or skip for each node, from the recorded edges alone."""
    verdict: dict[str, str] = {}
    taken: dict[str, set[int]] = {}
    for key in topological:
        incoming = [(e.index, e.source) for e in graph.edges if e.target == key]
        starts = not incoming or any(
            index in taken[source] for index, source in incoming
        )
        verdict[key] = "start" if starts else "skip"
        taken[key] = set(state.settled[key].taken) if starts else set()
    return verdict


def test_two_hundred_random_graphs_settle_every_node_exactly_once() -> None:
    kinds: Counter[str] = Counter()
    for seed in range(200):
        rng = random.Random(seed)
        graph, topological = _random_graph(rng)
        assert find_cycle(graph) is None, seed
        state, log = _run_to_the_end(graph, rng)
        keys = [node.key for node in graph.nodes]
        where = f"seed {seed}"
        assert sorted(state.settled) == sorted(keys), where
        assert state.running == set(), where
        assert next_actions(graph, state) == Actions((), ()), where
        decided = Counter(key for kind, key in log if kind in {"start", "skip"})
        assert decided == Counter(keys), where
        finished = Counter(key for kind, key in log if kind in {"settle", "skip"})
        assert finished == Counter(keys), where
        # Compare with a rule that does not use the planner.
        verdicts = _expected_verdicts(graph, topological, state)
        actual = {key: kind for kind, key in log if kind in {"start", "skip"}}
        assert actual == verdicts, where
        # A node is decided only after all of its sources have settled.
        decided_at = {
            key: index
            for index, (kind, key) in enumerate(log)
            if kind in {"start", "skip"}
        }
        settled_at = {
            key: index
            for index, (kind, key) in enumerate(log)
            if kind in {"settle", "skip"}
        }
        for edge in graph.edges:
            assert settled_at[edge.source] < decided_at[edge.target], where
        kinds.update(kind for kind, _ in log)
        kinds.update(f"settled-{s.status}" for s in state.settled.values())
        joins = Counter(edge.target for edge in graph.edges)
        kinds["join"] += sum(1 for count in joins.values() if count > 1)
    # The graphs must reach every kind of step often enough to mean something.
    assert all(
        kinds[name] > 50
        for name in (
            "start",
            "skip",
            "settle",
            "settled-failed",
            "settled-succeeded",
            "join",
        )
    )
