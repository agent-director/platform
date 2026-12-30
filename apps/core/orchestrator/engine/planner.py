"""The rules that decide which node of a graph starts or is skipped next."""

from dataclasses import dataclass, field
from typing import Literal, get_args

from contracts.run_events import RunError, RunErrorCode
from contracts.run_types import DECODING, MAX_COUNT, Count, ObjectRef
from orchestrator.engine.outline import GraphOutline

SettledStatus = Literal["succeeded", "failed", "skipped"]


@dataclass(frozen=True)
class Settled:
    """How a node ended.

    `taken` holds the indexes of the outgoing edges that the node followed. They
    must be indexes of this node's outgoing edges; the caller checks that against
    the outline. A node that failed has an error, and a node that did not fail has
    none. A skipped node follows no edge.

    `output_ref` is where the output is stored and `output_bytes` its size. `attempts`
    counts every try, and is 0 for a node that was never tried.
    """

    __pydantic_config__ = DECODING

    status: SettledStatus
    taken: tuple[Count, ...] = ()
    output_ref: ObjectRef | None = None
    output_bytes: Count = 0
    attempts: Count = 0
    error: RunError | None = None

    def __post_init__(self) -> None:
        if self.status not in get_args(SettledStatus):
            raise ValueError("a settled node succeeded, failed or was skipped")
        if (self.status == "failed") != (self.error is not None):
            raise ValueError("a node has an error exactly when it failed")
        if self.status == "skipped" and self.taken:
            raise ValueError("a skipped node follows no edge")
        # Only a decoder that validates checks the declared types. Building one in
        # code does not, and neither does a plain JSON decoder.
        if any(
            type(count) is not int or not 0 <= count <= MAX_COUNT
            for count in (*self.taken, self.output_bytes, self.attempts)
        ):
            raise ValueError("an edge index or a count is not an integer in range")


@dataclass
class State:
    """What has happened in one graph of a run.

    A caller keeps one for each graph, also for each nested one, and changes it. The
    planner only reads it.
    It is not for a payload: the order of `running` is not fixed.
    """

    settled: dict[str, Settled] = field(default_factory=dict)
    running: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Actions:
    """The nodes to start and the nodes to skip, in definition order."""

    start: tuple[str, ...]
    skip: tuple[str, ...]


def next_actions(outline: GraphOutline, state: State) -> Actions:
    """Return the nodes that can start or be skipped now.

    A node is ready when every node with an edge into it has settled. A ready node
    starts if it has no incoming edge or if one of them was taken, and is skipped
    otherwise. Nodes that have settled or are running are left out.

    This does not change `state`, so the same state gives the same answer. Record
    what was done before calling again: add each started key to `running`, move it
    to `settled` when it ends, and set `settled[key] = Settled("skipped")` for each
    skipped one. Call again after any skip, because a skip can make later nodes
    ready.

    Check the graph with `find_cycle` first: the nodes of a loop never become ready.
    When there is nothing to do and nothing runs, the graph has ended if every node has
    settled, and is stuck otherwise.

    Failures are not looked at: once `is_unhandled_failure` is true for a settled
    node, start nothing that this returns.
    """
    sources: dict[str, list[tuple[int, str]]] = {node.key: [] for node in outline.nodes}
    for edge in outline.edges:
        sources[edge.target].append((edge.index, edge.source))
    start: list[str] = []
    skip: list[str] = []
    for node in outline.nodes:
        key = node.key
        if key in state.settled or key in state.running:
            continue
        incoming = sources[key]
        if any(source not in state.settled for _, source in incoming):
            continue
        if not incoming or any(
            index in state.settled[source].taken for index, source in incoming
        ):
            start.append(key)
        else:
            skip.append(key)
    return Actions(start=tuple(start), skip=tuple(skip))


def is_unhandled_failure(settled: Settled) -> bool:
    """Return whether a node failed in a way that ends its graph.

    A failure is handled when the node followed an edge, so a failed node with no
    taken edge, including a last node, is unhandled. A failure whose outcome is
    unknown is never handled, because the step may have had effects.

    When a nested graph ends this way, its node in the outer graph has failed, and an
    edge there can handle that, unless the outcome is unknown.

    This trusts `taken`: the caller checks that its indexes are those of the
    node's outgoing edges, so an edge that does not exist cannot hide a failure.
    """
    if settled.error is not None and settled.error.code == RunErrorCode.outcome_unknown:
        return True
    return settled.status == "failed" and not settled.taken
