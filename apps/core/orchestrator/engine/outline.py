"""The shape of a workflow graph, without any text from its blocks.

The planner works on an outline, so it must stay the same for the whole run. Every
type is a frozen dataclass. Nodes and graphs check themselves on construction, and
so on decoding, because a workflow decodes its input through the same constructors.
Decoding with Pydantic also refuses an unknown field: a worker that dropped one could
follow another path than the worker that wrote it.
"""

from dataclasses import dataclass
from graphlib import CycleError, TopologicalSorter
from typing import Final, Literal, get_args

from contracts.enums import BlockKind
from contracts.run_types import DECODING, Count

NodeRunner = Literal["activity", "agent_graph", "nested"]
"""How a node runs: as one activity, as the turns of an agent, or as a nested workflow."""

MIN_TIMEOUT_SECONDS: Final = 0.001
MAX_TIMEOUT_SECONDS: Final = 365 * 24 * 60 * 60
"""A shorter timeout can round to zero, and a far longer one overflows a duration."""


@dataclass(frozen=True)
class NodeOutline:
    """One node of a graph.

    A nested workflow has no block kind and no timeout of its own, and `child` is
    its complete outline. Every other node has a kind and no child, and an `activity`
    node needs a timeout.
    """

    __pydantic_config__ = DECODING

    key: str
    kind: BlockKind | None
    runner: NodeRunner
    timeout_seconds: float | None = None
    child: "GraphOutline | None" = None

    def __post_init__(self) -> None:
        if self.runner not in get_args(NodeRunner):
            raise ValueError(f"node {self.key!r}: unknown runner {self.runner!r}")
        nested = self.runner == "nested"
        if nested != (self.child is not None) or nested != (self.kind is None):
            raise ValueError(
                f"node {self.key!r}: a nested node has a child and no kind, and "
                "every other node has a kind and no child"
            )
        if nested and self.timeout_seconds is not None:
            raise ValueError(f"node {self.key!r}: a nested node has no timeout")
        if self.runner == "activity" and self.timeout_seconds is None:
            raise ValueError(f"node {self.key!r}: an activity node needs a timeout")
        if self.timeout_seconds is not None and not (
            MIN_TIMEOUT_SECONDS <= self.timeout_seconds <= MAX_TIMEOUT_SECONDS
        ):
            raise ValueError(
                f"node {self.key!r}: the timeout must be from {MIN_TIMEOUT_SECONDS} to "
                f"{MAX_TIMEOUT_SECONDS} seconds"
            )


@dataclass(frozen=True)
class EdgeOutline:
    """A directed edge between two node keys of the same graph.

    `index` is the edge's position in its graph. It names the edge in a step's
    result.
    """

    __pydantic_config__ = DECODING

    index: Count
    source: str
    target: str


@dataclass(frozen=True)
class GraphOutline:
    """The nodes and edges of one workflow.

    Keys and edge indexes are relative to this graph, and a nested workflow is
    outlined in full by its node's `child`, once for every node that uses it. Two
    edges may join the same nodes. An empty graph is allowed here.

    Nothing here limits the size or the depth, so the caller must do that before it
    builds one. `find_cycle` visits a nested workflow once for every node that uses it,
    so the time can double with each level of shared nesting.
    """

    __pydantic_config__ = DECODING

    nodes: tuple[NodeOutline, ...]
    edges: tuple[EdgeOutline, ...] = ()

    def __post_init__(self) -> None:
        keys = {node.key for node in self.nodes}
        if len(keys) != len(self.nodes):
            raise ValueError("node keys must be unique")
        for position, edge in enumerate(self.edges):
            if edge.index != position:
                raise ValueError(f"edge {position} has index {edge.index}")
            if edge.source not in keys or edge.target not in keys:
                raise ValueError(f"edge {position} joins a node that does not exist")


def _cycle_in(graph: GraphOutline) -> tuple[str, ...] | None:
    sorter: TopologicalSorter[str] = TopologicalSorter()
    for edge in graph.edges:
        sorter.add(edge.target, edge.source)
    try:
        sorter.prepare()
    except CycleError as error:
        # The second argument lists the cycle with its first node again at the end.
        return tuple(error.args[1][:-1])
    return None


def find_cycle(outline: GraphOutline) -> tuple[str, ...] | None:
    """Return the keys of one cycle, or None when the graph has none.

    The keys follow the direction of the edges and the first is not repeated at
    the end. A self-loop is a cycle of one key. In a cycle inside a nested workflow,
    each key follows the key of the node that contains it and a slash, such as
    `outer/x`. The outer graph is searched before the graphs below it.
    """
    pending = [("", outline)]
    while pending:
        prefix, graph = pending.pop()
        cycle = _cycle_in(graph)
        if cycle is not None:
            return tuple(prefix + key for key in cycle)
        children = [
            (f"{prefix}{node.key}/", node.child)
            for node in graph.nodes
            if node.child is not None
        ]
        pending.extend(reversed(children))
    return None
