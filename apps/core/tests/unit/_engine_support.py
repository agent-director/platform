"""Graph builders for the tests of the run engine."""

from contracts.enums import BlockKind
from orchestrator.engine.outline import EdgeOutline, GraphOutline, NodeOutline


def node(key: str) -> NodeOutline:
    return NodeOutline(key, BlockKind.deterministic, "activity", 30.0)


def nested(key: str, child: GraphOutline) -> NodeOutline:
    return NodeOutline(key, None, "nested", child=child)


def graph(keys: str, *edges: tuple[str, str]) -> GraphOutline:
    return GraphOutline(
        tuple(node(key) for key in keys.split()),
        tuple(
            EdgeOutline(i, source, target) for i, (source, target) in enumerate(edges)
        ),
    )
