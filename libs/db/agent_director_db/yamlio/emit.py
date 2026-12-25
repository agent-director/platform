"""The canonical YAML emitter.

One function turns bundle records into bytes, and the same input always gives
the same bytes. The emitter is ruamel's round-trip one (the only one that can
write a literal block scalar), used for its representers alone; the loader in
``load.py`` is the safe one. Every style decision is made here and never left to
ruamel's own rules:

* every string value and every key of a data mapping is a double-quoted scalar,
  so no parser version reads ``on``, ``08`` or ``1e5`` as anything but text;
* a string with a line break is a literal block only when that block is safe
  (no trailing space on a line, no leading space or line break, no character
  that a YAML loader or ruamel's own emitter mishandles); every other string is
  double-quoted with escapes;
* only the fixed field names of a ``Fields`` mapping are plain;
* numbers, booleans and null stay native, and a float always carries a dot so
  YAML 1.1 parsers read it as a number too.
"""

import io
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.representer import BaseRepresenter
from ruamel.yaml.scalarstring import (
    DoubleQuotedScalarString,
    LiteralScalarString,
)

__all__ = [
    "Dumper",
    "Fields",
    "TreeStats",
    "dump_documents",
    "dump_mapping",
    "literal_block_is_safe",
    "tree_stats",
]

_FIELD_NAME = re.compile(r"[a-z_][a-z0-9_]*")
# Words that a YAML 1.1 parser reads as a boolean or null. A fixed field name may
# never be one of them, because it is written plain.
_AMBIGUOUS_FIELD_NAMES = frozenset(
    {"y", "n", "yes", "no", "on", "off", "true", "false", "null", "~"}
)
_SPACE_BEFORE_LINE_END = re.compile(r"[ ](?:\n|$)")
# Characters a literal block may hold besides the line feed: printable ASCII and
# the code points ruamel's loader reads back unchanged. U+0085, U+2028, U+2029
# and the byte order mark are written as escapes in a double-quoted scalar.
_LITERAL_SAFE = re.compile(
    "[\n\x20-\x7e\xa0-\u2027\u202a-\ud7ff\ue000-\ufefe\uff00-\ufffd"
    "\U00010000-\U0010ffff]*"
)


class Fields(dict[str, object]):
    """A mapping whose keys are the bundle's fixed field names, written plain.

    A plain ``dict`` is data (a JSONB value): its keys are sorted and every key
    is quoted.
    """


class _Float(float):
    """A float that is written with a mantissa dot."""


def literal_block_is_safe(value: str) -> bool:
    """Return whether ``value`` can be a literal block scalar and read back as is.

    A literal block needs a line break, no space at the start of the first line
    or before any line end, and only characters that survive a round trip. A
    leading line break would put the indentation indicator at risk.
    """
    if "\n" not in value or value[0] in " \n":
        return False
    if _SPACE_BEFORE_LINE_END.search(value) is not None:
        return False
    return _LITERAL_SAFE.fullmatch(value) is not None


def _represent_none(representer: BaseRepresenter, _data: None) -> Any:
    return representer.represent_scalar("tag:yaml.org,2002:null", "null")


def _represent_float(representer: BaseRepresenter, data: _Float) -> Any:
    value = float(data)
    if not math.isfinite(value):
        raise ValueError("a non-finite number cannot be written")
    text = repr(value)
    if "e" in text:
        mantissa, exponent = text.split("e")
        if "." not in mantissa:
            mantissa += ".0"
        text = f"{mantissa}e{exponent}"
    return representer.represent_scalar("tag:yaml.org,2002:float", text)


def _build() -> YAML:
    yaml = YAML(typ="rt", pure=True)
    yaml.default_flow_style = False
    yaml.width = 4096
    yaml.allow_unicode = True
    yaml.explicit_start = False
    yaml.indent(mapping=2, sequence=4, offset=2)
    yaml.representer.add_representer(type(None), _represent_none)
    yaml.representer.add_representer(_Float, _represent_float)
    return yaml


def _plain_name(name: str) -> str:
    if _FIELD_NAME.fullmatch(name) is None or name in _AMBIGUOUS_FIELD_NAMES:
        raise ValueError("a fixed field name must be plain and unambiguous")
    return name


def _string(value: str) -> object:
    if literal_block_is_safe(value):
        return LiteralScalarString(value)
    return DoubleQuotedScalarString(value)


def _prepare(value: object) -> object:
    """Return ``value`` with every scalar and mapping in its written form."""
    if isinstance(value, Fields):
        return {_plain_name(key): _prepare(item) for key, item in value.items()}
    if isinstance(value, Mapping):
        mapping: Mapping[str, object] = value
        for key in mapping:
            if not isinstance(key, str):
                raise TypeError("a data mapping key must be text")
        return {
            DoubleQuotedScalarString(key): _prepare(mapping[key])
            for key in sorted(mapping)
        }
    if isinstance(value, (list, tuple)):
        sequence: Sequence[object] = value
        return [_prepare(item) for item in sequence]
    if isinstance(value, str):
        return _string(value)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return _Float(value)
    raise TypeError(f"cannot write a {type(value).__name__}")


def _dump(root: object) -> bytes:
    stream = io.BytesIO()
    _build().dump(_prepare(root), stream)
    return stream.getvalue()


def dump_documents(records: Sequence[Mapping[str, object]]) -> bytes:
    """Return the canonical bytes of one definitions file: a list of records.

    Each record is written with its keys in the order given and plain; a nested
    mapping is data unless it is a :class:`Fields`. An empty list is ``[]``.
    """
    return _dump(
        [record if isinstance(record, Fields) else Fields(record) for record in records]
    )


class Dumper:
    """The same canonical output as :func:`dump_documents`, with one emitter reused.

    A records export writes one row at a time to measure each against the file
    limits; building a fresh emitter for every row would dominate its run time.
    The bytes of a list are exactly the bytes of its one-row lists joined, so a
    file's size is the sum of its rows' sizes.
    """

    def __init__(self) -> None:
        self._yaml = _build()

    def dump(self, records: Sequence[Mapping[str, object]]) -> bytes:
        stream = io.BytesIO()
        self._yaml.dump(
            _prepare(
                [
                    record if isinstance(record, Fields) else Fields(record)
                    for record in records
                ]
            ),
            stream,
        )
        return stream.getvalue()


def dump_mapping(data: Mapping[str, object]) -> bytes:
    """Return the canonical bytes of one mapping with fixed field names (the manifest)."""
    return _dump(data if isinstance(data, Fields) else Fields(data))


class TreeStats:
    """The size of a document: how many nodes it has and how deeply it nests."""

    def __init__(self, nodes: int, depth: int) -> None:
        self.nodes = nodes
        self.depth = depth


def tree_stats(value: object) -> TreeStats:
    """Count nodes and nesting the way the loader's event pre-pass counts them.

    A scalar, a key and a collection are one node each; a collection nests one
    level.
    """
    nodes = 0
    depth = 0
    stack: list[tuple[object, int]] = [(value, 0)]
    while stack:
        item, level = stack.pop()
        nodes += 1
        if isinstance(item, Mapping):
            depth = max(depth, level + 1)
            for child in item.values():
                nodes += 1
                stack.append((child, level + 1))
        elif isinstance(item, (list, tuple)):
            depth = max(depth, level + 1)
            stack.extend((child, level + 1) for child in item)
    return TreeStats(nodes, depth)
