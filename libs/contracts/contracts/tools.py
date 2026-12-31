"""Tools that a toolkit's MCP server offers: their form, their versions, the lock.

A server lists its tools, and ``DiscoveredTool`` is what the platform keeps of
each one. The rules for comparing two versions of a tool are here and nowhere else,
so that a toolkit's CI and the platform reach the same verdict.

``ToolkitLock`` is the file that records one checked release: where it comes from,
the exact images and every tool in them.

Tool text is untrusted. It is limited in size, count and depth before anything is
stored, and what a server claims about a tool, such as ``readOnlyHint``, decides
nothing. Escape names of fields and messages before printing them.
"""

import hashlib
import json
import math
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from decimal import Decimal
from enum import StrEnum
from typing import Annotated, Any, ClassVar, Literal, NamedTuple, NoReturn, Self

from pydantic import (
    AfterValidator,
    AwareDatetime,
    BeforeValidator,
    Field,
    JsonValue,
    ValidationError,
    model_validator,
)

from contracts.definitions import (
    _INVALID_CHARACTER,
    TOOL_NAME_PATTERN,
    DefinitionModel,
    ImageRepository,
    IntegrationDefinition,
    _JsonObject,
    _SchemaVersion,
    scan_secret_values,
)
from contracts.text import has_visible_text, is_visible

MAX_TITLE = 256
"""The most characters in the title of a tool."""
MAX_DESCRIPTION = 16_384
"""The most characters in the description of a tool."""
MAX_SCHEMA_BYTES = 65_536
"""The most bytes a schema or the annotations of a tool take in canonical form."""
MAX_SCHEMA_DEPTH = 48
"""The most levels of objects and lists in a schema or in annotations."""
MAX_TOOLS = 256
"""The most tools in one list."""
MAX_LIST_BYTES = 16 << 20
"""The most bytes in a stored list of tools."""

# JSON


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("repeated key")
    return result


def _refuse_constant(_: str) -> NoReturn:
    raise ValueError("not a JSON number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def parse_json(content: bytes | str) -> Any:
    """Parse JSON strictly, or raise ValueError without the content.

    A repeated key is refused, because one reader takes the first value and another
    the last. So are ``NaN`` and ``Infinity``, which JSON does not have, and a number
    that is too large for a float.
    """
    try:
        text = content.decode() if isinstance(content, bytes) else content
        return json.loads(
            text,
            object_pairs_hook=_unique_keys,
            parse_constant=_refuse_constant,
            parse_float=_finite_float,
        )
    except (ValueError, RecursionError):
        raise ValueError("not valid JSON") from None


# Canonical form


def _normalized(value: object) -> JsonValue:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        # PostgreSQL stores the number that the shortest text names, and returns a
        # whole one without a fraction. int(value) would give the exact binary
        # value, which differs from about 1e22 on.
        return int(Decimal(repr(value))) if value.is_integer() else value
    if isinstance(value, str) and _INVALID_CHARACTER.search(value) is None:
        return value
    if isinstance(value, Mapping) and all(
        isinstance(key, str) and _INVALID_CHARACTER.search(key) is None for key in value
    ):
        return {key: _normalized(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalized(item) for item in value]
    raise ValueError("unsupported value")


def canonical_json(value: object) -> str:
    """Return the one text that stands for a JSON value.

    Keys are sorted, there are no spaces, non-ASCII characters are kept and a whole
    number has no fraction or exponent. The text is therefore the same after the
    value was stored as JSONB and read back. Raises ValueError, without the value,
    for what JSON or PostgreSQL cannot hold: NaN, infinity, NUL and lone surrogates.
    """
    try:
        return json.dumps(
            _normalized(value),
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
            sort_keys=True,
        )
    except (ValueError, RecursionError):
        raise ValueError("the value cannot be written as canonical JSON") from None


# Tools

_VERSION = re.compile(r"[1-9][0-9]{0,5}(?:\.(?:0|[1-9][0-9]{0,5})){2}")


def _matching(pattern: str, message: str) -> AfterValidator:
    compiled = re.compile(pattern)

    def check(value: str) -> str:
        if compiled.fullmatch(value) is None:
            raise ValueError(message)
        return value

    return AfterValidator(check)


def _check_version_form(value: object) -> object:
    if not isinstance(value, str) or _VERSION.fullmatch(value) is None:
        raise ValueError(
            "must be MAJOR.MINOR.PATCH, such as 1.0.0, without leading zeros, with a "
            "major version from 1 and no number above 999999"
        )
    return value


_TOO_LARGE = f"is larger than {MAX_SCHEMA_BYTES} bytes in canonical form"


def _check_shape(value: object) -> object:
    """Limit the depth, and the number of values before anything is written out.

    Every value takes at least one byte. A short number such as ``1e308`` takes 309
    in canonical form, so the size alone would be measured too late.
    """
    stack = [(value, 1)]
    count = 0
    while stack:
        item, level = stack.pop()
        count += 1
        if count > MAX_SCHEMA_BYTES:
            raise ValueError(_TOO_LARGE)
        if isinstance(item, Mapping):
            children: Iterable[object] = item.values()
        elif isinstance(item, (list, tuple)):
            children = item
        else:
            continue
        if level > MAX_SCHEMA_DEPTH:
            raise ValueError(f"is nested deeper than {MAX_SCHEMA_DEPTH} levels")
        if count + len(stack) + len(item) > MAX_SCHEMA_BYTES:
            raise ValueError(_TOO_LARGE)
        stack.extend((child, level + 1) for child in children)
    return value


def _check_size(value: dict[str, JsonValue]) -> dict[str, JsonValue]:
    if len(canonical_json(value).encode()) > MAX_SCHEMA_BYTES:
        raise ValueError(_TOO_LARGE)
    return value


_BoundedObject = Annotated[
    _JsonObject, BeforeValidator(_check_shape), AfterValidator(_check_size)
]

_KEPT_FIELDS = frozenset(
    {"name", "title", "description", "inputSchema", "outputSchema", "annotations"}
)
_LEFT_OUT_FIELDS = frozenset({"icons", "execution"})


def _object_or_empty(value: object) -> Mapping[Any, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("_meta must be an object, and so must _meta.fastmcp")  # noqa: TRY004
    return value


class DiscoveredTool(DefinitionModel):
    """What the platform keeps of one tool in a server's list.

    `input_schema` and `output_schema` are JSON Schemas, so their property names
    are free. Every string value is still checked for the shape of a credential.
    `annotations` are claims of the server.
    """

    __free_key_fields__: ClassVar[frozenset[str]] = frozenset(
        {"input_schema", "output_schema"}
    )

    name: Annotated[
        str,
        _matching(
            TOOL_NAME_PATTERN,
            "must be 1 to 128 letters, digits, underscores, dots and hyphens",
        ),
    ]
    title: Annotated[str, Field(max_length=MAX_TITLE)] | None = None
    description: Annotated[str, Field(max_length=MAX_DESCRIPTION)] | None = None
    input_schema: _BoundedObject
    output_schema: _BoundedObject | None = None
    annotations: _BoundedObject | None = None
    version: Annotated[str, BeforeValidator(_check_version_form)]

    @classmethod
    def from_mcp(cls, raw: object) -> tuple[Self, list[str]]:
        """Read a tool as MCP lists it, and name the known fields that are not kept.

        The version is `_meta.fastmcp.version`, which FastMCP writes for a tool with
        a `version`. A server that keeps an older version of the tool behind the
        listed one is refused, because nobody would see the older one. That catches
        honest mistakes only: a server can leave the older one out of its list.

        Raises ValueError. The message may hold the name of a field.
        """
        if not isinstance(raw, Mapping):
            raise ValueError("a tool must be an object")  # noqa: TRY004
        unknown = raw.keys() - _KEPT_FIELDS - _LEFT_OUT_FIELDS - {"_meta"}
        if unknown:
            raise ValueError(f"unknown field {min(unknown, key=str)}")
        meta = _object_or_empty(raw.get("_meta"))
        fastmcp = _object_or_empty(meta.get("fastmcp"))
        version = fastmcp.get("version")
        if version is None:
            raise ValueError(
                'add a version to this tool, such as @mcp.tool(version="1.0.0")'
            )
        # Another type of version is refused by the model.
        versions = fastmcp.get("versions")
        if isinstance(version, str) and versions not in (None, [version]):
            raise ValueError("a server may offer only one version of this tool")
        others = {field: raw.get(field) for field in _LEFT_OUT_FIELDS}
        others |= {f"_meta.{key}": meta[key] for key in meta.keys() - {"fastmcp"}}
        others |= {
            f"_meta.fastmcp.{key}": fastmcp[key]
            for key in fastmcp.keys() - {"version", "versions"}
        }
        tool = cls(
            name=raw.get("name"),  # pyrefly: ignore[bad-argument-type]
            title=raw.get("title"),
            description=raw.get("description"),
            input_schema=raw.get("inputSchema"),  # pyrefly: ignore[bad-argument-type]
            output_schema=raw.get("outputSchema"),
            annotations=raw.get("annotations"),
            version=version,
        )
        return tool, sorted(
            field for field, value in others.items() if value not in (None, [], {})
        )


def fingerprint(tool: DiscoveredTool) -> str:
    """Return the SHA-256 of a tool's canonical form, without its version.

    Fingerprints are stored and compared later. A new field of the model must stay
    out of the form while it is unset, or every stored fingerprint changes.
    """
    content = canonical_json(tool.model_dump(exclude={"version"}))
    return hashlib.sha256(content.encode()).hexdigest()


class ToolListError(ValueError):
    """A list of tools that is refused, with one line for each problem.

    A line starts with the name of the tool, or with its place in the list when the
    name itself is refused. It may hold names of fields.
    """

    def __init__(self, problems: Sequence[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("; ".join(self.problems))


def _label(raw: object, index: int) -> str:
    name = raw.get("name") if isinstance(raw, Mapping) else None
    if isinstance(name, str) and re.fullmatch(TOOL_NAME_PATTERN, name):
        try:
            scan_secret_values(name)
        except ValueError:
            pass
        else:
            return name
    return f"tool {index}"


def _reason(error: ValueError) -> str:
    if not isinstance(error, ValidationError):
        return str(error)
    details = error.errors(
        include_url=False, include_context=False, include_input=False
    )
    texts = []
    for item in details[:3]:
        where = ".".join(str(part) for part in item["loc"])
        message = item["msg"].removeprefix("Value error, ")
        texts.append(f"{where}: {message}" if where else message)
    return "; ".join(texts)


def _repeated_names(tools: Iterable[DiscoveredTool]) -> Iterator[str]:
    seen: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            yield tool.name
        seen.add(tool.name)


def _read_list(
    items: Sequence[object], *, stored: bool
) -> tuple[list[DiscoveredTool], dict[str, list[str]]]:
    """Read tools in MCP's form, or in the form of the model when ``stored``."""
    if len(items) > MAX_TOOLS:
        raise ToolListError([f"the list holds more than {MAX_TOOLS} tools"])
    tools: list[DiscoveredTool] = []
    left_out: dict[str, list[str]] = {}
    problems: list[str] = []
    for index, item in enumerate(items, start=1):
        try:
            tool, fields = (
                (DiscoveredTool.model_validate(item), list[str]())
                if stored
                else DiscoveredTool.from_mcp(item)
            )
        except ValueError as error:
            problems.append(f"{_label(item, index)}: {_reason(error)}")
            continue
        tools.append(tool)
        if fields:
            left_out[tool.name] = fields
    problems += [
        f"{name}: another tool has the same name" for name in _repeated_names(tools)
    ]
    if problems:
        raise ToolListError(problems)
    return tools, left_out


def tools_from_mcp(
    raw: Sequence[object],
) -> tuple[list[DiscoveredTool], dict[str, list[str]]]:
    """Read a server's whole list, and name the fields left out of each tool.

    Raises ToolListError with one line for each tool that is refused.
    """
    return _read_list(raw, stored=False)


def read_tool_list(content: bytes | str) -> dict[str, DiscoveredTool]:
    """Read a stored list, such as the ``tools.json`` of a toolkit, by name.

    Raises ToolListError for anything but a valid list, repeated names included.
    """
    too_large = f"larger than {MAX_LIST_BYTES >> 20} MiB"
    if len(content) > MAX_LIST_BYTES:
        raise ToolListError([too_large])
    if isinstance(content, str) and not content.isascii():
        byte_len = 0
        try:
            for offset in range(0, len(content), 65_536):
                byte_len += len(content[offset : offset + 65_536].encode("utf-8"))
                if byte_len > MAX_LIST_BYTES:
                    raise ToolListError([too_large])
        except UnicodeEncodeError:
            raise ToolListError(["not valid JSON"]) from None
    try:
        items = parse_json(content)
    except ValueError as error:
        raise ToolListError([str(error)]) from None
    if not isinstance(items, list):
        raise ToolListError(["must hold a list of tools"])
    tools, _ = _read_list(items, stored=True)
    return {tool.name: tool for tool in tools}


def format_tool_list(tools: Iterable[DiscoveredTool]) -> str:
    """Write a list for ``read_tool_list``, sorted by name and easy to compare.

    Characters that a reader cannot see are written as escapes, so that a review of
    the file shows them.
    """
    by_name = sorted(tools, key=lambda tool: tool.name)
    # The canonical form gives the same file for the same tools.
    content = json.loads(canonical_json([tool.model_dump() for tool in by_name]))
    text = json.dumps(content, ensure_ascii=False, indent=2) + "\n"
    hidden = filter(_is_hidden, set(text))
    return text.translate({ord(char): json.dumps(char)[1:-1] for char in hidden})


def _is_hidden(character: str) -> bool:
    return character not in "\t\n" and not is_visible(character)


def has_hidden_characters(tool: DiscoveredTool) -> bool:
    """Return whether any text or key of a tool holds characters a reader cannot see.

    Such characters can hide an instruction or change the order of the text around
    them. Emoji and some scripts use a few of them, so this is a reason to look, not
    a reason to refuse.
    """
    stack: list[object] = [tool.model_dump()]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(map(_is_hidden, set(item))):
                return True
        elif isinstance(item, Mapping):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


# Change rules


class Change(StrEnum):
    """How a tool differs from an earlier version of itself."""

    identical = "identical"
    text = "text"
    compatible = "compatible"
    breaking = "breaking"


_DESCRIPTIVE = frozenset({"title", "description", "examples", "$comment"})
_SCHEMA_MAPS = frozenset(
    {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
)
_SCHEMA_LISTS = frozenset({"anyOf", "allOf", "oneOf", "prefixItems"})
_SCHEMAS = frozenset(
    {
        "items",
        "additionalProperties",
        "contains",
        "propertyNames",
        "not",
        "if",
        "then",
        "else",
    }
)
# A percent sign could hide a slash, and with it a path to another place.
_LOCAL_DEFINITION = re.compile(r"#/(?:\$defs|definitions)/[^/%]+")
_DYNAMIC_REFS = frozenset({"$dynamicRef", "$recursiveRef"})
_REFERENCE_KEYWORDS = _DYNAMIC_REFS | {
    "$id",
    "$anchor",
    "$dynamicAnchor",
    "$recursiveAnchor",
    "$ref",
}


def _without_text(schema: JsonValue) -> JsonValue:
    """Drop the descriptive keywords, only where a schema stands.

    A property that is called ``description`` stays, and so does data, such as the
    value of ``const``.
    """
    if not isinstance(schema, dict):
        return schema
    kept: dict[str, JsonValue] = {}
    for key, value in schema.items():
        if key in _DESCRIPTIVE:
            continue
        if key in _SCHEMA_MAPS and isinstance(value, dict):
            kept[key] = {name: _without_text(item) for name, item in value.items()}
        elif key in _SCHEMA_LISTS and isinstance(value, list):
            kept[key] = [_without_text(item) for item in value]
        elif key in _SCHEMAS:
            kept[key] = _without_text(value)
        else:
            kept[key] = value
    return kept


def _entries(value: JsonValue) -> Iterator[tuple[str, JsonValue]]:
    """Yield every key with its value, at any depth, in schemas and data alike."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            yield from item.items()
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _has_unusual_reference(schema: JsonValue) -> bool:
    """Return whether a reference may reach a place that the rules do not follow."""
    return any(
        key in _DYNAMIC_REFS
        or (
            key == "$ref"
            and not (isinstance(value, str) and _LOCAL_DEFINITION.fullmatch(value))
        )
        for key, value in _entries(schema)
    )


def _only_adds_optional(old: JsonValue, new: JsonValue) -> bool:
    """Return whether ``new`` is ``old`` with more optional top-level properties.

    A caller of ``old`` must not be able to send one of the new names already, which
    only ``additionalProperties: false`` without ``patternProperties`` ensures.
    """
    if not isinstance(old, dict) or not isinstance(new, dict):
        return False
    before, after = old.get("properties", {}), new.get("properties", {})
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    if old.get("additionalProperties") is not False or "patternProperties" in old:
        return False
    # Old JSON Schema drafts ignore every keyword beside a reference.
    if "$ref" in old:
        return False
    added = after.keys() - before.keys()
    required = new.get("required")
    if isinstance(required, list) and not added.isdisjoint(
        name for name in required if isinstance(name, str)
    ):
        return False
    # ``required: true`` inside a property makes it required in old JSON Schema drafts.
    if any(
        key in _REFERENCE_KEYWORDS or (key == "required" and isinstance(value, bool))
        for name in added
        for key, value in _entries(after[name])
    ):
        return False
    rest = {name: item for name, item in after.items() if name not in added}
    reduced = {**new, "properties": rest}
    if "properties" not in old and not rest:
        del reduced["properties"]
    return bool(added) and canonical_json(reduced) == canonical_json(old)


def compare(old: DiscoveredTool, new: DiscoveredTool) -> Change:
    """Classify how ``new`` differs from ``old``, leaving out their versions.

    ``text`` changes only what a reader sees and the annotations. ``compatible`` adds
    optional inputs and may change text. Everything else is ``breaking``, also what
    these rules do not understand.
    """
    if fingerprint(old) == fingerprint(new):
        return Change.identical
    inputs = _without_text(old.input_schema), _without_text(new.input_schema)
    outputs = _without_text(old.output_schema), _without_text(new.output_schema)
    if (
        old.name != new.name
        or any(_has_unusual_reference(schema) for schema in (*inputs, *outputs))
        or canonical_json(outputs[0]) != canonical_json(outputs[1])
    ):
        return Change.breaking
    if canonical_json(inputs[0]) == canonical_json(inputs[1]):
        return Change.text
    return Change.compatible if _only_adds_optional(*inputs) else Change.breaking


def _version_parts(version: str) -> tuple[int, int, int]:
    major, minor, patch = version.split(".")
    return int(major), int(minor), int(patch)


def smallest_version(baseline: DiscoveredTool, change: Change) -> str:
    """Return the smallest version a tool may have after ``change``."""
    major, minor, patch = _version_parts(baseline.version)
    match change:
        case Change.identical:
            return baseline.version
        case Change.text:
            return f"{major}.{minor}.{patch + 1}"
        case Change.compatible:
            return f"{major}.{minor + 1}.0"
        case Change.breaking:
            return f"{major + 1}.0.0"


def _is_too_low(baseline: DiscoveredTool, tool: DiscoveredTool, change: Change) -> bool:
    smallest = smallest_version(baseline, change)
    return _version_parts(tool.version) < _version_parts(smallest)


def _too_low(tool: DiscoveredTool, change: Change, since: str, smallest: str) -> str:
    return (
        f"{tool.name}: {change.value} since {since}, so the version must be {smallest} "
        f"or higher, not {tool.version}"
    )


def check_version(baseline: DiscoveredTool, tool: DiscoveredTool) -> Change:
    """Return the change since ``baseline``, or raise ValueError for a low version.

    A version higher than needed is accepted. Versions that pass release by release
    also pass when releases in between are skipped. Use ``version_problems`` to compare
    with every other release.
    """
    change = compare(baseline, tool)
    if _is_too_low(baseline, tool, change):
        smallest = smallest_version(baseline, change)
        raise ValueError(_too_low(tool, change, baseline.version, smallest))
    return change


Releases = Iterable[tuple[str, Mapping[str, DiscoveredTool]]]
"""Releases of a toolkit: a name for messages, such as the tag, and the tools by name."""


def version_problems(
    tools: Sequence[DiscoveredTool], earlier: Releases, beside: Releases
) -> list[str]:
    """Return one line for each tool whose version does not fit the other releases.

    - ``earlier``: the releases in the history of the commit that is checked. A tool
      needs a version that ``check_version`` accepts after each of them.
    - ``beside``: releases that are neither in the history nor built on the commit,
      such as those of other branches. It is enough that ``check_version`` accepts one
      of the two orders. A fix of an old release passes beside a newer one, and no
      major version stands for two tools that do not fit.

    ``later_problems`` is for the releases that are built on the commit. A line names a
    release that is in the way, and the smallest version above the present one that
    fits both groups. Escape the line before printing.
    """
    names = {tool.name for tool in tools}
    # Most releases repeat most tools, so each distinct one is compared once.
    known: dict[str, dict[tuple[str, str], tuple[DiscoveredTool, str, bool]]] = {}
    # The earlier ones come last, because the stricter rule replaces the other one.
    for releases, is_earlier in ((beside, False), (earlier, True)):
        for label, release in releases:
            for name in names & release.keys():
                other = release[name]
                key = (other.version, fingerprint(other))
                known.setdefault(name, {})[key] = (other, label, is_earlier)
    problems: list[str] = []
    for tool in tools:
        # Only a release that asks for a higher version can be in the way. For one in
        # ``beside``, the change in the other direction can still make it fit.
        above: list[tuple[DiscoveredTool, str, Change, Change | None]] = []
        for other, label, is_earlier in known.get(tool.name, {}).values():
            change = compare(other, tool)
            if _is_too_low(other, tool, change):
                reverse = None if is_earlier else compare(tool, other)
                above.append((other, label, change, reverse))
        fitting = tool
        reason: tuple[Change, str] | None = None
        # A version that satisfies one release can clash with another one beside it.
        while low := [
            (
                _version_parts(smallest_version(other, change)),
                _version_parts(other.version),
                change,
                f"{other.version} in {label}",
            )
            for other, label, change, reverse in above
            if _is_too_low(other, fitting, change)
            and (reverse is None or _is_too_low(fitting, other, reverse))
        ]:
            needed, _, change, since = max(low)
            reason = reason or (change, since)
            version = ".".join(map(str, needed))
            fitting = tool.model_copy(update={"version": version})
        if reason is not None:
            problems.append(_too_low(tool, *reason, fitting.version))
    return problems


def later_problems(tools: Sequence[DiscoveredTool], later: Releases) -> list[str]:
    """Return one line for each tool of a later release that does not fit ``tools``.

    ``later`` holds releases that are built on the commit that is checked.
    ``check_version`` has to accept their tools after the ones of this commit. Their own
    check asks the same, because this commit is in their history. A higher version here
    cannot help, so a line names none. A tool that several releases repeat is named
    once. Escape the line before printing.
    """
    ours = {tool.name: tool for tool in tools}
    seen: set[tuple[str, str, str]] = set()
    problems: list[str] = []
    for label, release in later:
        for name in sorted(ours.keys() & release.keys()):
            tool, other = ours[name], release[name]
            key = (name, other.version, fingerprint(other))
            if key in seen:
                continue
            seen.add(key)
            change = compare(tool, other)
            if _is_too_low(tool, other, change):
                problems.append(
                    f"{name}: {label} is built on this commit, but its version "
                    f"{other.version} is not allowed after {tool.version} "
                    f"(change: {change.value})"
                )
    return problems


# Lock

_GITHUB_REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+"
_Commit = Annotated[
    str,
    _matching(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", "must be a full commit id"),
]


def _has_visible_text(value: str) -> str:
    if not has_visible_text(value):
        raise ValueError("must contain a visible character")
    return value


class LockedSource(DefinitionModel):
    """The release that was checked: a tag of a GitHub repository and its commit."""

    repository: Annotated[
        str, Field(max_length=256), _matching(_GITHUB_REPOSITORY, "must be OWNER/NAME")
    ]
    release: Annotated[
        str,
        _matching(
            r"v?(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}",
            "must be MAJOR.MINOR.PATCH, with or without a leading v",
        ),
    ]
    commit: _Commit


class LockedImage(DefinitionModel):
    """The exact image that was scanned and whose tools were listed."""

    repository: ImageRepository
    digest: Annotated[
        str, _matching(r"sha256:[0-9a-f]{64}", "must be sha256: and 64 hex digits")
    ]


class PublisherStatus(StrEnum):
    """Whether an image's publisher was proven."""

    verified = "verified"
    exception = "exception"


class LockedPublisher(DefinitionModel):
    """What the check of an image's publisher found.

    `verified` names the workflow that signed the image and the ref it ran for.
    `exception` gives the reason why an unsigned image is allowed. Nothing then
    proves that the image was built from the locked commit.
    """

    status: PublisherStatus
    reason: (
        Annotated[str, Field(max_length=2048), AfterValidator(_has_visible_text)] | None
    ) = None
    signer_workflow: (
        Annotated[
            str,
            Field(max_length=512),
            _matching(
                rf"{_GITHUB_REPOSITORY}/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml",
                "must be OWNER/NAME/.github/workflows/FILE.yml",
            ),
        ]
        | None
    ) = None
    source_ref: Annotated[str, Field(max_length=256)] | None = None

    @model_validator(mode="after")
    def _fields_follow_the_status(self) -> Self:
        signed = (self.signer_workflow is not None, self.source_ref is not None)
        if self.status == PublisherStatus.verified:
            if signed != (True, True) or self.reason is not None:
                raise ValueError(
                    "a verified publisher sets signer_workflow and source_ref, and no "
                    "reason"
                )
        elif signed != (False, False) or self.reason is None:
            raise ValueError(
                "an exception sets reason, and neither signer_workflow nor source_ref"
            )
        return self


def _check_tools(tools: list[DiscoveredTool]) -> list[DiscoveredTool]:
    if len(tools) > MAX_TOOLS:
        raise ValueError(f"the list holds more than {MAX_TOOLS} tools")
    if next(_repeated_names(tools), None) is not None:
        raise ValueError("another tool has the same name")
    return tools


class LockedIntegration(DefinitionModel):
    """One integration of a release, with its image and the tools found in it.

    The publisher and the scan belong to each integration, because two images of
    one toolkit can have different answers.
    """

    definition: IntegrationDefinition
    image: LockedImage
    tools: Annotated[list[DiscoveredTool], AfterValidator(_check_tools)]
    scanned_at: AwareDatetime
    publisher: LockedPublisher

    @model_validator(mode="after")
    def _image_is_the_declared_one(self) -> Self:
        if self.definition.transport.image != self.image.repository:
            raise ValueError("the image must be the definition's transport.image")
        return self


class LockedContent(NamedTuple):
    """The part of a locked integration that a release may not change later."""

    commit: str
    definition: IntegrationDefinition
    image: LockedImage
    tools: Sequence[DiscoveredTool]


class ToolkitLock(DefinitionModel):
    """The record of one checked toolkit release.

    It holds no fingerprint: whoever reads it computes them, so a file cannot claim
    one that does not belong to its tools. Read a file with ``contracts.tools.parse_json``
    first, which refuses a repeated key, and not with ``model_validate_json``.
    """

    schema_version: _SchemaVersion
    source: LockedSource
    platform: Literal["linux/amd64"]
    platform_commit: _Commit
    created_at: AwareDatetime
    integrations: Annotated[list[LockedIntegration], Field(min_length=1)]

    @model_validator(mode="after")
    def _integrations_fit_the_release(self) -> Self:
        slugs = [item.definition.slug for item in self.integrations]
        if len(set(slugs)) != len(slugs):
            raise ValueError("two integrations have the same slug")
        tag = f"refs/tags/{self.source.release}"
        workflow_prefix = f"{self.source.repository}/.github/workflows/"
        for item in self.integrations:
            if item.publisher.source_ref not in (None, tag):
                raise ValueError("source_ref must be refs/tags/ and the release")
            if item.publisher.signer_workflow is not None and not (
                item.publisher.signer_workflow.startswith(workflow_prefix)
            ):
                raise ValueError("signer_workflow must belong to source.repository")
        return self

    def contents(self) -> dict[str, LockedContent]:
        """Return what `same_content` compares, for each integration by slug."""
        return {
            item.definition.slug: LockedContent(
                self.source.commit, item.definition, item.image, item.tools
            )
            for item in self.integrations
        }


def same_content(a: LockedContent, b: LockedContent) -> bool:
    """Return whether two records of an integration hold the same release content.

    The commit, the definition, the image and the tools with their versions count.
    The order of the tools does not, and neither do the times, the publisher and
    `platform_commit`, which are not part of the content.
    """

    def form(content: LockedContent) -> str:
        fields = set(IntegrationDefinition.model_fields)
        return canonical_json(
            [
                content.commit,
                content.definition.model_dump(mode="json", include=fields),
                content.image.model_dump(mode="json"),
                {
                    tool.name: [tool.version, fingerprint(tool)]
                    for tool in content.tools
                },
            ]
        )

    return form(a) == form(b)
