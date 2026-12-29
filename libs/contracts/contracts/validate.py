"""Validate a toolkit's definition files.

Usage: ``python -P -m contracts.validate DIR [--format text|json]``

Run it with ``-P`` (Python 3.11 or later). Without it, Python puts the current
directory first on the import path, so a ``yaml.py`` or ``contracts`` package in
the toolkit being checked would run inside the validator and could decide the
result.

``DIR`` holds one directory per definition kind (``integrations``,
``logical_models``, ``instruction_profiles``, ``variants``, ``agents``,
``blocks``, ``workflows``) and an optional ``requires.yaml``. Every file is
checked against the authoritative models, and every cross-reference must name a
definition in the tree or one declared in ``requires.yaml``. A tool reference in
an agent must name an integration in the tree or in ``requires.yaml``, except
that ``platform/`` references are not checked.

Files are untrusted input. They are read with a size limit, symbolic links are
refused, and YAML aliases, explicit tags, duplicate keys, dates, deeply nested
or very large documents and plain scalars that YAML versions read differently
are rejected. Rejected values are not echoed, but slugs, mapping keys and file
names may appear in messages. All output is redacted, truncated and escaped
before it is printed, and at most 50 errors are listed per file.

The exit status is 0 when the tree is valid, 1 when it is not and 2 for a usage
error.
"""

import argparse
import json
import math
import re
import sys
from collections.abc import Hashable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from contracts.definitions import (
    _INVALID_CHARACTER,
    _SECRET_VALUE_PATTERNS,
    BUILTIN_TOOL_SOURCE,
    DEFINITION_KINDS,
    AgentDefinition,
    AuthoringEnvelope,
    BlockDefinition,
    DefinitionBase,
    RequiresManifest,
    WorkflowDefinition,
    parse_tool_ref,
)

MAX_FILE_BYTES = 1 << 20
MAX_NESTING = 64
MAX_KEY_CHARS = 256
MAX_SCALAR_CHARS = 64
MAX_NODES = 50_000
MAX_ERRORS_PER_FILE = 50
MAX_MESSAGE_CHARS = 500
REQUIRES_FILE = "requires.yaml"

_STR_TAG = "tag:yaml.org,2002:str"
_TIMESTAMP_TAG = "tag:yaml.org,2002:timestamp"
_BOOL_TAG = "tag:yaml.org,2002:bool"
_INT_TAG = "tag:yaml.org,2002:int"
_FLOAT_TAG = "tag:yaml.org,2002:float"

_BOOLEANS = frozenset({"true", "True", "TRUE", "false", "False", "FALSE"})
_DECIMAL_INT = re.compile(r"[-+]?(?:0|[1-9][0-9]*)")
_DECIMAL_FLOAT = re.compile(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?")
# Plain text that a YAML 1.2 reader takes as a number although PyYAML does not.
_YAML12_NUMBER = re.compile(
    r"[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+"
    r"|[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
)
_SURROGATE_PAIR = re.compile(r"[\ud800-\udbff][\udc00-\udfff]")
_BOOL_MESSAGE = "use true or false, or quote the value"
_SINGLE_LETTER_BOOLEANS = frozenset({"y", "Y", "n", "N"})
_NUMBER_MESSAGE = "use a plain decimal number, or quote the value"


class _LoadError(yaml.MarkedYAMLError):
    """A rejection with a fixed message that never echoes input."""


def _join_surrogate_pairs(text: str) -> str:
    """Join escaped surrogate pairs, as JSON writes characters above U+FFFF."""
    return _SURROGATE_PAIR.sub(
        lambda pair: pair[0].encode("utf-16-le", "surrogatepass").decode("utf-16-le"),
        text,
    )


def _scalar_problem(node: yaml.ScalarNode) -> str | None:
    """Return why a scalar is refused, or None when it is acceptable.

    Plain scalars that YAML 1.1 and 1.2 read differently (``yes``, ``y``, ``0777``,
    ``1_000``, ``0x1f``, ``1:30``, ``.inf``) must be quoted.
    """
    value = node.value
    if _INVALID_CHARACTER.search(value):
        return "text contains an invalid character"
    tag = node.tag
    if tag == _TIMESTAMP_TAG:
        return "dates must be quoted"
    if tag == _STR_TAG:
        if node.style is None and _YAML12_NUMBER.fullmatch(value):
            return _NUMBER_MESSAGE
        if node.style is None and value in _SINGLE_LETTER_BOOLEANS:
            return _BOOL_MESSAGE
        return None
    if len(value) > MAX_SCALAR_CHARS:
        return "non-string scalar is too long"
    if tag == _BOOL_TAG and value not in _BOOLEANS:
        return _BOOL_MESSAGE
    if (tag == _INT_TAG and _DECIMAL_INT.fullmatch(value) is None) or (
        tag == _FLOAT_TAG and _DECIMAL_FLOAT.fullmatch(value) is None
    ):
        return _NUMBER_MESSAGE
    if tag == _FLOAT_TAG and math.isinf(float(value)):
        return "number is too large, or quote the value"
    return None


class _StrictLoader(yaml.SafeLoader):
    """A YAML loader that refuses constructs a definition never needs."""

    _depth = 0
    _nodes = 0

    def compose_node(  # pyrefly: ignore[missing-override-decorator]
        self, parent: Any, index: Any
    ) -> Any:
        event = self.peek_event()
        if self.check_event(yaml.AliasEvent):
            raise _LoadError(
                problem="aliases are not allowed", problem_mark=event.start_mark
            )
        if event.tag is not None:
            raise _LoadError(
                problem="explicit tags are not allowed", problem_mark=event.start_mark
            )
        if self._depth >= MAX_NESTING:
            raise _LoadError(
                problem="nesting is too deep", problem_mark=event.start_mark
            )
        self._nodes += 1
        if self._nodes > MAX_NODES:
            raise _LoadError(problem="too many values", problem_mark=event.start_mark)
        self._depth += 1
        try:
            node = super().compose_node(parent, index)
        finally:
            self._depth -= 1
        if isinstance(node, yaml.ScalarNode):
            node.value = _join_surrogate_pairs(node.value)
            problem = _scalar_problem(node)
            if problem is not None:
                raise _LoadError(problem=problem, problem_mark=node.start_mark)
        return node

    def construct_mapping(  # pyrefly: ignore[missing-override-decorator]
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, Any]:
        mapping: dict[Hashable, Any] = {}
        for key_node, value_node in node.value:
            if not isinstance(key_node, yaml.ScalarNode) or key_node.tag != _STR_TAG:
                raise _LoadError(
                    problem="keys must be strings", problem_mark=key_node.start_mark
                )
            key = key_node.value
            if len(key) > MAX_KEY_CHARS:
                raise _LoadError(
                    problem="mapping key is too long", problem_mark=key_node.start_mark
                )
            if key in mapping:
                raise _LoadError(
                    problem="duplicate key", problem_mark=key_node.start_mark
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _load_yaml(data: bytes) -> object:
    """Return the single document in ``data``, or raise a yaml error."""
    loader = _StrictLoader(data)
    try:
        return loader.get_single_data()
    finally:
        loader.dispose()


_REASON_THEN_LOCATION = re.compile(r"(.{1,120}? at )(.+)", re.DOTALL)


def _shorten(text: str) -> str:
    """Fit ``text`` in the message limit, keeping the reason and the last key.

    Messages are ``<location>: <reason>`` or ``<reason> at <location>``. A long
    location loses its start, marked with ``...``, so the end of the location
    and the reason both survive.
    """
    if len(text) <= MAX_MESSAGE_CHARS:
        return text
    match = _REASON_THEN_LOCATION.fullmatch(text)
    if match:
        head, location = match.groups()
        room = MAX_MESSAGE_CHARS - len(head) - 3
        return f"{head}...{location[-room:]}"
    return "..." + text[-(MAX_MESSAGE_CHARS - 3) :]


def _sanitize(text: str) -> str:
    """Redact secret-shaped text, shorten it, then escape unprintable characters.

    The order matters: shortening or escaping first could split a token so the
    redaction no longer matches it. Escaping can make a line longer than the
    limit.
    """
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub("<redacted>", text)
    text = _shorten(text)
    return "".join(
        ch if " " <= ch <= "~" else ch.encode("unicode_escape").decode("ascii")
        for ch in text
    )


@dataclass(frozen=True)
class LoadedDefinition:
    """A valid file: its kind (or ``requires``), its shown path and its model."""

    kind: str
    path: str
    model: AuthoringEnvelope | RequiresManifest


def _location(error_loc: tuple[int | str, ...]) -> str:
    return ".".join(str(part) for part in error_loc)


class _Run:
    def __init__(self) -> None:
        self.errors: dict[str, list[str]] = {}
        self.dropped: dict[str, int] = {}
        self.loaded: list[LoadedDefinition] = []
        self.files = 0

    def error(self, path: str, message: str) -> None:
        """Record an error, keeping at most MAX_ERRORS_PER_FILE per file."""
        kept = self.errors.setdefault(path, [])
        if len(kept) < MAX_ERRORS_PER_FILE:
            kept.append(message)
        else:
            self.drop(path, 1)

    def drop(self, path: str, count: int) -> None:
        if count > 0:
            self.dropped[path] = self.dropped.get(path, 0) + count

    def report(self) -> list[tuple[str, str]]:
        """Return the errors in order, with one summary line per capped file."""
        lines: list[tuple[str, str]] = []
        for path, messages in self.errors.items():
            lines.extend((path, message) for message in messages)
            if path in self.dropped:
                lines.append((path, f"and {self.dropped[path]} more errors"))
        return lines

    def read(self, path: Path, shown: str) -> bytes | None:
        try:
            with path.open("rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
        except OSError:
            self.error(shown, "cannot read")
            return None
        if len(data) > MAX_FILE_BYTES:
            self.error(shown, "file is larger than 1 MiB")
            return None
        return data

    def check_file(self, path: Path, shown: str, kind: str) -> None:
        self.files += 1
        data = self.read(path, shown)
        if data is None:
            return
        try:
            document = _load_yaml(data)
        except _LoadError as exc:
            line = exc.problem_mark.line + 1 if exc.problem_mark else 0
            self.error(shown, f"line {line}: {exc.problem}")
            return
        except RecursionError:
            self.error(shown, "nesting is too deep")
            return
        except (yaml.YAMLError, ValueError, OverflowError) as exc:
            mark = getattr(exc, "problem_mark", None)
            self.error(
                shown,
                f"invalid YAML at line {mark.line + 1}" if mark else "invalid YAML",
            )
            return
        if not isinstance(document, dict):
            self.error(shown, "top level must be a mapping")
            return
        model_type = RequiresManifest if kind == "requires" else DEFINITION_KINDS[kind]
        try:
            model = model_type.model_validate(document, by_alias=True, by_name=False)
        except ValidationError as exc:
            errors = exc.errors(
                include_url=False, include_context=False, include_input=False
            )
            for item in errors[:MAX_ERRORS_PER_FILE]:
                where = _location(item["loc"])
                message = item["msg"].removeprefix("Value error, ")
                self.error(shown, f"{where}: {message}" if where else message)
            self.drop(shown, len(errors) - MAX_ERRORS_PER_FILE)
            return
        self.loaded.append(LoadedDefinition(kind, shown, model))

    def entry_type(self, entry: Path, shown: str) -> str | None:
        """Classify a directory entry; None means it could not be inspected."""
        try:
            if entry.is_symlink():
                return "symlink"
            if entry.is_file():
                return "file"
            if entry.is_dir():
                return "directory"
        except OSError:
            self.error(shown, "cannot read")
            return None
        return "other"

    def list_entries(self, directory: Path, shown: str) -> list[Path]:
        try:
            return sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            self.error(shown, "cannot read")
            return []

    def discover(self, root: Path, shown_root: str) -> None:
        for entry in self.list_entries(root, shown_root):
            shown = f"{shown_root}/{entry.name}"
            entry_type = self.entry_type(entry, shown)
            if entry_type is None:
                continue
            if entry_type == "symlink":
                self.error(shown, "symbolic links are not allowed")
            elif entry.name == REQUIRES_FILE and entry_type == "file":
                self.check_file(entry, shown, "requires")
            elif entry.name in DEFINITION_KINDS and entry_type == "directory":
                self.discover_kind(entry, shown, entry.name)
            else:
                self.error(shown, "unexpected file or directory")

    def discover_kind(self, directory: Path, shown_dir: str, kind: str) -> None:
        for entry in self.list_entries(directory, shown_dir):
            shown = f"{shown_dir}/{entry.name}"
            entry_type = self.entry_type(entry, shown)
            if entry_type is None:
                continue
            if entry_type == "symlink":
                self.error(shown, "symbolic links are not allowed")
            elif (
                entry.suffix == ".yaml"
                and entry.name != ".yaml"
                and entry_type == "file"
            ):
                self.check_file(entry, shown, kind)
            else:
                self.error(shown, "unexpected file or directory")

    def check_references(self) -> None:
        local: dict[str, dict[str, str]] = {kind: {} for kind in DEFINITION_KINDS}
        external: dict[str, set[str]] = {kind: set() for kind in DEFINITION_KINDS}
        requires_path = ""
        for item in self.loaded:
            if isinstance(item.model, RequiresManifest):
                requires_path = item.path
                for kind, slugs in item.model.requires.items():
                    external[kind].update(slugs)
            elif isinstance(item.model, DefinitionBase):
                first = local[item.kind].get(item.model.slug)
                if first is None:
                    local[item.kind][item.model.slug] = item.path
                else:
                    self.error(
                        item.path,
                        f"duplicate slug {item.model.slug}; first defined in {first}",
                    )
        for kind, slugs in external.items():
            for slug in sorted(slugs & local[kind].keys()):
                self.error(
                    requires_path,
                    f"declared external but defined locally: {kind}/{slug}",
                )
        if self.errors:
            return

        reported: set[tuple[str, str, str]] = set()

        def need(path: str, kind: str, slug: str | None) -> None:
            if slug is None or slug in local[kind] or slug in external[kind]:
                return
            if (path, kind, slug) not in reported:
                reported.add((path, kind, slug))
                self.error(path, f"undeclared reference to {kind}/{slug}")

        for item in self.loaded:
            model = item.model
            if isinstance(model, AgentDefinition):
                need(item.path, "logical_models", model.logical_model)
                for attached in model.instruction_profiles:
                    need(item.path, "instruction_profiles", attached.profile)
                for variant in model.variants:
                    need(item.path, "variants", variant)
                for ref in model.default_tool_scope.tools:
                    source = parse_tool_ref(ref).source
                    if source != BUILTIN_TOOL_SOURCE:
                        need(item.path, "integrations", source)
            elif isinstance(model, BlockDefinition):
                need(item.path, "agents", model.agent)
                need(item.path, "logical_models", model.override_logical_model)
                for requirement in model.integrations:
                    need(item.path, "integrations", requirement.integration)
            elif isinstance(model, WorkflowDefinition):
                for node in model.nodes:
                    need(item.path, "blocks", node.block)
                    need(item.path, "workflows", node.workflow)


def _check_tree(root: Path, shown_root: str) -> _Run:
    run = _Run()
    try:
        is_directory = root.is_dir()
    except OSError:
        run.error(shown_root, "cannot read")
        return run
    if not is_directory:
        run.error(shown_root, "not a directory")
        return run
    run.discover(root, shown_root)
    if not run.errors:
        run.check_references()
    return run


def load_tree(root: Path) -> tuple[list[LoadedDefinition], list[tuple[str, str]]]:
    """Validate the tree under ``root``; return its models and the errors.

    The list of models is empty when there is any error. Paths and messages hold
    names from the tree, so escape them before printing.
    """
    run = _check_tree(root, str(root))
    errors = run.report()
    return ([] if errors else run.loaded), errors


def validate_tree(root: Path, shown_root: str) -> tuple[int, list[tuple[str, str]]]:
    """Validate the tree under ``root``; return the file count and the errors."""
    run = _check_tree(root, shown_root)
    return run.files, run.report()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -P -m contracts.validate",
        description="Validate a toolkit's definition files.",
    )
    parser.add_argument(
        "directory", metavar="DIR", help="directory holding the definitions"
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    if not args.directory:
        parser.error("DIR must not be empty")

    shown_root = str(args.directory).rstrip("/") or "/"
    files, errors = validate_tree(Path(args.directory), shown_root)
    clean = [(_sanitize(path), _sanitize(message)) for path, message in errors]
    if args.format == "json":
        report = {
            "valid": not clean,
            "errors": [{"path": path, "message": message} for path, message in clean],
        }
        sys.stdout.write(json.dumps(report) + "\n")
    elif clean:
        for path, message in clean:
            sys.stdout.write(f"{path}: {message}\n")
    else:
        sys.stdout.write(f"{files} file(s) valid\n")
    return 1 if clean else 0


if __name__ == "__main__":
    raise SystemExit(main())
