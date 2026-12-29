"""Export the OpenAPI document, its schemas, the example index and the 422 examples.

Usage: ``python -m contracts.export_api [--check]``

Writes ``unified-api.openapi.json``, ``schemas/<Name>.schema.json``,
``examples.index.json`` and the 422 example of each route with a path parameter to
``libs/contracts/openapi`` with sorted keys and a trailing newline, so the output is
deterministic. Each schema file is self-contained: everything it refers to is copied
into its ``$defs``. Schema files for components that no longer exist are deleted. The
index maps each operation to its example files. Every other file in ``examples/`` is
read and never changed, and nothing is written when a documented response has no
example or a file belongs to no route.
With ``--check`` nothing is written; the exit status is 1 when the files differ
from what the manifest and the examples produce.
"""

import argparse
import difflib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pydantic import TypeAdapter, ValidationError

from contracts.conventions import ErrorCode, format_validation_detail
from contracts.definitions import Slug
from contracts.manifest import ROUTES, Route
from contracts.openapi import (
    SCHEMA_REF_PREFIX,
    ContractError,
    build_openapi,
    map_references,
    resolve_examples,
    schema_closure,
    schema_names,
)
from contracts.uids import CUID2_BODY_PATTERN

OPENAPI_DIR = Path(__file__).resolve().parents[1] / "openapi"
DOCUMENT_NAME = "unified-api.openapi.json"
EXAMPLES_INDEX_NAME = "examples.index.json"
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_SCHEMA_SUFFIX = ".schema.json"
_ID_PATTERN = re.compile(rf"\^([a-z]+)-{re.escape(CUID2_BODY_PATTERN)}\$")
_SLUG_PATTERN = TypeAdapter(Slug).json_schema()["pattern"]


def _dump(value: object) -> bytes:
    text = json.dumps(value, indent=2, sort_keys=True, allow_nan=False)
    return (text + "\n").encode("utf-8")


def _schema_file(name: str, components: dict[str, Any]) -> dict[str, Any]:
    """Return a component as a schema that holds everything it refers to."""
    needed = schema_closure(schema_names(components[name]), components)

    def local(ref: str) -> str:
        return "#/$defs/" + ref.removeprefix(SCHEMA_REF_PREFIX)

    schema: dict[str, Any] = {
        "$schema": SCHEMA_DIALECT,
        **map_references(components[name], local),
    }
    if needed:
        schema["$defs"] = {
            target: map_references(components[target], local)
            for target in sorted(needed)
        }
    return schema


def example_files(directory: Path = OPENAPI_DIR / "examples") -> list[str]:
    """Return every file below `directory`, relative to it, except hidden files.

    A file with another suffix than `.json` is listed too, so that a misnamed
    example is reported and not overlooked.
    """
    return sorted(
        path.relative_to(directory).as_posix()
        for path in directory.rglob("*")
        if path.is_file() and not path.name.startswith(".")
    )


def _path_values(schema: dict[str, Any]) -> tuple[str, str] | None:
    """Return a valid and an invalid value for the schema of a path parameter.

    Return ``None`` when its pattern is neither that of an id nor that of a slug.
    ``EXAMPLE_IDS`` in ``apps/ui/src/mocks/scenario.ts`` has the same invalid values.
    """
    pattern = schema.get("pattern", "")
    if match := _ID_PATTERN.fullmatch(pattern):
        return f"{match[1]}-aexample0000000000000001", "not-an-id"
    return ("platform-default", "Bad_Slug") if pattern == _SLUG_PATTERN else None


def path_error_examples(routes: Sequence[Route]) -> dict[str, dict[str, str]]:
    """Return the primary 422 example of every route with a path parameter.

    The keys are paths relative to ``openapi/examples``. In each example the first
    path parameter is invalid and the others are valid. The real models and
    ``format_validation_detail`` write the text.
    """
    examples: dict[str, dict[str, str]] = {}
    for route in routes:
        if route.path_params is None:
            continue
        schemas = route.path_params.model_json_schema()["properties"]
        request: dict[str, str] = {}
        for name in re.findall(r"\{(\w+)\}", route.path):
            values = _path_values(schemas[name])
            if values is None:
                raise ContractError(
                    f"{route.operation_id}: no example values for {{{name}}}"
                )
            valid, invalid = values
            request[name] = valid if request else invalid
        try:
            route.path_params.model_validate(request)
        except ValidationError as error:
            detail = format_validation_detail(error.errors())
        else:
            raise ContractError(f"{route.operation_id}: accepts {request}")
        examples[f"{route.domain}/{route.operation_id}.422.json"] = {
            "detail": detail,
            "code": ErrorCode.validation_failed.value,
        }
    return examples


def render() -> dict[str, bytes]:
    """Return the contents of every generated file, by path in the output directory.

    The hand-written examples are always those of `OPENAPI_DIR`.
    """
    document = build_openapi()
    components = document["components"]["schemas"]
    files = {DOCUMENT_NAME: _dump(document)}
    for name in components:
        files[f"schemas/{name}{_SCHEMA_SUFFIX}"] = _dump(_schema_file(name, components))
    path_errors = path_error_examples(ROUTES)
    for name, body in path_errors.items():
        files[f"examples/{name}"] = _dump(body)
    examples = {*example_files(), *path_errors}
    files[EXAMPLES_INDEX_NAME] = _dump(resolve_examples(ROUTES, examples))
    return files


def _stale(out_dir: Path, files: dict[str, bytes]) -> list[str]:
    found = (out_dir / "schemas").glob(f"*{_SCHEMA_SUFFIX}")
    names = sorted(p.relative_to(out_dir).as_posix() for p in found if p.is_file())
    return [name for name in names if name not in files]


def _check(out_dir: Path, files: dict[str, bytes]) -> int:
    problems = 0
    for name, content in files.items():
        path = out_dir / name
        current = path.read_bytes() if path.is_file() else b""
        if current == content:
            continue
        problems += 1
        print(
            "".join(
                difflib.unified_diff(
                    current.decode("utf-8", errors="replace").splitlines(keepends=True),
                    content.decode("utf-8").splitlines(keepends=True),
                    fromfile=f"a/{name}" if path.is_file() else "/dev/null",
                    tofile=f"b/{name}",
                )
            ),
            end="",
        )
    for name in _stale(out_dir, files):
        problems += 1
        print(f"{name}: not produced by the manifest")
    return 1 if problems else 0


def main(argv: Sequence[str] | None = None, *, out_dir: Path = OPENAPI_DIR) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m contracts.export_api",
        description="Export the OpenAPI document, its schemas, the example index and"
        " the 422 examples.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if the files differ from the manifest",
    )
    args = parser.parse_args(argv)

    files = render()
    if args.check:
        return _check(out_dir, files)
    for name in _stale(out_dir, files):
        (out_dir / name).unlink()
    for name, content in files.items():
        path = out_dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
