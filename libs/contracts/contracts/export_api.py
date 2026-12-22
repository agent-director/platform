"""Export the OpenAPI document and one JSON Schema per component.

Usage: ``python -m contracts.export_api [--check]``

Writes ``unified-api.openapi.json`` and ``schemas/<Name>.schema.json`` to
``libs/contracts/openapi`` with sorted keys and a trailing newline, so the output
is deterministic. Each schema file is self-contained: everything it refers to is
copied into its ``$defs``. Schema files for components that no longer exist are
deleted; ``examples/`` is never touched. With ``--check`` nothing is written;
the exit status is 1 when the files differ from what the manifest produces.
"""

import argparse
import difflib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from contracts.openapi import (
    SCHEMA_REF_PREFIX,
    build_openapi,
    map_references,
    schema_names,
)

OPENAPI_DIR = Path(__file__).resolve().parents[1] / "openapi"
DOCUMENT_NAME = "unified-api.openapi.json"
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
_SCHEMA_SUFFIX = ".schema.json"


def _dump(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _schema_file(name: str, components: dict[str, Any]) -> dict[str, Any]:
    """Return a component as a schema that holds everything it refers to."""
    needed: set[str] = set()
    pending = schema_names(components[name])
    while pending:
        target = pending.pop()
        if target not in needed:
            needed.add(target)
            pending |= schema_names(components[target])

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


def render() -> dict[str, bytes]:
    """Return the contents of every generated file, by path in the output directory."""
    document = build_openapi()
    components = document["components"]["schemas"]
    files = {DOCUMENT_NAME: _dump(document)}
    for name in components:
        files[f"schemas/{name}{_SCHEMA_SUFFIX}"] = _dump(_schema_file(name, components))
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
        description="Export the OpenAPI document and its JSON Schemas.",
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
