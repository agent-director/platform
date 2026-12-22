"""Export the definition models as JSON Schema files.

Usage: ``python -m contracts.export_schemas [--out DIR] [--check]``

Writes one schema per definition kind, plus ``requires.json``, with sorted keys
and a trailing newline so the output is deterministic. With ``--check`` nothing
is written; the exit status is 1 when the files in ``DIR`` differ from what the
models produce.
"""

import argparse
import json
from collections.abc import Sequence
from pathlib import Path

from contracts.definitions import DEFINITION_KINDS, RequiresManifest

DEFAULT_OUT = Path("libs/contracts/schemas/v1")
SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"
ID_BASE = "https://agent-director.github.io/platform/schemas/v1/"


def render() -> dict[str, bytes]:
    """Return the schema file name and contents for every exported schema."""
    models: dict[str, type] = {
        kind.removesuffix("s").replace("_", "-") + ".json": model
        for kind, model in DEFINITION_KINDS.items()
    }
    models["requires.json"] = RequiresManifest
    files: dict[str, bytes] = {}
    for name, model in sorted(models.items()):
        document = {
            "$schema": SCHEMA_DIALECT,
            "$id": ID_BASE + name,
            **model.model_json_schema(mode="validation"),
        }
        text = json.dumps(document, indent=2, sort_keys=True) + "\n"
        files[name] = text.encode("utf-8")
    return files


def _existing(directory: Path) -> dict[str, bytes]:
    if not directory.is_dir():
        return {}
    return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m contracts.export_schemas",
        description="Export the definition models as JSON Schema files.",
    )
    parser.add_argument(
        "--out", type=Path, default=DEFAULT_OUT, help="output directory"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 if the directory differs from the models",
    )
    args = parser.parse_args(argv)

    files = render()
    if not args.check:
        args.out.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            (args.out / name).write_bytes(content)
        return 0

    existing = _existing(args.out)
    problems = [f"{name}: missing" for name in files if name not in existing]
    problems += [
        f"{name}: differs from the models"
        for name, content in files.items()
        if name in existing and existing[name] != content
    ]
    problems += [
        f"{name}: unexpected file" for name in sorted(existing.keys() - files.keys())
    ]
    for problem in problems:
        print(f"{args.out}/{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
