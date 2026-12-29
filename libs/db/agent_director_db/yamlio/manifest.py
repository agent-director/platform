"""The bundle manifest: what a bundle claims to be, and the checks that hold it to it.

``manifest.yaml`` has fixed fields in a fixed order and no timestamp, host name
or user name, so the same data always gives the same manifest. A bundle is only
accepted when its contents match its claims: the file set for the declared scope,
empty files outside ``kinds``, empty user files under ``references_only_users``,
and every project-bound row inside the named project.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from pydantic import BaseModel

from agent_director_db.yamlio.emit import Fields, dump_mapping
from agent_director_db.yamlio.errors import ImportRejected
from agent_director_db.yamlio.load import MEMBER_NAME, load_document
from agent_director_db.yamlio.registry import (
    DEFINITION_KINDS,
    DEFINITIONS_SCOPE,
    RECORD_KINDS,
    RECORDS_SCOPE,
    ExportKind,
)

__all__ = [
    "FORMAT_VERSION",
    "SUPPORTED_SCOPES",
    "Manifest",
    "check_claims",
    "check_kind_options",
    "check_manifest",
    "check_project_claim",
    "definition_files",
    "emit_manifest",
    "member_order",
    "parse_manifest",
    "record_files",
]

FORMAT_VERSION: Final = 1
SUPPORTED_SCOPES: Final = (DEFINITIONS_SCOPE, RECORDS_SCOPE)
_NUMBERED = re.compile(r"([a-z0-9_]+)\.([0-9]{4})\.yaml")
_FIELDS: Final = (
    "format_version",
    "alembic_revision",
    "scope",
    "project",
    "references_only_users",
    "kinds",
    "files",
)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_REVISION = re.compile(r"[0-9a-z_]{1,64}")
_USER_KINDS: Final = ("users", "user_identities")
_KIND_NAMES: Final = tuple(kind.name for kind in DEFINITION_KINDS)


@dataclass(frozen=True)
class Manifest:
    format_version: int
    alembic_revision: str
    scope: str
    project: str | None
    references_only_users: bool
    kinds: tuple[str, ...] | None
    files: Mapping[str, str]

    def narrowed(self, kind: ExportKind) -> bool:
        """Whether ``kind`` is outside the kinds this bundle was narrowed to."""
        return self.kinds is not None and kind.name not in self.kinds


def emit_manifest(manifest: Manifest) -> bytes:
    """The canonical manifest bytes."""
    return dump_mapping(
        Fields(
            format_version=manifest.format_version,
            alembic_revision=manifest.alembic_revision,
            scope=manifest.scope,
            project=manifest.project,
            references_only_users=manifest.references_only_users,
            kinds=None if manifest.kinds is None else list(manifest.kinds),
            files=dict(sorted(manifest.files.items())),
        )
    )


def _refuse(message: str) -> ImportRejected:
    return ImportRejected(f"manifest: {message}")


def parse_manifest(data: bytes) -> Manifest:
    """Parse and check the shape of ``manifest.yaml``."""
    document: Any = load_document(data)
    if not isinstance(document, dict) or set(document) != set(_FIELDS):
        raise _refuse("the fields are not exactly the fixed set")
    version = document["format_version"]
    if isinstance(version, bool) or version != FORMAT_VERSION:
        raise _refuse(f"format_version must be {FORMAT_VERSION}")
    revision = document["alembic_revision"]
    if not isinstance(revision, str) or _REVISION.fullmatch(revision) is None:
        raise _refuse("alembic_revision is not a revision id")
    scope = document["scope"]
    if scope not in ("definitions", "definitions+records"):
        raise _refuse("scope is not a known scope")
    project = document["project"]
    if project is not None and (
        not isinstance(project, str)
        or project.count("/") != 1
        or "" in project.split("/")
    ):
        raise _refuse("project must be <owner login>/<slug> or null")
    references_only = document["references_only_users"]
    if not isinstance(references_only, bool):
        raise _refuse("references_only_users must be a boolean")
    kinds = document["kinds"]
    if kinds is not None:
        if not isinstance(kinds, list) or not all(isinstance(k, str) for k in kinds):
            raise _refuse("kinds must be a list of names or null")
        if kinds != sorted(set(kinds)):
            raise _refuse("kinds must be sorted and unique")
    files = document["files"]
    if not isinstance(files, dict):
        raise _refuse("files must be a mapping")
    for name, digest in files.items():
        if MEMBER_NAME.fullmatch(name) is None or not isinstance(digest, str):
            raise _refuse("files holds an entry that is not a name and a hash")
        if _SHA256.fullmatch(digest) is None:
            raise _refuse("files holds a hash that is not a SHA-256")
    return Manifest(
        FORMAT_VERSION,
        revision,
        scope,
        project,
        references_only,
        None if kinds is None else tuple(kinds),
        dict(files),
    )


def check_kind_options(
    kinds: Sequence[str] | None, references_only_users: bool
) -> tuple[str, ...] | None:
    """Return the normalized kind list, or raise ``ValueError`` for a refused combination.

    The names are the registered top-level kinds, which are also the file names
    without ``.yaml``. Duplicates collapse. An empty list, an unknown name (a
    nested child such as ``workflow_nodes`` included) and
    ``references_only_users`` together with ``users`` or ``user_identities`` are
    refused, because the last two contradict each other.
    """
    if kinds is None:
        return None
    if len(kinds) == 0:
        raise ValueError("kinds must name at least one kind")
    unknown = sorted(set(kinds) - set(_KIND_NAMES))
    if unknown:
        raise ValueError(
            "kinds names something that is not a top-level kind: " + ", ".join(unknown)
        )
    chosen = tuple(sorted(set(kinds)))
    if references_only_users and any(name in chosen for name in _USER_KINDS):
        raise ValueError(
            "references_only_users contradicts a kinds list that names users or "
            "user_identities"
        )
    return chosen


def definition_files() -> frozenset[str]:
    """The file names of the definition kinds: one unnumbered file each."""
    return frozenset(kind.file for kind in DEFINITION_KINDS)


def record_files(manifest: Manifest) -> dict[str, list[str]]:
    """The numbered files of each record kind, in number order.

    Raises ``ImportRejected`` (code ``invalid``) unless the manifest lists
    exactly the definition files and, for every record kind, files numbered from
    ``0001`` without a gap (at least one). A definitions manifest lists no record
    file.
    """
    definitions = definition_files()
    numbers: dict[str, list[int]] = {kind.name: [] for kind in RECORD_KINDS}
    for name in manifest.files:
        if name in definitions:
            continue
        matched = _NUMBERED.fullmatch(name)
        if matched is None or matched.group(1) not in numbers:
            raise _refuse("the listed files are not the file set of the declared scope")
        numbers[matched.group(1)].append(int(matched.group(2)))
    if manifest.scope == DEFINITIONS_SCOPE:
        if any(numbers.values()):
            raise _refuse("the listed files are not the file set of the declared scope")
        if not definitions <= set(manifest.files):
            raise _refuse("the listed files are not the file set of the declared scope")
        return {}
    if not definitions <= set(manifest.files):
        raise _refuse("the listed files are not the file set of the declared scope")
    files: dict[str, list[str]] = {}
    for kind in RECORD_KINDS:
        found = sorted(numbers[kind.name])
        if found != list(range(1, len(found) + 1)) or not found:
            raise _refuse(
                f"the {kind.name} files are not numbered from 0001 without a gap"
            )
        files[kind.name] = [kind.file_name(number) for number in found]
    return files


def member_order(manifest: Manifest) -> list[str]:
    """The listed files in archive order: definition files sorted, then each
    record kind's files in load order, so that an archive is read in one scan.

    The order of ``RECORD_KINDS`` is part of the bytes of a packed archive;
    changing it needs a new ``FORMAT_VERSION``.
    """
    definitions = sorted(definition_files() & set(manifest.files))
    numbered = record_files(manifest)
    return [*definitions, *(name for names in numbered.values() for name in names)]


def check_manifest(manifest: Manifest) -> None:
    """Hold the manifest to the registry before any file is read.

    The listed files must be the file set of the declared scope (record files
    numbered from ``0001`` without a gap), and the narrowing options must be a
    combination export allows: a records bundle is never narrowed. Every
    violation raises ``ImportRejected`` with code ``invalid``.
    """
    if manifest.scope not in SUPPORTED_SCOPES:
        raise _refuse("the scope is not one this version imports")
    record_files(manifest)
    if manifest.scope == RECORDS_SCOPE and (
        manifest.kinds is not None or manifest.references_only_users
    ):
        raise _refuse("a records bundle cannot be narrowed")
    try:
        check_kind_options(manifest.kinds, manifest.references_only_users)
    except ValueError:
        raise _refuse(
            "kinds and references_only_users are not a combination export allows"
        ) from None


def check_claims(manifest: Manifest, documents: Mapping[str, list[Any]]) -> None:
    """Hold the documents to the manifest's file set and narrowing claims.

    ``documents`` maps a definition file name to its parsed rows. Every violation
    raises ``ImportRejected`` with code ``invalid``.
    """
    check_manifest(manifest)
    for kind in DEFINITION_KINDS:
        rows = documents[kind.file]
        empty = manifest.narrowed(kind) or (
            manifest.references_only_users and kind.name in _USER_KINDS
        )
        if empty and rows:
            raise _refuse(f"{kind.file} must be empty for the declared options")


def check_project_claim(
    manifest: Manifest, rows_by_kind: Mapping[str, Sequence[BaseModel]]
) -> None:
    """With a named project, every row that carries an owner or a project names its.

    A reference never crosses owners, so whatever the project uses has its owner. A
    linked account (``user_identities``) is the exception: any user can own it.
    """
    if manifest.project is None:
        return
    owner, slug = manifest.project.split("/")
    for kind in DEFINITION_KINDS:
        fields = {col.bundle for col in kind.cols}
        if "owner" not in fields or kind.name == "user_identities":
            continue
        for row in rows_by_kind.get(kind.name, ()):
            if getattr(row, "owner", None) != owner:
                raise _refuse(f"a row of {kind.name} is outside the named project")
            if kind.name != "projects" and "project" not in fields:
                continue
            row_project = (
                getattr(row, "slug", None)
                if kind.name == "projects"
                else getattr(row, "project", None)
            )
            # A credential with no project is a global one, for a deployment or a tool.
            if row_project is None and kind.name == "credentials":
                continue
            if row_project != slug:
                raise _refuse(f"a row of {kind.name} is outside the named project")
