#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Discover, check, bump and validate the platform's lockstep release version."""

import argparse
import fnmatch
import functools
import importlib.util
import json
import os
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import tomllib
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol, cast

ROOT = Path(__file__).resolve().parents[2]
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA40 = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REGISTRY = "ghcr.io/agent-director"

# Chart values must be in exactly this form (unquoted version, quoted appVersion);
# the captured group is the value, so a bump replaces only it.
CHART_PATTERNS = {
    "version": re.compile(r"^version: ([^\s\"'#]+)$", re.MULTILINE),
    "appVersion": re.compile(r'^appVersion: "([^"\n]*)"$', re.MULTILINE),
}
CHART_FORMS = {"version": "`version: X.Y.Z`", "appVersion": '`appVersion: "X.Y.Z"`'}
# Any top-level line that mentions the key, whether the key is quoted or not and
# whatever follows the colon.
CHART_KEYS = {
    key: re.compile(rf"""^["']?{key}["']?\s*:""", re.MULTILINE)
    for key in CHART_PATTERNS
}
PYPROJECT_VERSION = re.compile(r'^version = "([^"\n]*)"$', re.MULTILINE)
PROJECT_HEADER = re.compile(r"^\[project\][ \t]*$", re.MULTILINE)
TABLE_HEADER = re.compile(r"^\[", re.MULTILINE)
PNPM_HEADER = re.compile(r"packages:[ \t]*(#.*)?")
PNPM_KEY = re.compile(r"""["']?packages["']?\s*:""")
PNPM_PACKAGE = re.compile(r"\s*- (\S.*?)\s*")

CONVENTIONAL_SUBJECT = re.compile(
    r"(?P<type>[a-z]+)(?:\((?P<scope>[^()]*)\))?(?P<breaking>!)?: "
)
BREAKING_FOOTER = re.compile(r"^BREAKING[ -]CHANGE: ", re.MULTILINE)

MAX_MATRIX_ENTRIES = 250

Bump = Literal["major", "minor", "patch"]
Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
Handler = Callable[[argparse.Namespace, Path, Runner], int]


class ReleaseError(ValueError):
    """An operational failure that is reported on one line and exits 1."""


def one_line(text: str) -> str:
    """Escape CR, LF and other control characters.

    The Actions runner parses workflow commands from stdout and stderr, so
    untrusted text must never start a new line.
    """
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def run_tool(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Run a mise-pinned tool from the repository root without raising on failure."""
    return subprocess.run(
        ["mise", "exec", "--", *argv],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def git_bytes(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", *args], cwd=root, capture_output=True, check=False)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ReleaseError(f"git {args[0]} failed: {detail}")
    return result.stdout


def git(root: Path, *args: str) -> str:
    return git_bytes(root, *args).decode("utf-8")


def parse_version(text: str) -> tuple[int, int, int]:
    match = SEMVER.fullmatch(text)
    if match is None:
        raise ValueError(f"not a strict X.Y.Z version: {text!r}")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def version_argument(text: str) -> str:
    try:
        parse_version(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    return text


# --- Sources and versions ---------------------------------------------------


class Source(ABC):
    """Read-only view of a repository tree; paths are repo-relative POSIX."""

    @abstractmethod
    def read_bytes(self, path: str) -> bytes: ...

    @abstractmethod
    def glob(self, pattern: str) -> list[str]:
        """Sorted files matching ``pattern`` segment by segment (no ``**``)."""

    @abstractmethod
    def exists(self, path: str) -> bool: ...

    def read_text(self, path: str) -> str:
        # Decoding bytes keeps CRLF intact; Path.read_text would translate it.
        return self.read_bytes(path).decode("utf-8")


def match_files(files: Sequence[str], pattern: str) -> list[str]:
    # PurePosixPath.match anchors on the right and full_match needs Python 3.13.
    segments = pattern.split("/")
    return sorted(
        file
        for file in files
        if len(parts := file.split("/")) == len(segments)
        and all(
            fnmatch.fnmatchcase(part, segment)
            for part, segment in zip(parts, segments, strict=True)
        )
    )


class WorkingTree(Source):
    def __init__(self, root: Path) -> None:
        self.root = root

    def read_bytes(self, path: str) -> bytes:
        return (self.root / path).read_bytes()

    def glob(self, pattern: str) -> list[str]:
        return sorted(
            match.relative_to(self.root).as_posix()
            for match in self.root.glob(pattern)
            if match.is_file()
        )

    def exists(self, path: str) -> bool:
        return (self.root / path).is_file()


class GitCommit(Source):
    def __init__(self, root: Path, sha: str) -> None:
        # A leading dash would be read as a git option.
        if sha.startswith("-"):
            raise ValueError(f"invalid revision {sha!r}")
        self.root = root
        self.sha = sha
        self._files: list[str] | None = None

    def _tree(self) -> list[str]:
        if self._files is None:
            listing = git_bytes(
                self.root, "ls-tree", "-r", "--name-only", "-z", self.sha
            )
            self._files = sorted(
                name for name in listing.decode("utf-8").split("\0") if name
            )
        return self._files

    def read_bytes(self, path: str) -> bytes:
        if path not in self._tree():
            raise FileNotFoundError(f"{path} is not in {self.sha}")
        return git_bytes(self.root, "show", f"{self.sha}:{path}")

    def glob(self, pattern: str) -> list[str]:
        return match_files(self._tree(), pattern)

    def exists(self, path: str) -> bool:
        return path in self._tree()


@dataclass(frozen=True, order=True)
class VersionField:
    path: str
    kind: str  # "pyproject", "package-json" or "chart"
    key: str  # "project.version", "version" or "appVersion"


def lookup(data: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(data, dict) or key not in data:
            return None
        data = cast(dict[str, object], data)[key]
    return data


def load_toml(source: Source, path: str) -> dict[str, Any]:
    try:
        return tomllib.loads(source.read_text(path))
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{path}: {error}") from error


def load_json_object(path: str, text: str) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{path}: duplicate key {key!r}")
            result[key] = value
        return result

    data = json.loads(text, object_pairs_hook=reject_duplicates)
    if isinstance(data, dict):
        return cast(dict[str, Any], data)
    raise ValueError(f"{path}: expected a JSON object")


def pnpm_packages(text: str) -> list[str]:
    """List the top-level ``packages:`` block entries; other lists are ignored.

    Any other form of the ``packages`` key (inline list, quoted key, anchor) or an
    empty block raises, because dropping the packages would hide their versions.
    """
    packages: list[str] = []
    seen_header = False
    in_block = False
    for line in text.splitlines():
        if PNPM_HEADER.fullmatch(line):
            if seen_header:
                raise ValueError("pnpm-workspace.yaml: more than one packages key")
            seen_header = in_block = True
        elif PNPM_KEY.match(line):
            raise ValueError(
                "pnpm-workspace.yaml: unsupported form of the packages key"
            )
        elif not in_block or not line.strip() or line.lstrip().startswith("#"):
            continue
        elif (entry := PNPM_PACKAGE.fullmatch(line)) is not None:
            packages.append(entry[1])
        else:
            in_block = False
    if seen_header and not packages:
        raise ValueError("pnpm-workspace.yaml: the packages key lists no packages")
    return packages


def member_files(
    source: Source, entries: Sequence[str], filename: str, workspace: str
) -> list[str]:
    files: list[str] = []
    for entry in entries:
        directory = PurePosixPath(entry)
        if directory.is_absolute() or ".." in directory.parts:
            raise ValueError(f"{workspace} member {entry!r} is outside the repository")
        matches = source.glob(f"{directory}/{filename}")
        if not matches:
            raise ValueError(f"{workspace} member {entry!r} has no {filename}")
        files.extend(matches)
    return files


def version_files(source: Source) -> list[VersionField]:
    fields = {
        VersionField("pyproject.toml", "pyproject", "project.version"),
        VersionField("package.json", "package-json", "version"),
    }
    configured = lookup(
        load_toml(source, "pyproject.toml"), "tool", "uv", "workspace", "members"
    )
    members: list[str] = []
    if isinstance(configured, list) and all(isinstance(m, str) for m in configured):
        members = cast(list[str], configured)
    elif configured is not None:
        raise ValueError("pyproject.toml: tool.uv.workspace.members must be strings")
    for path in member_files(source, members, "pyproject.toml", "uv"):
        fields.add(VersionField(path, "pyproject", "project.version"))
    if source.exists("pnpm-workspace.yaml"):
        packages = pnpm_packages(source.read_text("pnpm-workspace.yaml"))
        for path in member_files(source, packages, "package.json", "pnpm"):
            fields.add(VersionField(path, "package-json", "version"))
    for path in source.glob("charts/*/Chart.yaml"):
        fields.add(VersionField(path, "chart", "version"))
        fields.add(VersionField(path, "chart", "appVersion"))
    return sorted(fields)


def chart_value_match(path: str, key: str, text: str) -> re.Match[str] | None:
    """The one line holding a chart key; None only when the key is truly absent.

    Counting every top-level mention first means a second line in another quoting
    is a duplicate, and a lone line in an unsupported form is an error rather than
    a missing key.
    """
    what = f"{path}:{key}"
    mentions = len(CHART_KEYS[key].findall(text))
    if mentions == 0:
        return None
    if mentions > 1:
        raise ValueError(f"{what}: found {mentions} lines, expected one")
    match = CHART_PATTERNS[key].search(text)
    if match is None:
        raise ValueError(f"{what}: unsupported form, expected {CHART_FORMS[key]}")
    return match


def read_version(source: Source, field: VersionField) -> str | None:
    text = source.read_text(field.path)
    value: object
    if field.kind == "pyproject":
        value = lookup(load_toml(source, field.path), "project", "version")
    elif field.kind == "package-json":
        value = load_json_object(field.path, text).get("version")
    else:
        match = chart_value_match(field.path, field.key, text)
        value = match[1] if match else None
    if value is not None and not isinstance(value, str):
        raise ValueError(f"{field.path}:{field.key} is not a string")
    return value


def read_versions(source: Source) -> dict[VersionField, str | None]:
    """Map every discovered field to its value; a missing key reads as None."""
    return {field: read_version(source, field) for field in version_files(source)}


def replace_group(match: re.Match[str], text: str, value: str) -> str:
    start, end = match.span(1)
    return text[:start] + value + text[end:]


def bump_pyproject(path: str, text: str, version: str) -> str:
    header = PROJECT_HEADER.search(text)
    if header is None:
        raise ValueError(f"{path}: no [project] table")
    following = TABLE_HEADER.search(text, header.end())
    table_end = following.start() if following else len(text)
    matches = list(PYPROJECT_VERSION.finditer(text, header.end(), table_end))
    if len(matches) != 1:
        raise ValueError(f"{path}: expected one version line in [project]")
    return replace_group(matches[0], text, version)


def bump_package_json(path: str, text: str, version: str) -> str:
    data = load_json_object(path, text)
    if "version" in data:
        data["version"] = version
    else:
        # Rebuild the dict so the new key lands after "private" (or last).
        rebuilt: dict[str, Any] = {}
        for key, value in data.items():
            rebuilt[key] = value
            if key == "private":
                rebuilt["version"] = version
        rebuilt.setdefault("version", version)
        data = rebuilt
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def bump_chart(path: str, key: str, text: str, version: str) -> str:
    match = chart_value_match(path, key, text)
    if match is None:
        raise ValueError(f"{path}: no {key} line to bump")
    return replace_group(match, text, version)


def render_bump(source: Source, version: str) -> dict[str, bytes]:
    """New bytes of every version file (not uv.lock) with all fields set to ``version``."""
    parse_version(version)
    texts: dict[str, str] = {}
    for field in version_files(source):
        text = texts.get(field.path)
        if text is None:
            text = source.read_text(field.path)
        if field.kind == "pyproject":
            text = bump_pyproject(field.path, text, version)
        elif field.kind == "package-json":
            text = bump_package_json(field.path, text, version)
        else:
            text = bump_chart(field.path, field.key, text, version)
        texts[field.path] = text
    return {path: text.encode("utf-8") for path, text in texts.items()}


def write_atomic(path: Path, data: bytes) -> None:
    mode = stat.S_IMODE(path.stat().st_mode)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), mode)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
    os.replace(temporary, path)


def version_tags(root: Path) -> list[tuple[tuple[int, int, int], str]]:
    """Strict ``vX.Y.Z`` tags, oldest first; every other tag is ignored."""
    tags: list[tuple[tuple[int, int, int], str]] = []
    for tag in git(root, "tag", "--list", "v*").split("\n"):
        if tag.startswith("v") and SEMVER.fullmatch(tag[1:]):
            tags.append((parse_version(tag[1:]), tag))
    return sorted(tags)


@dataclass(frozen=True)
class Commit:
    sha: str
    subject: str
    body: str


def changes(root: Path, previous_tag: str | None, ref: str) -> list[Commit]:
    """First-parent commits in ``previous_tag..ref`` (all of ``ref`` without a tag), newest first."""
    revisions = f"{previous_tag}..{ref}" if previous_tag else ref
    output = git(
        root, "log", "--first-parent", "-z", "--format=%H%x00%s%x00%b", revisions
    )
    fields = output.split("\0")
    if fields[-1] == "":
        fields.pop()
    if len(fields) % 3 or not all(SHA40.fullmatch(sha) for sha in fields[::3]):
        raise ReleaseError("unexpected git log output")
    return [Commit(*fields[index : index + 3]) for index in range(0, len(fields), 3)]


def commit_bump(commit: Commit) -> Bump | None:
    subject = CONVENTIONAL_SUBJECT.match(commit.subject)
    if BREAKING_FOOTER.search(commit.body) or (subject and subject["breaking"]):
        return "major"
    if subject is None:
        return None
    if subject["type"] == "feat":
        return "minor"
    if subject["type"] in {"fix", "perf"} or (
        subject["type"] == "chore" and subject["scope"] == "deps"
    ):
        return "patch"
    return None


def apply_bump(base: tuple[int, int, int], level: Bump) -> str:
    major, minor, patch = base
    if level == "major":
        return f"{major + 1}.0.0"
    if level == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


# --- Images -----------------------------------------------------------------


class ImagesModule(Protocol):
    IMAGE_NAME: re.Pattern[str]

    def image_definitions_from(
        self, dockerfiles: Iterable[tuple[str, str]]
    ) -> list[dict[str, str]]: ...


@functools.cache
def images_module() -> ImagesModule:
    # Loaded by path: `import images` fails under pytest (`tools` is on the path, not
    # `tools/scripts`), and `from scripts import images` fails when run as a script.
    spec = importlib.util.spec_from_file_location(
        "images", Path(__file__).with_name("images.py")
    )
    if spec is None or spec.loader is None:
        raise ReleaseError("cannot load images.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return cast(ImagesModule, module)


def images_at(source: Source) -> list[dict[str, str]]:
    """The images defined by ``images/*/Dockerfile`` in ``source``, ordered by path."""
    return images_module().image_definitions_from(
        (path, source.read_text(path)) for path in source.glob("images/*/Dockerfile")
    )


def first_parent(root: Path, ref: str) -> list[str]:
    """First-parent commits reachable from ``ref``, newest first."""
    return git(root, "rev-list", "--first-parent", ref).split()


def build_matrix(root: Path, after: str, before: str | None) -> list[dict[str, str]]:
    """One entry per commit and image; ``before=None`` builds only ``after``.

    Every first-parent commit in ``before..after`` is built, because a merge-queue
    batch lands several commits in one push. A ``before`` that is not on the first-parent
    chain of ``after`` (all zeros, unknown, rewritten history) builds only ``after``.
    """
    commits = [after]
    if before is not None:
        chain = first_parent(root, after)
        if before in chain:
            commits = list(reversed(chain[: chain.index(before)]))
    entries = [
        {"commit": sha, **image}
        for sha in commits
        for image in images_at(GitCommit(root, sha))
    ]
    if len(entries) > MAX_MATRIX_ENTRIES:
        raise ReleaseError(
            f"{len(entries)} build entries exceed the limit of {MAX_MATRIX_ENTRIES}"
        )
    return entries


# --- Exercised images -------------------------------------------------------

# kind names an image it loaded from the local Docker store docker.io/library/<name>.
LOCAL_ALIAS = "docker.io/library/"


def as_object(value: object) -> dict[str, Any]:
    return cast(dict[str, Any], value) if isinstance(value, dict) else {}


def as_objects(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [
        as_object(item) for item in cast(list[object], value) if isinstance(item, dict)
    ]


def as_text(value: object) -> str:
    return value if isinstance(value, str) else ""


def read_json_object(path: Path) -> dict[str, Any]:
    try:
        return load_json_object(str(path), path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path}: {error}") from error


def image_name(reference: str) -> str | None:
    """The name of a first-party image reference, or of kind's alias for it."""
    for prefix in (f"{REGISTRY}/", LOCAL_ALIAS):
        if reference.startswith(prefix):
            name = re.split(r"[:@]", reference[len(prefix) :], maxsplit=1)[0]
            return name if images_module().IMAGE_NAME.fullmatch(name) else None
    return None


def declared_images(pod: dict[str, Any]) -> dict[str, str]:
    """Map each container and init container name to the image its spec declares."""
    spec = as_object(pod.get("spec"))
    return {
        as_text(container.get("name")): as_text(container.get("image"))
        for key in ("containers", "initContainers")
        for container in as_objects(spec.get(key))
    }


def started_images(pods: dict[str, Any]) -> list[tuple[str, str]]:
    """``(image, imageID)`` of every container and init container that has started.

    containerd reports an image that has lost its tag by its image ID, so a status
    ``image`` that is an ID is replaced by the image the spec declares for that
    container. Any other status image is taken as reported.
    """
    found: list[tuple[str, str]] = []
    for pod in as_objects(pods.get("items")):
        status = as_object(pod.get("status"))
        declared = declared_images(pod)
        for key in ("containerStatuses", "initContainerStatuses"):
            for container in as_objects(status.get(key)):
                image_id = as_text(container.get("imageID"))
                if not image_id:
                    continue
                image = as_text(container.get("image"))
                if DIGEST.fullmatch(image):
                    image = declared.get(as_text(container.get("name")), image)
                found.append((image, image_id))
    return found


def node_config_digests(files: Sequence[Path]) -> dict[str, str]:
    """Map every node image reference to its config digest.

    A pod's ``imageID`` is either one of the image's ``repoDigests`` or, on a Docker
    runtime, the image ID itself, so both are keys.
    """
    resolved: dict[str, str] = {}
    for file in files:
        for entry in as_objects(read_json_object(file).get("images")):
            config = as_text(entry.get("id"))
            if DIGEST.fullmatch(config) is None:
                raise ReleaseError(f"{file}: an image has no sha256 ID")
            references = [config, *map(as_text, entry.get("repoDigests") or [])]
            for reference in references:
                if resolved.setdefault(reference, config) != config:
                    raise ReleaseError(f"{reference} has two different image IDs")
    return resolved


def read_expected_digests(path: Path) -> dict[str, str]:
    """Parse ``name<TAB>sha256:<config digest>`` lines."""
    expected: dict[str, str] = {}
    lines = path.read_text(encoding="utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    for line in lines:
        name, tab, digest = line.partition("\t")
        if (
            not tab
            or images_module().IMAGE_NAME.fullmatch(name) is None
            or DIGEST.fullmatch(digest) is None
            or name in expected
        ):
            raise ReleaseError(f"{path}: invalid or duplicate line {line!r}")
        expected[name] = digest
    return expected


# --- Commands ---------------------------------------------------------------


def format_field(field: VersionField, value: str | None) -> str:
    shown = "<missing>" if value is None else value
    return one_line(f"{field.path}:{field.key}={shown}")


def command_check(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    values = read_versions(WorkingTree(root))
    expected = cast(str | None, args.version)
    if expected is None:
        consistent = None not in values.values() and len(set(values.values())) == 1
    else:
        consistent = all(value == expected for value in values.values())
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "path": field.path,
                        "kind": field.kind,
                        "key": field.key,
                        "value": value,
                    }
                    for field, value in values.items()
                ],
                separators=(",", ":"),
            )
        )
    elif not consistent:
        for field, value in values.items():
            if expected is None or value != expected:
                print(format_field(field, value))
    return 0 if consistent else 1


def command_bump(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    source = WorkingTree(root)
    changed = {
        path: data
        for path, data in render_bump(source, args.version).items()
        if data != source.read_bytes(path)
    }
    for path in changed:
        if (root / path).is_symlink():
            raise ValueError(f"refusing to write through symlink {path}")
    for path, data in changed.items():
        write_atomic(root / path, data)
    if not args.no_lock:
        for argv in (["uv", "lock"], ["uv", "lock", "--check"]):
            result = runner(argv)
            if result.returncode != 0:
                raise ReleaseError(
                    f"`{' '.join(argv)}` failed: {result.stderr.strip()}"
                )
    return 0


def command_validate(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    version = parse_version(args.version)
    tags = version_tags(root)
    latest = tags[-1] if tags else ((0, 0, 0), "the 0.0.0 baseline")
    if version <= latest[0]:
        raise ValueError(f"{args.version} must be greater than {latest[1]}")
    if args.tag_order_only:
        return 0
    files = [
        parse_version(value)
        for value in read_versions(WorkingTree(root)).values()
        if value is not None
    ]
    if files and version <= max(files):
        raise ValueError(
            f"{args.version} must be greater than the version in the files "
            f"({'.'.join(map(str, max(files)))})"
        )
    prepared = re.compile(
        rf"chore\(release\): {re.escape(args.version)}( \(#[0-9]+\))?"
    )
    subjects = git(root, "log", "--first-parent", "-z", "--format=%s", "HEAD")
    if any(prepared.fullmatch(subject) for subject in subjects.split("\0")):
        raise ValueError(
            f"{args.version} was already prepared; choose a higher version"
        )
    return 0


def command_suggest(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    tags = version_tags(root)
    base, previous_tag = tags[-1] if tags else ((0, 0, 0), None)
    commits = changes(root, previous_tag, "HEAD")
    levels = [commit_bump(commit) for commit in commits]
    order: list[Bump] = ["patch", "minor", "major"]
    level = max((lv for lv in levels if lv), key=order.index, default=None)
    # Below 1.0.0 a breaking change bumps MINOR.
    if level == "major" and base[0] == 0:
        level = "minor"
    # Subjects are untrusted: the stop-commands block hides workflow commands in them.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}")
    for commit, commit_level in zip(commits, levels, strict=True):
        print(f"{commit.sha[:7]} [{commit_level or 'none'}] {commit.subject}")
    print(f"::{token}::")
    print(f"commits since {previous_tag or 'the beginning'}: {len(commits)}")
    if level is None:
        print("suggested bump: none")
    else:
        print(f"suggested bump: {level} ({apply_bump(base, level)})")
    return 0


def command_build_matrix(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    entries = build_matrix(root, args.after, None if args.single else args.before)
    print(json.dumps({"include": entries}, separators=(",", ":")))
    return 0


def command_exercised(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    names = [image["name"] for image in images_at(WorkingTree(root))]
    expected = read_expected_digests(args.expected) if args.expected else None
    config_digests = node_config_digests(args.node_images)
    exercised: set[str] = set()
    for image, image_id in started_images(read_json_object(args.pods)):
        name = image_name(image)
        if name is None or name not in names:
            continue
        if expected is not None:
            config = config_digests.get(image_id)
            if config is None:
                raise ReleaseError(f"{name}: image ID {image_id} is not on any node")
            if name not in expected:
                raise ReleaseError(f"{name}: no expected digest")
            if config != expected[name]:
                raise ReleaseError(
                    f"{name}: running image {config} is not the expected {expected[name]}"
                )
        exercised.add(name)
    # Checked before the extra images, which would hide a broken pod mapping: the
    # caller always passes one, and no pod would then reach the digest comparison.
    if not exercised:
        raise ReleaseError("no first-party image ran")
    for reference in args.extra_image:
        name = image_name(reference)
        if name is not None and name in names:
            exercised.add(name)
    for name in names:
        print(f"{name}\t{'exercised' if name in exercised else 'not-exercised'}")
    return 0


def sha_argument(text: str) -> str:
    if SHA40.fullmatch(text) is None:
        raise argparse.ArgumentTypeError(
            f"not a 40-character lowercase hex SHA: {text!r}"
        )
    return text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="release.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    check = commands.add_parser(
        "check", help="report version fields that differ (exit 1 on any mismatch)"
    )
    check.add_argument("--version", type=version_argument, help="expected X.Y.Z")
    check.add_argument("--format", choices=["text", "json"], default="text")
    check.set_defaults(run=command_check)

    bump = commands.add_parser("bump", help="set every version field and uv.lock")
    bump.add_argument("version", type=version_argument)
    bump.add_argument(
        "--no-lock", action="store_true", help="skip `uv lock` and `uv lock --check`"
    )
    bump.set_defaults(run=command_bump)

    validate = commands.add_parser(
        "validate", help="check that X is a valid next release"
    )
    validate.add_argument("version", type=version_argument)
    validate.add_argument(
        "--tag-order-only",
        action="store_true",
        help="only require X to exceed every v* tag",
    )
    validate.set_defaults(run=command_validate)

    suggest = commands.add_parser(
        "suggest", help="suggest the next bump from commits since the latest tag"
    )
    suggest.set_defaults(run=command_suggest)

    matrix = commands.add_parser(
        "build-matrix",
        help="print the {commit, name, path, target} build matrix as JSON",
    )
    matrix.add_argument("--after", type=sha_argument, required=True)
    scope = matrix.add_mutually_exclusive_group(required=True)
    scope.add_argument(
        "--before",
        type=sha_argument,
        help="build every first-parent commit in BEFORE..AFTER",
    )
    scope.add_argument(
        "--single",
        action="store_true",
        help="build only AFTER, without reading history (shallow clones)",
    )
    matrix.set_defaults(run=command_build_matrix)

    exercised = commands.add_parser(
        "exercised", help="list which images ran in the integration cluster (TSV)"
    )
    exercised.add_argument(
        "--pods", type=Path, required=True, help="`kubectl get pods -A -o json`"
    )
    exercised.add_argument(
        "--node-images",
        type=Path,
        action="append",
        required=True,
        help="`crictl images -o json` of a node; repeat for every node",
    )
    exercised.add_argument(
        "--expected",
        type=Path,
        help="name<TAB>config digest lines; a running image must match",
    )
    exercised.add_argument(
        "--extra-image",
        action="append",
        default=[],
        help="an image the tests use outside the cluster; repeatable",
    )
    exercised.set_defaults(run=command_exercised)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    root: Path = ROOT,
    runner: Runner = run_tool,
) -> int:
    args = build_parser().parse_args(argv)
    handler: Handler = args.run
    try:
        return handler(args, root, runner)
    except (ValueError, OSError) as error:
        print(f"release: {one_line(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
