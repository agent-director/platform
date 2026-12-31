#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Release logic of the platform: versions, the image build matrix, promotion and scans."""

import argparse
import base64
import fnmatch
import functools
import hashlib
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
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Literal, Protocol, cast

ROOT = Path(__file__).resolve().parents[2]
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
SHA40 = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
REGISTRY = "ghcr.io/agent-director"
REPOSITORY = "agent-director/platform"
REPOSITORY_NAME = re.compile(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+")
SIGNER_WORKFLOW = f"{REPOSITORY}/.github/workflows/_build-scan-push.yml"
PROVENANCE_PREDICATE = "https://slsa.dev/provenance/v1"
SBOM_PREDICATE = "https://spdx.dev/Document/v2.3"
SCAN_PREDICATE = "https://cosign.sigstore.dev/attestation/vuln/v1"
STATEMENTS: tuple[tuple[str, str], ...] = (
    ("provenance", PROVENANCE_PREDICATE),
    ("SBOM", SBOM_PREDICATE),
    ("scan", SCAN_PREDICATE),
)
TRIVY_SCANNER_URI = "https://github.com/aquasecurity/trivy"
RFC3339 = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:[0-9]{2})",
    re.ASCII,
)
GITHUB_REMOTE_PATTERNS = (
    re.compile(
        r"git@github\.com:([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?",
        re.IGNORECASE,
    ),
    re.compile(
        r"ssh://(?:[A-Za-z0-9._~!$&'()*+,;=:%-]+@)?github\.com(?::22)?/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?",
        re.IGNORECASE,
    ),
    re.compile(
        r"https://(?:[A-Za-z0-9._~!$&'()*+,;=:%-]+@)?github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+?)(?:\.git)?",
        re.IGNORECASE,
    ),
)
PLATFORM = "linux/amd64"
# Git modes of a regular file.
FILE_MODES = {"100644", "100755"}
# Spelled out because `origin/main` alone is looked up in refs/tags first, so a tag of
# that name would replace the branch.
MAIN_REF = "refs/remotes/origin/main"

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
PNPM_HEADER = re.compile(r"packages:[ \t]*(#.*)?")
PNPM_KEY = re.compile(r"""["']?packages["']?\s*:""")
PNPM_PACKAGE = re.compile(r"\s*- (\S.*?)\s*")

CONVENTIONAL_SUBJECT = re.compile(
    r"(?P<type>[a-z]+)(?:\((?P<scope>[^()]*)\))?(?P<breaking>!)?: "
)
BREAKING_FOOTER = re.compile(r"BREAKING[ -]CHANGE:(?=\s|$)")
CI_SKIP_DIRECTIVE = re.compile(
    r"\[(skip ci|ci skip|no ci|skip actions|actions skip)\]", re.IGNORECASE
)

MAX_MATRIX_ENTRIES = 250
FIRST_RELEASE_CHANGES = 200

REVISION_LABEL = "org.opencontainers.image.revision"
STATUS_LABEL = "io.agent-director.status"
UPSTREAM_LABEL = "io.agent-director.upstream-version"
SUBSTRATE_DOCKERFILE = "images/agent-substrate/Dockerfile"
SUBSTRATE_ARG = re.compile(r"^ARG AGENT_SUBSTRATE_VERSION=(\S+)[ \t]*$", re.MULTILINE)
# The upstream version becomes part of an image tag.
UPSTREAM_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z._-]{0,99}")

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


def require_full_history(root: Path, *, require_tags: bool = False) -> None:
    """A shallow or tagless clone lacks release tags and commits, which would read as no release."""
    if git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise ReleaseError(
            "this is a shallow clone; fetch the full history and the v* tags first"
        )
    if not require_tags:
        return
    tag_opt = subprocess.run(
        ["git", "config", "--get", "remote.origin.tagOpt"],
        cwd=root,
        capture_output=True,
        check=False,
    )
    if tag_opt.returncode not in (0, 1):
        detail = tag_opt.stderr.decode("utf-8", "replace").strip()
        raise ReleaseError(f"git config failed: {detail}")
    if (
        tag_opt.returncode == 0
        and tag_opt.stdout.decode("utf-8", "replace").strip() == "--no-tags"
    ):
        raise ReleaseError(
            "this clone disables tag fetching (remote.origin.tagOpt=--no-tags); "
            "fetch the full history and the v* tags first"
        )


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


def nonempty_argument(text: str) -> str:
    if not text:
        raise argparse.ArgumentTypeError("must not be empty")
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

    @abstractmethod
    def mode(self, path: str) -> str | None:
        """The git mode of ``path`` (``100644``, ``100755``, ``120000``...), None if absent."""

    @abstractmethod
    def files(self, directory: str) -> dict[str, tuple[str, str]]:
        """Git mode and blob ID of every path below ``directory``; links are not followed."""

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

    def mode(self, path: str) -> str | None:
        try:
            status = (self.root / path).lstat().st_mode
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(status):
            return "120000"
        if stat.S_ISREG(status):
            return "100755" if status & stat.S_IXUSR else "100644"
        return f"{stat.S_IFMT(status):o}"

    def files(self, directory: str) -> dict[str, tuple[str, str]]:
        # Git lists what a commit could hold, so an ignored file such as .DS_Store is
        # left out. A tracked file that was deleted is still listed and has no mode.
        listing = git(
            self.root,
            "--literal-pathspecs",
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            directory,
        )
        modes = {path: self.mode(path) for path in listing.split("\0") if path}
        return {
            path: (mode, self._blob_id(path, mode))
            for path, mode in sorted(modes.items())
            if mode is not None
        }

    def _blob_id(self, path: str, mode: str) -> str:
        file = self.root / path
        if mode == "120000":
            data = os.fsencode(os.readlink(file))
        elif mode in FILE_MODES:
            data = file.read_bytes()
        else:
            return ""
        header = f"blob {len(data)}\0".encode()
        return hashlib.sha1(header + data, usedforsecurity=False).hexdigest()


@functools.lru_cache(maxsize=2048)
def commit_blob(root: Path, sha: str, path: str) -> bytes:
    """A file of a commit, read once: the key is a full SHA, whose content never changes."""
    return git_bytes(root, "show", f"{sha}:{path}")


class GitCommit(Source):
    def __init__(self, root: Path, sha: str) -> None:
        # A leading dash would be read as a git option.
        if sha.startswith("-"):
            raise ValueError(f"invalid revision {sha!r}")
        self.root = root
        self.sha = sha
        self._files: dict[str, tuple[str, str]] | None = None

    def _tree(self) -> dict[str, tuple[str, str]]:
        """Map every path of the commit to its mode and blob ID, read once."""
        if self._files is None:
            listing = git(self.root, "ls-tree", "-r", "-z", self.sha)
            files: dict[str, tuple[str, str]] = {}
            for entry in filter(None, listing.split("\0")):
                # `<mode> <type> <object>\t<path>`
                fields, _, path = entry.partition("\t")
                mode, _, blob = fields.split(" ")
                files[path] = (mode, blob)
            self._files = files
        return self._files

    def read_bytes(self, path: str) -> bytes:
        if path not in self._tree():
            raise FileNotFoundError(f"{path} is not in {self.sha}")
        # A name such as HEAD or a branch can move, so only a full SHA is cached.
        if SHA40.fullmatch(self.sha):
            return commit_blob(self.root, self.sha, path)
        return git_bytes(self.root, "show", f"{self.sha}:{path}")

    def glob(self, pattern: str) -> list[str]:
        return match_files(sorted(self._tree()), pattern)

    def exists(self, path: str) -> bool:
        return path in self._tree()

    def mode(self, path: str) -> str | None:
        found = self._tree().get(path)
        return found[0] if found else None

    def files(self, directory: str) -> dict[str, tuple[str, str]]:
        return {
            path: file
            for path, file in self._tree().items()
            if path == directory or path.startswith(f"{directory}/")
        }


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
    """``text`` with the version line that sets ``project.version`` changed.

    A line that looks right can belong to another table or sit in a multiline string,
    so the TOML parser decides: the real line is the one that moves the parsed value.
    """
    try:
        current = lookup(tomllib.loads(text), "project", "version")
        # The probe has to differ from the value that is there, or every line passes.
        probe = f"{version}-probe"
        if current == probe:
            probe = version
        for match in PYPROJECT_VERSION.finditer(text):
            data = tomllib.loads(replace_group(match, text, probe))
            if lookup(data, "project", "version") == probe:
                return replace_group(match, text, version)
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"{path}: {error}") from error
    raise ValueError(f"{path}: no version line in [project]")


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


def version_tags(
    root: Path, merged: str | None = None
) -> list[tuple[tuple[int, int, int], str]]:
    """Strict ``vX.Y.Z`` tags, oldest first; every other tag is ignored.

    With ``merged``, only the tags that this commit contains.
    """
    only = ("--merged", merged) if merged else ()
    tags: list[tuple[tuple[int, int, int], str]] = []
    for tag in git(root, "tag", "--list", "v*", *only).split("\n"):
        if tag.startswith("v") and SEMVER.fullmatch(tag[1:]):
            tags.append((parse_version(tag[1:]), tag))
    return sorted(tags)


def is_newest_release(root: Path, version: str) -> bool:
    """True when no strict release tag is above ``version``; its own tag may exist."""
    return all(number <= parse_version(version) for number, _ in version_tags(root))


RELEASE_COMMIT = re.compile(r"chore\(release\): (\S+)( \(#[0-9]+\))?")


def release_subject(version: str) -> re.Pattern[str]:
    """The squash-merge subject of a release commit: the PR title plus ` (#N)`."""
    return re.compile(rf"chore\(release\): {re.escape(version)}( \(#[0-9]+\))?")


def previous_tag(root: Path, version: str) -> str | None:
    """The highest release tag below ``version``, which may itself already be tagged."""
    below = [
        tag for number, tag in version_tags(root) if number < parse_version(version)
    ]
    return below[-1] if below else None


@dataclass(frozen=True)
class Commit:
    sha: str
    subject: str
    body: str


def changes(root: Path, previous_tag: str | None, ref: str) -> list[Commit]:
    """First-parent commits in ``previous_tag..ref`` (all of ``ref`` without a tag), newest first."""
    # The explicit ref form can never mean a branch of the same name.
    revisions = f"refs/tags/{previous_tag}^{{commit}}..{ref}" if previous_tag else ref
    output = git(
        root, "log", "--first-parent", "-z", "--format=%H%x00%s%x00%b", revisions
    )
    fields = output.split("\0")
    if fields[-1] == "":
        fields.pop()
    if len(fields) % 3 or not all(SHA40.fullmatch(sha) for sha in fields[::3]):
        raise ReleaseError("unexpected git log output")
    return [Commit(*fields[index : index + 3]) for index in range(0, len(fields), 3)]


# What may stand before a block: indentation and the markers of list items.
BLOCK_INDENT = r"\s*(?:(?:[-*+]|[0-9]+[.)])\s+)*"
# The opening line of a code block. A backtick after the opening ones makes the line
# inline code.
FENCE = re.compile(rf"{BLOCK_INDENT}(`{{3,}}(?=[^`]*$)|~{{3,}})")
DETAILS_START = re.compile(rf"{BLOCK_INDENT}<details\b", re.IGNORECASE)
# The usual opening line, as opposed to prose about the tag.
DETAILS_BLOCK = re.compile(
    rf"{BLOCK_INDENT}<details[^>]*>\s*(?:<summary\b.*)?", re.IGNORECASE
)
DETAILS_END = re.compile(r"</details\s*>", re.IGNORECASE)
DETAILS_NEXT = re.compile(r"\s*<details\b", re.IGNORECASE)
TRAILER = re.compile(r"[A-Za-z][A-Za-z-]*(?:: | #)")
# A Markdown heading or a horizontal rule, which ends a paragraph without a blank line.
PARAGRAPH_BREAK = re.compile(
    r" {0,3}(?:#{1,6}(?:\s.*)?|(?:-\s*){3,}|(?:[*]\s*){3,}|(?:_\s*){3,})"
)


def _strip_inline_code(line: str) -> str:
    """Remove single-line Markdown inline code spans so tags inside them are ignored."""
    if "`" not in line:
        return line
    runs = [(match.start(), match.end()) for match in re.finditer(r"`+", line)]
    by_width: dict[int, list[int]] = {}
    for idx in range(len(runs) - 1, -1, -1):
        start, end = runs[idx]
        by_width.setdefault(end - start, []).append(idx)
    out: list[str] = []
    pos = idx = 0
    while idx < len(runs):
        start, end = runs[idx]
        group = by_width[end - start]
        while group and group[-1] <= idx:
            group.pop()
        if not group:
            idx += 1
            continue
        close = group.pop()
        out.append(line[pos:start])
        # Emit a non-whitespace placeholder so a leading code span cannot shift a
        # following `<details>` tag to column 0.
        out.append("x")
        pos = runs[close][1]
        idx = close + 1
    out.append(line[pos:])
    return "".join(out)


def code_blocks(lines: Sequence[str]) -> dict[int, int]:
    """First and last line of every closed code block that can open at that line."""
    blocks: dict[int, int] = {}
    # The nearest later line that closes a fence of this character and length.
    closing: dict[tuple[str, int], int] = {}
    for index in range(len(lines) - 1, -1, -1):
        if opened := FENCE.match(lines[index]):
            end = closing.get((opened[1][0], len(opened[1])))
            if end is not None:
                blocks[index] = end
        text = lines[index].strip()
        if text and text[0] in "`~" and not text.strip(text[0]):
            closing |= {(text[0], length): index for length in range(3, len(text) + 1)}
    return blocks


def quoted_blocks(lines: Sequence[str]) -> dict[int, int]:
    """First and last line of every code and ``<details>`` block.

    A code block that never closes is text. A ``<details>`` block runs to the end then,
    because a bot cuts a long description inside of one. Every line is read a fixed number
    of times, so that a description cannot keep the check busy.
    """
    blocks = code_blocks(lines)
    opened: list[tuple[int, str]] = []
    index = 0
    while index < len(lines):
        # The tags in a code block inside of a <details> block are text.
        if index in blocks:
            index = blocks[index] + 1
            continue
        plain = _strip_inline_code(lines[index])
        if DETAILS_START.match(plain):
            opened.append((index, plain))
        for match in DETAILS_END.finditer(plain):
            if opened:
                start, _ = opened.pop()
                blocks[start] = max(blocks.get(start, -1), index)
                if DETAILS_NEXT.match(plain, match.end()):
                    opened.append((index, plain[match.end() :]))
        index += 1
    for start, text in opened:
        if DETAILS_BLOCK.fullmatch(text):
            blocks[start] = len(lines) - 1
    merged: dict[int, int] = {}
    cur_start = cur_end = -1
    for start, end in sorted(blocks.items()):
        if start <= cur_end:
            cur_end = max(cur_end, end)
            merged[cur_start] = cur_end
        else:
            cur_start, cur_end = start, end
            merged[cur_start] = cur_end
    return merged


def has_breaking_footer(body: str) -> bool:
    """Whether a commit body or pull request description declares a breaking change.

    A footer starts a paragraph or stands in one that starts with another footer. The same
    words in the middle of other text are prose, and can reach the start of a line only
    because GitHub wraps a description when it makes the squash commit. A dependency bot
    copies upstream changelogs into ``<details>``, so a footer there, or in a code block,
    is a quote.
    """
    lines = body.splitlines()
    blocks = quoted_blocks(lines)
    index = 0
    fresh, footers = True, False
    while index < len(lines):
        if index in blocks:
            index = blocks[index] + 1
            fresh, footers = True, False
            continue
        line = lines[index]
        if (fresh or footers) and BREAKING_FOOTER.match(line):
            return True
        if not line.strip() or PARAGRAPH_BREAK.fullmatch(line):
            fresh, footers = True, False
        else:
            footers = footers or (fresh and TRAILER.match(line) is not None)
            fresh = False
        index += 1
    return False


def commit_bump(commit: Commit) -> Bump | None:
    subject = CONVENTIONAL_SUBJECT.match(commit.subject)
    if has_breaking_footer(commit.body) or (subject and subject["breaking"]):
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


def check_git_ref(ref: str, *, full: bool = False) -> str:
    """Reject option-like refs and, when ``full``, require a single ``refs/...`` ref."""
    shown = one_line(repr(ref[:100]))
    if not ref or ref.startswith("-"):
        raise ReleaseError(f"invalid git ref {shown}")
    if full and (
        not ref.startswith("refs/")
        or ".." in ref
        or "@{" in ref
        or any(
            char.isspace() or not char.isprintable() or char in "^~:?*[\\"
            for char in ref
        )
    ):
        raise ReleaseError(
            f"ref must be a single fully-qualified refs/... ref: {shown}"
        )
    return ref


def first_parent(root: Path, ref: str) -> list[str]:
    """First-parent commits reachable from ``ref``, newest first."""
    check_git_ref(ref)
    return git(root, "rev-list", "--first-parent", ref, "--").split()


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


def is_working(container: dict[str, Any]) -> bool:
    """Whether a container status shows a container that runs or that succeeded."""
    state = as_object(container.get("state"))
    return "running" in state or as_object(state.get("terminated")).get("exitCode") == 0


def started_images(pods: dict[str, Any]) -> list[tuple[str, str, bool]]:
    """``(image, imageID, working)`` of every container and init container that started.

    A container that started but failed, for example in a crash loop, is not working.

    containerd reports an image that has lost its tag by its image ID, so a status
    ``image`` that is an ID is replaced by the image the spec declares for that
    container. Any other status image is taken as reported.
    """
    found: list[tuple[str, str, bool]] = []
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
                found.append((image, image_id, is_working(container)))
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


OWNER = re.compile(r"[0-9]+\.[0-9]+[a-z]?")


@dataclass(frozen=True)
class ImageExemption:
    name: str
    reason: str
    owner: str


@dataclass(frozen=True)
class ObjectExemption:
    kind: str
    name: str
    reason: str
    owner: str


@dataclass(frozen=True)
class Exemptions:
    images: tuple[ImageExemption, ...]
    objects: tuple[ObjectExemption, ...]


def exemption_entries(
    path: Path, data: dict[str, Any], table: str, fields: tuple[str, ...]
) -> list[dict[str, str]]:
    """The ``[[table]]`` entries of an exemption file, each with exactly ``fields``.

    Every field is a non-empty single-line string; ``owner`` is a roadmap item id.
    """
    value = data.get(table, [])
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ReleaseError(f"{path}: {table} must be an array of tables ([[{table}]])")
    entries: list[dict[str, str]] = []
    for index, item in enumerate(as_objects(value), start=1):
        where = f"{path}: [[{table}]] #{index}"
        for field in fields:
            if field not in item:
                raise ReleaseError(f"{where}: missing {field}")
        for key in item:
            if key not in fields:
                raise ReleaseError(f"{where}: unknown field {one_line(key)}")
        for field in fields:
            text = item[field]
            if not isinstance(text, str) or not text.strip() or one_line(text) != text:
                raise ReleaseError(f"{where}: {field} must be one line of text")
        if OWNER.fullmatch(item["owner"]) is None:
            raise ReleaseError(
                f"{where}: owner {one_line(item['owner'])!r} is not a roadmap item id"
            )
        entries.append({field: item[field] for field in fields})
    return entries


def read_exemptions(path: Path) -> Exemptions:
    """Read and validate the integration coverage exemptions.

    ``[[image]]`` entries (``name``, ``reason``, ``owner``) name images that no
    integration pod runs; ``[[object]]`` entries (``kind``, ``name``, ``reason``,
    ``owner``) name chart objects that the integration profile does not render.
    """
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ReleaseError(f"{path}: {one_line(str(error))}") from error
    for key in data:
        if key not in ("image", "object"):
            raise ReleaseError(f"{path}: unknown table {one_line(key)}")
    images = [
        ImageExemption(**entry)
        for entry in exemption_entries(path, data, "image", ("name", "reason", "owner"))
    ]
    objects = [
        ObjectExemption(**entry)
        for entry in exemption_entries(
            path, data, "object", ("kind", "name", "reason", "owner")
        )
    ]
    for image in images:
        if images_module().IMAGE_NAME.fullmatch(image.name) is None:
            raise ReleaseError(f"{path}: {one_line(image.name)!r} is not an image name")
    if len({image.name for image in images}) != len(images):
        raise ReleaseError(f"{path}: an image is exempt twice")
    if len({(item.kind, item.name) for item in objects}) != len(objects):
        raise ReleaseError(f"{path}: an object is exempt twice")
    return Exemptions(tuple(images), tuple(objects))


# --- Images and attestations ---------------------------------------------------


@dataclass(frozen=True)
class Image:
    name: str
    digest: str
    placeholder: bool
    upstream: str | None


def read_images(path: Path) -> list[Image]:
    """Parse an image plan; every key and value is checked, duplicates are errors."""
    try:
        data: object = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ReleaseError(f"{path}: {error}") from error
    entries = cast(list[object], data) if isinstance(data, list) else []
    if not entries:
        raise ReleaseError(f"{path}: expected a non-empty JSON array of images")
    images: list[Image] = []
    for entry in entries:
        item = as_object(entry)
        name, digest = item.get("name"), item.get("digest")
        placeholder, upstream = item.get("placeholder"), item.get("upstream")
        if not (
            set(item) == {"name", "digest", "placeholder", "upstream"}
            and isinstance(name, str)
            and images_module().IMAGE_NAME.fullmatch(name)
            and isinstance(digest, str)
            and DIGEST.fullmatch(digest)
            and isinstance(placeholder, bool)
            and (
                upstream is None
                or (isinstance(upstream, str) and UPSTREAM_VERSION.fullmatch(upstream))
            )
        ):
            raise ReleaseError(f"{path}: invalid image {one_line(repr(entry)[:200])}")
        images.append(Image(name, digest, placeholder, upstream))
    if len({image.name for image in images}) != len(images):
        raise ReleaseError(f"{path}: duplicate image names")
    return images


def crane_digest(runner: Runner, reference: str) -> str | None:
    """The digest ``reference`` points to; None when the registry has no such manifest."""
    result = runner(["crane", "digest", reference])
    if result.returncode != 0:
        if "MANIFEST_UNKNOWN" in result.stderr:
            return None
        raise ReleaseError(f"{reference}: {one_line(result.stderr.strip())}")
    digest = result.stdout.removesuffix("\n")
    if DIGEST.fullmatch(digest) is None:
        raise ReleaseError(f"{reference}: malformed digest {one_line(digest[:100])}")
    return digest


def image_labels(runner: Runner, name: str, digest: str) -> dict[str, str]:
    reference = f"{REGISTRY}/{name}@{digest}"
    result = runner(["crane", "config", "--platform", PLATFORM, reference])
    if result.returncode != 0:
        raise ReleaseError(f"{reference}: {one_line(result.stderr.strip())}")
    labels = lookup(load_json_object(reference, result.stdout), "config", "Labels")
    if labels is None:
        return {}
    if not isinstance(labels, dict) or not all(
        isinstance(value, str) for value in cast(dict[str, object], labels).values()
    ):
        raise ReleaseError(f"{reference}: the labels are not a string map")
    return cast(dict[str, str], labels)


def substrate_version(source: Source) -> str:
    """The upstream version the substrate Dockerfile builds, such as ``v1.0.1``."""
    found = SUBSTRATE_ARG.findall(source.read_text(SUBSTRATE_DOCKERFILE))
    if len(found) != 1:
        raise ReleaseError(
            f"{SUBSTRATE_DOCKERFILE}: expected one ARG AGENT_SUBSTRATE_VERSION=<value>, "
            f"found {len(found)}"
        )
    return found[0]


def _image_from_labels(
    source: GitCommit,
    definition: Mapping[str, Any],
    digest: str,
    labels: Mapping[str, str],
) -> Image:
    name = definition["name"]
    status = labels.get(STATUS_LABEL)
    if status is not None and status != "placeholder":
        raise ReleaseError(f"{name}: unknown status label {one_line(repr(status))}")
    upstream: str | None = None
    if definition["path"] == SUBSTRATE_DOCKERFILE:
        declared = substrate_version(source)
        label = labels.get(UPSTREAM_LABEL)
        if label != declared:
            raise ReleaseError(
                f"{name}: upstream-version label is {one_line(repr(label))}, "
                f"the Dockerfile declares {declared}"
            )
        upstream = declared.removeprefix("v")
        if UPSTREAM_VERSION.fullmatch(upstream) is None:
            raise ReleaseError(f"{name}: invalid upstream version {upstream!r}")
    return Image(name, digest, status is not None, upstream)


def image_plan(
    root: Path, sha: str, runner: Runner, tag: str | None = None
) -> list[Image]:
    """Read each image's digest from ``:<tag>`` (default ``:<sha>``) and check its labels.

    The revision label must equal ``sha`` whichever tag is read, which binds the image
    to the release commit even when it was built inside a merge-queue batch.
    """
    source = GitCommit(root, sha)
    plan: list[Image] = []
    for definition in images_at(source):
        name = definition["name"]
        digest = crane_digest(runner, f"{REGISTRY}/{name}:{tag or sha}")
        if digest is None:
            raise ReleaseError(f"{name}: the registry has no :{tag or sha} manifest")
        labels = image_labels(runner, name, digest)
        if labels.get(REVISION_LABEL) != sha:
            raise ReleaseError(
                f"{name}: revision label is {one_line(repr(labels.get(REVISION_LABEL)))}, "
                f"expected {sha}"
            )
        plan.append(_image_from_labels(source, definition, digest, labels))
    return plan


def reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant {token}")


def is_non_negative_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def parse_rfc3339(value: object) -> tuple[datetime, int] | None:
    """Parse an RFC 3339 timestamp with up to 9 fractional digits for ordering."""
    if not isinstance(value, str):
        return None
    match = RFC3339.fullmatch(value)
    if match is None:
        return None
    base, fraction, offset = match.groups()
    try:
        parsed = datetime.fromisoformat(f"{base}{offset}")
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    nanos = int(fraction.ljust(9, "0")) if fraction is not None else 0
    return (parsed, nanos)


def attestation_argv(
    name: str, digest: str, predicate_type: str = PROVENANCE_PREDICATE
) -> list[str]:
    """`gh attestation verify` pinned to the signer workflow and the main branch."""
    return [
        "gh",
        "attestation",
        "verify",
        f"oci://{REGISTRY}/{name}@{digest}",
        "--repo",
        REPOSITORY,
        "--signer-workflow",
        SIGNER_WORKFLOW,
        "--source-ref",
        "refs/heads/main",
        "--deny-self-hosted-runners",
        "--predicate-type",
        predicate_type,
        "--format",
        "json",
    ]


@dataclass(frozen=True)
class Attestation:
    subjects: list[tuple[str, str]]  # (name, sha256 hex)
    predicate_type: str
    predicate: object
    trigger: str
    source_digest: str
    workflow_sha: str


@dataclass(frozen=True)
class Evidence:
    image: str
    digest: str
    scanned_at: str
    db_updated_at: str


def gh_version(runner: Runner) -> str:
    result = runner(["gh", "--version"])
    lines = result.stdout.splitlines() if result.returncode == 0 else []
    return one_line(lines[0]) if lines else "gh version unknown"


def parse_attestation(result: object, runner: Runner) -> Attestation:
    """Read the fields every check needs; a missing one means gh's output changed."""

    def missing(*keys: str) -> ReleaseError:
        return ReleaseError(
            f"attestation JSON lacks {'.'.join(keys)} ({gh_version(runner)})"
        )

    def text(*keys: str) -> str:
        value = lookup(result, *keys)
        if not isinstance(value, str):
            raise missing(*keys)
        return value

    certificate = ("verificationResult", "signature", "certificate")
    statement = ("verificationResult", "statement")
    subject_path = (*statement, "subject")
    listed = lookup(result, *subject_path)
    subjects: list[tuple[str, str]] = []
    for subject in as_objects(listed):
        name, sha256 = subject.get("name"), lookup(subject, "digest", "sha256")
        if isinstance(name, str) and isinstance(sha256, str):
            subjects.append((name, sha256))
    if not isinstance(listed, list) or not subjects:
        raise missing(*subject_path)
    predicate_type = text(*statement, "predicateType")
    predicate = lookup(result, *statement, "predicate")
    return Attestation(
        subjects,
        predicate_type,
        predicate,
        text(*certificate, "githubWorkflowTrigger"),
        text(*certificate, "sourceRepositoryDigest"),
        text(*certificate, "githubWorkflowSHA"),
    )


def attestation_problem(
    attestation: Attestation,
    image: Image,
    sha: str,
    chain: Sequence[str],
    predicate_type: str = PROVENANCE_PREDICATE,
) -> str | None:
    """Why this attestation does not bind ``image`` to ``sha``, or None if it does.

    Every check looks at the same attestation: separate fields of different results
    must never add up to a pass.
    """
    if (f"{REGISTRY}/{image.name}", image.digest.removeprefix("sha256:")) not in (
        attestation.subjects
    ):
        return "its subject is not this image"
    if attestation.predicate_type != predicate_type:
        return (
            f"its predicate type is {one_line(repr(attestation.predicate_type)[:200])}, "
            f"not {predicate_type}"
        )
    if attestation.trigger != "push":
        return f"it was made by a {one_line(repr(attestation.trigger)[:200])} run"
    source = attestation.source_digest
    if SHA40.fullmatch(source) is None:
        return "its source digest is not a commit SHA"
    if attestation.workflow_sha != source:
        return "its workflow SHA differs from its source digest"
    if source not in chain:
        return "its source commit is not on the first-parent history of main"
    if sha not in chain[chain.index(source) :]:
        return "the release commit is not its source commit or an ancestor of it"
    return None


def sbom_problem(predicate: object, image: Image) -> str | None:
    """Why an SPDX predicate does not describe ``image``, or None if it does."""
    if not isinstance(predicate, dict):
        return "predicate is not a JSON object"
    data = cast(dict[str, Any], predicate)
    if data.get("spdxVersion") != "SPDX-2.3":
        return (
            f"spdxVersion is {one_line(repr(data.get('spdxVersion'))[:200])}, "
            "expected 'SPDX-2.3'"
        )
    if data.get("SPDXID") != "SPDXRef-DOCUMENT":
        return (
            f"SPDXID is {one_line(repr(data.get('SPDXID'))[:200])}, "
            "expected 'SPDXRef-DOCUMENT'"
        )
    expected_name = f"{REGISTRY}/{image.name}@{image.digest}"
    if data.get("name") != expected_name:
        return (
            f"document name is {one_line(repr(data.get('name'))[:200])}, "
            f"expected {expected_name!r}"
        )
    packages = data.get("packages")
    if not isinstance(packages, list) or not packages:
        return "packages must be a non-empty list"
    for item in cast(list[object], packages):
        if not isinstance(item, dict):
            return "packages must contain only objects"
        pkg_name = cast(dict[str, object], item).get("name")
        if not isinstance(pkg_name, str) or not pkg_name.strip():
            return "every package must have a non-empty string name"
    return None


def scan_problem(
    predicate: object, image: Image, sha: str
) -> tuple[str | None, tuple[str, str] | None]:
    """Why a scan predicate is invalid for ``image`` at ``sha``, or its timestamps."""

    def fail(reason: str) -> tuple[str, None]:
        return reason, None

    if not isinstance(predicate, dict):
        return fail("predicate is not a JSON object")
    expected_image = f"{REGISTRY}/{image.name}@{image.digest}"
    invoked_image = lookup(predicate, "invocation", "image")
    if invoked_image != expected_image:
        return fail(
            f"invocation.image is {one_line(repr(invoked_image)[:200])}, "
            f"expected {expected_image!r}"
        )
    invoked_commit = lookup(predicate, "invocation", "commit")
    if invoked_commit != sha:
        return fail(
            f"invocation.commit is {one_line(repr(invoked_commit)[:200])}, "
            f"expected {sha!r}"
        )
    scanner_uri = lookup(predicate, "scanner", "uri")
    if scanner_uri != TRIVY_SCANNER_URI:
        return fail(
            f"scanner.uri is {one_line(repr(scanner_uri)[:200])}, "
            f"expected {TRIVY_SCANNER_URI!r}"
        )
    scanner_version = lookup(predicate, "scanner", "version")
    if not isinstance(scanner_version, str) or not scanner_version.strip():
        return fail("scanner.version must be a non-empty string")
    policy = lookup(predicate, "scanner", "result", "policy")
    if not isinstance(policy, str) or not policy.strip():
        return fail("scanner.result.policy must be a non-empty string")
    passed = lookup(predicate, "scanner", "result", "passed")
    if passed is not True:
        return fail(
            f"scanner.result.passed is {one_line(repr(passed)[:200])}, expected True"
        )
    counts = (
        (
            "library.high",
            lookup(predicate, "scanner", "result", "counts", "library", "high"),
            True,
        ),
        (
            "library.critical",
            lookup(predicate, "scanner", "result", "counts", "library", "critical"),
            True,
        ),
        (
            "os.high",
            lookup(predicate, "scanner", "result", "counts", "os", "high"),
            False,
        ),
        (
            "os.critical",
            lookup(predicate, "scanner", "result", "counts", "os", "critical"),
            True,
        ),
        ("secrets", lookup(predicate, "scanner", "result", "counts", "secrets"), True),
    )
    for label, value, must_be_zero in counts:
        if not is_non_negative_int(value):
            return fail(
                f"scanner.result.counts.{label} is {one_line(repr(value)[:200])}, "
                "expected a non-negative integer"
            )
        if must_be_zero and value != 0:
            return fail(f"scanner.result.counts.{label} is {value}, expected 0")
    started_raw = lookup(predicate, "metadata", "scanStartedOn")
    started_dt = parse_rfc3339(started_raw)
    if started_dt is None:
        return fail(
            f"metadata.scanStartedOn is not a valid RFC 3339 timestamp: "
            f"{one_line(repr(started_raw)[:200])}"
        )
    finished_raw = lookup(predicate, "metadata", "scanFinishedOn")
    finished_dt = parse_rfc3339(finished_raw)
    if finished_dt is None:
        return fail(
            f"metadata.scanFinishedOn is not a valid RFC 3339 timestamp: "
            f"{one_line(repr(finished_raw)[:200])}"
        )
    if started_dt > finished_dt:
        return fail("metadata.scanStartedOn is after metadata.scanFinishedOn")
    db_updated_raw = lookup(predicate, "scanner", "db", "lastUpdate")
    if parse_rfc3339(db_updated_raw) is None:
        return fail(
            f"scanner.db.lastUpdate is not a valid RFC 3339 timestamp: "
            f"{one_line(repr(db_updated_raw)[:200])}"
        )
    return None, (cast(str, finished_raw), cast(str, db_updated_raw))


def verify_statement(
    image: Image,
    sha: str,
    chain: Sequence[str],
    runner: Runner,
    label: str,
    predicate_type: str,
) -> tuple[Attestation, tuple[str, str] | None]:
    """Verify one signed statement type for ``image`` and return the matching entry."""
    result = runner(attestation_argv(image.name, image.digest, predicate_type))
    if result.returncode != 0:
        raise ReleaseError(
            f"{image.name}: {label}: gh attestation verify failed: "
            f"{one_line(result.stderr.strip()[:500])}"
        )
    try:
        parsed: object = json.loads(result.stdout, parse_constant=reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ReleaseError(f"{image.name}: {label}: gh printed invalid JSON") from error
    results = cast(list[object], parsed) if isinstance(parsed, list) else []
    if not results:
        raise ReleaseError(f"{image.name}: {label}: no attestation results")
    problems: list[str] = []
    for entry in results:
        try:
            attestation = parse_attestation(entry, runner)
        except ReleaseError as error:
            raise ReleaseError(f"{image.name}: {label}: {error}") from error
        problem = attestation_problem(
            attestation, image, sha, chain, predicate_type=predicate_type
        )
        timestamps: tuple[str, str] | None = None
        if problem is None:
            if predicate_type == SBOM_PREDICATE:
                problem = sbom_problem(attestation.predicate, image)
            elif predicate_type == SCAN_PREDICATE:
                problem, timestamps = scan_problem(attestation.predicate, image, sha)
        if problem is None:
            return attestation, timestamps
        problems.append(problem)
    raise ReleaseError(
        f"{image.name}: {label}: no attestation passes every check: "
        f"{'; '.join(problems)}"
    )


def verify_image_evidence(
    image: Image, sha: str, chain: Sequence[str], runner: Runner
) -> Evidence:
    """Verify provenance, SBOM, and scan statements for ``image`` in order."""
    timestamps: tuple[str, str] | None = None
    for label, predicate_type in STATEMENTS:
        _, found = verify_statement(image, sha, chain, runner, label, predicate_type)
        if predicate_type == SCAN_PREDICATE:
            timestamps = found
    if timestamps is None:
        raise ReleaseError(f"{image.name}: scan: missing scan timestamps")
    scanned_at, db_updated_at = timestamps
    return Evidence(image.name, image.digest, scanned_at, db_updated_at)


def verify_attestations(
    root: Path,
    sha: str,
    images: Sequence[Image],
    runner: Runner,
    ref: str = MAIN_REF,
) -> list[Evidence]:
    """Require, for every image, valid provenance, SBOM, and scan attestations."""
    check_git_ref(ref, full=True)
    head_sha = commit_of(root, ref)
    chain = first_parent(root, head_sha)
    return [verify_image_evidence(image, sha, chain, runner) for image in images]


# --- Upgrade base -----------------------------------------------------------

# How many earlier commits may stand in for a base whose images are not all published.
MAX_BASE_STEPS = 20
# A change to one of these is tested from the last release instead of from main.
RELEASE_BASE_PATHS = ("charts", "libs/db/agent_director_db")
CRANE_ERROR = re.compile(r"^Error: .*$", re.MULTILINE)
CRANE_NOT_FOUND = re.compile(r": (MANIFEST_UNKNOWN|NAME_UNKNOWN)\b")
CRANE_DENIED = re.compile(r": (DENIED|UNAUTHORIZED)\b")

ImageState = Literal["found", "not found", "denied", "wrong revision"]


@dataclass(frozen=True)
class UpgradeBase:
    commit: str
    version: str | None  # None for a commit of main that is not a release.
    images: list[Image]
    skipped: list[dict[str, Any]]


def _lookup_digest(
    runner: Runner, name: str, tag: str, *, allow_denied: bool = False
) -> tuple[Literal["found", "not found", "denied"], str | None]:
    """Read ``name:<tag>`` from the registry, classifying missing (and optionally denied) states.

    Only the registry's own "not found" codes (``MANIFEST_UNKNOWN``, ``NAME_UNKNOWN``)
    are states by default; ``DENIED`` and ``UNAUTHORIZED`` are treated as ``"denied"``
    only when ``allow_denied`` is set (for unauthenticated callers such as
    ``upgrade-base``). Any other failure, such as a timeout, a rate limit, a server
    error, or a refused login on an authenticated scan, raises, because it says nothing
    about whether the image exists. crane retries a failed HEAD as a GET and reports
    both; its last ``Error:`` line is the answer that counts.
    """
    result = runner(["crane", "digest", f"{REGISTRY}/{name}:{tag}"])
    if result.returncode != 0:
        errors = CRANE_ERROR.findall(result.stderr)
        answer = errors[-1] if errors else ""
        if CRANE_NOT_FOUND.search(answer):
            return "not found", None
        if allow_denied and CRANE_DENIED.search(answer):
            return "denied", None
        raise ReleaseError(f"{name}:{tag}: {one_line(result.stderr.strip())}")
    digest = result.stdout.removesuffix("\n")
    if DIGEST.fullmatch(digest) is None:
        raise ReleaseError(f"{name}:{tag}: malformed digest {one_line(digest[:100])}")
    return "found", digest


def _inspect_image(
    runner: Runner, name: str, tag: str, sha: str
) -> tuple[ImageState, str | None, dict[str, str] | None]:
    """Read ``name:<tag>`` from the registry and check its revision label against ``sha``."""
    state, digest = _lookup_digest(runner, name, tag, allow_denied=True)
    if state != "found" or digest is None:
        return state, None, None
    labels = image_labels(runner, name, digest)
    if labels.get(REVISION_LABEL) != sha:
        return "wrong revision", None, None
    return "found", digest, labels


def _resolve_upgrade_images(
    root: Path, sha: str, runner: Runner, tag: str | None = None
) -> tuple[list[Image], dict[str, ImageState]]:
    """Fetch every image of ``sha`` once, returning either its plan or unusable states."""
    source = GitCommit(root, sha)
    fetched: list[tuple[Mapping[str, Any], str, dict[str, str]]] = []
    unusable: dict[str, ImageState] = {}
    for definition in images_at(source):
        name = definition["name"]
        state, digest, labels = _inspect_image(runner, name, tag or sha, sha)
        if state != "found" or digest is None or labels is None:
            unusable[name] = state
        else:
            fetched.append((definition, digest, labels))
    if unusable:
        return [], unusable
    return [
        _image_from_labels(source, definition, digest, labels)
        for definition, digest, labels in fetched
    ], {}


def describe_unusable(images: dict[str, ImageState]) -> str:
    return ", ".join(
        f"{name}: {state}"
        + (" (make this package public)" if state == "denied" else "")
        for name, state in images.items()
    )


def upgrade_base(root: Path, base: str, head: str, runner: Runner) -> UpgradeBase:
    """The published version that an upgrade to ``head`` starts from.

    That is the newest release when the change touches the schema or the charts, and
    otherwise ``base`` or the nearest earlier first-parent commit whose images are all
    published. The images are those that the chosen commit defines.
    """
    require_full_history(root)
    if commit_of(root, base) not in git(root, "rev-list", head, "--").split():
        raise ReleaseError(
            f"{base} is not in the history of {head}, so an upgrade from it could be a "
            "downgrade; rebase the change first"
        )
    # A rename out of these paths changes them too, hence --no-renames.
    changed = git(
        root,
        "diff",
        "--name-only",
        "--no-renames",
        "--ignore-submodules=none",
        base,
        head,
        "--",
        *RELEASE_BASE_PATHS,
    )
    # A release that the base does not contain is newer than the change, so starting there
    # would test a downgrade.
    releases = version_tags(root, merged=base) if changed else []
    if releases:
        tag = releases[-1][1]
        version, commit = tag.removeprefix("v"), commit_of(root, f"refs/tags/{tag}")
        plan, unusable = _resolve_upgrade_images(root, commit, runner, tag=version)
        if unusable:
            raise ReleaseError(
                f"the images of v{version} are not usable: {describe_unusable(unusable)}"
            )
        return UpgradeBase(commit, version, plan, [])
    skipped: list[dict[str, Any]] = []
    for sha in first_parent(root, base)[: MAX_BASE_STEPS + 1]:
        plan, unusable = _resolve_upgrade_images(root, sha, runner)
        if not unusable:
            return UpgradeBase(sha, None, plan, skipped)
        print(f"skipped {sha}: {describe_unusable(unusable)}")
        skipped.append({"commit": sha, "images": unusable})
    raise ReleaseError(
        f"no commit has a complete set of images, from {base} back to "
        f"{skipped[-1]['commit']}: "
        + "; ".join(
            f"{item['commit'][:12]}: {describe_unusable(item['images'])}"
            for item in skipped
        )
    )


# --- Promote -----------------------------------------------------------------


def write_github_output(values: dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        raise ReleaseError("GITHUB_OUTPUT is not set")
    for key, value in values.items():
        if "\r" in value or "\n" in value:
            raise ReleaseError(f"output {key} contains a line break")
    with open(path, "a", encoding="utf-8") as handle:
        handle.writelines(f"{key}={value}\n" for key, value in values.items())


def validate_repository(repository: str, *, label: str = "repository") -> str:
    """Validate ``owner/repo``, rejecting path traversal dot segments."""
    if REPOSITORY_NAME.fullmatch(repository) is None:
        raise ReleaseError(f"invalid {label} {one_line(repr(repository)[:200])}")
    owner, name = repository.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise ReleaseError(f"invalid {label} {one_line(repr(repository)[:200])}")
    return repository


def github_repository() -> str:
    """``owner/name`` from $GITHUB_REPOSITORY, which API paths are built from."""
    repository = os.environ.get("GITHUB_REPOSITORY")
    if not repository:
        raise ReleaseError("GITHUB_REPOSITORY is not set")
    return validate_repository(repository, label="GITHUB_REPOSITORY")


def github_remote_repository(url: str) -> str | None:
    """Normalized ``owner/repo`` if ``url`` is a strict GitHub SSH/HTTPS remote URL."""
    for pattern in GITHUB_REMOTE_PATTERNS:
        match = pattern.fullmatch(url)
        if match is not None:
            candidate = match.group(1)
            if REPOSITORY_NAME.fullmatch(candidate) is None:
                return None
            owner, name = candidate.split("/", 1)
            if owner in {".", ".."} or name in {".", ".."}:
                return None
            return candidate.lower()
    return None


def canonical_main(root: Path, repository: str = REPOSITORY) -> str:
    """Return ``refs/remotes/<remote>/main`` for the one remote pointing at ``repository``."""
    expected = validate_repository(repository).lower()
    remote_names = [line for line in git(root, "remote").splitlines() if line]
    remotes: dict[str, list[str]] = {}
    for remote in remote_names:
        result = subprocess.run(
            ["git", "config", "--get-all", "--", f"remote.{remote}.url"],
            cwd=root,
            capture_output=True,
            check=False,
        )
        if result.returncode == 0:
            urls = [
                line
                for line in result.stdout.decode("utf-8", "replace").splitlines()
                if line
            ]
            if urls:
                remotes[remote] = urls
        elif result.returncode != 1:
            detail = result.stderr.decode("utf-8", "replace").strip()
            raise ReleaseError(f"git config failed: {detail}")
    if not remotes:
        raise ReleaseError(
            f"no git remotes configured; cannot find main for {repository}"
        )
    matching: list[str] = []
    for remote, urls in sorted(remotes.items()):
        repos = [github_remote_repository(url) for url in urls]
        if expected not in repos:
            continue
        if any(found != expected for found in repos):
            raise ReleaseError(
                f"remote {one_line(remote[:200])} has conflicting fetch URLs for {repository}"
            )
        matching.append(remote)
    if not matching:
        names = ", ".join(one_line(name[:200]) for name in sorted(remotes))
        raise ReleaseError(f"no git remote points at {repository} (remotes: {names})")
    if len(matching) > 1:
        names = ", ".join(one_line(name[:200]) for name in matching)
        raise ReleaseError(f"multiple git remotes point at {repository}: {names}")
    remote = matching[0]
    ref = f"refs/remotes/{remote}/main"
    try:
        commit_of(root, ref)
    except ReleaseError as error:
        safe_remote = one_line(remote[:200])
        raise ReleaseError(
            f"{one_line(ref[:200])} is not fetched; run `git fetch {safe_remote}`"
        ) from error
    return ref


def parent_of(root: Path, sha: str) -> str | None:
    parents = git(root, "rev-list", "--parents", "-n", "1", sha).split()
    return parents[1] if len(parents) > 1 else None


def same_toml(first: object, second: object) -> bool:
    """Equality that also compares types: Python has ``1 == 1.0 == True``, TOML has not."""
    if type(first) is not type(second):
        return False
    if isinstance(first, dict):
        left, right = cast(dict[str, object], first), cast(dict[str, object], second)
        return left.keys() == right.keys() and all(
            same_toml(value, right[key]) for key, value in left.items()
        )
    if isinstance(first, list):
        items, others = cast(list[object], first), cast(list[object], second)
        return len(items) == len(others) and all(map(same_toml, items, others))
    return first == second


def lock_delta_is_workspace_versions_only(
    before: bytes, after: bytes, version: str
) -> bool:
    """True when two uv.lock files differ only in the version of workspace packages.

    A version is masked only for a package that is virtual or editable on both sides,
    its source is compared as it is, and every masked version in ``after`` must be
    ``version`` and replace a string. Packages are compared by position, so a
    reordering fails too.
    """
    try:
        old = tomllib.loads(before.decode("utf-8"))
        new = tomllib.loads(after.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return False
    if not isinstance(old.get("package"), list) or not isinstance(
        new.get("package"), list
    ):
        return same_toml(old, new)
    # Every entry is compared, also one that is not a table.
    old_packages = cast(list[object], old.pop("package"))
    new_packages = cast(list[object], new.pop("package"))
    if len(old_packages) != len(new_packages):
        return False

    def in_workspace(package: dict[str, Any]) -> bool:
        source = as_object(package.get("source"))
        return "virtual" in source or "editable" in source

    for old_entry, new_entry in zip(old_packages, new_packages, strict=True):
        if not isinstance(old_entry, dict) or not isinstance(new_entry, dict):
            if not same_toml(old_entry, new_entry):
                return False
            continue
        old_package, new_package = as_object(old_entry), as_object(new_entry)
        # Only ``version`` is ever removed, so name and source are compared as they are.
        if in_workspace(old_package) and in_workspace(new_package):
            if new_package.get("version") != version:
                return False
            # The mask hides the old value, so its type is checked here.
            if not isinstance(old_package.get("version"), str):
                return False
            old_package = {k: v for k, v in old_package.items() if k != "version"}
            new_package = {k: v for k, v in new_package.items() if k != "version"}
        if not same_toml(old_package, new_package):
            return False
    return same_toml(old, new)


def require_version_bump_only(
    before: Source, after: Source, changed: Iterable[str], version: str
) -> None:
    """Fail unless ``after`` is exactly what `bump <version>` makes of ``before``.

    ``changed`` lists the paths that differ. Besides the bytes, the sets of version
    files must match, because a file added or removed together with a rename would
    otherwise slip through, and every version file and the lock keep their mode: a
    symlink or an executable file has the bytes of a regular one.
    """
    paths = sorted(set(changed))
    if version_files(before) != version_files(after):
        raise ReleaseError("the version files differ from those of the base")
    allowed = {field.path for field in version_files(after)} | {"uv.lock"}
    stray = [path for path in paths if path not in allowed]
    if stray:
        raise ReleaseError(
            f"changes outside the version files and uv.lock: {one_line(', '.join(stray))}"
        )
    if not paths:
        raise ReleaseError("nothing changed")
    for path in sorted(allowed):
        old, new = before.mode(path), after.mode(path)
        # A lock on one side only is reported with the lock comparison below.
        if (
            old is not None
            and new is not None
            and (old != new or old not in FILE_MODES)
        ):
            raise ReleaseError(
                f"{path}: file mode {old} became {new}; a release keeps regular files"
            )
    for path, expected in render_bump(before, version).items():
        if after.read_bytes(path) != expected:
            raise ReleaseError(f"{path} is not what `bump {version}` produces")
    # Compared whatever ``changed`` says: an untouched lock still holds the old workspace
    # versions. A tree with no lock on either side has nothing to compare; a lock on one
    # side only fails in read_bytes.
    has_lock = before.exists("uv.lock") or after.exists("uv.lock")
    if has_lock and not lock_delta_is_workspace_versions_only(
        before.read_bytes("uv.lock"), after.read_bytes("uv.lock"), version
    ):
        raise ReleaseError(
            f"uv.lock differs by more than workspace package versions set to {version}"
        )


def resolve_release_commit(root: Path, version: str, ref: str) -> str:
    """The first-parent commit of ``ref`` that bumped every version file to ``version``."""
    require_full_history(root)
    paths = sorted({field.path for field in version_files(GitCommit(root, ref))})
    listing = git(
        root,
        "--literal-pathspecs",
        "log",
        "--first-parent",
        "-z",
        "--format=%H%x00%s",
        ref,
        "--",
        *paths,
    ).split("\0")
    pattern = release_subject(version)
    found: list[str] = []
    for sha, subject in zip(listing[0::2], listing[1::2], strict=False):
        if pattern.fullmatch(subject) is None:
            continue
        if any(
            value != version for value in read_versions(GitCommit(root, sha)).values()
        ):
            continue
        # A field that is absent in the parent, such as a new workspace member, is
        # not a change; only a value that is present and different is.
        parent = parent_of(root, sha)
        if parent is not None and not any(
            value not in (None, version)
            for value in read_versions(GitCommit(root, parent)).values()
        ):
            continue
        found.append(sha)
    if not found:
        raise ReleaseError(f"no commit on {ref} released {version}")
    if len(found) > 1:
        raise ReleaseError(f"{len(found)} commits on {ref} released {version}: {found}")
    sha = found[0]
    parent = parent_of(root, sha)
    if parent is None:
        raise ReleaseError(f"{sha} has no parent to compare with")
    # A .gitmodules `ignore = all` would otherwise hide an added or changed gitlink.
    changed = git_bytes(
        root,
        "diff",
        "--no-renames",
        "--ignore-submodules=none",
        "-z",
        "--name-only",
        parent,
        sha,
    ).decode("utf-8")
    require_version_bump_only(
        GitCommit(root, parent),
        GitCommit(root, sha),
        [path for path in changed.split("\0") if path],
        version,
    )
    return sha


def changed_paths(root: Path) -> list[str]:
    """Paths of the working tree that differ from HEAD; an untracked file is an error."""
    status = git_bytes(
        root,
        "status",
        "--porcelain=v1",
        "-z",
        "--no-renames",
        "--untracked-files=all",
        "--ignore-submodules=none",
    ).decode("utf-8")
    paths: list[str] = []
    for entry in filter(None, status.split("\0")):
        # `XY <path>`
        code, path = entry[:2], entry[3:]
        if code == "??":
            raise ReleaseError(f"untracked file {one_line(path)}")
        paths.append(path)
    return paths


def commit_payload(root: Path, base: str, branch: str, version: str) -> dict[str, Any]:
    """The GraphQL request that commits the working tree's version bump onto ``branch``.

    The working tree must be ``base`` plus exactly what `bump <version>` writes,
    judged by the comparison a release commit has to pass.
    """
    repository = github_repository()
    if git(root, "rev-parse", "HEAD").strip() != base:
        raise ReleaseError(f"HEAD is not {base}")
    changed = sorted(set(changed_paths(root)))
    tree = WorkingTree(root)
    require_version_bump_only(GitCommit(root, base), tree, changed, version)
    additions = [
        {"path": path, "contents": base64.b64encode(tree.read_bytes(path)).decode()}
        for path in changed
    ]
    return {
        "query": (
            "mutation($input: CreateCommitOnBranchInput!)"
            "{createCommitOnBranch(input:$input){commit{oid}}}"
        ),
        "variables": {
            "input": {
                "branch": {
                    "repositoryNameWithOwner": repository,
                    "branchName": branch,
                },
                "expectedHeadOid": base,
                "message": {"headline": f"chore(release): {version}"},
                "fileChanges": {"additions": additions},
            }
        },
    }


def tag_plan(version: str, images: Sequence[Image]) -> list[tuple[Image, list[str]]]:
    """The tags each image gets: the version, plus ``<upstream>-platform.<version>``."""
    return [
        (
            image,
            [version]
            + ([f"{image.upstream}-platform.{version}"] if image.upstream else []),
        )
        for image in images
    ]


def read_tags(
    plan: Sequence[tuple[Image, str]], runner: Runner
) -> tuple[list[tuple[Image, str]], list[str]]:
    """The planned tags that are absent, and what is wrong with the others.

    A tag that points elsewhere or cannot be read is a problem; only MANIFEST_UNKNOWN
    means a tag is absent.
    """
    absent: list[tuple[Image, str]] = []
    problems: list[str] = []
    for image, tag in plan:
        reference = f"{REGISTRY}/{image.name}:{tag}"
        try:
            found = crane_digest(runner, reference)
        except ReleaseError as error:
            problems.append(str(error))
            continue
        if found is None:
            absent.append((image, tag))
        elif found != image.digest:
            problems.append(f"{reference} is {found}, not {image.digest}")
    return absent, problems


def retag(version: str, images: Sequence[Image], runner: Runner) -> None:
    """Point every planned tag at its image digest, never moving an existing tag.

    The preflight reads every tag first and writes nothing when one is in conflict;
    every tag is read again once the missing ones are written.
    """
    plan = [(image, tag) for image, tags in tag_plan(version, images) for tag in tags]
    absent, problems = read_tags(plan, runner)
    if problems:
        raise ReleaseError(f"nothing was tagged: {'; '.join(problems)}")
    for image, tag in absent:
        result = runner(
            ["crane", "tag", f"{REGISTRY}/{image.name}@{image.digest}", tag]
        )
        if result.returncode != 0:
            raise ReleaseError(
                f"tagging {image.name}:{tag} failed: {one_line(result.stderr.strip())}"
            )
    missing, problems = read_tags(plan, runner)
    problems += [f"{REGISTRY}/{image.name}:{tag} is absent" for image, tag in missing]
    if problems:
        raise ReleaseError(f"tags do not match after tagging: {'; '.join(problems)}")


# `gh api` ends its message with the status in parentheses; this is the only answer
# that means "not found".
HTTP_NOT_FOUND = re.compile(r"\(HTTP 404\)$", re.MULTILINE)
BUILD_WORKFLOW = "build-push.yml"
# Every build leg of a push run is named for the commit it builds, after this job id.
BUILD_LEG = "build-push"
# A run in one of these states has not finished.
UNFINISHED_RUN = {"queued", "in_progress", "waiting", "requested", "pending"}
# A job that ended in one of these states did not fail the run.
PASSING_JOB = {"success", "skipped", "neutral"}
MAX_FAILED_JOBS = 10
# GitHub lists at most 1000 runs for a filtered query.
RUNS_PER_PAGE = 100
MAX_RUN_PAGES = 10


def gh_get(runner: Runner, path: str, *flags: str) -> str | None:
    """The output of a GET; None when the API answers HTTP 404, any other failure raises."""
    result = runner(["gh", "api", path, *flags])
    if result.returncode == 0:
        return result.stdout
    if HTTP_NOT_FOUND.search(result.stderr):
        return None
    raise ReleaseError(f"gh api {path} failed: {one_line(result.stderr.strip())}")


def tag_state(
    version: str,
    commit: str,
    runner: Runner,
    repository: str | None = None,
) -> str:
    """``absent``, ``resumable``, ``released`` or ``conflict`` for ``vVERSION``.

    The tag resolves only through ``commits/tags/``: a branch of the same name is not
    covered by the tag ruleset, and the unqualified endpoint could return its commit.
    """
    repo = (
        github_repository() if repository is None else validate_repository(repository)
    )
    tag = f"v{version}"
    ref = gh_get(runner, f"repos/{repo}/git/ref/tags/{tag}", "--jq", ".ref")
    release = gh_get(runner, f"repos/{repo}/releases/tags/{tag}", "--jq", ".tag_name")
    if release is not None and release.removesuffix("\n") != tag:
        raise ReleaseError(f"the release of {tag} is named {one_line(repr(release))}")
    if ref is None:
        return "absent" if release is None else "released"
    if ref.removesuffix("\n") != f"refs/tags/{tag}":
        raise ReleaseError(f"{tag} resolves to the ref {one_line(repr(ref))}")
    answer = gh_get(runner, f"repos/{repo}/commits/tags/{tag}", "--jq", ".sha")
    found = (answer or "").removesuffix("\n")
    if SHA40.fullmatch(found) is None:
        raise ReleaseError(f"{tag} exists but resolves to no commit")
    if found != commit:
        return "conflict"
    return "resumable" if release is None else "released"


def released_commit(
    version: str,
    runner: Runner,
    repository: str = REPOSITORY,
) -> str:
    """Commit of a published, non-draft, non-prerelease GitHub Release ``vVERSION``.

    Requires both ``refs/tags/vVERSION`` and the GitHub Release, and resolves the
    commit only through ``commits/tags/vVERSION``. Never reads ``GITHUB_REPOSITORY``.
    """
    try:
        parse_version(version)
    except ValueError as error:
        raise ReleaseError(str(error)) from error
    repo = validate_repository(repository)
    tag = f"v{version}"
    ref = gh_get(runner, f"repos/{repo}/git/ref/tags/{tag}", "--jq", ".ref")
    if ref is None:
        raise ReleaseError(f"{tag} has no tag in {repo}")
    if ref.removesuffix("\n") != f"refs/tags/{tag}":
        raise ReleaseError(f"{tag} resolves to the ref {one_line(repr(ref)[:200])}")
    release_text = gh_get(runner, f"repos/{repo}/releases/tags/{tag}")
    if release_text is None:
        raise ReleaseError(f"{tag} has no GitHub Release in {repo}")
    try:
        release = json.loads(release_text, parse_constant=reject_json_constant)
    except (ValueError, RecursionError) as error:
        raise ReleaseError(
            f"gh api repos/{repo}/releases/tags/{tag} printed invalid JSON"
        ) from error
    if not isinstance(release, dict):
        raise ReleaseError(f"the release of {tag} is not a JSON object")
    release_obj = cast(dict[str, Any], release)
    tag_name = release_obj.get("tag_name")
    if tag_name != tag:
        raise ReleaseError(
            f"the release of {tag} is named {one_line(repr(tag_name)[:200])}"
        )
    if release_obj.get("draft") is not False:
        raise ReleaseError(f"{tag} release is a draft or missing draft flag")
    if release_obj.get("prerelease") is not False:
        raise ReleaseError(f"{tag} release is a prerelease or missing prerelease flag")
    answer = gh_get(runner, f"repos/{repo}/commits/tags/{tag}", "--jq", ".sha")
    found = (answer or "").removesuffix("\n")
    if SHA40.fullmatch(found) is None:
        raise ReleaseError(f"{tag} exists but resolves to no commit")
    return found


def images_equal(first: Sequence[Image], second: Sequence[Image]) -> None:
    """Fail unless both plans hold the same images with the same fields."""
    left = {image.name: image for image in first}
    right = {image.name: image for image in second}
    problems: list[str] = []
    for name in sorted(left.keys() | right.keys()):
        if name not in right:
            problems.append(f"{name} is only in the first plan")
        elif name not in left:
            problems.append(f"{name} is only in the second plan")
        elif left[name] != right[name]:
            fields = [
                key
                for key, value in asdict(left[name]).items()
                if value != asdict(right[name])[key]
            ]
            problems.append(f"{name} differs in {', '.join(fields)}")
    if problems:
        raise ReleaseError(f"the image plans differ: {'; '.join(problems)}")


def gh_json(runner: Runner, path: str, *flags: str) -> object:
    output = gh_get(runner, path, *flags)
    if output is None:
        raise ReleaseError(f"gh api {path} found nothing")
    try:
        return json.loads(output)
    except json.JSONDecodeError as error:
        raise ReleaseError(f"gh api {path} printed invalid JSON") from error


def run_jobs(runner: Runner, repository: str, run_id: int) -> list[tuple[str, object]]:
    """Name and conclusion of every job of a run; every page of jobs is read."""
    pages = gh_json(
        runner,
        f"repos/{repository}/actions/runs/{run_id}/jobs?per_page=100",
        "--paginate",
        "--slurp",
    )
    if not isinstance(pages, list):
        raise ReleaseError(f"the jobs of run {run_id} are not a list of pages")
    return [
        (as_text(job.get("name")), job.get("conclusion"))
        for page in as_objects(pages)
        for job in as_objects(page.get("jobs"))
    ]


def push_runs(
    runner: Runner, repository: str, older: Sequence[str]
) -> tuple[list[dict[str, Any]], bool]:
    """Push runs of the build workflow, newest first, and whether they are enough.

    ``older`` holds the commits before the release commit. No run listed after a run of
    one of them can have built the release commit, so the search ends at that page.
    """
    path = (
        f"repos/{repository}/actions/workflows/{BUILD_WORKFLOW}/runs"
        f"?event=push&branch=main&per_page={RUNS_PER_PAGE}"
    )
    found: list[dict[str, Any]] = []
    for page in range(1, MAX_RUN_PAGES + 1):
        listing = gh_json(runner, path if page == 1 else f"{path}&page={page}")
        entries = as_object(listing).get("workflow_runs")
        if not isinstance(entries, list):
            raise ReleaseError("the workflow runs are not a list")
        runs = as_objects(cast(list[object], entries))
        found += runs
        if len(entries) < RUNS_PER_PAGE or any(
            run.get("head_sha") in older for run in runs
        ):
            return found, True
    return found, False


def build_status(root: Path, sha: str, runner: Runner) -> str:
    """One line on the push build of ``sha``; an operator's hint, never a gate.

    A merge-queue batch is built by one run keyed to the batch head, so a run for
    ``sha`` or a later first-parent commit can have built ``sha``. A run with a build leg
    that names ``sha`` decides, but a failed one gives way to a newer run that is still
    running for the oldest such commit. Without a leg, the runs that matter are those
    for that oldest commit: one that is still running, or that stopped before its legs
    started because ``setup`` failed or the legs were skipped or cancelled, is named
    with the way on. Otherwise ``sha`` is unbuilt: a push that a CI skip directive
    suppressed leaves its commits unbuilt, and the next push builds only its own. The
    version is given up only when the search for runs was complete.
    """
    repository = github_repository()
    chain = first_parent(root, MAIN_REF)
    position = chain.index(sha) + 1 if sha in chain else 0
    candidates, older = chain[:position], chain[position:] if position else []
    # A SHA that is not on main has no run to look for.
    runs, complete = push_runs(runner, repository, older) if candidates else ([], True)
    found: list[tuple[int, int, dict[str, Any]]] = []
    for run in runs:
        head, run_id = run.get("head_sha"), run.get("id")
        if (
            isinstance(head, str)
            and head in candidates
            and isinstance(run_id, int)
            and not isinstance(run_id, bool)
        ):
            found.append((candidates.index(head), run_id, run))
    found.sort(key=lambda item: item[:2], reverse=True)
    if complete:
        unbuilt = (
            f"no push run built {sha}; a CI skip directive in the push that carried it "
            "is a likely cause, so prepare the next higher version instead"
        )
        last = "this version can't be released"
    else:
        unbuilt = (
            f"found no push run that built {sha}, but the search was incomplete; look "
            f"for it in the runs of {BUILD_WORKFLOW} before you give up this version"
        )
        last = (
            f"look for another run in the runs of {BUILD_WORKFLOW} before you give up "
            "this version, because the search was incomplete"
        )
    failed: str | None = None  # The newest run with a leg for ``sha``.
    stopped: str | None = None  # The newest useful run without one.
    active: tuple[int, str] | None = None  # The newest unfinished nearest run.
    for index, run_id, run in found:
        nearest = index == found[0][0]
        if as_text(run.get("status")) in UNFINISHED_RUN:
            if nearest:
                wait = f"build still running, wait for run {run_id}, then re-dispatch"
                active = active or (run_id, wait)
                stopped = stopped or wait
            continue
        jobs = run_jobs(runner, repository, run_id)
        # A leg names the commit it builds. A matrix job that never started is listed as
        # one job with no commit in its name (its id, or its name with the expressions
        # unrendered), and a skipped job built nothing: neither tells which commits the
        # run covers.
        legs = [
            job
            for job in jobs
            if job[0].startswith(BUILD_LEG)
            and job[1] != "skipped"
            and SHA40.search(job[0])
        ]
        mine = [job for job in legs if sha in job[0]]
        # A run that failed before its build legs started has none: the failed jobs it
        # does list say where it stopped, and re-running them is the way on.
        if not mine and (legs or not nearest or run.get("conclusion") == "success"):
            continue
        names = [name for name, result in mine or jobs if result not in PASSING_JOB]
        if mine and not names:
            return "build succeeded, the image or attestation check itself failed"
        shown = [md_code(name[:100]) for name in names[:MAX_FAILED_JOBS]]
        if len(names) > MAX_FAILED_JOBS:
            shown.append(f"and {len(names) - MAX_FAILED_JOBS} more")
        line = (
            f"build failed in {', '.join(shown) or 'no job'}; re-run failed jobs on run "
            f"{run_id} (all jobs if it is older than 7 days); if the scan fails again, "
            f"{last}"
        )
        if mine:
            # The sort puts every newer run of the nearest commit before this one.
            failed = failed or (active[1] if active and active[0] > run_id else line)
        else:
            stopped = stopped or line
    return failed or stopped or unbuilt


def escape_pipes(text: str) -> str:
    """Escape ``|`` for a table cell.

    The table parser reads a backslash and the character after it as one unit, so an
    even run of backslashes before a pipe needs one more; an odd run already escapes it.
    """
    escaped: list[str] = []
    backslashes = 0
    for char in text:
        if char == "|" and backslashes % 2 == 0:
            escaped.append("\\")
        escaped.append(char)
        backslashes = backslashes + 1 if char == "\\" else 0
    return "".join(escaped)


def md_code(text: str, table: bool = False) -> str:
    """``text`` as one inline code span, which GitHub renders without links or mentions.

    Backslash and entity escapes do not stop mentions and issue links; code spans do.
    """
    text = "".join(char if char.isprintable() else " " for char in text) or " "
    if table:
        text = escape_pipes(text)
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def defuse_ci_skips(text: str) -> str:
    """Turn each directive that makes GitHub skip workflows into one that does not.

    A squash merge uses the PR body as the commit message, and a push whose message
    holds a directive starts no workflow. Only the brackets change, so the text stays
    readable. Apply it to the rendered text: ``md_code`` turns a control character into
    a space, which can complete a directive.
    """
    return CI_SKIP_DIRECTIVE.sub(lambda found: f"({found[1]})", text)


def command_lines(argv: Sequence[str]) -> str:
    """A shell command with each option on its own continued line."""
    groups: list[list[str]] = []
    for token in argv:
        if token.startswith("--") or not groups:
            groups.append([token])
        else:
            groups[-1].append(token)
    return " \\\n    ".join(" ".join(group) for group in groups)


def render_notes(
    version: str,
    commit: str,
    images: Sequence[Image],
    exercised: dict[str, bool],
    previous: str | None,
    commits: Sequence[Commit],
    upgrade_steps: str = "",
) -> str:
    """The Markdown of a GitHub Release; ``upgrade_steps`` is a rendered section or empty."""
    tag = f"v{version}"
    rows = [
        "| image | digest | tags | integration |",
        "| --- | --- | --- | --- |",
    ]
    for image, tags in tag_plan(version, images):
        state = "exercised" if exercised[image.name] else "not-exercised"
        cells = [
            md_code(image.name, table=True),
            md_code(image.digest, table=True),
            ", ".join(md_code(item, table=True) for item in tags),
            state,
        ]
        rows.append(f"| {' | '.join(cells)} |")
    blocks = [
        f"# {tag}",
        f"Commit: {md_code(commit)}",
        *([upgrade_steps] if upgrade_steps else []),
        "## Images\n\n" + "\n".join(rows),
    ]
    skipped = [
        f"- {md_code(image.name)}{' (placeholder)' if image.placeholder else ''}"
        for image in images
        if not exercised[image.name]
    ]
    if skipped:
        blocks.append(
            "## Not exercised by the integration suite\n\n" + "\n".join(skipped)
        )
    sample = images[0]
    reference = f"{REGISTRY}/{sample.name}@{sample.digest}"
    label = "'.config.Labels[\"" + REVISION_LABEL + "\"]'"
    verify_blocks = [
        "Resolve the commit from the ruleset-protected tag:",
        f"```sh\ngh api repos/{REPOSITORY}/commits/tags/{tag} --jq .sha\n```",
    ]
    for statement_label, predicate_type in STATEMENTS:
        verify_blocks.append(
            f"Verify the {statement_label} attestation of an image, and check that "
            f"the subject name in its output is "
            f"{md_code(f'{REGISTRY}/{sample.name}')}:"
        )
        verify_blocks.append(
            f"```sh\n{command_lines(attestation_argv(sample.name, sample.digest, predicate_type))}\n```"
        )
    verify_blocks.append(
        "An attestation alone also passes for older `main` builds, so require the "
        "image's revision label to equal the commit above:"
    )
    verify_blocks.append(
        f"```sh\ncrane config --platform {PLATFORM} {reference} | jq -r {label}\n```"
    )
    blocks.append("## Verify\n\n" + "\n\n".join(verify_blocks))
    heading = f"## Changes since {previous}" if previous else "## Changes"
    shown = commits if previous else commits[:FIRST_RELEASE_CHANGES]
    lines = [f"- {md_code(item.subject)} ({item.sha[:7]})" for item in shown]
    if len(shown) < len(commits):
        lines.append(f"...and {len(commits) - len(shown)} more")
    blocks.append(heading + "\n\n" + "\n".join(lines))
    return "\n\n".join(blocks) + "\n"


def read_exercised(path: Path, names: Iterable[str]) -> dict[str, bool]:
    """Parse ``name<TAB>exercised|not-exercised`` lines; they must cover ``names`` exactly."""
    states = {"exercised": True, "not-exercised": False}
    lines = path.read_text(encoding="utf-8").split("\n")
    if lines[-1] == "":
        lines.pop()
    result: dict[str, bool] = {}
    for line in lines:
        name, tab, state = line.partition("\t")
        if not tab or state not in states or name in result:
            raise ReleaseError(
                f"{path}: invalid or duplicate line {one_line(repr(line))}"
            )
        result[name] = states[state]
    if set(result) != set(names):
        raise ReleaseError(f"{path}: its names differ from the images")
    return result


# --- Scan --------------------------------------------------------------------

# The findings the pull request gate blocks on (scan-images.sh), by report class:
# library packages at HIGH and CRITICAL, OS packages at CRITICAL only.
GATED_SEVERITIES: dict[str, frozenset[str]] = {
    "library": frozenset({"HIGH", "CRITICAL"}),
    "os": frozenset({"CRITICAL"}),
}
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
ISSUE_TITLE = "Fixable vulnerabilities in release"
ISSUE_BODY_LIMIT = 60_000
ISSUE_HEADER = (
    "| CVE | package | installed | fixed | severity |",
    "| --- | --- | --- | --- | --- |",
)
REMEDIATION = (
    "Once `main` carries the fix, dispatch Release Prepare with the next version that "
    "`release.py suggest` reports. Releases are roll-forward only, so there is no "
    "backport to the affected version."
)
# Distinct exit codes of vuln-issue; every other non-zero code is an error to a caller.
NO_FIXABLE_FINDINGS = 3
REPORT_MISSING = 2


@dataclass(frozen=True)
class ScanTarget:
    name: str
    digest: str
    scope: Literal["main", "release"]


def commit_of(root: Path, ref: str) -> str:
    """The commit a fully qualified ref names."""
    check_git_ref(ref)
    sha = git(root, "rev-parse", "--verify", f"{ref}^{{commit}}").strip()
    if SHA40.fullmatch(sha) is None:
        raise ReleaseError(f"{one_line(ref[:100])} resolves to {one_line(sha[:100])!r}")
    return sha


def _describe_missing_scan_images(images: Mapping[str, str]) -> str:
    return ", ".join(f"{name}: {state}" for name, state in images.items())


def _resolve_main_scan_images(
    source: GitCommit, sha: str, runner: Runner
) -> tuple[list[ScanTarget], dict[str, str]]:
    """Resolve every image defined at ``sha``, failing at once on wrong revision labels."""
    targets: list[ScanTarget] = []
    unusable: dict[str, str] = {}
    for definition in images_at(source):
        name = definition["name"]
        state, digest = _lookup_digest(runner, name, sha)
        if state != "found" or digest is None:
            unusable[name] = state
        else:
            labels = image_labels(runner, name, digest)
            if labels.get(REVISION_LABEL) != sha:
                raise ReleaseError(
                    f"{name}:{sha}: revision label is "
                    f"{one_line(repr(labels.get(REVISION_LABEL)))}, expected {sha}"
                )
            targets.append(ScanTarget(name, digest, "main"))
    return targets, unusable


def _emit_main_scan_fallback(
    head_sha: str,
    sha: str,
    skipped: Sequence[tuple[str, dict[str, str]]],
    *,
    annotate: bool,
) -> None:
    for skipped_sha, images in skipped:
        print(
            f"release: skipped {skipped_sha}: {_describe_missing_scan_images(images)}",
            file=sys.stderr,
        )
    if skipped:
        steps = len(skipped)
        noun = "commit" if steps == 1 else "commits"
        notice = (
            f"main head {head_sha} had incomplete images; "
            f"scanning {sha} ({steps} {noun} behind)"
        )
        prefix = "::warning::" if annotate else "release: "
        print(f"{prefix}{notice}", file=sys.stderr)


def main_scan_targets(
    root: Path, runner: Runner, *, annotate: bool = False
) -> list[ScanTarget]:
    """The images of the newest first-parent commit of main with every image published.

    Starts at main's head and steps back at most ``MAX_BASE_STEPS`` commits when a build
    is still running or a newly added image has not been published yet. Every found image
    must carry a revision label matching that commit. Any other registry error (including
    ``DENIED`` and ``UNAUTHORIZED``) or a mismatched revision label fails at once, and if
    no commit in that window has a complete set of images, the command fails rather than
    silently scanning a partial or empty set.
    """
    require_full_history(root, require_tags=True)
    head_sha = commit_of(root, MAIN_REF)
    skipped: list[tuple[str, dict[str, str]]] = []
    for steps, sha in enumerate(first_parent(root, head_sha)[: MAX_BASE_STEPS + 1]):
        source = GitCommit(root, sha)
        if steps > 0 and not source.glob("images/*/Dockerfile"):
            break
        targets, unusable = _resolve_main_scan_images(source, sha, runner)
        if not unusable:
            _emit_main_scan_fallback(head_sha, sha, skipped, annotate=annotate)
            return targets
        skipped.append((sha, unusable))
    raise ReleaseError(
        f"no commit of main has a complete set of images, from {head_sha} back to "
        f"{skipped[-1][0]}: "
        + "; ".join(
            f"{sha[:12]}: {_describe_missing_scan_images(images)}"
            for sha, images in skipped
        )
    )


def release_scan_targets(
    root: Path, runner: Runner
) -> tuple[str, list[ScanTarget]] | None:
    """The version and images of the newest release tag, None before the first release.

    The images are those of the tag's commit, and each digest passes the checks promote
    makes, so a tag that was moved cannot send an unrelated image to the scan.
    """
    require_full_history(root, require_tags=True)
    tags = version_tags(root)
    if not tags:
        return None
    tag = tags[-1][1]
    version = tag.removeprefix("v")
    commit = commit_of(root, f"refs/tags/{tag}")
    plan = image_plan(root, commit, runner, tag=version)
    verify_attestations(root, commit, plan, runner)
    return version, [ScanTarget(image.name, image.digest, "release") for image in plan]


@dataclass(frozen=True)
class Finding:
    cve: str
    package: str
    installed: str
    fixed: str
    severity: str


def expected_names(text: str) -> list[str]:
    """The image names of ``--expected``: a non-empty JSON array of distinct names.

    An empty list is an error, because "nothing was expected" would read as a clean scan.
    """
    try:
        data: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ReleaseError(f"--expected is not JSON: {error}") from error
    names = cast(list[object], data) if isinstance(data, list) else []
    valid = [
        name
        for name in names
        if isinstance(name, str) and images_module().IMAGE_NAME.fullmatch(name)
    ]
    if not names or len(valid) != len(names) or len(set(valid)) != len(valid):
        raise ReleaseError(
            "--expected must be a non-empty array of distinct image names"
        )
    return valid


def read_report(reports: Path, name: str) -> dict[str, Any] | None:
    """The Trivy report of a release image, None when it is absent.

    A link is never followed: the directory and the file must be what the artifact
    download made them.
    """
    directory = reports / f"report-release-{name}"
    try:
        directory_mode = directory.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(directory_mode):
        raise ReleaseError(f"{name}: its report directory is not a directory")
    path = directory / "report.json"
    try:
        file_mode = path.lstat().st_mode
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(file_mode):
        raise ReleaseError(f"{name}: its report is not a regular file")
    try:
        return load_json_object(name, path.read_text(encoding="utf-8"))
    except RecursionError as error:
        raise ReleaseError(f"{name}: its report is nested too deeply") from error


def strict_objects(value: object, what: str) -> list[dict[str, Any]]:
    """A list of JSON objects; ``None`` stands for an empty list."""
    if value is None:
        return []
    items = cast(list[object], value) if isinstance(value, list) else None
    if items is None or not all(isinstance(item, dict) for item in items):
        raise ReleaseError(f"{what} is not a list of objects")
    return cast(list[dict[str, Any]], items)


def string_field(item: dict[str, Any], key: str, what: str, required: bool) -> str:
    value = item.get(key)
    if value is None and not required:
        return ""
    if not isinstance(value, str) or (required and not value):
        raise ReleaseError(f"{what}: {key} is not a text")
    return value


def fixable_findings(name: str, report: dict[str, Any]) -> list[Finding]:
    """The findings of a Trivy report that have a fix and are at a gated severity.

    Anything that is not a Trivy report raises: only a report that was read in full can
    mean "no fixable findings".
    """
    version = report.get("SchemaVersion")
    if not isinstance(version, int) or isinstance(version, bool):
        raise ReleaseError(f"{name}: its report is not a Trivy report")
    found: list[Finding] = []
    for result in strict_objects(report.get("Results"), f"{name}: Results"):
        cls = result.get("Class", "")
        if not isinstance(cls, str):
            raise ReleaseError(f"{name}: a result has a Class that is not a text")
        gated = GATED_SEVERITIES["os" if cls == "os-pkgs" else "library"]
        for item in strict_objects(
            result.get("Vulnerabilities"), f"{name}: Vulnerabilities"
        ):
            what = f"{name}: a vulnerability"
            finding = Finding(
                string_field(item, "VulnerabilityID", what, True),
                string_field(item, "PkgName", what, True),
                string_field(item, "InstalledVersion", what, False),
                string_field(item, "FixedVersion", what, False),
                string_field(item, "Severity", what, True),
            )
            if finding.severity in gated and finding.fixed:
                found.append(finding)
    return sorted(
        found,
        key=lambda f: (
            SEVERITY_ORDER.index(f.severity)
            if f.severity in SEVERITY_ORDER
            else len(SEVERITY_ORDER),
            f.cve,
            f.package,
            f.installed,
        ),
    )


def finding_row(finding: Finding) -> str:
    cells = (
        finding.cve,
        finding.package,
        finding.installed,
        finding.fixed,
        finding.severity,
    )
    return f"| {' | '.join(md_code(cell, table=True) for cell in cells)} |"


def omitted_line(count: int) -> str:
    verb = "finding is" if count == 1 else "findings are"
    return (
        f"Truncated at {ISSUE_BODY_LIMIT:,} characters: {count} more {verb} not listed; "
        "see code scanning for all of them."
    )


def render_issue(version: str, findings: dict[str, list[Finding]]) -> str:
    """The issue body: one table per image with findings, at most ``ISSUE_BODY_LIMIT``.

    The limit is met by leaving out whole rows, never by cutting text: a cut inside a code
    span would leave the rest of the untrusted text live Markdown.
    """
    gated = ", ".join(
        f"{label} {' and '.join(sorted(GATED_SEVERITIES[key], key=SEVERITY_ORDER.index))}"
        for key, label in (("library", "library packages"), ("os", "OS packages"))
    )
    head = [
        f"# {ISSUE_TITLE} v{version}",
        "",
        f"Findings with a fix at the gated severities: {gated}.",
        "",
        REMEDIATION,
    ]
    sections = [
        (["", f"## {md_code(name)}", "", *ISSUE_HEADER], [finding_row(f) for f in rows])
        for name, rows in findings.items()
    ]
    everything = [
        *head,
        *(line for header, rows in sections for line in (*header, *rows)),
    ]
    full = "\n".join(everything) + "\n"
    if len(full) <= ISSUE_BODY_LIMIT:
        return full
    total = sum(len(rows) for _, rows in sections)
    # Room for the blank line and the closing line, which are written last.
    budget = ISSUE_BODY_LIMIT - len(omitted_line(total)) - 2
    lines = list(head)
    used = sum(len(line) + 1 for line in lines)
    shown = 0
    full_table = True
    for header, rows in sections:
        # A table has a header and a row at least.
        block = [*header, rows[0]]
        cost = sum(len(line) + 1 for line in block)
        if used + cost > budget:
            break
        lines.extend(block)
        used += cost
        shown += 1
        for row in rows[1:]:
            if used + len(row) + 1 > budget:
                full_table = False
                break
            lines.append(row)
            used += len(row) + 1
            shown += 1
        if not full_table:
            break
    return "\n".join([*lines, "", omitted_line(total - shown)]) + "\n"


# --- Commands ---------------------------------------------------------------


def format_field(field: VersionField, value: str | None) -> str:
    shown = "<missing>" if value is None else value
    return one_line(f"{field.path}:{field.key}={shown}")


def command_check(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    if args.list_files:
        paths = sorted({field.path for field in version_files(WorkingTree(root))})
        print("".join(f"{path}\n" for path in paths), end="")
        return 0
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
    # `uv lock` writes through a link as well.
    for path in [*changed, *([] if args.no_lock else ["uv.lock"])]:
        if (root / path).is_symlink():
            raise ValueError(f"refusing to write through symlink {path}")
        # A directory above the file can be a link too.
        if not (root / path).resolve().is_relative_to(root.resolve()):
            raise ValueError(f"refusing to write {path}: it is outside the checkout")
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


def file_versions(source: Source) -> list[tuple[int, int, int]]:
    """The versions the version files of ``source`` hold."""
    return [
        parse_version(value)
        for value in read_versions(source).values()
        if value is not None
    ]


def prepared_versions(root: Path) -> set[tuple[int, int, int]]:
    """Versions with a release commit on the first-parent history of HEAD.

    A reverted release commit still counts: its version was prepared once.
    """
    subjects = git(root, "log", "--first-parent", "-z", "--format=%s", "HEAD")
    found = (RELEASE_COMMIT.fullmatch(subject) for subject in subjects.split("\0"))
    return {
        parse_version(match[1])
        for match in found
        if match and SEMVER.fullmatch(match[1])
    }


def command_validate(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    version = parse_version(args.version)
    tags = version_tags(root)
    latest = tags[-1] if tags else ((0, 0, 0), "the 0.0.0 baseline")
    if version <= latest[0]:
        raise ValueError(f"{args.version} must be greater than {latest[1]}")
    if args.tag_order_only:
        return 0
    files = file_versions(WorkingTree(root))
    if files and version <= max(files):
        raise ValueError(
            f"{args.version} must be greater than the version in the files "
            f"({'.'.join(map(str, max(files)))})"
        )
    if version in prepared_versions(root):
        raise ValueError(
            f"{args.version} was already prepared; choose a higher version"
        )
    return 0


def usable_version(
    root: Path, base: tuple[int, int, int], level: Bump
) -> tuple[int, int, int]:
    """The version ``level`` asks for above ``base``, or the first above it that validate accepts.

    ``validate`` also refuses a version that is not above the files, and one that
    was prepared before: after a skipped or reverted release the newest tag is behind both.
    The files are those of HEAD, which is what ``validate`` reads on a clean checkout.
    Release Prepare runs ``suggest`` after ``bump`` has written the version it prepares
    into the working tree; that version is not committed yet, and the suggestion must
    not move past it.
    """
    major, minor, patch = parse_version(apply_bump(base, level))
    files = file_versions(GitCommit(root, "HEAD"))
    if files and (major, minor, patch) <= max(files):
        major, minor, patch = max(files)
        patch += 1
    prepared = prepared_versions(root)
    while (major, minor, patch) in prepared:
        patch += 1
    return major, minor, patch


def level_of(base: tuple[int, int, int], version: tuple[int, int, int]) -> Bump:
    """How far ``version`` is above ``base``."""
    if version[0] != base[0]:
        return "major"
    return "minor" if version[1] != base[1] else "patch"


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
    if level is None:
        suggestion = "none"
    else:
        version = usable_version(root, base, level)
        suggestion = f"{level_of(base, version)} ({'.'.join(map(str, version))})"
    if args.format == "markdown":
        # Every subject sits in a code span, so no marker is needed for the PR body. The
        # body becomes the squash commit message, hence the skip directives.
        heading = f"## Commits since {previous_tag}" if previous_tag else "## Commits"
        shown = commits[:FIRST_RELEASE_CHANGES]
        lines = [
            f"- {md_code(commit.subject)} ({commit.sha[:7]}, {commit_level or 'none'})"
            for commit, commit_level in zip(shown, levels, strict=False)
        ]
        if len(shown) < len(commits):
            lines.append(f"...and {len(commits) - len(shown)} more")
        # The body outlives the pull request as the squash commit message, so the line
        # says what the suggestion was when this release was prepared, not what the
        # next one should be.
        closing = f"Suggested bump when this release was prepared: {suggestion}"
        body = f"{heading}\n\n" + "\n".join(lines) + f"\n\n{closing}"
        print(defuse_ci_skips(body))
        return 0
    # Subjects are untrusted: the stop-commands block hides workflow commands in them.
    token = secrets.token_hex(16)
    print(f"::stop-commands::{token}")
    for commit, commit_level in zip(commits, levels, strict=True):
        print(f"{commit.sha[:7]} [{commit_level or 'none'}] {commit.subject}")
    print(f"::{token}::")
    print(f"commits since {previous_tag or 'the beginning'}: {len(commits)}")
    print(f"suggested bump: {suggestion}")
    return 0


def command_build_matrix(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    entries = build_matrix(root, args.after, None if args.single else args.before)
    print(json.dumps({"include": entries}, separators=(",", ":")))
    return 0


def without_ignored_namespaces(
    pods: dict[str, Any], ignored: Sequence[str]
) -> dict[str, Any]:
    """``pods`` without the pods of an ignored namespace; a pod without one is kept."""
    kept = [
        pod
        for pod in as_objects(pods.get("items"))
        if as_text(as_object(pod.get("metadata")).get("namespace")) not in ignored
    ]
    return {**pods, "items": kept}


def command_exercised(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    exemptions = read_exemptions(args.exemptions) if args.exemptions else None
    names = [image["name"] for image in images_at(WorkingTree(root))]
    if exemptions is not None:
        for exempt in exemptions.images:
            if exempt.name not in names:
                raise ReleaseError(f"{args.exemptions}: {exempt.name} is not an image")
    expected = read_expected_digests(args.expected) if args.expected else None
    config_digests = node_config_digests(args.node_images)
    pods = without_ignored_namespaces(
        read_json_object(args.pods), args.ignore_namespace
    )
    exercised: set[str] = set()
    for image, image_id, working in started_images(pods):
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
        # A failed container's image is compared above, but it did not do its work.
        if working:
            exercised.add(name)
    if not exercised:
        raise ReleaseError("no first-party image ran")
    for name in names:
        print(f"{name}\t{'exercised' if name in exercised else 'not-exercised'}")
    if exemptions is not None:
        exempt_names = {exempt.name for exempt in exemptions.images}
        problems = [
            f"{name} did not run successfully and is not exempt"
            for name in names
            if name not in exercised and name not in exempt_names
        ] + [
            f"{name} ran, so remove the exemption"
            for name in names
            if name in exercised and name in exempt_names
        ]
        if problems:
            raise ReleaseError("; ".join(problems))
    return 0


def command_resolve(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    sha = resolve_release_commit(root, args.version, args.ref)
    if args.github_output:
        write_github_output({"commit": sha})
    print(sha)
    return 0


def command_images(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    plan = image_plan(root, args.sha, runner)
    print(json.dumps([asdict(image) for image in plan], separators=(",", ":")))
    return 0


def command_upgrade_base(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    found = upgrade_base(root, args.base, args.head, runner)
    kind = "main" if found.version is None else "release"
    out = cast(Path, args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "digests.tsv").write_text(
        "".join(f"{image.name}\t{image.digest}\n" for image in found.images),
        encoding="utf-8",
    )
    record = {
        "commit": found.commit,
        "kind": kind,
        "version": found.version,
        "skipped": found.skipped,
    }
    (out / "base.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    shown = f"release v{found.version}" if found.version else "main"
    print(f"upgrade from {shown} at {found.commit}")
    return 0


def command_verify_attestations(
    args: argparse.Namespace, root: Path, runner: Runner
) -> int:
    verify_attestations(root, args.sha, read_images(args.images), runner, ref=args.ref)
    return 0


def command_retag(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    retag(args.version, read_images(args.images), runner)
    return 0


class UpgradeEntriesModule(Protocol):
    def pending(self, base: Source, source: Source) -> Sequence[Any]: ...
    def render(self, entries: Sequence[Any]) -> str: ...


def upgrade_steps_since(root: Path, previous: str | None, commit: str) -> str:
    """The section on breaking changes that ``commit`` adds to the ``previous`` tag.

    The first release has none: there is no earlier release to upgrade from.
    """
    if previous is None:
        return ""
    # Loaded here because upgrade_entries imports this module. Under pytest only `tools`
    # is on the path, and when this file runs as a script only `tools/scripts` is.
    package = f"{__package__}." if __package__ else ""
    entries = cast(
        UpgradeEntriesModule, importlib.import_module(f"{package}upgrade_entries")
    )
    base = GitCommit(root, commit_of(root, f"refs/tags/{previous}"))
    return entries.render(entries.pending(base, GitCommit(root, commit)))


def command_notes(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    images = read_images(args.images)
    exercised = read_exercised(args.exercised, (image.name for image in images))
    previous = previous_tag(root, args.version)
    text = render_notes(
        args.version,
        args.commit,
        images,
        exercised,
        previous,
        changes(root, previous, args.commit),
        upgrade_steps_since(root, previous, args.commit),
    )
    args.out.write_text(text, encoding="utf-8")
    return 0


def command_commit_payload(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    payload = commit_payload(root, args.base, args.branch, args.version)
    print(json.dumps(payload, separators=(",", ":")))
    return 0


def require_published_predecessor(root: Path, version: str, runner: Runner) -> None:
    """Fail when the newest tag below ``version`` has no GitHub Release.

    The notes of ``version`` start from that tag, and entries under ``upgrades/`` that it
    contains may already be deleted, so nobody would ever read them.
    """
    previous = previous_tag(root, version)
    if previous is None:
        return
    path = f"repos/{github_repository()}/releases/tags/{previous}"
    found = gh_get(runner, path, "--jq", ".tag_name")
    if found is None:
        raise ReleaseError(
            f"{previous} has a tag but no GitHub Release; promote it before v{version}, "
            "because the notes start from it"
        )
    if found.removesuffix("\n") != previous:
        raise ReleaseError(
            f"the release of {previous} is named {one_line(repr(found)[:200])}"
        )


def command_tag_state(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    state = tag_state(args.version, args.commit, runner)
    # The state is printed before a refusal, so a caller that captures it always has one.
    print(state)
    if state == "released":
        raise ReleaseError(f"v{args.version} already has a GitHub Release")
    if state == "conflict":
        raise ReleaseError(
            f"v{args.version} points at a commit other than {args.commit}"
        )
    require_published_predecessor(root, args.version, runner)
    if args.github_output:
        # Resuming an older version must not make it the Latest release.
        latest = is_newest_release(root, args.version)
        write_github_output({"state": state, "latest": "true" if latest else "false"})
    return 0


def command_images_equal(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    images_equal(read_images(args.first), read_images(args.second))
    return 0


def command_build_status(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    print(build_status(root, args.sha, runner))
    return 0


def command_scan_targets(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    release = release_scan_targets(root, runner)
    version, release_targets = release if release else ("", [])
    targets = [
        *main_scan_targets(root, runner, annotate=bool(args.github_output)),
        *release_targets,
    ]
    matrix = json.dumps(
        {
            "target": [
                {
                    "name": target.name,
                    "repository": f"{REGISTRY}/{target.name}",
                    "digest": target.digest,
                    "scope": target.scope,
                }
                for target in targets
            ]
        },
        separators=(",", ":"),
    )
    if not args.github_output:
        print(matrix)
        return 0
    write_github_output(
        {
            "matrix": matrix,
            "has_targets": "true" if targets else "false",
            "has_release": "true" if release else "false",
            "version": version,
            "release_names": json.dumps(
                [target.name for target in release_targets], separators=(",", ":")
            ),
        }
    )
    return 0


def command_vuln_issue(args: argparse.Namespace, root: Path, runner: Runner) -> int:
    names = expected_names(args.expected)
    reports = cast(Path, args.reports)
    if reports.is_symlink():
        raise ReleaseError("the reports directory is a link")
    findings: dict[str, list[Finding]] = {}
    missing: list[str] = []
    for name in names:
        report = read_report(reports, name)
        if report is None:
            missing.append(name)
        elif found := fixable_findings(name, report):
            findings[name] = found
    if missing:
        # Exit 2 means the scan is incomplete; 3 would close the issue on it.
        print(f"release: no report for {', '.join(missing)}", file=sys.stderr)
        return REPORT_MISSING
    if not findings:
        return NO_FIXABLE_FINDINGS
    args.out.write_text(render_issue(args.version, findings), encoding="utf-8")
    return 0


BRANCH_NAME = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*")


def branch_argument(text: str) -> str:
    """A short branch name: no ``refs/`` prefix, no whitespace or odd characters."""
    if BRANCH_NAME.fullmatch(text) is None or text.startswith("refs/"):
        raise argparse.ArgumentTypeError(f"not a short branch name: {text!r}")
    return text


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
    check.add_argument("--format", choices=["text", "json"])
    check.add_argument(
        "--list-files",
        action="store_true",
        help="print the version-file paths without reading their values "
        "(not with --version or --format)",
    )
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
    suggest.add_argument(
        "--format",
        choices=["text", "markdown"],
        default="text",
        help="markdown is a PR-body section; text is for logs",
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
        "--exemptions",
        type=Path,
        help="TOML of images allowed not to run; fail on any other image that did not "
        "run, and on an exempt image that did",
    )
    exercised.add_argument(
        "--ignore-namespace",
        action="append",
        default=[],
        type=nonempty_argument,
        help="do not count the pods of this namespace; repeatable",
    )
    exercised.set_defaults(run=command_exercised)

    resolve = commands.add_parser(
        "resolve", help="print the first-parent commit that released X"
    )
    resolve.add_argument("version", type=version_argument)
    resolve.add_argument("--ref", default=MAIN_REF)
    resolve.add_argument(
        "--github-output",
        action="store_true",
        help="also append commit=<sha> to $GITHUB_OUTPUT",
    )
    resolve.set_defaults(run=command_resolve)

    plan = commands.add_parser(
        "images", help="print the digest plan of a commit's images as JSON"
    )
    plan.add_argument("sha", type=sha_argument)
    plan.set_defaults(run=command_images)

    base = commands.add_parser(
        "upgrade-base",
        help="find the published version that an upgrade to a change starts from",
    )
    base.add_argument(
        "--base", type=sha_argument, required=True, help="the commit the change is on"
    )
    base.add_argument(
        "--head", type=sha_argument, required=True, help="the commit with the change"
    )
    base.add_argument(
        "--out",
        type=Path,
        required=True,
        help="directory for digests.tsv and base.json",
    )
    base.set_defaults(run=command_upgrade_base)

    verify = commands.add_parser(
        "verify-attestations",
        help="require provenance, SBOM, and scan attestations for every image",
    )
    verify.add_argument("sha", type=sha_argument)
    verify.add_argument("--images", type=Path, required=True)
    verify.add_argument("--ref", default=MAIN_REF)
    verify.set_defaults(run=command_verify_attestations)

    promote = commands.add_parser(
        "retag", help="tag every image digest with the version, never moving a tag"
    )
    promote.add_argument("--images", type=Path, required=True)
    promote.add_argument("--version", type=version_argument, required=True)
    promote.set_defaults(run=command_retag)

    notes = commands.add_parser("notes", help="write the GitHub Release notes")
    notes.add_argument("version", type=version_argument)
    notes.add_argument("--commit", type=sha_argument, required=True)
    notes.add_argument("--images", type=Path, required=True)
    notes.add_argument("--exercised", type=Path, required=True)
    notes.add_argument("--out", type=Path, required=True)
    notes.set_defaults(run=command_notes)

    payload = commands.add_parser(
        "commit-payload",
        help="print the GraphQL request that commits the working tree's version bump",
    )
    payload.add_argument("--base", type=sha_argument, required=True)
    payload.add_argument("--branch", type=branch_argument, required=True)
    payload.add_argument("--version", type=version_argument, required=True)
    payload.set_defaults(run=command_commit_payload)

    state = commands.add_parser(
        "tag-state",
        help="print absent, resumable, released or conflict for the tag of X (the last two "
        "exit 1, and all do while the newest earlier tag has no GitHub Release)",
    )
    state.add_argument("version", type=version_argument)
    state.add_argument("--commit", type=sha_argument, required=True)
    state.add_argument(
        "--github-output",
        action="store_true",
        help="also append state=<state> and latest=true|false to $GITHUB_OUTPUT",
    )
    state.set_defaults(run=command_tag_state)

    equal = commands.add_parser(
        "images-equal", help="exit 1 unless two image plans are identical"
    )
    equal.add_argument("first", type=Path)
    equal.add_argument("second", type=Path)
    equal.set_defaults(run=command_images_equal)

    status = commands.add_parser(
        "build-status",
        help="print one line on the push build of a commit (a hint, never a gate)",
    )
    status.add_argument("sha", type=sha_argument)
    status.set_defaults(run=command_build_status)

    targets = commands.add_parser(
        "scan-targets",
        help="print the images the daily scan covers: main's head and the newest release",
    )
    targets.add_argument(
        "--github-output",
        action="store_true",
        help="append matrix, has_targets, has_release, version and release_names "
        "to $GITHUB_OUTPUT instead of printing the matrix",
    )
    targets.set_defaults(run=command_scan_targets)

    issue = commands.add_parser(
        "vuln-issue",
        help="write the issue body of the fixable findings in a release's scan reports "
        "(exit 3: none; exit 2: an expected report is missing)",
    )
    issue.add_argument("--reports", type=Path, required=True)
    issue.add_argument(
        "--expected", required=True, help="JSON array of the release image names"
    )
    issue.add_argument("--version", type=version_argument, required=True)
    issue.add_argument("--out", type=Path, required=True)
    issue.set_defaults(run=command_vuln_issue)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    root: Path = ROOT,
    runner: Runner = run_tool,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if (
        args.command == "check"
        and args.list_files
        and (args.version is not None or args.format is not None)
    ):
        parser.error("--list-files excludes --version and --format")
    handler: Handler = args.run
    try:
        return handler(args, root, runner)
    except (ValueError, OSError) as error:
        print(f"release: {one_line(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
