#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Breaking-change entries: what an operator has to do to upgrade over a change.

An entry is a directory ``upgrades/<YYYY-MM-DD>-<slug>/``; ``upgrades/README.md``
describes its files.
"""

import argparse
import functools
import re
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

# `release` alone fails under pytest, where only `tools` is on the path, and
# `scripts.release` fails when this file runs as a script.
if TYPE_CHECKING or not __package__:
    import release
else:
    from scripts import release

ROOT = Path(__file__).resolve().parents[2]
DIRECTORY = "upgrades"
README = f"{DIRECTORY}/README.md"
ENTRY_FILE = "entry.toml"
ENTRY_NAME = re.compile(
    r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})-[a-z0-9]+(?:-[a-z0-9]+)*"
)
# The files of an entry and the git mode each must have.
ENTRY_FILES = {ENTRY_FILE: "100644", "before.sh": "100755", "after.sh": "100755"}
REQUIRED_KEYS = ("title", "breaks", "steps")
OPTIONAL_KEYS = ("data", "expected_changes")
DATA = ("kept", "not-carried")
CHANGE_KEYS = ("kind", "name", "reason")
CHANGE_KINDS = ("column", "table", "secret", "volume", "workflow")
# GitHub refuses release notes that are too long, and that shows only at the release.
MAX_TEXT = 500
# A title that means to mark a breaking change and misses the conventional pattern, such as
# `Feat!: x`, `feat-x!: y` or `feat!(api): x`. A quote starts the title of a revert.
MISPLACED_MARK = re.compile(r"[^:\"]*(?:!\s*:|:!)|[A-Za-z0-9_-]+\s*!\s*\([^()]*\)\s*:")
HEADING = "## Breaking changes and upgrade steps"


@dataclass(frozen=True)
class ExpectedChange:
    kind: str
    name: str
    reason: str


@dataclass(frozen=True)
class Entry:
    name: str
    title: str
    breaks: str
    steps: tuple[str, ...]
    data: str
    expected_changes: tuple[ExpectedChange, ...]

    @property
    def path(self) -> str:
        return f"{DIRECTORY}/{self.name}"


def shown(value: object) -> str:
    """``value`` for an error message: on one line and not too long."""
    return release.one_line(repr(value)[:200])


# The files of an entry by name, each with its git mode and blob ID.
EntryFiles = dict[str, tuple[str, str]]


# --- Reading ----------------------------------------------------------------


def entry_files(source: release.Source) -> dict[str, EntryFiles]:
    """The files of every entry directory."""
    entries: dict[str, EntryFiles] = {}
    for path, file_id in source.files(DIRECTORY).items():
        if path == README and file_id[0] == "100644":
            continue
        name, slash, file = path.removeprefix(f"{DIRECTORY}/").partition("/")
        if not slash:
            raise release.ReleaseError(
                f"{shown(path)}: {DIRECTORY}/ holds only README.md and entry directories"
            )
        entries.setdefault(name, {})[file] = file_id
    return entries


@functools.cache
def entries_at(root: Path, commit: str) -> dict[str, EntryFiles]:
    """The entries of a commit or a tag, read once: neither changes while this runs."""
    return entry_files(release.GitCommit(root, commit))


def text_line(value: object, where: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or release.one_line(value) != value
        or len(value) > MAX_TEXT
    ):
        raise release.ReleaseError(
            f"{where} must be one line of text with at most {MAX_TEXT} characters"
        )
    return value


def check_keys(
    data: Mapping[str, object],
    required: Sequence[str],
    optional: Sequence[str],
    where: str,
) -> None:
    for key in data:
        if key not in required and key not in optional:
            raise release.ReleaseError(f"{where}: unknown key {shown(key)}")
    for key in required:
        if key not in data:
            raise release.ReleaseError(f"{where}: missing {key}")


def parse_changes(value: object, where: str) -> tuple[ExpectedChange, ...]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise release.ReleaseError(
            f"{where}: expected_changes must be an array of tables"
        )
    changes: list[ExpectedChange] = []
    for index, item in enumerate(cast(list[dict[str, object]], value), start=1):
        place = f"{where}: expected_changes #{index}"
        check_keys(item, CHANGE_KEYS, (), place)
        change = ExpectedChange(
            *(text_line(item[key], f"{place}: {key}") for key in CHANGE_KEYS)
        )
        if change.kind not in CHANGE_KINDS:
            raise release.ReleaseError(
                f"{place}: kind must be one of {', '.join(CHANGE_KINDS)}"
            )
        if any((change.kind, change.name) == (c.kind, c.name) for c in changes):
            raise release.ReleaseError(f"{place}: names the same change twice")
        changes.append(change)
    return tuple(changes)


def parse_entry(name: str, data: dict[str, Any]) -> Entry:
    where = f"{DIRECTORY}/{name}/{ENTRY_FILE}"
    check_keys(data, REQUIRED_KEYS, OPTIONAL_KEYS, where)
    steps: object = data["steps"]
    if not isinstance(steps, list) or not steps:
        raise release.ReleaseError(
            f"{where}: steps must be a non-empty array, with one line of text per step"
        )
    carried: object = data.get("data", "kept")
    if carried not in DATA:
        raise release.ReleaseError(f"{where}: data must be one of {', '.join(DATA)}")
    return Entry(
        name=name,
        title=text_line(data["title"], f"{where}: title"),
        breaks=text_line(data["breaks"], f"{where}: breaks"),
        steps=tuple(
            text_line(step, f"{where}: step {index}")
            for index, step in enumerate(cast(list[object], steps), start=1)
        ),
        data=cast(str, carried),
        expected_changes=parse_changes(data.get("expected_changes", []), where),
    )


def read_entry(source: release.Source, name: str, files: EntryFiles) -> Entry:
    where = f"{DIRECTORY}/{release.one_line(name)}"
    match = ENTRY_NAME.fullmatch(name)
    if match is None:
        raise release.ReleaseError(f"{where}: the name must be <YYYY-MM-DD>-<slug>")
    try:
        date.fromisoformat(match["date"])
    except ValueError as error:
        raise release.ReleaseError(f"{where}: {match['date']} is not a date") from error
    for file, (mode, _) in files.items():
        expected = ENTRY_FILES.get(file)
        if expected is None:
            raise release.ReleaseError(
                f"{where}: unexpected file {shown(file)}; an entry holds only "
                f"{', '.join(ENTRY_FILES)}"
            )
        if mode != expected:
            need = "an executable" if expected == "100755" else "a non-executable"
            raise release.ReleaseError(
                f"{where}/{file}: must be {need} regular file, not mode {mode}"
            )
    if ENTRY_FILE not in files:
        raise release.ReleaseError(f"{where}: missing {ENTRY_FILE}")
    return parse_entry(name, release.load_toml(source, f"{where}/{ENTRY_FILE}"))


def read_entries(source: release.Source) -> list[Entry]:
    """Every entry of ``source``, oldest first; an invalid one raises."""
    return [
        read_entry(source, name, files)
        for name, files in sorted(entry_files(source).items())
    ]


def pending(base: release.Source, source: release.Source) -> list[Entry]:
    """The entries of ``source`` that ``base`` does not have, oldest first.

    The entries of ``base`` are not read, because it may be older than today's format.
    """
    known = entry_files(base)
    return [
        read_entry(source, name, files)
        for name, files in sorted(entry_files(source).items())
        if name not in known
    ]


def render(entries: Sequence[Entry]) -> str:
    """The section for the operator; empty without entries.

    Every text sits in a code span, so it cannot add links, mentions or markup.
    """
    if not entries:
        return ""
    blocks = [HEADING]
    for entry in entries:
        blocks.append(f"### {release.md_code(entry.title)}")
        blocks.append(f"What breaks: {release.md_code(entry.breaks)}")
        if entry.data == "not-carried":
            blocks.append("The data of the old version is **not carried over**.")
        blocks.append(
            "\n".join(
                f"{index}. {release.md_code(step)}"
                for index, step in enumerate(entry.steps, start=1)
            )
        )
        if entry.expected_changes:
            lines = [
                f"- {change.kind} {release.md_code(change.name)}: "
                f"{release.md_code(change.reason)}"
                for change in entry.expected_changes
            ]
            blocks.append("Changed on purpose:\n\n" + "\n".join(lines))
    return "\n\n".join(blocks)


# --- Rules for a change -----------------------------------------------------


VersionTags = Sequence[tuple[tuple[int, int, int], str]]
ReleaseSnapshot = tuple[str, dict[str, EntryFiles]]
FilesKey = frozenset[tuple[str, tuple[str, str]]]


def _files_key(files: EntryFiles) -> FilesKey:
    return frozenset(files.items())


def _release_commit_label(subject: str, newest: tuple[int, int, int]) -> str | None:
    match = release.RELEASE_COMMIT.fullmatch(subject)
    if (
        match
        and release.SEMVER.fullmatch(match[1])
        and release.parse_version(match[1]) > newest
    ):
        return f"the release commit of {match[1]}"
    return None


def current_releases(
    root: Path, base: str, *, tags: VersionTags | None = None
) -> list[ReleaseSnapshot]:
    """The entries of the newest release and of the one in preparation, if they exist.

    A release in preparation is the newest release commit on ``base`` whose version is
    above every tag. Its content is fixed, although its tag follows hours later. A version
    that was skipped looks the same until the next one is tagged.
    """
    found: list[ReleaseSnapshot] = []
    version_tags = release.version_tags(root) if tags is None else tags
    newest, tag = version_tags[-1] if version_tags else ((0, 0, 0), None)
    if tag is not None:
        found.append((tag, entries_at(root, f"refs/tags/{tag}")))
    for commit in release.changes(root, tag, base):
        if label := _release_commit_label(commit.subject, newest):
            found.append((label, entries_at(root, commit.sha)))
            break
    return found


def older_releases(
    root: Path, *, tags: VersionTags | None = None
) -> list[ReleaseSnapshot]:
    """The entries of every release before the newest one."""
    version_tags = release.version_tags(root) if tags is None else tags
    return [(tag, entries_at(root, f"refs/tags/{tag}")) for _, tag in version_tags[:-1]]


def _check_deleted_entries(
    before: Mapping[str, EntryFiles],
    now: Mapping[str, EntryFiles],
    released: Mapping[str, EntryFiles],
    current: Sequence[ReleaseSnapshot],
) -> None:
    for name in sorted(before.keys() - released.keys() - now.keys()):
        # A release commit fixes the text of the entries it contains.
        fixed = any(name in entries for _, entries in current)
        advice = "add a new entry" if fixed else "rewrite its text"
        raise release.ReleaseError(
            f"{DIRECTORY}/{release.one_line(name)} was deleted before the newest v* tag "
            "contains it; keep it until then. If its change was reverted, "
            f"{advice} to say so"
        )


def _index_releases(
    releases: Sequence[ReleaseSnapshot],
) -> tuple[dict[str, str], dict[FilesKey, tuple[str, str]]]:
    by_name: dict[str, str] = {}
    by_content: dict[FilesKey, tuple[str, str]] = {}
    for label, entries in releases:
        for old_name, old_files in entries.items():
            by_name.setdefault(old_name, label)
            by_content.setdefault(_files_key(old_files), (label, old_name))
    return by_name, by_content


def _check_entry_against_releases(
    entry: Entry,
    files: EntryFiles,
    by_name: Mapping[str, str],
    by_content: Mapping[FilesKey, tuple[str, str]],
    current_label: str,
) -> None:
    # The notes and the pending list go by name, so new text under a name that is
    # already released would reach nobody, and old text under a new name would be
    # announced again.
    if label := by_name.get(entry.name):
        raise release.ReleaseError(
            f"{entry.path}: {label} already contains an entry of this name; "
            "leave that one as it is and write a new one"
        )
    if match := by_content.get(_files_key(files)):
        label, old_name = match
        raise release.ReleaseError(
            f"{entry.path}: repeats {DIRECTORY}/{release.one_line(old_name)}, "
            f"which {label} already contains"
        )
    if entry.data == "not-carried":
        raise release.ReleaseError(
            f'{entry.path}: data = "not-carried" is allowed only before the first '
            f"release, and there is {current_label}"
        )


def check_against_releases(
    root: Path,
    base: str,
    source: release.Source,
    *,
    tags: VersionTags | None = None,
    current: Sequence[ReleaseSnapshot] | None = None,
    older: Sequence[ReleaseSnapshot] | None = None,
) -> None:
    """Fail when a change breaks the entries that an upgrade from a release relies on.

    Only what the change itself does counts, so an entry that is already on the base
    never blocks an unrelated change. Before the first release commit everything is
    allowed, because nobody upgrades from an earlier state.
    """
    version_tags = release.version_tags(root) if tags is None else tags
    active = (
        current_releases(root, base, tags=version_tags) if current is None else current
    )
    if not active:
        return
    before, now = entries_at(root, base), entry_files(source)
    # Only a tag proves which version was released. Without one, any prepared version may
    # still be the first, also one that lacks the entry.
    released = active[0][1] if version_tags else {}
    _check_deleted_entries(before, now, released, active)
    history = older_releases(root, tags=version_tags) if older is None else older
    by_name, by_content = _index_releases([*active, *history])
    # A revert may bring an entry back, but only one that the last release still has. The
    # notes after that release would announce any other one again.
    unchanged = (before, active[-1][1])
    for name, files in sorted(now.items()):
        if any(files == known.get(name) for known in unchanged):
            continue
        entry = read_entry(source, name, files)
        _check_entry_against_releases(entry, files, by_name, by_content, active[-1][0])


def breaking_mark(subject: str, body: str) -> str | None:
    """What marks a change as breaking, by the rule that ``release.py suggest`` uses."""
    match = release.CONVENTIONAL_SUBJECT.match(subject)
    misplaced = (
        "!" in (match["scope"] or "") if match else MISPLACED_MARK.match(subject)
    )
    if misplaced:
        raise release.ReleaseError(
            f"the title {shown(subject)} has a `!` but is not in the form "
            "`type(scope)!: text`"
        )
    if match and match["breaking"]:
        return f"the title {shown(subject)}"
    if release.has_breaking_footer(body):
        return "a BREAKING CHANGE footer in the description"
    return None


def adds_entry(
    root: Path,
    base: str,
    source: release.Source,
    *,
    tags: VersionTags | None = None,
    current: Sequence[ReleaseSnapshot] | None = None,
    older: Sequence[ReleaseSnapshot] | None = None,
) -> bool:
    """Whether ``source`` has a new entry.

    One that is renamed, copied or brought back from a release is not new.
    """
    version_tags = release.version_tags(root) if tags is None else tags
    active = (
        current_releases(root, base, tags=version_tags) if current is None else current
    )
    history = older_releases(root, tags=version_tags) if older is None else older
    base_entries = entries_at(root, base)
    known = [base_entries, *(entries for _, entries in (*active, *history))]
    old = {_files_key(files) for entries in known for files in entries.values()}
    now = entry_files(source)
    for name, files in sorted(now.items()):
        if name not in base_entries:
            read_entry(source, name, files)
            if _files_key(files) not in old:
                return True
    return False


def read_pull_request(path: Path) -> tuple[str, str]:
    """Title and description from the API's answer; an empty description is null."""
    data = release.read_json_object(path)
    title, body = data.get("title"), data.get("body")
    if not isinstance(title, str) or not title or not isinstance(body, str | None):
        raise release.ReleaseError(f"{path}: not a pull request")
    return title, body or ""


def require_for_pull_request(
    root: Path, title: str, body: str, base: str, source: release.Source
) -> None:
    again = "re-run this job, which reads the current title and description"
    try:
        mark = breaking_mark(title, body)
    except release.ReleaseError as error:
        raise release.ReleaseError(f"{error}; correct it and {again}") from error
    if mark and not adds_entry(root, base, source):
        raise release.ReleaseError(
            f"{mark} marks a breaking change, but the pull request adds no entry under "
            f"{DIRECTORY}/ (see {README}); if the mark is wrong, remove it and {again}"
        )


def require_for_commits(root: Path, base: str) -> None:
    """Each first-parent commit in ``base..HEAD`` keeps the rules of a pull request.

    A later commit of the same merge group must not undo what an earlier one added.
    """
    chain = release.first_parent(root, "HEAD")
    if base not in chain:
        raise release.ReleaseError(f"{base} is not on the first-parent history of HEAD")
    parent_of = {chain[index]: chain[index + 1] for index in range(len(chain) - 1)}
    tags = release.version_tags(root)
    newest = tags[-1][0] if tags else (0, 0, 0)
    older = older_releases(root, tags=tags)
    current = current_releases(root, base, tags=tags)
    for commit in reversed(release.changes(root, None, f"{base}..HEAD")):
        parent = parent_of[commit.sha]
        tree = release.GitCommit(root, commit.sha)
        try:
            check_against_releases(
                root, parent, tree, tags=tags, current=current, older=older
            )
            mark = breaking_mark(commit.subject, commit.body)
            if mark and not adds_entry(
                root, parent, tree, tags=tags, current=current, older=older
            ):
                raise release.ReleaseError(
                    f"{mark} marks a breaking change, but the commit adds no entry under "
                    f"{DIRECTORY}/ (see {README})"
                )
        except ValueError as error:
            raise release.ReleaseError(
                f"{commit.sha} {shown(commit.subject)}: {error}; correct that pull "
                "request, then queue it again"
            ) from error
        if label := _release_commit_label(commit.subject, newest):
            current = [
                *(current[:1] if tags else []),
                (label, entries_at(root, commit.sha)),
            ]


# --- Commands ---------------------------------------------------------------

Handler = Callable[[argparse.Namespace, Path], None]


def base_commit(args: argparse.Namespace, root: Path) -> release.GitCommit:
    # Resolved first, so a commit that was not fetched is reported as such.
    return release.GitCommit(root, release.commit_of(root, args.base))


def command_check(args: argparse.Namespace, root: Path) -> None:
    source = release.WorkingTree(root)
    read_entries(source)
    if args.base is not None:
        release.require_full_history(root)
        check_against_releases(root, base_commit(args, root).sha, source)


def command_pending(args: argparse.Namespace, root: Path) -> None:
    for entry in pending(base_commit(args, root), release.WorkingTree(root)):
        print(entry.path)


def command_render(args: argparse.Namespace, root: Path) -> None:
    text = render(pending(base_commit(args, root), release.WorkingTree(root)))
    if text:
        print(text)


def command_require(args: argparse.Namespace, root: Path) -> None:
    release.require_full_history(root)
    if args.pull_request is None:
        require_for_commits(root, args.base)
        return
    title, body = read_pull_request(args.pull_request)
    base = base_commit(args, root).sha
    require_for_pull_request(root, title, body, base, release.WorkingTree(root))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="upgrade_entries.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name: str, run: Handler, text: str, *, base_required: bool) -> None:
        command = commands.add_parser(name, help=text)
        command.add_argument(
            "--base",
            type=release.sha_argument,
            required=base_required,
            help="the commit that the change starts from",
        )
        command.set_defaults(run=run)

    add(
        "check",
        command_check,
        "validate every entry; with --base also protect those that releases rely on",
        base_required=False,
    )
    add("pending", command_pending, "list the entries BASE lacks", base_required=True)
    add("render", command_render, "print them as Markdown", base_required=True)
    add(
        "require",
        command_require,
        "require a new entry for a breaking pull request, or for each breaking commit",
        base_required=True,
    )
    commands.choices["require"].add_argument(
        "--pull-request",
        type=Path,
        metavar="FILE",
        help="JSON with the title and body of the pull request; without it, each commit "
        "in BASE..HEAD is checked",
    )
    return parser


def main(argv: Sequence[str] | None = None, *, root: Path = ROOT) -> int:
    args = build_parser().parse_args(argv)
    handler: Handler = args.run
    try:
        handler(args, root)
    except (ValueError, OSError) as error:
        print(f"upgrade_entries: {release.one_line(str(error))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
