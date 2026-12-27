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
FILE_MODES = {ENTRY_FILE: "100644", "before.sh": "100755", "after.sh": "100755"}
REQUIRED_KEYS = ("title", "breaks", "steps")
OPTIONAL_KEYS = ("data", "expected_changes")
DATA = ("kept", "not-carried")
CHANGE_KEYS = ("kind", "name", "reason")
CHANGE_KINDS = ("column", "table", "secret", "volume", "workflow")
# GitHub refuses release notes that are too long, and that shows only at the release.
MAX_TEXT = 500
# A title that means to mark a breaking change and misses the conventional pattern, such as
# `Feat!: x`, `feat-x!: y` or `feat!(api): x`. A quote starts the title of a revert.
MISPLACED_MARK = re.compile(r"[^:\"]*!\s*:|[A-Za-z]+\s*!\s*\([^()]*\)\s*:")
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


# --- Reading ----------------------------------------------------------------


def entry_files(source: release.Source) -> dict[str, dict[str, str]]:
    """The files of every entry directory, as path inside the entry to git mode."""
    entries: dict[str, dict[str, str]] = {}
    for path, mode in source.files(DIRECTORY).items():
        if path == README and mode == "100644":
            continue
        name, slash, file = path.removeprefix(f"{DIRECTORY}/").partition("/")
        if not slash:
            raise release.ReleaseError(
                f"{shown(path)}: {DIRECTORY}/ holds only README.md and entry directories"
            )
        entries.setdefault(name, {})[file] = mode
    return entries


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


def read_entry(source: release.Source, name: str, files: Mapping[str, str]) -> Entry:
    where = f"{DIRECTORY}/{release.one_line(name)}"
    match = ENTRY_NAME.fullmatch(name)
    if match is None:
        raise release.ReleaseError(f"{where}: the name must be <YYYY-MM-DD>-<slug>")
    try:
        date.fromisoformat(match["date"])
    except ValueError as error:
        raise release.ReleaseError(f"{where}: {match['date']} is not a date") from error
    for file, mode in files.items():
        expected = FILE_MODES.get(file)
        if expected is None:
            raise release.ReleaseError(
                f"{where}: unexpected file {shown(file)}; an entry holds only "
                f"{', '.join(FILE_MODES)}"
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

    ``base`` may be older than the format of today's entries, so only the names of its
    entries are read.
    """
    known = entry_files(base)
    return [entry for entry in read_entries(source) if entry.name not in known]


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


def require_history(root: Path) -> None:
    """A shallow clone lacks release tags and commits, which would read as no release."""
    if release.git(root, "rev-parse", "--is-shallow-repository").strip() == "true":
        raise release.ReleaseError(
            "this is a shallow clone; fetch the full history and the v* tags first"
        )


def release_trees(root: Path, base: str) -> list[tuple[str, release.Source]]:
    """The newest release and the one in preparation, each if there is one.

    A release in preparation is the newest release commit on ``base`` whose version is
    above every tag. Its content is fixed, although its tag follows hours later. A version
    that was skipped looks the same until the next one is tagged.
    """
    trees: list[tuple[str, release.Source]] = []
    tags = release.version_tags(root)
    newest, tag = tags[-1] if tags else ((0, 0, 0), None)
    if tag is not None:
        commit = release.commit_of(root, f"refs/tags/{tag}")
        trees.append((tag, release.GitCommit(root, commit)))
    for commit in release.changes(root, tag, base):
        match = release.RELEASE_COMMIT.fullmatch(commit.subject)
        if (
            match
            and release.SEMVER.fullmatch(match[1])
            and release.parse_version(match[1]) > newest
        ):
            name = f"the release commit of {match[1]}"
            trees.append((name, release.GitCommit(root, commit.sha)))
            break
    return trees


def older_releases(root: Path) -> list[tuple[str, release.Source]]:
    """Every release before the newest one."""
    return [
        (tag, release.GitCommit(root, release.commit_of(root, f"refs/tags/{tag}")))
        for _, tag in release.version_tags(root)[:-1]
    ]


def entry_content(source: release.Source, name: str) -> dict[str, tuple[str, bytes]]:
    """Mode and bytes of an entry by file name; empty when there is no such entry."""
    directory = f"{DIRECTORY}/{name}"
    return {
        path.removeprefix(directory): (mode, source.read_bytes(path))
        for path, mode in source.files(directory).items()
    }


def check_against_releases(root: Path, base: str, source: release.Source) -> None:
    """Fail when a change breaks the entries that an upgrade from a release relies on.

    Only what the change itself does counts, so an entry that is already on the base
    never blocks an unrelated change. Without a release everything is allowed, because
    nobody upgrades from one.
    """
    trees = release_trees(root, base)
    if not trees:
        return
    base_tree = release.GitCommit(root, base)
    present = read_entries(source)
    names = {entry.name for entry in present}
    # Without a tag the next release is the first one, and its notes have no entries.
    if release.version_tags(root):
        tag, tagged_tree = trees[0]
        needed = entry_files(base_tree).keys() - entry_files(tagged_tree).keys()
        for name in sorted(needed - names):
            raise release.ReleaseError(
                f"{DIRECTORY}/{release.one_line(name)} was deleted, but {tag} does not "
                "contain it; keep it until a release does. If its change was reverted, "
                "rewrite its text to say so"
            )
    older = older_releases(root)
    for entry in present:
        content = entry_content(source, entry.name)
        # An entry that a revert brings back is not new either.
        if content == entry_content(base_tree, entry.name) or any(
            content == entry_content(tree, entry.name) for _, tree in trees
        ):
            continue
        for label, tree in [*trees, *older]:
            # The notes and the pending list go by name, so new text under a name that is
            # already released would reach nobody, and old text under a new name would be
            # announced again.
            for name in entry_files(tree):
                if name == entry.name:
                    raise release.ReleaseError(
                        f"{entry.path}: {label} already contains an entry of this name; "
                        "leave that one as it is and write a new one"
                    )
                if content == entry_content(tree, name):
                    raise release.ReleaseError(
                        f"{entry.path}: repeats {DIRECTORY}/{release.one_line(name)}, "
                        f"which {label} already contains"
                    )
        if entry.data == "not-carried":
            raise release.ReleaseError(
                f'{entry.path}: data = "not-carried" is allowed only before the first '
                f"release, and there is {trees[-1][0]}"
            )


def is_breaking(subject: str) -> bool:
    if match := release.CONVENTIONAL_SUBJECT.match(subject):
        return match["breaking"] is not None
    if MISPLACED_MARK.match(subject):
        raise release.ReleaseError(
            f"the title {shown(subject)} has a `!` but is not in the form "
            "`type(scope)!: text`"
        )
    return False


def breaking_mark(subject: str, body: str) -> str | None:
    """What marks a change as breaking, by the rule that ``release.py suggest`` uses."""
    if is_breaking(subject):
        return f"the title {shown(subject)}"
    if release.has_breaking_footer(body):
        return "a BREAKING CHANGE footer in the description"
    return None


def adds_entry(root: Path, base: str, source: release.Source) -> bool:
    """Whether ``source`` has a new entry.

    One that is renamed, copied or brought back from a release is not new.
    """
    base_tree = release.GitCommit(root, base)
    trees = [tree for _, tree in [*release_trees(root, base), *older_releases(root)]]
    old = [
        entry_content(tree, name)
        for tree in [base_tree, *trees]
        for name in entry_files(tree)
    ]
    return any(
        entry_content(source, entry.name) not in old
        for entry in pending(base_tree, source)
    )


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
    require_history(root)
    chain = release.first_parent(root, "HEAD")
    if base not in chain:
        raise release.ReleaseError(f"{base} is not on the first-parent history of HEAD")
    for commit in reversed(release.changes(root, None, f"{base}..HEAD")):
        parent = chain[chain.index(commit.sha) + 1]
        tree = release.GitCommit(root, commit.sha)
        try:
            check_against_releases(root, parent, tree)
            mark = breaking_mark(commit.subject, commit.body)
            if mark and not adds_entry(root, parent, tree):
                raise release.ReleaseError(
                    f"{mark} marks a breaking change, but the commit adds no entry under "
                    f"{DIRECTORY}/ (see {README})"
                )
        except release.ReleaseError as error:
            raise release.ReleaseError(
                f"{commit.sha} {shown(commit.subject)}: {error}; correct that pull "
                "request, then queue it again"
            ) from error


# --- Commands ---------------------------------------------------------------

Handler = Callable[[argparse.Namespace, Path], None]


def base_commit(args: argparse.Namespace, root: Path) -> release.GitCommit:
    # Resolved first, so a commit that was not fetched is reported as such.
    return release.GitCommit(root, release.commit_of(root, args.base))


def command_check(args: argparse.Namespace, root: Path) -> None:
    source = release.WorkingTree(root)
    read_entries(source)
    if args.base is not None:
        require_history(root)
        check_against_releases(root, base_commit(args, root).sha, source)


def command_pending(args: argparse.Namespace, root: Path) -> None:
    for entry in pending(base_commit(args, root), release.WorkingTree(root)):
        print(entry.path)


def command_render(args: argparse.Namespace, root: Path) -> None:
    text = render(pending(base_commit(args, root), release.WorkingTree(root)))
    if text:
        print(text)


def command_require(args: argparse.Namespace, root: Path) -> None:
    if args.pull_request is None:
        require_for_commits(root, args.base)
    else:
        require_history(root)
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
        "validate every entry; with --base also refuse to drop an unreleased one",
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
