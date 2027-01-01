"""Unit tests for tools/scripts/upgrade_entries.py and the CI step that runs it."""

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import release, upgrade_entries
from tests.unit.test_release import commit, git, head, isolate_git, write

ROOT = Path(__file__).absolute().parents[2]
MINIMAL = 'title = "T"\nbreaks = "B"\nsteps = ["S"]\n'
CHANGE = '[[expected_changes]]\nkind = "column"\nname = "a.b"\nreason = "R"\n'


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    isolate_git(monkeypatch)


@pytest.fixture(scope="session")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The baseline repository, built once per worker and only ever copied."""
    root = tmp_path_factory.mktemp("upgrades-template")
    with pytest.MonkeyPatch.context() as patch:
        isolate_git(patch)
        # Without the sample hooks, which would be copied for every test.
        git(root, "init", "-q", "-b", "main", "--template=")
        write(root, "upgrades/README.md", "text\n")
        git(root, "add", ".")
        commit(root, "chore: baseline")
    return root


@pytest.fixture
def repo(tmp_path: Path, template: Path) -> Path:
    return shutil.copytree(template, tmp_path / "repo")


def add_entry(root: Path, name: str, text: str = MINIMAL) -> None:
    write(root, f"upgrades/{name}/entry.toml", text)


def add_script(root: Path, path: str, text: str = "#!/bin/bash\n") -> None:
    write(root, path, text)
    (root / path).chmod(0o755)


def commit_all(root: Path, subject: str) -> str:
    git(root, "add", "-A")
    return commit(root, subject)


def pull_request(root: Path, title: str, body: str | None = None) -> str:
    """The option that hands `require` the API's answer for a pull request."""
    path = root.parent / "pull-request.json"
    path.write_text(json.dumps({"number": 7, "title": title, "body": body}))
    return f"--pull-request={path}"


Run = Callable[..., tuple[int, str, str]]


@pytest.fixture
def run(repo: Path, capsys: pytest.CaptureFixture[str]) -> Run:
    def call(*args: str) -> tuple[int, str, str]:
        capsys.readouterr()
        code = upgrade_entries.main(args, root=repo)
        captured = capsys.readouterr()
        assert captured.err.count("\n") == (1 if code else 0)
        return code, captured.out, captured.err

    return call


def test_the_entries_of_this_repository_are_valid() -> None:
    assert upgrade_entries.main(["check"]) == 0


def test_the_example_in_the_readme_is_a_valid_entry(repo: Path, run: Run) -> None:
    readme = (ROOT / "upgrades/README.md").read_text(encoding="utf-8")
    example = readme.split("```toml\n")[1].split("```")[0]
    add_entry(repo, "2027-01-01-example", example)
    assert run("check") == (0, "", "")


# --- check --------------------------------------------------------------------


def test_check_accepts_a_full_entry(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-a-1", MINIMAL + 'data = "not-carried"\n' + CHANGE)
    for name in ("before.sh", "after.sh"):
        add_script(repo, f"upgrades/2027-01-01-a-1/{name}")
    # Ignored files never reach a commit.
    write(repo, ".gitignore", ".DS_Store\n")
    write(repo, "upgrades/.DS_Store", "x")
    assert run("check") == (0, "", "")
    (entry,) = upgrade_entries.read_entries(upgrade_entries.release.WorkingTree(repo))
    assert entry.data == "not-carried"
    assert entry.expected_changes == (
        upgrade_entries.ExpectedChange("column", "a.b", "R"),
    )


def test_check_accepts_a_text_of_the_greatest_length(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-x", MINIMAL.replace('"B"', f'"{"x" * 500}"'))
    assert run("check") == (0, "", "")


@pytest.mark.parametrize("missing", ["folder", "entries"])
def test_an_empty_list_of_entries_is_valid_everywhere(
    repo: Path, run: Run, missing: str
) -> None:
    if missing == "folder":
        shutil.rmtree(repo / "upgrades")
        commit_all(repo, "chore: removes the folder")
    for command in ("check", "pending", "render", "require"):
        assert run(command, "--base", head(repo)) == (0, "", "")


@pytest.mark.parametrize(
    "name",
    ["2027-02-30-x", "2027-1-1-x", "27-01-01-x", "2027-01-01", "2027-01-01-A", "x"],
)
def test_check_refuses_a_bad_name(repo: Path, run: Run, name: str) -> None:
    add_entry(repo, name)
    code, _, err = run("check")
    assert code == 1 and name in err


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (MINIMAL + "skip = true\n", "unknown key 'skip'"),
        (MINIMAL.replace('title = "T"\n', ""), "missing title"),
        (MINIMAL.replace('breaks = "B"\n', ""), "missing breaks"),
        (MINIMAL.replace('steps = ["S"]\n', ""), "missing steps"),
        (MINIMAL.replace('"T"', '" "'), "title must be one line"),
        (MINIMAL.replace('"B"', '"""B\nC"""'), "breaks must be one line"),
        (MINIMAL.replace('"B"', "1"), "breaks must be one line"),
        (MINIMAL.replace('"B"', f'"{"x" * 501}"'), "at most 500 characters"),
        (MINIMAL.replace('["S"]', "[]"), "non-empty array"),
        (MINIMAL.replace('["S"]', '"S"'), "non-empty array"),
        (MINIMAL.replace('["S"]', '["S", ""]'), "step 2 must be one line"),
        (MINIMAL + 'data = "lost"\n', "data must be one of"),
        (MINIMAL + "data = []\n", "data must be one of"),
        (MINIMAL + "expected_changes = {}\n", "array of tables"),
        (MINIMAL + "expected_changes = [1]\n", "array of tables"),
        (MINIMAL + CHANGE.replace("column", "row"), "kind must be one of"),
        (MINIMAL + CHANGE.replace('reason = "R"\n', ""), "missing reason"),
        (MINIMAL + CHANGE.replace('"R"', '""'), "reason must be one line"),
        (MINIMAL + CHANGE + "ignore = true\n", "unknown key 'ignore'"),
        (MINIMAL + CHANGE + CHANGE, "same change twice"),
        ("title = \n", "entry.toml"),
    ],
)
def test_check_refuses_a_bad_entry_file(
    repo: Path, run: Run, text: str, message: str
) -> None:
    add_entry(repo, "2027-01-01-x", text)
    code, _, err = run("check")
    assert code == 1 and message in err


def test_check_refuses_every_file_that_is_not_part_of_the_format(
    repo: Path, run: Run
) -> None:
    entry = "upgrades/2027-01-01-x"

    def refused(message: str) -> None:
        code, _, err = run("check")
        assert code == 1 and message in err, err
        git(repo, "clean", "-fdq")

    write(repo, "upgrades/notes.txt", "x")
    refused("holds only README.md")

    add_entry(repo, "2027-01-01-x")
    write(repo, f"{entry}/lib.sh", "x")
    refused("unexpected file 'lib.sh'")

    add_entry(repo, "2027-01-01-x")
    write(repo, f"{entry}/sub/entry.toml", "x")
    refused("unexpected file 'sub/entry.toml'")

    add_script(repo, f"{entry}/before.sh")
    refused("missing entry.toml")

    add_entry(repo, "2027-01-01-x")
    write(repo, f"{entry}/before.sh", "#!/bin/bash\n")
    refused("must be an executable regular file")

    add_entry(repo, "2027-01-01-x")
    write(repo, "script", "#!/bin/bash\n")
    (repo / entry / "after.sh").symlink_to("../../script")
    refused("not mode 120000")

    write(repo, "elsewhere.toml", MINIMAL)
    (repo / entry).mkdir()
    (repo / entry / "entry.toml").symlink_to("../../elsewhere.toml")
    refused("not mode 120000")

    write(repo, "elsewhere/entry.toml", MINIMAL)
    (repo / entry).symlink_to("../elsewhere")
    refused("holds only README.md")

    (repo / "upgrades/README.md").chmod(0o755)
    refused("holds only README.md")
    git(repo, "checkout", "--", "upgrades/README.md")

    write(repo, "elsewhere.md", "# readme\n")
    (repo / "upgrades/README.md").unlink()
    (repo / "upgrades/README.md").symlink_to("../elsewhere.md")
    refused("holds only README.md")
    git(repo, "checkout", "--", "upgrades/README.md")


def test_both_sources_list_the_same_files(repo: Path) -> None:
    add_entry(repo, "2027-01-01-x")
    add_script(repo, "upgrades/2027-01-01-x/before.sh")
    write(repo, "upgrades-other/file", "x")
    (repo / "upgrades/link").symlink_to("2027-01-01-x")
    sha = commit_all(repo, "feat: adds files")
    found = release.GitCommit(repo, sha).files("upgrades")
    assert {path: mode for path, (mode, _) in found.items()} == {
        "upgrades/2027-01-01-x/before.sh": "100755",
        "upgrades/2027-01-01-x/entry.toml": "100644",
        "upgrades/README.md": "100644",
        "upgrades/link": "120000",
    }
    # Git computes the blob IDs of a commit and release.py those of the working tree.
    assert release.WorkingTree(repo).files("upgrades") == found
    (repo / "upgrades/link").unlink()
    del found["upgrades/link"]
    assert release.WorkingTree(repo).files("upgrades") == found


# --- deletion and not-carried ---------------------------------------------------


def test_delete_is_allowed_without_a_release(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-x")
    base = commit_all(repo, "feat!: adds x")
    # Only a strict version tag is a release.
    git(repo, "tag", "graph-latest")
    git(repo, "tag", "v1")
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    assert run("check", "--base", base) == (0, "", "")


def test_delete_needs_the_newest_release_to_contain_the_entry(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-released")
    commit_all(repo, "feat!: adds one")
    git(repo, "tag", "v0.0.1")
    add_entry(repo, "2027-02-01-unreleased")
    base = commit_all(repo, "feat!: adds another")
    shutil.rmtree(repo / "upgrades/2027-01-01-released")
    assert run("check", "--base", base) == (0, "", "")
    shutil.rmtree(repo / "upgrades/2027-02-01-unreleased")
    code, _, err = run("check", "--base", base)
    assert code == 1
    assert "2027-02-01-unreleased was deleted before the newest v* tag" in err
    git(repo, "tag", "v0.0.2")
    assert run("check", "--base", base) == (0, "", "")


def test_not_carried_is_refused_once_a_release_exists(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-x", MINIMAL + 'data = "not-carried"\n')
    base = head(repo)
    assert run("check", "--base", base) == (0, "", "")
    git(repo, "tag", "v0.0.1")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "only before the first release" in err
    # An entry that is already on the base must not block an unrelated change.
    assert run("check", "--base", commit_all(repo, "feat!: adds x")) == (0, "", "")


def test_check_refuses_a_changed_script_of_a_released_entry(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-x")
    add_script(repo, "upgrades/2027-01-01-x/before.sh")
    base = commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    add_script(repo, "upgrades/2027-01-01-x/before.sh", "#!/bin/bash\ntrue\n")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "already contains an entry of this name" in err


@pytest.mark.parametrize("deleted", [False, True])
def test_check_refuses_new_text_under_a_released_name(
    repo: Path, run: Run, deleted: bool
) -> None:
    add_entry(repo, "2027-01-01-x")
    base = commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    if deleted:
        shutil.rmtree(repo / "upgrades/2027-01-01-x")
        base = commit_all(repo, "chore: deletes a released entry")
    assert run("check", "--base", base) == (0, "", "")
    add_entry(repo, "2027-01-01-x", MINIMAL.replace('"S"', '"Something else"'))
    code, _, err = run("check", "--base", base)
    assert code == 1 and "already contains an entry of this name" in err


def test_the_newest_release_in_preparation_counts(repo: Path, run: Run) -> None:
    commit(repo, "chore(release): 0.0.1")
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    base = commit(repo, "chore(release): 0.0.2")
    add_entry(repo, "2027-01-01-x", MINIMAL.replace('"S"', '"Corrected"'))
    code, _, err = run("check", "--base", base)
    assert code == 1 and "the release commit of 0.0.2 already contains" in err
    # Version 0.0.1 can still become the first release, and it lacks the entry.
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    assert run("check", "--base", base)[0] == 1
    git(repo, "tag", "v0.0.2", base)
    assert run("check", "--base", base) == (0, "", "")


def test_old_entries_cost_no_git_process_each(
    repo: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    def processes(entries: int) -> int:
        for number in range(entries):
            add_entry(repo, f"2027-01-01-e{entries}-{number}", f"{MINIMAL}# {number}\n")
        commit_all(repo, "feat!: adds entries")
        git(repo, "tag", f"v0.0.{entries}")
        shutil.rmtree(repo / "upgrades")
        base = commit_all(repo, "chore: deletes released entries")
        git(repo, "tag", f"v0.1.{entries}")
        add_entry(repo, "2027-02-01-new")
        calls: list[str] = []
        real = upgrade_entries.release.git_bytes

        def counted(root: Path, *args: str) -> bytes:
            calls.append(args[0])
            return real(root, *args)

        with monkeypatch.context() as patch:
            patch.setattr(upgrade_entries.release, "git_bytes", counted)
            assert run("check", "--base", base) == (0, "", "")
            option = pull_request(repo, "feat!: x")
            assert run("require", "--base", base, option) == (0, "", "")
        shutil.rmtree(repo / "upgrades")
        return len(calls)

    few = processes(2)
    # Two more tags were made, and each tag may cost one process.
    assert processes(12) <= few + 2


def test_check_ignores_a_release_commit_that_is_not_above_the_newest_tag(
    repo: Path, run: Run
) -> None:
    git(repo, "tag", "v0.0.2")
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    base = commit(repo, "chore(release): 0.0.1")
    add_entry(repo, "2027-01-01-x", MINIMAL.replace('"S"', '"Corrected"'))
    assert run("check", "--base", base) == (0, "", "")


def test_check_accepts_a_revert_that_brings_a_released_entry_back(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    base = commit_all(repo, "chore: deletes a released entry")
    add_entry(repo, "2027-01-01-x")
    assert run("check", "--base", base) == (0, "", "")


def test_check_refuses_to_bring_an_entry_back_that_the_next_release_lacks(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    commit_all(repo, "chore: deletes a released entry")
    base = commit(repo, "chore(release): 0.0.2")
    add_entry(repo, "2027-01-01-x")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "v0.0.1 already contains an entry of this name" in err


def test_check_refuses_a_released_entry_under_a_new_name(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-x")
    base = commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    shutil.move(repo / "upgrades/2027-01-01-x", repo / "upgrades/2027-01-02-y")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "repeats upgrades/2027-01-01-x" in err


def test_check_refuses_an_entry_of_an_older_release_under_a_new_name(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    git(repo, "tag", "v0.0.1")
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    base = commit_all(repo, "chore: deletes a released entry")
    git(repo, "tag", "v0.0.2")
    add_entry(repo, "2027-01-02-y")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "repeats upgrades/2027-01-01-x" in err


@pytest.mark.parametrize("earlier", [False, True])
def test_a_release_in_preparation_already_fixes_its_entries(
    repo: Path, run: Run, earlier: bool
) -> None:
    if earlier:
        git(repo, "tag", "v0.0.1")
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: adds x")
    commit(repo, "chore(release): 0.0.2 (#5)")
    # Neither is the commit of a newer release.
    commit(repo, "chore(release): automation")
    base = commit(repo, "fix: mentions chore(release): 0.0.3")
    assert run("check", "--base", base) == (0, "", "")

    # Its notes will hold the old text, and the notes after it would skip the name.
    add_entry(repo, "2027-01-01-x", MINIMAL.replace('"S"', '"Corrected"'))
    code, _, err = run("check", "--base", base)
    assert code == 1 and "the release commit of 0.0.2 already contains" in err
    git(repo, "checkout", "-q", "--", "upgrades")

    # A revert of its change needs an entry of its own as well.
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    code, _, err = run("check", "--base", base)
    assert code == 1 and "add a new entry" in err
    git(repo, "checkout", "-q", "--", "upgrades")

    add_entry(repo, "2027-01-02-y", MINIMAL + 'data = "not-carried"\n')
    code, _, err = run("check", "--base", base)
    assert code == 1 and "there is the release commit of 0.0.2" in err

    add_entry(repo, "2027-01-02-y", MINIMAL.replace('"S"', '"New"'))
    later = commit_all(repo, "feat!: adds y")
    shutil.rmtree(repo / "upgrades/2027-01-02-y")
    # The release will not contain it, so an upgrade from there needs it.
    code, _, err = run("check", "--base", later)
    assert code == 1 and "2027-01-02-y was deleted" in err
    assert "rewrite its text" in err
    # Once the tag exists, the release commit is the release.
    git(repo, "tag", "v0.0.2", f"{base}~1")
    code, _, err = run("check", "--base", later)
    assert code == 1 and "2027-01-02-y was deleted" in err


def test_a_base_needs_the_full_history(
    tmp_path: Path, repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    for number in range(3):
        commit(repo, f"fix: change {number}")
    clone = tmp_path / "shallow"
    git(repo, "clone", "-q", "--depth=2", "--no-tags", f"file://{repo}", str(clone))
    base = git(clone, "rev-parse", "HEAD^1")
    option = pull_request(repo, "fix: x")
    for arguments in (["check"], ["require"], ["require", option]):
        assert upgrade_entries.main([*arguments, "--base", base], root=clone) == 1
        assert "shallow" in capsys.readouterr().err
    assert upgrade_entries.main(["check"], root=clone) == 0


# --- pending and render ----------------------------------------------------------


def test_pending_lists_the_entries_the_base_lacks_oldest_first(
    repo: Path, run: Run
) -> None:
    first = head(repo)
    add_entry(repo, "2027-01-02-b")
    second = commit_all(repo, "feat!: adds b")
    add_entry(repo, "2027-01-02-a")
    add_entry(repo, "2026-12-31-z")
    names = ["2026-12-31-z", "2027-01-02-a", "2027-01-02-b"]
    assert run("pending", "--base", first)[1].split() == [
        f"upgrades/{name}" for name in names
    ]
    assert run("pending", "--base", second)[1].split() == [
        f"upgrades/{name}" for name in names[:2]
    ]


def test_pending_does_not_read_the_entries_of_the_base(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-x", 'format = "of another time"\n')
    base = commit_all(repo, "feat!: adds x")
    add_entry(repo, "2027-01-01-x")
    assert run("pending", "--base", base) == (0, "", "")


def test_render_puts_every_text_in_a_code_span(repo: Path, run: Run) -> None:
    text = (
        'title = "@user\'s #1"\n'
        'breaks = "<b>x</b> and `code`"\n'
        'steps = ["Run [x](y)", "Then stop"]\n'
        'data = "not-carried"\n' + CHANGE
    )
    base = head(repo)
    add_entry(repo, "2027-01-01-x", text)
    assert run("render", "--base", base)[1] == (
        "## Breaking changes and upgrade steps\n\n"
        "### `@user's #1`\n\n"
        "What breaks: `` <b>x</b> and `code` ``\n\n"
        "The data of the old version is **not carried over**.\n\n"
        "1. `Run [x](y)`\n2. `Then stop`\n\n"
        "Changed on purpose:\n\n- column `a.b`: `R`\n"
    )


# --- require ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "title",
    [
        "feat(api): adds x",
        "fix: a ! in the text",
        "Update dependency x to v2!",
        'Revert "feat!: x"',
        "feat: quotes BREAKING CHANGE: x",
        "-x",
        "$(touch pwned) `id` \"'; exit 1",
    ],
)
def test_require_ignores_an_ordinary_title(repo: Path, run: Run, title: str) -> None:
    option = pull_request(repo, title)
    assert run("require", "--base", head(repo), option) == (0, "", "")


# As in the description of a dependency bot, which folds upstream changelogs.
QUOTED = (
    "Updates x.\r\n\r\n<details>\r\n<summary>x</summary>\r\n\r\n"
    "<details>\r\nBREAKING CHANGE: inner\r\n</details>\r\n"
    "BREAKING CHANGE: outer\r\n</details>\r\n\r\n"
    "```\r\nBREAKING CHANGE: code\r\n```\r\n> BREAKING CHANGE: quote\r\n"
    "This is no BREAKING CHANGE: at all.\r\n"
)


def test_a_quoted_changelog_is_not_a_breaking_change(repo: Path, run: Run) -> None:
    option = pull_request(repo, "chore(deps): updates x", QUOTED)
    assert run("require", "--base", head(repo), option) == (0, "", "")
    base = head(repo)
    sha = commit(repo, "chore(deps): updates x (#1)", QUOTED)
    assert run("require", "--base", base) == (0, "", "")
    (found,) = release.changes(repo, None, f"{base}..{sha}")
    assert release.commit_bump(found) == "patch"


FENCE = "```"


@pytest.mark.parametrize(
    ("before", "found"),
    [
        ("", True),
        ("Text.\n\n", True),
        ("Refs: #1\nReviewed-by: x\n", True),
        (f"Refs: https://example.com/{'x' * 60}\n", True),
        (f"Co-authored-by: {'x' * 50}\n<long@example.com>\n", True),
        ("Refs: #1\n\nText\n", False),
        ("Fixes #1\n", True),
        ("## Upgrade\n", True),
        ("### Upgrade\n", True),
        ("<details>\n<details>\nx\n</details></details>\n", True),
        ("Text\n\n***\n", True),
        ("Text\n\n---\n", True),
        ("Text\n___\n", True),
        ("Text\n_ _ _\n", True),
        # Blocks that are closed, or that only look like one, hide nothing after them.
        (f"- {FENCE}bash\n  make x\n  {FENCE}\n\n", True),
        (f"1. {FENCE}\n   make x\n   {FENCE}\n\n", True),
        (f"    {FENCE}\n  make x\n  {FENCE}\n\n", True),
        (f"{FENCE}make x{FENCE} now fails.\n\n", True),
        (f"{FENCE}\nnever closed\n\n", True),
        ("<details> is the tag in question.\n\n", True),
        ("<details><summary>x</summary>y</details>\n", True),
        ("<details>\nMentions `<details>`\n</details>\n\n", True),
        ("`example` <details>\n\n", True),
        ("Fixed parsing of </details><details>\n\n", True),
        # The middle of a paragraph.
        ("Text about the line\n", False),
        ("> A quote that GitHub wrapped\n", False),
        (f"<details>\n{FENCE}\n<details>\n{FENCE}\n</details>\n", True),
        (f"<details>\n{FENCE}\n</details>\n{FENCE}\n\n", False),
        # A description that a bot cut off inside of a block.
        ("<details>\n<summary>x</summary>\n\ntext\n\n", False),
        ("<details><summary>x</summary>\n\n", False),
    ],
)
def test_a_footer_starts_a_paragraph_outside_of_blocks(
    before: str, found: bool
) -> None:
    assert release.has_breaking_footer(f"{before}BREAKING CHANGE: x") is found


@pytest.mark.parametrize(
    "body",
    [
        "~~~\n\nBREAKING CHANGE: x\n~~~\n",
        f"{FENCE}\n\nBREAKING CHANGE: x\n{FENCE}``\n",
        f"* {FENCE}\n\nBREAKING CHANGE: x\n  {FENCE}\n",
        f"+ {FENCE}\n\nBREAKING CHANGE: x\n  {FENCE}\n",
        f"1) {FENCE}\n\nBREAKING CHANGE: x\n   {FENCE}\n",
        "<details>\n- <details>\n  </details>\n\nBREAKING CHANGE: x\n</details>\n",
        "<DETAILS>\n\nBREAKING CHANGE: x\n</DETAILS>\n",
        # A colon is followed by a space or the end of the line.
        "BREAKING CHANGE:x\n",
        # A shorter fence, or one of the other character, does not close a block.
        f"{FENCE}`\n{FENCE}\n\nBREAKING CHANGE: x\n{FENCE}`\n",
        f"~~~\n{FENCE}\n\nBREAKING CHANGE: x\n~~~\n",
        "<details>\n<details>\n</details>\n\nBREAKING CHANGE: x\n</details>\n",
        "<details>\nFixed `</details>` handling.\n\nBREAKING CHANGE: x\n</details>\n",
        "<details>\nFixed `` `</details>` `` handling.\n\nBREAKING CHANGE: x\n</details>\n",
        "<details>\nUnmatched `` before `</details>`\n\nBREAKING CHANGE: x\n</details>\n",
        "<details><summary>A</summary>\nminor\n</details><details><summary>B</summary>\n\nBREAKING CHANGE: x\n</details>\n",
        "<details><summary>A</summary>ok</details> <details>\n\nBREAKING CHANGE: x\n</details>\n",
    ],
)
def test_a_quoted_or_malformed_footer_does_not_count(body: str) -> None:
    assert not release.has_breaking_footer(body)
    assert release.has_breaking_footer(f"{body}\nBREAKING CHANGE: x")


@pytest.mark.parametrize("text", ["\nThe key moved.", "\n- a\n- b", ""])
def test_the_text_of_a_footer_may_start_on_the_next_line(text: str) -> None:
    assert release.has_breaking_footer(f"Text.\n\nBREAKING CHANGE:{text}")


@pytest.mark.parametrize("lines", [500, 1000])
def test_every_line_of_a_description_is_read_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch, lines: int
) -> None:
    class Counted:
        def __init__(self, pattern: re.Pattern[str]) -> None:
            self.pattern = pattern
            self.uses = 0

        def match(self, text: str) -> re.Match[str] | None:
            self.uses += 1
            return self.pattern.match(text)

    counted = [Counted(release.FENCE), Counted(release.DETAILS_START)]
    monkeypatch.setattr(release, "FENCE", counted[0])
    monkeypatch.setattr(release, "DETAILS_START", counted[1])
    # Neither the tags nor the code blocks ever close.
    body = "<details\n" * lines + "~~~a\n" * lines + "\nBREAKING CHANGE: x"
    assert release.has_breaking_footer(body)
    assert [use.uses for use in counted] == [2 * lines + 2] * 2


@pytest.mark.parametrize(
    "line",
    [
        "- `scan-and-lint` also fails when the description has the line BREAKING CHANGE: x",
        "> The maintainers say in their announcement of the release: BREAKING CHANGE: x",
        "BREAKING CHANGE: a footer that is so long that GitHub wraps it in the squash",
    ],
)
def test_the_queue_reads_a_wrapped_description_like_the_pull_request(line: str) -> None:
    wrapped = "\n".join(textwrap.wrap(line, 72))
    assert "\n" in wrapped
    expected = line.startswith("BREAKING")
    assert release.has_breaking_footer(line) is expected
    assert release.has_breaking_footer(wrapped) is expected


@pytest.mark.parametrize("footer", ["BREAKING CHANGE: x", "BREAKING-CHANGE: x"])
@pytest.mark.parametrize("queued", [False, True])
def test_require_counts_the_footer_that_the_release_tool_counts(
    repo: Path, run: Run, footer: str, queued: bool
) -> None:
    body = f"{QUOTED}\n{footer}\n\nMore about it."

    def attempt(base: str) -> tuple[int, str, str]:
        if not queued:
            option = pull_request(repo, "fix: x", body)
            return run("require", "--base", base, option)
        git(repo, "add", "-A")
        sha = commit(repo, "fix: x (#1)", body)
        (found, *_) = release.changes(repo, None, sha)
        assert release.commit_bump(found) == "major"
        return run("require", "--base", base)

    base = head(repo)
    code, _, err = attempt(base)
    assert code == 1 and "BREAKING CHANGE footer in the description" in err
    base = head(repo)
    add_entry(repo, "2027-01-01-x")
    assert attempt(base) == (0, "", "")


@pytest.mark.parametrize("title", ["feat!: x", "feat(api)!: $(id) `id`\n::error::x"])
def test_require_wants_an_entry_for_a_breaking_title(
    repo: Path, run: Run, title: str
) -> None:
    add_entry(repo, "2027-01-01-old")
    base = commit_all(repo, "feat!: adds an entry")
    option = pull_request(repo, title)
    code, _, err = run("require", "--base", base, option)
    assert code == 1 and "re-run this job" in err
    add_entry(repo, "2027-01-02-new", MINIMAL.replace("T", "Another"))
    assert run("require", "--base", base, option) == (0, "", "")


def test_require_does_not_accept_a_renamed_or_copied_entry(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-old")
    base = commit_all(repo, "feat!: adds an entry")
    option = pull_request(repo, "feat!: another one")
    add_entry(repo, "2027-01-02-copy")
    assert run("require", "--base", base, option)[0] == 1
    shutil.rmtree(repo / "upgrades/2027-01-01-old")
    assert run("require", "--base", base, option)[0] == 1


def test_require_does_not_accept_an_edited_entry(repo: Path, run: Run) -> None:
    add_entry(repo, "2027-01-01-old")
    base = commit_all(repo, "feat!: adds an entry")
    add_entry(repo, "2027-01-01-old", MINIMAL.replace('"S"', '"S and more"'))
    code, _, err = run("require", "--base", base, pull_request(repo, "feat!: another"))
    assert code == 1 and "adds no entry" in err


def test_require_does_not_accept_an_entry_of_a_release_in_preparation(
    repo: Path, run: Run
) -> None:
    add_entry(repo, "2027-01-01-old")
    commit_all(repo, "feat!: adds an entry")
    commit(repo, "chore(release): 0.0.1")
    shutil.rmtree(repo / "upgrades/2027-01-01-old")
    base = commit_all(repo, "chore: deletes a released entry")
    add_entry(repo, "2027-01-01-old")
    code, _, err = run("require", "--base", base, pull_request(repo, "feat!: another"))
    assert code == 1 and "adds no entry" in err


@pytest.mark.parametrize("queued", [False, True])
@pytest.mark.parametrize("releases", [1, 2])
def test_require_does_not_accept_an_entry_brought_back_from_a_release(
    repo: Path, run: Run, releases: int, queued: bool
) -> None:
    add_entry(repo, "2027-01-01-old")
    commit_all(repo, "feat!: adds an entry")
    git(repo, "tag", "v0.0.1")
    shutil.rmtree(repo / "upgrades/2027-01-01-old")
    base = commit_all(repo, "chore: deletes a released entry")
    if releases == 2:
        git(repo, "tag", "v0.0.2")
    add_entry(repo, "2027-01-01-old")
    title = "feat!: something else"
    if queued:
        commit_all(repo, title)
        code, _, err = run("require", "--base", base)
    else:
        code, _, err = run("require", "--base", base, pull_request(repo, title))
    assert code == 1
    # Notes after v0.0.2 would announce it again, so nothing may bring it back then.
    if releases == 2 and queued:
        assert "v0.0.1 already contains an entry of this name" in err
    else:
        assert "adds no entry" in err
    checked = 0 if releases == 1 else 1
    assert run("check", "--base", base)[0] == checked


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "[]",
        "{}",
        '{"title": "", "body": null}',
        '{"title": 123, "body": null}',
        '{"title": "fix: x", "body": []}',
    ],
)
def test_require_refuses_an_answer_that_is_not_a_pull_request(
    repo: Path, run: Run, answer: str
) -> None:
    write(repo.parent, "pull-request.json", answer)
    option = f"--pull-request={repo.parent / 'pull-request.json'}"
    assert run("require", "--base", head(repo), option)[0] == 1


@pytest.mark.parametrize(
    "title",
    [
        *("Feat!: x", "feat!(api): x", "feat(api) !: x", "feat(api)!:x"),
        *("feat-x!: y", "feat-x!(api): y", "v2!(api): y", "[api] feat!: x"),
        *("feat(a(b))!: x", "feat(api!): x", "feat(api):! x", "feat:! x"),
    ],
)
def test_require_refuses_a_breaking_mark_in_the_wrong_form(
    repo: Path, run: Run, title: str
) -> None:
    code, _, err = run("require", "--base", head(repo), pull_request(repo, title))
    assert code == 1 and "type(scope)!: text" in err and "re-run this job" in err
    base = head(repo)
    sha = commit(repo, title)
    code, _, err = run("require", "--base", base)
    assert code == 1 and sha in err
    assert "queue it again" in err and "re-run" not in err


def test_require_checks_each_commit_of_a_queue_on_its_own(repo: Path, run: Run) -> None:
    base = head(repo)
    write(repo, "a", "x")
    git(repo, "add", ".")
    commit(repo, "chore(deps): updates x (#1)")
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: has an entry (#2)")
    assert run("require", "--base", base) == (0, "", "")
    bad = commit(repo, "fix(db)!: lacks an entry (#3)")
    code, _, err = run("require", "--base", base)
    assert code == 1 and bad in err and "lacks an entry" in err
    # The entry of a later commit does not repair it.
    add_entry(repo, "2027-01-02-y", MINIMAL.replace("T", "Another"))
    commit_all(repo, "feat!: has an entry too (#4)")
    assert run("require", "--base", base)[0] == 1
    assert run("require", "--base", bad) == (0, "", "")


def test_a_later_commit_of_a_queue_cannot_undo_an_entry(repo: Path, run: Run) -> None:
    git(repo, "tag", "v0.0.1")
    base = head(repo)
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: has an entry (#1)")
    shutil.rmtree(repo / "upgrades/2027-01-01-x")
    bad = commit_all(repo, "chore: tidies (#2)")
    code, _, err = run("require", "--base", base)
    assert code == 1 and bad in err and "was deleted" in err


def test_a_base_that_cannot_be_read_fails(repo: Path, run: Run) -> None:
    for command in ("check", "pending", "render", "require"):
        assert run(command, "--base", "f" * 40)[0] == 1
    option = pull_request(repo, "fix: x")
    assert run("require", "--base", "f" * 40, option)[0] == 1
    side = head(repo)
    git(repo, "commit", "-q", "--amend", "--allow-empty", "-m", "chore: other history")
    code, _, err = run("require", "--base", side)
    assert code == 1 and "first-parent history" in err


# --- as scripts ---------------------------------------------------------------------


def test_the_notes_command_finds_the_entries_when_it_runs_as_a_script(
    ci: "CiStep",
) -> None:
    root = ci.origin
    git(root, "tag", "v0.0.1")
    add_entry(root, "2027-01-01-x")
    sha = commit_all(root, "feat!: adds x")
    write(
        root,
        "plan.json",
        '[{"name": "api", "digest": "sha256:' + "a" * 64 + '",'
        ' "placeholder": false, "upstream": null}]',
    )
    write(root, "exercised.tsv", "api\texercised\n")
    arguments = [
        *("notes", "0.0.2", "--commit", sha, "--images", "plan.json"),
        *("--exercised", "exercised.tsv", "--out", "notes.md"),
    ]
    done = subprocess.run(
        [sys.executable, "tools/scripts/release.py", *arguments],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert "## Breaking changes and upgrade steps" in (root / "notes.md").read_text()


# --- the CI step --------------------------------------------------------------------

STEP = "Check breaking-change entries"


def ci_step() -> dict[str, Any]:
    path = ROOT / ".github/workflows/infra-ci.yml"
    steps = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]["scan-and-lint"][
        "steps"
    ]
    (step,) = [step for step in steps if step.get("name") == STEP]
    return step


def test_the_ci_step_passes_event_data_through_the_environment() -> None:
    step = ci_step()
    assert step["if"] == (
        "github.event_name == 'pull_request' || github.event_name == 'merge_group'"
    )
    assert "continue-on-error" not in step
    assert step["env"] == {
        "GH_TOKEN": "${{ github.token }}",
        "PR_NUMBER": "${{ github.event.pull_request.number }}",
        "QUEUE_BASE": "${{ github.event.merge_group.base_sha }}",
    }
    assert "${{" not in step["run"]


class CiStep:
    """Runs the step's own script in a shallow or full-history clone."""

    def __init__(self, tmp_path: Path, origin: Path) -> None:
        self.origin = origin
        self.clone = tmp_path / "clone"
        self.bin = tmp_path / "bin"
        self.bin.mkdir()
        self.tool(
            "mise",
            f'[[ "$*" == "exec -- uv run --no-project "* ]]\nshift 5\n'
            f'exec "{sys.executable}" "$@"\n',
        )

    def tool(self, name: str, body: str) -> None:
        path = self.bin / name
        path.write_text(f"#!/bin/bash\nset -euo pipefail\n{body}")
        path.chmod(0o755)

    def run(
        self,
        event: str,
        *,
        base: str = "",
        title: str | None = None,
        body: str | None = None,
        shallow: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        shutil.rmtree(self.clone, ignore_errors=True)
        url = f"file://{self.origin}"
        if shallow:
            git(
                self.origin,
                *("clone", "-q", "--depth=2", "--no-tags", url, str(self.clone)),
            )
            assert git(self.clone, "tag") == ""
        else:
            git(self.origin, *("clone", "-q", url, str(self.clone)))
            assert git(self.clone, "rev-parse", "--is-shallow-repository") == "false"
        if title is None:
            self.tool("gh", 'echo "gh: api unavailable" >&2\nexit 1\n')
        else:
            (self.bin / "answer").write_text(json.dumps({"title": title, "body": body}))
            self.tool(
                "gh",
                f'[[ "$*" == "api repos/o/r/pulls/7" ]]\ncat "{self.bin}/answer"\n',
            )
        return subprocess.run(
            ["bash", "-c", ci_step()["run"]],
            cwd=self.clone,
            env={
                **os.environ,
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                "GITHUB_EVENT_NAME": event,
                "GITHUB_REPOSITORY": "o/r",
                "GITHUB_SHA": head(self.origin),
                "RUNNER_TEMP": str(self.bin),
                "PR_NUMBER": "7" if event == "pull_request" else "",
                "QUEUE_BASE": base,
            },
            capture_output=True,
            text=True,
            check=False,
        )


@pytest.fixture
def ci(tmp_path: Path, repo: Path) -> CiStep:
    for name in ("images.py", "release.py", "upgrade_entries.py"):
        write(
            repo, f"tools/scripts/{name}", (ROOT / "tools/scripts" / name).read_text()
        )
    commit_all(repo, "chore: adds the scripts")
    for number in range(3):
        commit(repo, f"fix: change {number}")
    return CiStep(tmp_path, repo)


def merge_commit(repo: Path, subject: str, entry: str | None = None) -> None:
    """What a pull request checks out: its branch merged into main."""
    git(repo, "switch", "-q", "-c", "change")
    if entry is not None:
        add_entry(repo, entry)
    write(repo, "changed", "x\n")
    commit_all(repo, subject)
    git(repo, "switch", "-q", "main")
    git(repo, "merge", "-q", "--no-ff", "-m", "Merge change into main", "change")


def test_a_malformed_entry_in_a_queue_names_the_commit_at_fault(
    repo: Path, run: Run
) -> None:
    base = head(repo)
    write(repo, "upgrades/2027-01-01-bad/entry.toml", "title = [unclosed\n")
    bad = commit_all(repo, "feat!: adds bad toml")
    code, _, err = run("require", "--base", base)
    assert (
        code == 1 and bad in err and "adds bad toml" in err and "queue it again" in err
    )


def test_leading_inline_code_before_details_does_not_hide_a_footer() -> None:
    assert release.has_breaking_footer(
        "`example` <details>\n\nBREAKING CHANGE: x\n\n</details>\n"
    )


@pytest.mark.parametrize("tagged", [False, True])
@pytest.mark.parametrize("entry", [None, "2027-01-01-x"])
def test_the_ci_step_checks_a_pull_request_by_its_current_title(
    ci: CiStep, entry: str | None, tagged: bool
) -> None:
    if tagged:
        git(ci.origin, "tag", "v0.0.1")
    merge_commit(ci.origin, "wip", entry)
    done = ci.run("pull_request", title="fix(x): $(touch pwned) `id` \"'")
    assert done.returncode == 0, done.stderr
    assert not (ci.clone / "pwned").exists()
    done = ci.run("pull_request", title="feat(x)!: breaks")
    assert (done.returncode == 0) == (entry is not None), done.stderr
    if entry is None:
        assert "adds no entry" in done.stderr
    done = ci.run("pull_request", title="fix: x", body="BREAKING CHANGE: `$(id)`")
    assert (done.returncode == 0) == (entry is not None), done.stderr


def test_the_ci_step_fails_when_the_title_cannot_be_read(ci: CiStep) -> None:
    merge_commit(ci.origin, "wip")
    done = ci.run("pull_request")
    assert done.returncode == 1
    assert "gh: api unavailable" in done.stderr


def test_the_ci_step_sees_the_releases_a_shallow_checkout_lacks(ci: CiStep) -> None:
    git(ci.origin, "tag", "v0.0.1")
    add_entry(ci.origin, "2027-01-01-x")
    base = commit_all(ci.origin, "feat!: adds x")
    shutil.rmtree(ci.origin / "upgrades/2027-01-01-x")
    merge_commit(ci.origin, "wip")
    done = ci.run("pull_request", title="chore: tidies")
    assert done.returncode == 1 and "was deleted" in done.stderr
    # The queue names the commit at fault, also when others follow it.
    guilty = head(ci.origin)
    commit(ci.origin, "fix: ordinary")
    done = ci.run("merge_group", base=base)
    assert done.returncode == 1 and "was deleted" in done.stderr
    assert guilty in done.stderr


@pytest.mark.parametrize("tagged", [False, True])
def test_the_ci_step_checks_every_commit_of_the_merge_queue(
    ci: CiStep, tagged: bool
) -> None:
    base = head(ci.origin)
    if tagged:
        git(ci.origin, "tag", "v0.0.1")
    add_entry(ci.origin, "2027-01-01-x")
    commit_all(ci.origin, "feat!: has an entry (#1)")
    for number in range(2, 5):
        commit(ci.origin, f"fix: ordinary (#{number})")
    done = ci.run("merge_group", base=base)
    assert done.returncode == 0, done.stderr
    # The format counts for every commit, also for one that is not marked as breaking.
    add_entry(ci.origin, "2027-01-02-y", "title = 1\n")
    commit_all(ci.origin, "fix: adds a bad entry (#4)")
    done = ci.run("merge_group", base=base)
    assert done.returncode == 1 and "2027-01-02-y/entry.toml: missing" in done.stderr
    shutil.rmtree(ci.origin / "upgrades/2027-01-02-y")
    commit_all(ci.origin, "fix: removes it (#4)")
    base = head(ci.origin)
    commit(ci.origin, "feat!: lacks an entry (#5)")
    commit(ci.origin, "fix: ordinary (#6)")
    done = ci.run("merge_group", base=base)
    assert done.returncode == 1 and "lacks an entry (#5)" in done.stderr


def test_the_ci_step_runs_on_a_full_history_checkout(ci: CiStep) -> None:
    """When checkout uses fetch-depth: 0, the step skips --unshallow and still sees tags."""
    git(ci.origin, "tag", "v0.0.1")
    base = head(ci.origin)
    add_entry(ci.origin, "2027-01-01-x")
    commit_all(ci.origin, "feat!: adds x")
    done = ci.run("merge_group", base=base, shallow=False)
    assert done.returncode == 0, done.stderr

    # A pull request deleting an entry not yet in the newest v* tag still fails on a full clone.
    shutil.rmtree(ci.origin / "upgrades/2027-01-01-x")
    merge_commit(ci.origin, "wip")
    done = ci.run("pull_request", title="chore: tidies", shallow=False)
    assert done.returncode == 1 and "was deleted" in done.stderr
