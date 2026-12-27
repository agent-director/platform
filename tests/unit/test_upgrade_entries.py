"""Unit tests for tools/scripts/upgrade_entries.py and the CI step that runs it."""

import os
import shutil
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import release, upgrade_entries
from tests.unit.test_release import commit, git, isolate_git, write

ROOT = Path(__file__).absolute().parents[2]
MINIMAL = 'title = "T"\nbreaks = "B"\nsteps = ["S"]\n'
CHANGE = '[[expected_changes]]\nkind = "column"\nname = "a.b"\nreason = "R"\n'


@pytest.fixture(autouse=True)
def isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    isolate_git(monkeypatch)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    write(root, "upgrades/README.md", "text\n")
    git(root, "add", ".")
    commit(root, "chore: baseline")
    return root


def add_entry(root: Path, name: str, text: str = MINIMAL) -> None:
    write(root, f"upgrades/{name}/entry.toml", text)


def commit_all(root: Path, subject: str) -> str:
    git(root, "add", "-A")
    return commit(root, subject)


def head(root: Path) -> str:
    return git(root, "rev-parse", "HEAD")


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
        write(repo, f"upgrades/2027-01-01-a-1/{name}", "#!/bin/bash\n")
        (repo / f"upgrades/2027-01-01-a-1/{name}").chmod(0o755)
    # Ignored files never reach a commit.
    write(repo, ".gitignore", ".DS_Store\n")
    write(repo, "upgrades/.DS_Store", "x")
    assert run("check") == (0, "", "")
    (entry,) = upgrade_entries.read_entries(upgrade_entries.release.WorkingTree(repo))
    assert entry.data == "not-carried"
    assert entry.expected_changes == (
        upgrade_entries.ExpectedChange("column", "a.b", "R"),
    )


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

    write(repo, f"{entry}/before.sh", "#!/bin/bash\n")
    (repo / entry / "before.sh").chmod(0o755)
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


def test_both_sources_list_the_same_files(repo: Path) -> None:
    add_entry(repo, "2027-01-01-x")
    write(repo, "upgrades-other/file", "x")
    (repo / "upgrades/link").symlink_to("2027-01-01-x")
    sha = commit_all(repo, "feat: adds files")
    expected = {
        "upgrades/2027-01-01-x/entry.toml": "100644",
        "upgrades/README.md": "100644",
        "upgrades/link": "120000",
    }
    assert release.GitCommit(repo, sha).files("upgrades") == expected
    assert release.WorkingTree(repo).files("upgrades") == expected
    (repo / "upgrades/link").unlink()
    del expected["upgrades/link"]
    assert release.WorkingTree(repo).files("upgrades") == expected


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
    assert "2027-02-01-unreleased was deleted, but v0.0.1 does not contain it" in err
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
        "feat: quotes BREAKING CHANGE: x",
        "-x",
        "$(touch pwned) `id` \"'; exit 1",
    ],
)
def test_require_ignores_an_ordinary_title(repo: Path, run: Run, title: str) -> None:
    assert run("require", "--base", head(repo), f"--title={title}") == (0, "", "")


@pytest.mark.parametrize("title", ["feat!: x", "feat(api)!: $(id) `id`\n::error::x"])
def test_require_wants_an_entry_for_a_breaking_title(
    repo: Path, run: Run, title: str
) -> None:
    add_entry(repo, "2027-01-01-old")
    base = commit_all(repo, "feat!: adds an entry")
    code, _, err = run("require", "--base", base, f"--title={title}")
    assert code == 1 and "re-run this job" in err
    add_entry(repo, "2027-01-02-new")
    assert run("require", "--base", base, f"--title={title}") == (0, "", "")


@pytest.mark.parametrize(
    "title", ["Feat!: x", "feat!(api): x", "feat(api) !: x", "feat(api)!:x"]
)
def test_require_refuses_a_breaking_mark_in_the_wrong_form(
    repo: Path, run: Run, title: str
) -> None:
    code, _, err = run("require", "--base", head(repo), f"--title={title}")
    assert code == 1 and "type(scope)!: text" in err


def test_require_checks_each_commit_of_a_queue_on_its_own(repo: Path, run: Run) -> None:
    base = head(repo)
    # A description that quotes a changelog does not count.
    write(repo, "a", "x")
    git(repo, "add", ".")
    commit(repo, "chore(deps): updates x (#1)", "BREAKING CHANGE: upstream text")
    add_entry(repo, "2027-01-01-x")
    commit_all(repo, "feat!: has an entry (#2)")
    assert run("require", "--base", base) == (0, "", "")
    bad = commit(repo, "fix(db)!: lacks an entry (#3)")
    code, _, err = run("require", "--base", base)
    assert code == 1 and bad in err and "lacks an entry" in err
    # The entry of a later commit does not repair it.
    add_entry(repo, "2027-01-02-y")
    commit_all(repo, "feat!: has an entry too (#4)")
    assert run("require", "--base", base)[0] == 1
    assert run("require", "--base", bad) == (0, "", "")


def test_a_base_that_cannot_be_read_fails(repo: Path, run: Run) -> None:
    for command in ("check", "pending", "render", "require"):
        assert run(command, "--base", "f" * 40)[0] == 1
    assert run("require", "--base", "f" * 40, "--title=fix: x")[0] == 1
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
    """Runs the step's own script in a clone as shallow as the one of the CI job."""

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
        self, event: str, *, base: str = "", title: str | None = None
    ) -> subprocess.CompletedProcess[str]:
        shutil.rmtree(self.clone, ignore_errors=True)
        url = f"file://{self.origin}"
        git(
            self.origin,
            *("clone", "-q", "--depth=2", "--no-tags", url, str(self.clone)),
        )
        assert git(self.clone, "tag") == ""
        if title is None:
            self.tool("gh", "exit 1\n")
        else:
            (self.bin / "title").write_text(title + "\n")
            self.tool(
                "gh",
                '[[ "$*" == "api repos/o/r/pulls/7 --jq .title" ]]\n'
                f'cat "{self.bin}/title"\n',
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


def test_the_ci_step_fails_when_the_title_cannot_be_read(ci: CiStep) -> None:
    merge_commit(ci.origin, "wip")
    assert ci.run("pull_request").returncode != 0


def test_the_ci_step_sees_the_releases_a_shallow_checkout_lacks(ci: CiStep) -> None:
    git(ci.origin, "tag", "v0.0.1")
    add_entry(ci.origin, "2027-01-01-x")
    base = commit_all(ci.origin, "feat!: adds x")
    git(ci.origin, "switch", "-q", "-c", "change")
    shutil.rmtree(ci.origin / "upgrades/2027-01-01-x")
    commit_all(ci.origin, "wip")
    git(ci.origin, "switch", "-q", "main")
    git(ci.origin, "merge", "-q", "--no-ff", "-m", "Merge", "change")
    done = ci.run("pull_request", title="chore: tidies")
    assert done.returncode == 1 and "was deleted" in done.stderr
    done = ci.run("merge_group", base=base)
    assert done.returncode == 1 and "was deleted" in done.stderr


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
    commit(ci.origin, "feat!: lacks an entry (#5)")
    commit(ci.origin, "fix: ordinary (#6)")
    done = ci.run("merge_group", base=base)
    assert done.returncode == 1 and "lacks an entry (#5)" in done.stderr
