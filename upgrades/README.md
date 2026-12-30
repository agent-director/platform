# Breaking changes and their upgrade steps

A pull request that breaks an existing installation says so here, in a directory of its own:

```
upgrades/<YYYY-MM-DD>-<slug>/
  entry.toml    what breaks and what the operator does
  before.sh     optional, what to run before the new version is deployed
  after.sh      optional, what to run after it
```

The date is the day the entry is written. The slug uses lowercase ASCII letters, digits and single dashes between words (no leading, trailing, or consecutive dashes — for example `2026-12-30-tighten-contracts-before-v0-0-1`). Entries apply in the order of their names. Nothing else may be in the directory, and links are refused. Both scripts must be executable. CI checks the format of an entry and does not run the scripts, so try them yourself.

## `entry.toml`

```toml
title = "The orchestrator password moves to its own Secret"
breaks = "The API does not start while the Secret platform-orchestrator is missing."
steps = [
  "Create the Secret platform-orchestrator with the key password.",
  "Deploy the new version.",
]
data = "kept"

[[expected_changes]]
kind = "secret"
name = "platform-credentials"
reason = "The key orchestrator-password moved to platform-orchestrator."
```

| Key | Required | Meaning |
|---|---|---|
| `title` | yes | The change in one line |
| `breaks` | yes | What stops working without the steps, in one line |
| `steps` | yes | What the operator does, one line per step, in order. It must cover everything that the scripts do |
| `data` | no | `"kept"` (default), or `"not-carried"` when the new version cannot take over the old data. The second is allowed only until the first release commit, even if that version is skipped later |
| `expected_changes` | no | Differences that are part of the change. `kind` is `column`, `table`, `secret`, `volume` or `workflow`. `name` and `reason` are one line each (use `table.column` for `column`, the table name for `table`, the Kubernetes Secret or claim name for `secret`/`volume`, and the workflow type name for `workflow`) |

Each text has at most 500 characters, and an unknown key is refused. An entry never switches a check off: it only holds steps and names expected differences.

`workflow` names a workflow type that the new version no longer runs. The steps must then say that such work has to finish or be cancelled before the upgrade.

The title, the steps and the rest of the text are copied into the release notes inside inline code spans, so write plain text (not Markdown formatting such as backticks or bold) for someone who has not read the pull request.

## Commands

Run them with `mise exec -- uv run --no-project tools/scripts/upgrade_entries.py <command>`. `<commit>` is a full SHA.

- `check`: validate every entry. With `--base <commit>` (needs the full history and `v*` tags), starting from the first release commit it also refuses to:
  - delete an entry that the newest `v*` tag does not contain;
  - change or repeat an entry that a release contains (a release commit counts even before its tag exists);
  - add `data = "not-carried"` once there is a release commit.
- `pending --base <commit>`: list the entries that the commit does not have, oldest first.
- `render --base <commit>`: print them as in the release notes.
- `require --base <commit>`: fail when the pull request is marked as breaking and adds no entry. `--pull-request <file>` is the JSON that `gh api repos/<owner>/<name>/pulls/<number>` prints. Without it, every commit after the base is checked on its own, as in the merge queue, and must also keep the rules of `check --base`. This needs the full history and the `v*` tags too.

[CONTRIBUTING.md](../CONTRIBUTING.md#declaring-a-breaking-change) says when an entry is needed and when it is deleted.
