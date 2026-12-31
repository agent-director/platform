# sandbox-exec

In-sandbox command helper (`agent-director-sandbox-exec`) using the Python standard library only.

In the container image, the package is installed under `/opt/agent-director/lib` and started through `/opt/agent-director/bin/sandbox-exec`, which runs `python3 -I` so nothing in the workspace, home directory, or environment can inject code into the helper.

## Commands

Every command that reads or writes run state accepts `--runs DIR` (default `/workspace/.scratch/runs`; use a writable path such as `/tmp/runs` when `/workspace` is read-only).

Identifiers (`--id`, `--group`) must match `^[A-Za-z0-9_-]{1,64}$`.

| Command | Behaviour | Exit codes |
|---|---|---|
| `run --id ID --group G --timeout S [--cwd DIR] [--env NAME=VALUE]... [--max-output BYTES] [--files-bytes N --files-sha256 H] [--runs DIR] -- CMD...` | Starts `CMD` once in its own session and returns immediately. A repeat of `ID` starts nothing. With `--files-bytes` and `--files-sha256`, reads a tar stream of that exact size and SHA-256 from stdin into `<runs>/<id>/files/` before claiming `ID`. | `0` started, `3` already exists, `4` refused, `6` upload incomplete |
| `follow --id ID [--stdout-from N] [--stderr-from N] [--runs DIR]` | Streams saved output from the given byte offsets and then live output until the command ends. Writes nothing else to stdout or stderr. | `0` ended, `4` refused, `5` unknown id |
| `status --id ID [--runs DIR]` | Prints the `CommandResult` JSON on stdout once the command has ended or been lost. | `0` finished or lost, `4` refused, `5` unknown id, `7` still running |
| `cancel (--id ID \| --group G) [--runs DIR]` | Sends `SIGTERM`, then after 10 seconds `SIGKILL`, to each process started by the run, one PID at a time (never a process group or `pidfd_open`). | `0` gone, `4` refused, `5` unknown |
| `list [--runs DIR]` | Prints currently running commands as a JSON array of `{"id", "group", "started_at"}`. | `0` |
| `exec [--cwd DIR] [--env NAME=VALUE]... -- CMD...` | Applies `/opt/agent-director/env.json` (when present) and `--env`, then replaces the process with `CMD`. | `CMD`'s exit code (`4` if refused) |
| `version` | Prints helper version and protocol metadata as JSON. | `0` |

### Environment layering

A command receives the environment from the sandbox runtime, then `/opt/agent-director/env.json` (if present), then `--env NAME=VALUE` overrides.

### Output and upload limits

- `--max-output` defaults to 64 MiB per stream (`stdout` and `stderr` independently). Output beyond the limit is discarded while the command continues running, and `result.json` marks `stdout_truncated` / `stderr_truncated` / `truncated`.
- Tar uploads are capped at 64 MiB and 1,000 archive entries (files and directories). Absolute paths, `..` traversal, symlinks, hardlinks, FIFOs, and device nodes are refused with exit code `4` without claiming the run ID.
- Abandoned staging directories older than one hour are removed on subsequent `run` invocations.

## Files

Each run directory `<runs>/<id>/` is created with mode `0700` and opened without following symlinks (`O_NOFOLLOW`):

- `meta.json` — run metadata (`id`, `group`, `started_at`, `timeout`, `max_output`)
- `files/` — extracted upload files (empty when no upload was sent)
- `stdout`, `stderr` — captured command output streams
- `runner.lock` — exclusive `flock` held from before the atomic directory claim until after `result.json` is written
- `runner.pid`, `child.pid` — supervisor and direct child PIDs
- `cancel.flag` — cancellation marker created by `cancel` before signaling the supervisor
- `result.json` — written atomically (`tmp` + `fsync` + `rename`) when the command finishes

If the supervisor dies before writing `result.json` (releasing `runner.lock`), `status` reports `status: "lost"`, never `"exited"`.

## Security boundary

Nothing `sandbox-exec` writes is proof of anything, because the agent runs as the same user and can edit files under `<runs>/`. A hostile command can only be ended for certain by stopping the sandbox.
