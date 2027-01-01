# sandbox-exec

In-sandbox command helper (`agent-director-sandbox-exec`) using the Python standard library only.

In the container image, the package is installed under `/opt/agent-director/lib` and started through `/opt/agent-director/bin/sandbox-exec`, which runs `python3 -I`, so that neither files in the workspace or the home directory nor `PYTHON*` variables add code to it. Variables of the dynamic loader, such as `LD_PRELOAD`, still work.

## Commands

Every command that reads or writes run state accepts `--runs DIR` (default `/workspace/.scratch/runs`; use a writable path such as `/tmp/runs` when `/workspace` is read-only). `run` refuses a folder that is reached through a symbolic link, and the other commands find no runs there.

Identifiers (`--id`, `--group`) must match `^[A-Za-z0-9_-]{1,64}$`. Write one that starts with a dash as `--id=-x`.

| Command | Behaviour | Exit codes |
|---|---|---|
| `run --id ID --group G --timeout S [--cwd DIR] [--env NAME=VALUE]... [--max-output BYTES] [--files-bytes N --files-sha256 H] [--runs DIR] -- CMD...` | Starts `CMD` once in its own session and returns immediately. A repeat of `ID` starts nothing. With `--files-bytes` and `--files-sha256`, first reads a tar stream of that exact size and SHA-256 from stdin into `<runs>/<id>/files/`. | `0` started, `3` already exists, `4` refused, `6` upload incomplete, `8` failed. After `4`, `6` and `8`, `ID` is free again |
| `follow --id ID [--stdout-from N] [--stderr-from N] [--runs DIR]` | Streams saved output from the given byte offsets and then live output until the command ends. Writes nothing else to stdout or stderr. | `0` ended, `4` refused, `5` unknown id, `8` failed |
| `status --id ID [--runs DIR]` | Prints the `CommandResult` JSON on stdout once the command has ended or been lost. | `0` ended or lost, `4` refused, `5` unknown id, `7` still running, `8` failed |
| `cancel (--id ID \| --group G) [--runs DIR]` | Asks the supervisor of each run to end it, and waits up to 30 seconds. A `run` that still reads its upload does not count as a run yet and can start afterwards, so end it first. | `0` gone, `4` refused, `5` unknown, `8` not confirmed: processes may be left |
| `list [--runs DIR]` | Prints currently running commands as a JSON array of `{"id", "group", "started_at"}`. A run whose folder cannot be read is listed too, with an empty group and start. | `0`, `4` refused, `8` failed |
| `exec [--cwd DIR] [--env NAME=VALUE]... -- CMD...` | Applies `/opt/agent-director/env.json` (when present) and `--env`, then replaces the process with `CMD`. | `CMD`'s, `4` refused, `8` failed |
| `version` | Prints helper version and protocol metadata as JSON. | `0`, `4` refused, `8` failed |

`4` means that the arguments, the archive or `env.json` are not acceptable, or that `exec` cannot start `CMD`. It comes without a message, because that could repeat a secret. `8` means that the helper could not do its work, for example because the disk is full; except for `follow`, the reason is on stderr.

### How a run ends

A supervisor process starts the command and adopts everything that the command leaves behind. A run is over when none of its processes is left, and only then is `result.json` written.

- When the command ends by itself, its background processes are ended too. One that keeps stdout or stderr open is waited for, so `server &` without a redirection runs until the timeout and the status is `timed_out`, without the command's exit code.
- To end a run, the supervisor sends `SIGTERM` to every process, then after 10 seconds `SIGKILL` until nothing is left, one PID at a time (never a process group or `pidfd_open`). Processes started while `SIGTERM` is being sent, or during those 10 seconds, only get `SIGKILL`.
- A command that keeps replacing its own process can slip away from a `SIGKILL`, so the supervisor searches and sends again 0.1 seconds after each try. It usually hits within seconds, because it reads the list of its own children last, from `/proc/<pid>/task/<pid>/children`. On a kernel without that file (`CONFIG_PROC_CHILDREN`), a busy machine can need far more tries. If `cancel` stops waiting first, it exits with `8`, and the supervisor goes on.
- If the supervisor itself dies, or cannot save output, the status is `lost`. That is also the status when `run` was killed before the command started, so `lost` does not tell whether the command ran, and its `ID` stays taken. After a `lost` run, `cancel` exits with `8`, because processes may still be running. Stop the sandbox to end them.
- If the folder of a run or its `runner.lock` is deleted, the supervisor ends the run as `cancel` does. A folder that is moved takes its runs along: they go on, and are only found under the new path.

### Environment layering

A command receives the environment from the sandbox runtime, then `/opt/agent-director/env.json` (if present, an object with only string values), then `--env NAME=VALUE` overrides. Python adds `LC_CTYPE` when the runtime sets no locale.

Other processes in the sandbox can see the arguments of `sandbox-exec`, so `--env` is no place for a secret that they must not read.

### Output and upload limits

- `--max-output` defaults to 64 MiB per stream (`stdout` and `stderr` independently). Output beyond the limit is discarded while the command continues running, and the result marks `stdout_truncated` / `stderr_truncated` / `truncated`. A `lost` run is always marked as truncated. If its `meta.json` is damaged, its group is `unknown` and its start is the last change of its folder.
- Close stdin after the tar stream: `run` waits for its end, to refuse a stream that is too long.
- Tar uploads are uncompressed and capped at 64 MiB and 1,000 files and directories, counting those that only a path names, with paths of at most 100 parts and 4,096 characters. Absolute paths, `..` traversal, symlinks, hardlinks, FIFOs, device nodes and archives that are damaged or lack their end marker are refused.
- Staging directories that an interrupted `run` left behind are removed by later `run` invocations after an hour. Finished runs are never removed; they last as long as the volume.

## Files

Each run directory `<runs>/<id>/` has mode `0700`, and neither it nor a file in it is opened through a symlink:

- `meta.json` — run metadata (`id`, `group`, `started_at`, `timeout`, `max_output`)
- `files/` — extracted upload files (empty when no upload was sent)
- `stdout`, `stderr` — captured command output streams
- `runner.lock` — exclusive `flock` held from before the upload until the supervisor ends
- `cancel.armed` — renamed to `cancel.flag` by `cancel`, which the supervisor looks for
- `result.json` — written atomically (`tmp` + `fsync` + `rename`) when nothing of the run is left

## Security boundary

Nothing `sandbox-exec` writes is proof of anything, because the agent runs as the same user and can edit files under `<runs>/`. A hostile command can only be ended for certain by stopping the sandbox.
