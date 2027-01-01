# ADR 019: Durable Pause and Resume of Runs

## Status
Accepted. Only the shared contracts exist: the prompts, answers and answer hash in `contracts.pauses`, and the event types `run.paused`, `run.resumed`, `run.pause_expired`, `run.pause_cancelled` and `run.killed` with the error code `killed` in `contracts.run_events`. The `run_pauses` table, the outbox, the API routes, the workflow code and the UI are not built yet. The rest of this record says how they must work.

## Context
A run must be able to wait for a person: for the answer to a question, a permission decision ([ADR 018](018-unified-permissions.md)), a review of an artifact or a plan, or a finding on whether an outside action happened. An operator must be able to stop a run and let it go on later. Such a wait can last minutes or weeks, and has to survive restarts and deploys. After a restore, it must be clear what was still open.

Temporal can hold a waiting workflow for that long, but it is a poor place for the decision itself. Whoever reaches its frontend can signal any workflow ([ADR 012](012-temporal-access.md)), its history is not encrypted, and a backup of the platform does not restore workflows in progress. Today `AgentWorkflow.update_status` accepts the word `paused` from any caller and records nothing.

## Decision

### PostgreSQL holds every pause
Each pause is one row of `run_pauses`, with the id `pause-<cuid2>`, its run, node key, an idempotency key set when it opens, `PauseKind`, `PauseStatus` and optional expiry, the envelope hash that a permission decision must match, and, once answered, the `PauseAnswerVerdict`, the decision record, who answered and when, the idempotency key of the answer and its hash. Prompts and body-bearing answers can hold private text, so they are stored as encrypted run objects: `run_pauses` holds nullable object keys (`prompt_object_key`, `answer_object_key`), and `run_events` payloads hold the `ObjectRef` to each. The row alone decides whether a pause is open and what the answer was. Temporal only waits.

A pause starts as `open` and changes once, to `answered`, `cancelled`, `expired` or `interrupted`. Every change is an `UPDATE` that requires `status = 'open'`, serialized under row locks. If an answer, an expiry and a cancel arrive together, the first to commit wins and the others change nothing. An answer comes with an idempotency key. Sending the same key with the same answer again returns the first result; every other answer to an answered pause is a conflict, also an equal one with another key. If a pause has an expiry, the workflow's timer marks it `expired` and records `run.pause_expired`; the step then fails with `timed_out` or follows the edge for its failure. Without one, the run waits for as long as it takes.

The run itself has the status `paused` while it is not closed and at least one of its pauses is open, even if a parallel branch still works. It returns to `running` when none is open any more. Every such change locks the row of the run.

The answer's hash (`hash_pause_answer`: RFC 8785 canonical JSON, SHA-256, domain `ad-pause-v1`) tells whether two answers are equal. It has no key, so whoever can read the table or a backup can test guesses for a short answer; longer texts are protected by their encryption.

### Database first, then a signal through an outbox
Metadata-only answers (`operator_pause`, `permission_decision`, `plan_approval`, `outcome_unknown`, and `artifact_approval` without annotations) leave `answer_object_key` null. The API checks them against the row (kind, permission request and envelope hash) and commits them directly to PostgreSQL (`run_pauses`, `decisions`, `audit_events`), even when Temporal is unreachable. Body-bearing answers (`question` and annotated `artifact_approval`) are validated against the stored prompt (`validate_pause_answer`). They first write an AEAD-encrypted write-once object to object storage (failing closed while the store helper is unreachable), then commit the object key, new status, decision and audit row in one PostgreSQL transaction. `run_pauses` is delete-guarded with no separate outbox table: a dispatcher sweeps the rows that were not imported and where `status = 'answered' AND delivered_at IS NULL`, sends the Temporal Signal until Temporal accepts it, and stamps `delivered_at`. A crash before the commit leaves the pause open (with an unreferenced orphan object for body-bearing answers); a crash after the commit delays the run until the dispatcher retries, losing no answer. When the workflow wakes and validates the committed answer, it records `run.resumed`. A signal can arrive twice, or before the workflow starts to wait, so handlers only remember the pause id and must accept repeats.

### A signal is a hint, never an instruction
The signals are `pause_answered`, which carries the ids of the pause and of its decision, and `operator_pause`, which carries only a pause id. Before the workflow acts on one, an activity reads the row and checks it:

- **`pause_answered`:** the pause was not imported, belongs to this run, is the one the workflow waits for, and is `answered` by that decision. The run is still open and its project is not deleted. For a metadata-only answer, the row holds the verdict. For a body-bearing one, the activity loads the answer, validates it against the prompt and compares its hash with the row. Only then does the run go on.
- **`operator_pause`:** the pause was not imported, belongs to this run, has the kind `operator_pause` and is `open`. The run is still open and its project is not deleted. Only then does the workflow stop before its next step.

A forged or outdated signal is ignored and logged by pause id, and the workflow carries on as before: an `operator_pause` whose row is no longer open stops nothing. If the run is closed, or the pause that the workflow waits for is `cancelled` or `interrupted`, no answer can come any more, so the workflow ends instead of waiting for ever. A forged signal can therefore cost one database read, but it can neither answer a pause nor stop a run. No text of a prompt or an answer and no hash of an answer enters Temporal's history. It holds ids, kinds, verdicts, the envelope hash of a permission request and `ObjectRef`s.

An answer also never replaces another gate. After an approved `permission_decision`, the Action Broker still checks the permission request and the envelope's hash itself before it acts.

### Four operations
| Operation | Effect | Ends with |
|-----------|--------|-----------|
| `pause` | Opens an `operator_pause`. Steps that are running finish, and no new step starts. If Temporal refuses the signal or cannot be reached, the API cancels the pause again and reports an error, and the run goes on. If it is unknown whether Temporal accepted the signal, as after a timeout or a crash of the API, the pause stays `open`, because the workflow may already wait for it. A repeated `pause` then sends the signal again, and `resume` ends the pause either way | `run.paused` |
| `answer` / `resume` | Answers an open pause. `resume` is the answer to an `operator_pause` | `run.resumed` |
| `cancel` | Asks the run to stop. The workflow cleans up and records the end itself. Its open pauses become `cancelled` | `run.pause_cancelled` for each open pause, then `run.cancelled` |
| `kill` | Ends the run at once. The control plane commits audit, closes the run, and marks open pauses `cancelled`, then calls Temporal `terminate()` and dispatches a release workflow to free the workspace (with a maintenance sweep fallback) | `run.killed` |

`kill` is for a run that does not react to `cancel`. It does not wait for running steps, so their outside actions may or may not have happened, and `error.nodes` of the event names those steps, at most the first 20. The run gets the status `cancelled` with the error code `killed`. A closed run accepts no further events, so a step that ends later changes nothing. A restore sets open pauses to `interrupted`, together with the run's own `interrupted` error.

Who may do this is checked on every request, and the database checks again that a person answered:

- Only an active, verified person on an interactive surface (`ui`, which is a `tailscale` sign-in, `cli`, `acp` or `slack`) answers, never an agent, an event, the `api` surface or a break-glass session. The same break-glass rule holds for `pause` and for reading a prompt or an answer.
- `pause`, `resume`, `cancel`, the answer to a `question` and reading a prompt or an answer need `project.operate`. Every other answer needs `approvals.decide`, and a permission decision for a person's outside account can come only from that person. `kill` needs `project.manage`.
- A platform admin can `cancel` or `kill` any run through a permission of its own, `platform.runs.stop`, which a break-glass session keeps. It allows nothing else.

Resuming does not always mean that the work goes on: after `abort_run` or a rejected plan the workflow resumes, reads the verdict and ends the run.

### Events hold metadata only
A pause event holds the pause id, the kind, a closed `PauseAnswerVerdict` and an `ObjectRef`, and no text. It does not hold the answer's hash either: the hash has no key, so anyone could guess a short answer such as "yes" from it. The `mac` of an `ObjectRef` is keyed, but equal contents have the same `mac`, and `size` is the length of the content: it alone tells `true` from `false`. So the stored form of a prompt or an answer contains the id of its pause and is padded to a fixed block size before it is stored.

### `workflow.patched()`, not Worker Versioning
Workflow code that adds or changes a wait is guarded with `workflow.patched()`, and the replay fixtures cover both branches. Worker Versioning would keep the old worker build running until its last run ends. With pauses of weeks, that means several worker builds side by side on a host that has room for one. The price is that old branches stay in the code until no open run needs them; then `workflow.deprecate_patch()` and a later removal follow.

### Bounds for one host with 64 GB
The whole platform must fit on one host with 64 GB of memory, so a waiting run must cost almost nothing:

- A pause holds no activity, worker slot or database connection. The workflow waits on a condition and a timer, and the worker may drop it from its cache. That cache holds at most 100 workflows (the SDK's default is 1,000), and a worker may use at most 1 GiB of memory.
- The state that a step needs after a pause goes to object storage before the pause opens. The sandbox compute pod is stopped after an idle grace period, unless a parallel branch still works, and the workspace PVC is retained; only `cancel`, `kill` or run completion releases the workspace.
- Texts of prompts and answers have at most 1,024 characters and a question at most 32 choices. Longer material, such as a plan or annotations, is a stored object.
- Parallel branches may hold concurrent open pauses (`UNIQUE (project_id, run_id, idempotency_key)`, the key set when a pause opens), while a partial unique index enforces at most one open `operator_pause` per run, not counting imported ones.
- The dispatcher reads undelivered answers in batches of fixed size.
- No new service is added: no broker, no second worker build and no separate scheduler.

## Rejected
- **Temporal as the record of pauses.** Its history is not encrypted, is not part of a restore, and trusts whoever can send a signal.
- **The answer inside the signal.** It would put private text into the history and make the signal an instruction.
- **Signal first, database second.** A crash in between lets a run continue on an answer that no record shows.
- **Temporal Updates instead of Signals.** An Update waits for a worker, so nobody could answer while the worker restarts. The caller already has the result from the database.
- **An activity that polls for the answer.** It would hold a worker slot for as long as the person takes.
- **Only `cancel`, without `kill`.** A workflow that is stuck cannot process a cancel request.

## Consequences
- An answer counts as soon as it is committed, even while Temporal or the worker is down. The run continues later.
- Every resume costs one more activity and database read.
- The outbox needs a dispatcher, and an alert when its oldest undelivered row gets too old.
- After a restore, waiting runs are closed as `interrupted` and have to be started again. Their prompts and answers stay readable only while the run-state bucket and its key exist. That bucket is not backed up ([ADR 013](013-backup-and-restore.md)), so after the loss of the machine only the metadata of a pause is left: its kind, verdict, decision and hash.
- The change that adds `run_pauses` also registers the id prefix `pause` in `contracts.uids`, which is a schema change (see [CONTRIBUTING.md](../../CONTRIBUTING.md), "Adding an id prefix").
- A release that knows these event types must be deployed before one writes them, because an older reader refuses unknown types.
