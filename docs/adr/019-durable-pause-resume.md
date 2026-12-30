# ADR 019: Durable Pause and Resume of Runs

## Status
Accepted. Only the shared contracts exist: the prompts, answers and answer hash in `contracts.pauses`, and the event types `run.paused`, `run.resumed`, `run.pause_expired`, `run.pause_cancelled` and `run.killed` with the error code `killed` in `contracts.run_events`. The `run_pauses` table, the outbox, the API routes, the workflow code and the UI are not built yet. The rest of this record says how they must work.

## Context
A run must be able to wait for a person: for the answer to a question, a permission decision ([ADR 018](018-unified-permissions.md)), a review of an artifact or a plan, or a finding on whether an outside action happened. An operator must be able to stop a run and let it go on later. Such a wait can last minutes or weeks, and has to survive restarts, deploys and a restore.

Temporal can hold a waiting workflow for that long, but it is a poor place for the decision itself. Whoever reaches its frontend can signal any workflow ([ADR 012](012-temporal-access.md)), its history is not encrypted, and a backup of the platform does not restore workflows in progress. Today `AgentWorkflow.update_status` accepts the word `paused` from any caller and records nothing.

## Decision

### PostgreSQL holds every pause
Each pause is one row of `run_pauses`, with the id `pause-<cuid2>`, its run, node key, `PauseKind`, `PauseStatus`, optional expiry, who answered and when, and the answer's hash. Prompts and answers can hold private text, so they are stored as encrypted run objects and the row holds an `ObjectRef` to each. The row alone decides whether a pause is open and what the answer was. Temporal only waits.

A pause starts as `open` and changes once, to `answered`, `cancelled`, `expired` or `interrupted`. Every change is an `UPDATE` that requires `status = 'open'`, in the same transaction as the run's event. If an answer, an expiry and a cancel arrive together, the first to commit wins and the others change nothing. Sending the same answer again returns the first result; a different answer is a conflict. The answer's hash (`hash_pause_answer`: RFC 8785 canonical JSON, SHA-256, domain `ad-pause-v1`) tells the two apart.

### Database first, then a signal through an outbox
The API validates the answer against the stored prompt (`validate_pause_answer`), writes the encrypted answer object to object storage until durable, and only then commits the object reference, the new status, the event and an outbox row in one PostgreSQL transaction. A dispatcher reads the outbox and sends the Temporal Signal until Temporal accepts it. A crash before the commit leaves the pause open (with an unreferenced orphan object); a crash after the commit delays the run until the outbox retries, losing no answer. A signal can arrive twice, or before the workflow starts to wait, so handlers only remember the pause id and must accept repeats.

### A signal is a hint, never an instruction
The signals are `pause_answered` and `operator_pause`. Each carries only a pause id. Before the workflow acts on one, an activity reads the row and checks it:

- **`pause_answered`:** the pause belongs to this run, is the one the workflow waits for, and is `answered`. The activity loads the answer, validates it against the prompt and compares its hash with the row. Only then does the run go on.
- **`operator_pause`:** the pause belongs to this run, has the kind `operator_pause` and is `open`. Only then does the workflow stop before its next step.

A signal that fails its check is ignored and logged by pause id. A forged signal can therefore cost one database read, but it can neither answer a pause nor stop a run. No prompt, answer or hash enters Temporal's history.

An answer also never replaces another gate. After an approved `permission_decision`, the Action Broker still checks the permission request and the envelope's hash itself before it acts.

### Four operations
| Operation | Effect | Ends with |
|-----------|--------|-----------|
| `pause` | Opens an `operator_pause`. Steps that are running finish, and no new step starts | `run.paused` |
| `answer` / `resume` | Answers an open pause. `resume` is the answer to an `operator_pause` | `run.resumed` |
| `cancel` | Asks the run to stop. The workflow cleans up and records the end itself. Its open pauses become `cancelled` | `run.pause_cancelled` for each open pause, then `run.cancelled` |
| `kill` | Ends the run at once. The control plane closes the run, then the outbox asks Temporal to terminate the workflow. Its open pauses become `interrupted` | `run.killed` |

`kill` is for a run that does not react to `cancel`. It does not wait for running steps, so their outside actions may or may not have happened, and `error.nodes` of the event names those steps. The run gets the status `failed`. A closed run accepts no further events, so a step that ends later changes nothing. A restore also sets open pauses to `interrupted`, together with the run's own `interrupted` error.

Resuming does not always mean that the work goes on: after `abort_run` or a rejected plan the workflow resumes, reads the verdict and ends the run.

### Events hold metadata only
A pause event holds the pause id, the kind, a closed `PauseAnswerVerdict` and an `ObjectRef`, and no text. It does not hold the answer's hash either: the hash has no key, so anyone could guess a short answer such as "yes" from it. The `mac` of an `ObjectRef` is keyed.

### `workflow.patched()`, not Worker Versioning
Workflow code that adds or changes a wait is guarded with `workflow.patched()`, and the replay fixtures cover both branches. Worker Versioning would keep the old worker build running until its last run ends. With pauses of weeks, that means several worker builds side by side on a host that has room for one. The price is that old branches stay in the code until no open run needs them; then `workflow.deprecate_patch()` and a later removal follow.

### Bounds for one host with 64 GB
The whole platform must fit on one host with 64 GB of memory, so a waiting run must cost almost nothing:

- A pause holds no activity, worker slot, database connection or sandbox. The workflow waits on a condition and a timer, and the worker may drop it from its cache.
- The state that a step needs after a pause goes to object storage before the pause opens. The sandbox is released.
- Texts of prompts and answers have at most 1,024 characters and a question at most 32 choices. Longer material, such as a plan or annotations, is a stored object.
- A node has at most one open pause, and a run at most one open `operator_pause`. A partial unique index enforces both.
- The dispatcher reads the outbox in batches of fixed size and deletes what it delivered.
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
- The outbox needs a dispatcher, and an alert when its oldest row gets too old.
- After a restore, waiting runs are closed as `interrupted` and have to be started again. Their prompts and answers stay readable.
- The change that adds `run_pauses` also registers the id prefix `pause` in `contracts.uids`, which is a schema change (see [CONTRIBUTING.md](../../CONTRIBUTING.md), "Adding an id prefix").
- A release that knows these event types must be deployed before one writes them, because an older reader refuses unknown types.
