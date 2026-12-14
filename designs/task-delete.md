# Delete a running task: interrupt, roll back, cancel

Status: proposal, 2026-12-14; agreed with Astation, #120 7689759379 (notes
taken 2026-12-14). Nothing here is built. Read on main `d5593d0c`; every
`file:line` cites that tree, except `task-results.md`, which is PR #242's
(`origin/docs/task-results`, `339fec5f`). The session-v1, chat-v1 and
terminal-v1 fields §1.6 names read the same on main `49b7d6a2`.

**The owner's rule (2026-12-13):** "delete current working tasks will cancel
and rollback".

**Astation's ask** (#120 7670025833):
1. A delete of a started task, by its sender: interrupt the turn, roll back
   the agent's workspace to how it was when the task started, and settle the
   task as cancelled with a detail saying whether the rollback happened.
2. A checkpoint when the task starts: in a Git workspace, HEAD plus a
   snapshot of the working tree, untracked files included. The mechanism,
   and what happens in a workspace without Git, are Atem's call.
3. Limits stated honestly. A rollback restores files in the session's
   workspace only. If anything else changed the same workspace during the
   task, detect it and refuse (or ask) instead of overwriting.
4. A welcome feature, so Astation offers Delete on running tasks only where
   the host can do it.

**What Atem posted** (#120 7676079373, item 8): a checkpoint at the task's
start (HEAD plus a snapshot with untracked files, under a private ref); a
rollback to it; a refusal rather than an overwrite when something else may
have changed the workspace; a detail; `host.work_rollback`; no rollback
without Git.

Related designs: [task-results.md](task-results.md) (PR #242: a task
completes at its turn's end), [agent-workspaces.md](agent-workspaces.md)
(roots, workspaces, Git rules), [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md)
(the wire).

## 0. The choices in brief

| Item | Choice |
|---|---|
| The wire | A new op, `work_delete {task_id}`, under feature `host.work_rollback`. No flag on `work_cancel`, no new field on any existing result: the answer is a `work` status |
| Who may | The task's sender with current authority, holding `interrupt`; for a delegated task also the owner (a native member holding `control`), as for `work_interrupt` |
| Which tasks | `work_enqueue` tasks (task-results.md §1.1's `is_task`), v1 and delegated. Not message tasks, local tasks or host senders' tasks |
| Idempotency | By `task_id`, as `work_cancel`: a task has one deletion; a repeat answers its status. No `request_id` (the request has no content but the task) |
| A settled task, or a turn already ended | No deletion: the status as it is, the task's changes kept. `completed`, `failed`, `expired`, and also `awaiting_result` and task-results.md's capture wait (§1.5) |
| Texts clients may match | The `deleting: ` prefix, every `cancelled` text of §1.6, and the refusal of remote input during a rollback, with vectors (§1.6, §1.7) |
| Other ops during a deletion | Refused, or the status unchanged; none races the deletion (§1.9) |
| The checkpoint | Taken off the pass when the task is otherwise ready to dispatch, before its prompt is written: HEAD, the index as a tree, and the working tree as a tree (changed and untracked files as raw bytes), in a private object store under `<config>/runtime/checkpoints/` with the repository's objects as an alternate. Nothing is written to the owner's repository |
| Scope | The Git worktree holding the session's workspace, from its top level; ignored files, nested repositories and submodules left out |
| "Something else changed it" | Refuse the whole rollback, never part of it, on any signal Atem has: another live session in the same repository, terminal input to the session, another turn in the session, a Git operation in progress. Changes from outside Atem can't be seen: the task's changes are kept 24 h before anything is overwritten |
| The rollback | With the agent alive and idle at its prompt: restore files, the index, HEAD and the branch HEAD was on; delete the files created since, exactly the set §5.2 defines. A crash finishes it forward; a failure puts the task's changes back |
| Without Git | Interrupt and cancel, `deleted; not rolled back: not a Git workspace` |
| A turn that doesn't stop | After 2 minutes: `cancelled`, `deleted; not rolled back: its turn didn't stop` |

## 1. The wire (`host.work_rollback`)

### 1.1 Today

- `work_cancel` moves `queued` or `blocked` to `cancelled`; other states are
  `busy`; it never interrupts a turn (host-work-v1 `:1097-1099`;
  `host_work_bridge.rs:2756-2765`). A delegated task's cancel withdraws an
  attempt still `accepted`, and is `busy` once it started
  (`delegated/requests.rs:214-298`).
- `work_interrupt` interrupts a delegated task's turn once, for its sender
  holding `interrupt` or the owner; a v1 task is `forbidden`
  (host-work-v1 `:3420-3427`; `delegated/interrupts.rs:377-455`).
- `cancelled` means "cancelled before submission" (host-work-v1 `:1046`).

### 1.2 Why a new op

A `rollback` flag on `work_cancel` would be a new field on an existing strict
request: an older host's reader refuses it (`invalid_request`), and the op's
meaning for started tasks would change under the same name. The project's
rule for wire changes is new ops and features only (T17b). So `work_delete`
is new, and `work_cancel` keeps its meaning.

### 1.3 The request

```json
{"type":"session","data":{"v":1,"op":"work_delete","id":"11111111-1111-4111-8111-111111111111",
  "host":{"account_id":"account","atem_device_id":"host","host_trust_gen":1},
  "task_id":"22222222-2222-4222-8222-222222222222"}}
```

- Exactly these fields, in §1's form (host-work-v1 `:65-76`). `task_id` is a
  UUID v4: a host sender's selector task (UUID v5) is not deletable in this
  version.
- Under the `notify` op, with `work_cancel` (host-work-v1 `:92`). No new
  scope op, so no membership verifier needs an upgrade.
- The name says what Astation's button says. It deletes no record: every
  task record is kept (host-work-v1 §9, `:1528-1547`).
- The op, under `notify`, its feature and its keying by `task_id` are
  agreed with Astation (#120 7689759379). So are the tasks it takes
  (§1.4): the phone sends only delegated `work_enqueue` tasks, gives
  message tasks no Delete and sends no v1 tasks.

### 1.4 Who may

| Task | Who | How |
|---|---|---|
| Delegated | Its sender with current authority whose grant holds `interrupt`, or the owner | `work_interrupt`'s rule (`delegated/authority.rs:20-22`, `interrupter`), applied with `delegated_caller_by` as `delegated/interrupts.rs:410-412` does |
| v1 (a browser grant, a service no feed covers, every sender while `host.delegated` is off) | Its sender only: the principal and key that enqueued it, under a route that still allows it (`host_work_bridge.rs:2706-2724`), its `control_gen` unchanged (host-work-v1 `:1091-1095`), its grant holding `interrupt` | v1's caller rule, plus `interrupt` |

- **Why not the owner for a v1 task** (agreed with Astation, #120
  7689759379). A v1 task is visible to its sender only: the owner's
  `work_query` of it is `forbidden` today (`host_work_bridge.rs:2720-2725`).
  The owner can still stop its turn with a takeover and a session-v1
  `interrupt`. The phone is a native member holding `control` that sends
  delegated tasks only, so it is both sender and owner of its tasks.
- **`interrupt`, because a delete interrupts.** A native member holding
  `control` has it.
- Anything else is `forbidden`, as for `work_query`. A message task, a local
  task and a host sender's task are `forbidden` too.

### 1.5 What it does, by the task's state

| State when asked | What happens | The answer |
|---|---|---|
| `queued`, `blocked` (a delegated one with no live attempt, or one `blocked` while its checkpoint is taken) | Cancelled at once, as `work_cancel` does | `cancelled`, `cancelled before submission` |
| A delegated attempt still `accepted` | Withdrawn, as `delegated_cancel` does (`delegated/requests.rs:266-287`) | `cancelled`, `cancelled before submission` |
| `submitting` | Nothing (transient within one pass) | `busy` (agreed, #120 7689759379: Astation sends again on its next poll) |
| `submitted`, its prompt's receipt not completed (the turn may run) | A deletion is recorded (§3) | The status with `detail` `deleting: stopping its turn` |
| `outcome_unknown`, its session's process confirmed gone (the session `exited`, or `interrupted` with worker and agent gone, `BrokerSession::may_still_run`, `broker.rs:513-525`) | A deletion is recorded, with nothing to interrupt | The status with `detail` `deleting: rolling back its changes` |
| A deletion already recorded | Nothing | Its status as it is, its `deleting: …` detail |
| `submitted`, its receipt completed (task-results.md §1.3's capture wait, `turn ended; reading its answer`) | Nothing: its turn has ended | Its status as it is |
| `awaiting_result` (task-results.md §1.5: only while its reply's context publishes) | Nothing: its turn has ended | Its status as it is |
| `outcome_unknown`, its process possibly alive | Nothing: its turn can't be identified (design I.6.3) | Its status as it is |
| `cancelled` (by a delete or a cancel) | Nothing | Its status as it is |
| `completed`, `failed`, `expired` | Nothing: the delete came too late | Its status as it is |

- A deletion, once recorded, is a stop: it finishes whatever the sender's
  authority does afterwards, as `work_interrupt`'s stop does (§11.2). A
  revoke, a route change or a narrowing doesn't end it.
- **A task whose turn ended answers its status unchanged, with no
  rollback**, as `work_interrupt` answers a task not running (host-work-v1
  `:3375-3380`). That holds for `completed`, `failed` and `expired`, and
  also for `awaiting_result` and the capture wait (agreed with Astation,
  #120 7689759379). The owner's rule rolls back running tasks. Were
  `awaiting_result` rolled back, whether one tap rolls back would depend on
  a publishing window no client can see. Such a task then settles as
  task-results.md §1.4 says, its changes kept. The state tells the client
  what happened: `completed` means the turn ended first.
- **`outcome_unknown` with the process gone** (agreed with Astation, #120
  7689759379): an agent that crashed mid-task leaves its changes, and
  nothing else writes there. A delegated task settled `cancelled` this way
  ends its alert (§11.3), as a resolution does. Nothing treats it as
  success. Whether the phone's Delete uses it is Astation's choice: for
  now the phone keeps the owner's earlier rule and drops such a task from
  its list locally.

### 1.6 The result, its details and the refusal

The result is a `work` result (host-work-v1 `:1031-1058`). Nothing new in
its shape. These texts are exact.

**Texts clients may match** (agreed with Astation, #120 7689759379). The
`deleting: ` prefix, the two texts that carry it, and every `cancelled`
text below, each `<reason>` and `<why>` included, are contract texts:
clients may match them, and the vectors pin them (§1.7). A change to one
needs a new feature name, not a quiet edit. During a deletion the state
stays `submitted` or `outcome_unknown`, so the detail is the only way to
show Deleting and hide Stop and Delete, and to tell a recorded deletion
from an unchanged answer. The `blocked` text stays display text.

| State | `detail` | When |
|---|---|---|
| `blocked` | `taking a checkpoint of its workspace` | the checkpoint job runs (§2.1) |
| `submitted`, `outcome_unknown` | `deleting: stopping its turn` | a deletion waits for the turn's end |
| the same | `deleting: rolling back its changes` | the checks and the rollback run |
| `cancelled` | `cancelled before submission` | an unstarted task (today's text) |
| `cancelled` | `deleted; changes rolled back` | done |
| `cancelled` | `deleted; nothing to roll back` | the workspace, index and HEAD already matched the checkpoint |
| `cancelled` | `deleted; changes rolled back while its terminal had input` | done, but terminal input arrived during the rollback (§3.4) |
| `cancelled` | `deleted; not rolled back: <reason>` | refused before anything was written (below) |
| `cancelled` | `deleted; rollback failed: <reason>; its changes are kept` | a write failed and the task's changes were put back (§5.5) |
| `cancelled` | `deleted; rollback failed: <reason>; the workspace is partly restored` | a write failed and putting the changes back failed too |

`<reason>` for **not rolled back**, in the order the checks run:

| Reason | Why |
|---|---|
| `hosting was switched off` | a deletion not yet rolling back when hosting paused (§1.8) |
| `not in a workspace` | the session runs outside every root, or in a root itself (§6) |
| `not a Git workspace` | no `.git` from the workspace up to its root (§6) |
| `its turn didn't stop` | 2 minutes after the deletion (§3.3) |
| `its turn couldn't be identified after a restart` | §3.5 |
| `no checkpoint (<why>)` | none was taken: `too many or too large changes`, `Git couldn't read the workspace`, `a Git operation was in progress`, `it took too long`, `no room for checkpoints` (§2.6) |
| `another session works in the same repository` | §4.1 |
| `its terminal had other input during the task` | §4.1 |
| `another turn ran in the session` | §4.1 |
| `a Git operation is in progress` | a merge, rebase, cherry-pick, revert, `am` or bisect, or `index.lock`, at the rollback |
| `its branch is checked out in another worktree` | §5.4 |
| `the workspace moved or is gone` | its directory's identity or its Git directory changed |
| `its checkpoint is incomplete` | an object it needs is missing (§2.5) |
| `its changes are too large to keep first` | §4.4 |

`<reason>` for **rollback failed**: `a file couldn't be written`, `Git
failed`.

- **The `deleting: …` detail is stored on the task.** It is written with the
  deletion in the transaction that records it, and again when the turn's
  end moves it to `rolling back its changes` (§3.1). So `work_query`
  returns it, as a repeated `work_delete` does. No event announces a phase:
  clients learn progress by polling `work_query`. Nothing else replaces the
  detail while the deletion runs (§1.8).
- **How a client reads a delete's answer.** A detail starting `deleting: `:
  a deletion is recorded; poll until the task is `cancelled`. `cancelled`
  with a text above: deleted (`cancelled before submission`: it hadn't
  started). Anything else: nothing was recorded, and the state says why
  (`completed`: the turn ended first, its changes kept).

**The refusal of remote input during a rollback** (§3.4). While a
deletion's detail reads `deleting: rolling back its changes`, remote input
to its session is refused with code `busy` and the text `the workspace is
being rolled back`. Clients may match it to tell it from other `busy`
answers (agreed with Astation, #120 7689759379); the vectors pin it (§1.7).
Nothing is recorded and no lease moves, so a client keeps the user's draft
and sends again once the task settles. Each family carries the text in its
own field (session-v1 §7, `:807-816`):

| Family | Refused request | The refusal | The text's field |
|---|---|---|---|
| session-v1 | `submit` of kind `prompt` (a force send included, session-v1 §J on main `49b7d6a2`) or `model` | `error{re, code: "busy", detail}` | `detail` |
| chat-v1 | `submit` with `text` | `error{requestId, code: "busy", text}` (agent-chat-api.md `:235`) | `text` |
| terminal-v1 | `input` | `error{terminal_id, stream_id, code: "busy", message}` (shared-terminal.md `:296`) | `message` |

- **terminal-v1's `message` changes for this refusal only.** Today it is
  fixed text per code (session-v1 §7, `:813-815`): `busy; try again`
  (`code_text`, `session_protocol/host.rs:5085`, used by `family_error`,
  `:4707`). For this refusal it carries the text instead, as chat-v1's
  `text` already carries a refusal's detail (`:4735`). Every other
  terminal-v1 refusal keeps its fixed text. The build amends session-v1 §7
  (§9 task 8). Atem's reading, for Astation's confirmation (§10 item 13).
- **Not the `written` ack's `error`** (shared-terminal.md `:292-296`): that
  reports a write dropped at the write boundary. This input is refused at
  admission, before any write.

### 1.7 Client core, vectors, compatibility

- **Client core.** `Attached::send` refuses `work_delete` unless the welcome
  lists `host.work_rollback` (`host feature not available`). Its answer is
  that task's `work` status, any state (host-work-v1 §8, `:1508-1527`).
- **Core constants:** `host_work::WORK_ROLLBACK_FEATURE =
  "host.work_rollback"`; the op in `Request`.
- **Vectors:** `fixtures/host-work/requests-v1.json` (the request; an
  uppercase or v5 `task_id`, an extra field refused; statuses answering it
  in each state; a status of another task answering nothing), the
  independent checker (`scripts/check-r9-vectors.py`), the Swift, Kotlin and
  JS suites.
- **The contract texts as vector cases** (§1.6; the build adds them to
  `requests-v1.json`, the refusal's three forms to a host fixture beside
  `fixtures/family-errors-and-chat-results.json`; the files come with the
  build):

  | Case | State, `detail` (or the refusal) |
  |---|---|
  | A delete of a `queued` or `blocked` task, or of a delegated attempt still `accepted` | `cancelled`, `cancelled before submission` |
  | A deletion recorded while the turn may run | `submitted`, `deleting: stopping its turn` |
  | The turn ended, the checks and the rollback run | `submitted`, `deleting: rolling back its changes` |
  | A deletion of an `outcome_unknown` task whose process is gone | `outcome_unknown`, `deleting: rolling back its changes` |
  | Rolled back | `cancelled`, `deleted; changes rolled back` |
  | Nothing differed from the checkpoint | `cancelled`, `deleted; nothing to roll back` |
  | Terminal input after the first write | `cancelled`, `deleted; changes rolled back while its terminal had input` |
  | Each reason of §1.6's table, each `no checkpoint (<why>)` included | `cancelled`, `deleted; not rolled back: <reason>` |
  | A write failed, the changes put back, each reason | `cancelled`, `deleted; rollback failed: <reason>; its changes are kept` |
  | A write failed, the undo failed too, each reason | `cancelled`, `deleted; rollback failed: <reason>; the workspace is partly restored` |
  | A delete of an `awaiting_result` task, of one in the capture wait, of a `completed` one | the status unchanged, no `deleting: ` prefix |
  | Remote input during a rollback, in each family | `busy`, `the workspace is being rolled back` in session-v1's `detail`, chat-v1's `text`, terminal-v1's `message` |
- **The feature** is listed with the eight host-work features when hosting
  is enabled and healthy (host-work-v1 `:54-58`), in release builds, tied to
  neither `host.delegated` nor `host.turn_results`. It means the host takes
  `work_delete` for running tasks. Whether a given task gets rolled back
  depends on its workspace, and the final detail says so.

| Combination | Effect |
|---|---|
| A host of this build, an SDK before `work_delete` | The SDK can't send it (its own decode refuses the op). A task it queries may read `cancelled` with a `deleted; …` detail, or `submitted` with a `deleting: …` detail, after another client deleted it: known states, and details it shows as text. Nothing drops a channel. No compatibility gate |
| A new SDK, an older host | No `host.work_rollback` in the welcome: the client core refuses the send |
| A downgrade | An older build doesn't read the new tables: move `runtime/host-work.sqlite` aside, as for every downgrade |

No compatibility gate (agreed with Astation, #120 7689759379): the pinned
core's `WorkStatus::valid` (`host_work.rs` at `d5593d0c`) bounds only the
detail, and Astation reads the state as a string.

### 1.8 With the rest of the lifecycle

- **The task bundle** (task-results.md §1.4). With a deletion recorded, the
  turn's end doesn't settle the task: an interrupted turn doesn't make it
  `failed`, `turn interrupted`, and a turn ending `done` doesn't complete it.
  Nor does a reply's submission complete an `outcome_unknown` one. The
  deletion settles it. Until then the state stays `submitted` or
  `outcome_unknown`, with no capture wait and no `awaiting_result`, and its
  detail stays the deletion's. A turn that ended before the deletion was
  recorded (its receipt completed) takes no deletion: the delete answers
  the status as it is, and the task settles as task-results.md §1.4 says
  (§1.5). No automatic answer is captured for a deleted task. An explicit
  reply stays readable with `reply_query`.
- **The session's queue.** The deleted task holds its session until it
  settles, so no host-work task is dispatched there during the rollback.
- **The deadline.** A delegated task's deadline interrupt and the
  deletion's interrupt share one Esc per turn (`Runs`, `intents.rs:44-55`).
  A task with a deletion recorded settles `cancelled`, never `expired`.
- **Hosting paused** (`runtime.toml` doesn't load, or `enabled = false`).
  `work_delete` is `busy`, as other host-work requests are. A recorded
  deletion still interrupts its turn: a stop always wins, as the deadline's
  does (host-work-v1 `:7313-7324`). No rollback starts while paused: a
  deletion not yet rolling back settles `deleted; not rolled back: hosting
  was switched off`. One already rolling back finishes.
- **A receipt-database fault or a halted session journal:** `busy`.
  Recorded deletions wait for the restart (§3.5).

### 1.9 Other ops during a deletion

(Atem's reading, for Astation's confirmation: §10 item 12.)

Another device, or an older phone, may still press Stop, cancel, complete
or resolve a task being deleted (Astation's gap, #120 7689759379). The
answers follow each op's own rules (host-work-v1 §4 "Query, cancel,
complete", `:1087-1102`; §11.2, `:3375-3386`), with two additions for a
task with a deletion recorded: `work_interrupt` writes nothing, and
`work_resolve` is `forbidden`. For such a task (its detail `deleting: …`),
and once that deletion settled it (`cancelled`, `deleted; …`):

| Op | While the deletion runs | Once it settled |
|---|---|---|
| `work_query` | The status, its stored `deleting: …` detail | The `cancelled` status |
| `reply_query` | A read, as today | The same |
| `work_delete` | The status as it is (§1.5) | The same |
| `work_interrupt` | Writes nothing and revokes no lease. The answer is the status as it is, its `deleting: …` detail, never `not running` | Today's rule: `not running`, the task no longer runs (a turn that didn't stop, §3.3, is no longer the task's) |
| `work_cancel` | `busy`, as for any `submitted` or `outcome_unknown` task | The `cancelled` status, as a cancel of a cancelled task answers |
| `work_complete` | `busy`, as for those states | `busy`, as for every state but `awaiting_result` and `completed` (host-work-v1 `:1100-1102`) |
| `work_resolve` | `forbidden` | `forbidden`, as for any task not `outcome_unknown` |

- **Nothing races the deletion.** Each answer changes nothing: it is the
  status as it is, or a refusal. The deletion's own steps
  (§3.1) stay the only writes: its interrupt is the turn's one Esc from
  host-work (§3.2), and after the turn's end the rollback runs with the
  agent at its prompt, where another Esc would only land on it.
- **`work_interrupt`** answers the status, not `not running`, so a Stop
  pressed on another device shows Deleting. A v1 task's is `forbidden`, as
  today (host-work-v1 `:3420-3424`): only `work_delete` interrupts a v1
  turn (§3.2).
- **`work_cancel`** keeps today's `busy`. A client retrying it on its next
  poll gets the `cancelled` status once the deletion settled.
- **`work_resolve`** is `forbidden` from the moment the deletion is
  recorded, not `busy`. A recorded deletion is final and settles the task
  itself (§1.5), so nothing invites a retry, and the answer is the same
  before and after the settle. The task's alert ends at the settle (§1.5).
  The owner's `atem task resolve` refuses it too, naming the deletion.
- **`work_complete`** of a `work_enqueue` task takes effect only in the
  publishing window, `awaiting_result` (task-results.md §1.5), which takes
  no deletion (§1.5). So nothing changes.

### 1.10 What Astation builds

As Astation wrote it (#120 7689759379), on task 1's SDK pin (§9):

- `work_delete` gated on `host.work_rollback`, its answer stored like
  `work_query`'s.
- **With the feature:** Delete sends `work_delete` for any unstarted or
  running task, so there is no cancel-then-`busy` race.
- **Without it:** an unstarted task uses `work_cancel`, and a running task
  offers Stop only. Finished tasks are dropped locally, as now.
- **A running task** shows Stop (keeps its changes) and Delete (undoes them,
  after a confirmation, §6). While the detail is `deleting: …`, it shows
  Deleting and no actions.
- **A deleted task** shows one of: changes undone; nothing to undo; not
  undone, with the reason; or undo failed (amber). A delete answered
  `completed` shows "finished first; changes kept".
- **The refusal** (§1.6): Astation keeps only a refusal's code today
  (`Sources/Menubar/AtemSessionJournal.swift`). It will show the text and
  keep the user's draft.
- **`outcome_unknown`:** the phone keeps the owner's earlier rule and drops
  such a task from its list locally (§1.5).

## 2. The checkpoint

### 2.1 When

At the task's start, before its prompt is written, off the async pass: Git
runs blocking (`workspaces/git.rs:1-5`).

- **v1.** In the scheduling pass, once every readiness check passed (chat
  `ready`, no unsent input, no lease, no open approval: `host_work_bridge.rs:3427-3466`)
  and before the prompt is rendered and submitted (`:3490-3535`), the pass
  starts a checkpoint job for the task and leaves it `blocked`, `taking a
  checkpoint of its workspace`, holding its session.
- **Delegated.** The same, in `dispatch_delegated` after condition 6
  (`delegated/dispatch.rs:194-198`) and before the attempt's transaction
  (`:228-262`). The attempt's row records the checkpoint's id.
- **When the job ends**, the next pass runs the readiness checks again. It
  dispatches with the checkpoint only if all of these still hold: the
  session's input count is the one the checkpoint recorded; its chat shows
  no turn running and the same last completed turn (`ChatSession::current_turn_id`,
  `last_completed_turn`, `chat/session.rs:603-610`); its process generation
  is the task's. Otherwise the checkpoint is dropped and the task waits as
  before; the next readiness takes a new one.
- **The task's turn must be the first after the checkpoint.** A delegated
  attempt can wait `accepted` behind another request in the session host.
  When the pass first learns the task's turn (`collab_task_turn`,
  `collab_bridge.rs:239-266`), a turn that completed in between marks the
  checkpoint stale (`another turn ran in the session`).
- **A deletion while the job runs** finds the task unstarted:
  `cancelled before submission`; the job's result is dropped.
- **A deadline that passes meanwhile** expires the task, as for any
  unstarted task.

### 2.2 Which workspaces, and how much of them

- **The session's workspace**, `BrokerSession::workspace_id` and `cwd`
  (`broker.rs:139-142`): an existing directory or a created one
  (agent-workspaces.md §3). A session with no workspace gets no checkpoint
  (§6).
- **The Git worktree holding it, from its top level.** An agent edits
  anywhere in its repository, not only under its directory. The worktree is
  found once, with `GIT_CEILING_DIRECTORIES` at the root's parent, so a
  `.git` above the root is out of view, as the roots already bound the
  search (agent-workspaces.md `:180-181`; `git_on_the_way`,
  `workspaces/mod.rs:1062`). Every later call names the Git directory and
  the work tree it found (`--git-dir`, `--work-tree`), so nothing is
  discovered again.
- **No checkpoint** while another live session overlaps that worktree
  (§4.1): it could never be used.

### 2.3 What it holds

Like `git stash`'s commits, four things:

| Part | What |
|---|---|
| `head_ref` | the branch HEAD names (`refs/heads/<b>`), or none when detached; kept in Atem's record |
| `H` | HEAD's commit, or none on an unborn branch |
| `I` | the index as a tree, committed with parent `H` |
| `W` | the working tree as a tree: `I`'s tree, with each path whose working file differs from the index, and each untracked file, as its raw bytes (a deleted one left out); committed with parents `H` and `I` |

| Included | Left out |
|---|---|
| Tracked files, staged or not | Ignored files (`.gitignore`, `.git/info/exclude`, `core.excludesFile`): `target/`, `node_modules/`, Atem Memory's `CLAUDE.local.md` block (excluded by `memory/gitguard.rs`) |
| Untracked files that aren't ignored, each file (`--untracked-files=all`) | Nested repositories (an untracked directory with its own `.git`) and submodules' contents (`--ignore-submodules=all`) |
| Symbolic links, as links (mode `120000`, the target's bytes) | Empty directories (Git keeps none) |
| The executable bit | Owners, other mode bits, xattrs, times, hard links |

- **Raw bytes, no filter.** Atem reads each changed or untracked file itself
  (`O_NOFOLLOW`, a regular file or a symlink, never through a symlink) and
  streams the bytes to one `git fast-import` (blobs only, marks exported),
  then sets them in a temporary index seeded from `I` (`update-index
  --index-info`). No clean filter (Git LFS, `text`/`eol` attributes) runs
  for them, and the restore writes them back byte for byte.
- **A path as the index has it** (unchanged at the start) is restored by Git
  through the repository's own filters, as `git checkout` would write it
  (§5.2). So an LFS file comes back as its content, not its pointer.
- **`git status` still runs the repository's own filters to compare**, as
  `GitWork::read` already accepts (`workspace_launch.rs:97-114`): a filter
  comes only from the owner's configuration, never from a clone's remote.

### 2.4 How, without touching the owner's repository

Each step reads the owner's repository and writes only Atem's store:

1. `rev-parse` (the top level, the absolute Git directory, the common
   directory, `HEAD` and its symbolic ref).
2. Refuse (no checkpoint, with the `<why>` of §1.6) when: a merge, rebase,
   cherry-pick, revert, `am` or bisect is in progress; `index.lock` exists;
   the index has unmerged entries or `skip-worktree` entries (a sparse
   checkout); Git fails (a repository another user owns, a damaged one).
3. `status --porcelain=v2 -z --untracked-files=all
   --ignore-submodules=all --no-renames`: the changed and untracked paths.
   `GIT_OPTIONAL_LOCKS=0` keeps `status` from writing the index
   (`workspaces/git.rs:169`).
4. `I`: `write-tree` on a copy of the index file (`GIT_INDEX_FILE`), then
   `commit-tree -p H`.
5. `W`: the blobs (§2.3), `write-tree` on the temporary index, `commit-tree
   -p H -p I`.
6. A ref in Atem's store (`refs/checkpoints/w`), so its own objects stay.

Steps 4 to 6 run with `GIT_OBJECT_DIRECTORY` set to Atem's store and the
repository's objects as `GIT_ALTERNATE_OBJECT_DIRECTORIES`: new objects go
to Atem's store only. No ref, object, index or configuration of the owner's
repository changes, and the user's HEAD, stash and working tree are never
touched.

### 2.5 Where it lives

| Option | Against it |
|---|---|
| A ref in the user's repository (`refs/atem/checkpoints/<task_id>`) | A side effect in the owner's repository: shown by `git for-each-ref`, kept by its `gc`, and sent by `git push --mirror` (untracked files included) |
| Objects in the repository's store, no ref | Writes into the owner's `.git`; its `gc --prune=now` drops them mid-task |
| A ref in Atem's bare clone (created workspaces only) | Two mechanisms; the clone's pruning reads its refs (agent-workspaces.md `:464-475`) |
| **A private store per task** | Reads the repository's objects through an alternate, so its objects survive only as long as the repository keeps them (below) |

- **The choice:** `<config>/runtime/checkpoints/<task_id>.git`, a bare
  store (0700) whose `objects/info/alternates` names the repository's
  common objects directory (for a created workspace, its bare clone's). One
  mechanism for existing and created workspaces.
- **Made whole or not at all:** written as `<task_id>.git.partial` and
  renamed once complete, as clones are (agent-workspaces.md `:226-227`).
- **What the alternate costs.** The objects `W` and `I` share with the
  repository (`H`'s tree, staged blobs) live there. A `git gc --prune=now`
  run during the task after a history rewrite can drop some. So every
  object a restore needs is checked (`cat-file --batch-check` over both
  trees) before anything is written: missing ones are `deleted; not rolled
  back: its checkpoint is incomplete`.

### 2.6 Bounds, cost, and when there is none

| Bound | Value | Past it |
|---|---|---|
| A file kept as raw bytes | 32 MiB | no checkpoint (`too many or too large changes`) |
| Raw bytes in one checkpoint | 256 MiB | the same |
| Changed and untracked paths | 20,000 | the same |
| `status`'s output | 4 MiB (the default `MAX_OUTPUT` is 64 KiB, `workspaces/git.rs:33`) | the same: a listing cut can't be trusted, as `files_cut` already rules (agent-workspaces.md `:331-335`) |
| One Git call | 30 s (`Git::other`, `workspaces/git.rs:426-437`) | `Git couldn't read the workspace` |
| The whole job | 60 s | `it took too long` |
| Checkpoint jobs at once | 4 (the rest wait, `blocked`) | — |
| All stores | 2 GiB, and `[workspaces] min_free_gb` free on the config directory's filesystem | `no room for checkpoints`; kept stores (§2.7) go first, oldest first |

- **Typical cost:** one `status`, one `write-tree` (the index's cache tree
  makes it cheap), nothing else in a clean worktree. Raw bytes cost what the
  uncommitted work weighs.
- **When none can be taken**, the task still runs. Its status doesn't say so
  (its detail is the turn's); `runtime.log` gets one line naming the task,
  workspace and why. A later delete interrupts and cancels, and its detail
  says `no checkpoint (<why>)`. Later, as an option (Astation, #120
  7689759379): a running task's detail could say no checkpoint was taken.
  Not in this version.
- **Files over 32 MiB that aren't ignored** stop checkpoints in that
  worktree until ignored or committed. Large outputs are usually ignored.

### 2.7 Retention and cleanup

| When | What goes |
|---|---|
| The task settles any way but a delete (completed, failed, expired, cancelled before submission, resolved) | its store, at once |
| A later turn starts in the session, or its process ends | its store (no longer usable) |
| The checkpoint is dropped before dispatch (§2.1) | its store |
| A delete settles | kept 24 h (`W` and the task's changes, §4.4), then removed; `runtime.log` names the store and both commits |
| A start | `*.git.partial` stores, and stores no `checkpoints` row names (a new host identity moved `host-work.sqlite` aside), removed |
| Over 2 GiB | kept stores, oldest first |

The records live in `runtime/host-work.sqlite`, beside the tasks
(`host_work.rs:2046-2100`), so a task and its checkpoint settle in one
transaction.

### 2.8 Git safety

Every call runs as `workspaces/git.rs`'s do: inherited `GIT_*` removed, no
prompt or askpass, no optional locks, stdin null, output bounded, its own
process group killed at its timeout, `PR_SET_PDEATHSIG` on Linux
(`workspaces/git.rs:142-180`), counted in a `Groups` so an orderly stop
kills it (`:105-140`). The pinned configuration, as `CLONE_CONFIG` pins it
for clones (`:348-365`):

- `core.hooksPath=/dev/null` (no hook of the repository's or the user's),
  `core.fsmonitor=false`;
- `protocol.allow=never`: no network, so a partial clone's missing blob
  fails the call rather than fetching it;
- `gc.auto=0`, `maintenance.auto=false`: no maintenance in the owner's
  repository or in Atem's store.

None of the commands used runs a hook anyway (`status`, `write-tree`,
`commit-tree`, `fast-import`, `read-tree`, `checkout-index`, `update-ref`,
`symbolic-ref`, `check-ignore`). A created workspace's rollback holds its
clone (`hold`, `workspaces/git.rs:940-959`) while it writes the clone's
refs, keeping the rule of one job's Git per clone (agent-workspaces.md
`:290-292`). A checkpoint only reads the clone, so it takes no hold and
never waits behind a clone or fetch.

## 3. Deleting a running task

### 3.1 The order

1. **Record.** In one `BEGIN IMMEDIATE`: a `work_deletions` row (task, the
   caller, when, phase `stopping`) and the task's detail. Committed before
   the answer, as an interrupt intent is durable before it acts
   (`delegated/intents.rs:1-14`).
2. **Interrupt** the turn (§3.2).
3. **Wait for the turn's end**, bounded (§3.3): the receipt completed, or
   the chat showing no turn running. The task's stored detail then becomes
   `deleting: rolling back its changes` (§1.6), and remote input to the
   session is refused from then until the settle (§3.4).
4. **Check** what Atem can know, on the pass (§4.1). A refusal settles the
   task `cancelled` with its reason.
5. **Roll back**, off the pass, in a job (§5): the task's changes kept
   first, then phase `rolling_back` with the kept commit, then the writes.
6. **Settle.** In one transaction: the task `cancelled` with its detail,
   the deletion `done`, the store's retention (§2.7). One `runtime.log`
   line: the task, session, workspace, the counts restored and removed,
   HEAD's move, the kept commit.

### 3.2 The interrupt

- **One mechanism for both classes.** R9.14 item 5's interrupt with host
  authority (`SessionHost::host_interrupt`, `session_protocol/host.rs:1773-1797`):
  the turn check, the input epoch, another controller's lease revoked, then
  the Esc, with no receipt (atem-session-v1 `:5454-5466`).
- **A v1 task** (agreed with Astation, #120 7689759379). Today the turn
  check takes only the `host-work` principal's prompt (`host.rs:1832`),
  since only a delegated turn runs under it. A v1 task's prompt is the bridge's own
  submit on the sender's attachment (`host_work_bridge.rs:3516-3535`). For
  `work_delete` only, the check also takes a prompt receipt the bridge
  submitted for a v1 task, by its `receipt_id`. The sender's own lease is
  revoked with the others: the sender asked.
- **One Esc per turn, from host-work's sources.** The deletion shares
  `Runs` with `work_interrupt` and the intents (`delegated/intents.rs:44-55`).
  It follows an intent's rules (`:15-38`): delivered once per turn; only
  the lease revocation repeats; a write that wrote nothing (`consumed`,
  `dropped`, `no_effect`: Codex's Esc handing an approval to its own
  dialog) written again on the next pass; an error after queueing written
  again only if the turn is still current 10 s later.
- **A prompt not yet taken** (the receipt `executing`, the chat showing no
  turn yet) waits, as an intent does (`Decision::Wait`).

### 3.3 A turn that doesn't stop

Two minutes after the deletion was recorded (monotonic, from this run), a
turn still running settles the task `cancelled`, `deleted; not rolled back:
its turn didn't stop`. The agent goes on; nothing is written to its
workspace; the checkpoint is kept 24 h. The task no longer holds its
session, but no host-work task is dispatched there while the chat isn't
`ready`. Atem never stops the agent's process for a delete: the owner's
rule is about tasks, and the session may hold other work.

### 3.4 The agent alive, idle at its prompt

The rollback runs with the agent's process alive, once its turn ended:
Claude Code and Codex write nothing at their prompts.

- **Remote input to the session is refused during the rollback** (agreed
  with Astation, #120 7689759379): while the deletion's detail reads
  `deleting: rolling back its changes`, a session-v1 `submit` of kind
  `prompt` or `model`, a chat-v1 `submit` with `text` and a terminal-v1
  `input` are `busy`, with the text and fields of §1.6 ("The refusal of
  remote input during a rollback"). Host-work dispatches nothing there
  (§1.8).
- **Local terminal input isn't fenced**: local input wins (atem-session-v1
  `:455`; `SessionHost::local_input`, `host.rs:1740-1752`). The job checks a
  stop flag just before its first write. The pass raises the flag when the
  session's input count moves or a turn starts, and a job stopped there
  writes nothing (`its terminal had other input during the task`). Input
  after the first write doesn't stop the job: a half-restored worktree is
  worse than a finished one. The detail then says `deleted; changes rolled
  back while its terminal had input`.
- **What the agent remembers.** Its conversation still holds the deleted
  turn. Atem tells it nothing (owner decision 2026-12-14).
- **Processes the agent started** (a background shell, a watcher) may still
  write. Atem can't see them (§4.2).

### 3.5 A crash or a restart

The deletion's phase decides, at the start's recovery, after the session
journal's recovery and the interrupt intents (design I.6.2's order), before
anything is dispatched:

| Phase | At the start |
|---|---|
| `stopping`, the task's turn (`WorkRecord::turn_id`, `host_work.rs:1096-1099`) shown ended by the restored chat (its last completed turn, none running), or its process confirmed gone | Go on to the checks. `Runs` is gone with the run (`intents.rs:39-43`), so host-work's own interrupt writes can't all be accounted for: any rise in the input count refuses (§4.1) |
| `stopping`, anything else (a v1 receipt is `outcome_unknown` after a restart, r8 §I, and its turn may run on) | `cancelled`, `deleted; not rolled back: its turn couldn't be identified after a restart` (agreed with Astation, #120 7689759379) |
| `rolling_back` | Finished forward: the same plan from `W` and the kept commit, with no new checks (the decision was made, and part of it may be on disk); hidden temporary files the job left (`.atem-rollback-<task_id>-*`) removed |

- **An orderly stop** kills the job's Git (its `Groups`). The phase stays,
  and the next start finishes it.
- **A runtime `restart` is refused while a rollback runs** ("a task's
  changes are being rolled back"), as while a workspace is prepared or
  deleted (`server.rs:1876-1900`; agent-workspaces.md `:297-298`).
  Checkpoint jobs don't hold a restart: their task is unstarted.

## 4. "Something else changed the workspace"

### 4.1 What Atem can know

| Signal | How Atem knows | Rule |
|---|---|---|
| **Another live session in the same repository**: its directory in the worktree, or the worktree in its directory | The sessions a workspace removal looks at (`live_sessions`, `workspace_lifecycle.rs:241-264`: running ones, untrusted workers, interrupted ones not confirmed gone, launches in flight), matched by path or identity as `contains` does (`workspaces/lifecycle.rs:150-160`), in both directions. Checked at the checkpoint, whenever the sessions change, and at the rollback. Once seen, the checkpoint is marked shared for good | Refuse |
| **Terminal input to the task's session** | `BrokerSession::input_count`: raised at each terminal write handed to the worker (`broker.rs:752-754`), local or remote, Esc included (`host_bridge.rs:2993-2999`), never for a pasted prompt (`broker.rs:763-776`), and caught up from the worker's own count (`broker.rs:1020`; `PtyInput::input_count`, `pty_session.rs:162-165`), which outlives the broker. Compared with the checkpoint's, minus host-work's own interrupt writes to the turn | Any other input: refuse |
| **Another turn in the session** | The chat's turns (`chat/session.rs:603-610`): the task's turn must be the first after the checkpoint (§2.1) and the last before the rollback | Refuse |
| **A Git operation in progress, `index.lock`** | Git's state files | Refuse |
| **Its branch checked out in another worktree** | `worktree list --porcelain` | Refuse |
| **The workspace moved or deleted** | Its directory's identity (`DirId`) and Git directory, as a workspace's validation reads them | Refuse |

Approvals answered from a phone or in a chat card are part of the task's
turn: they go through hook files, not the terminal, and count as nothing
here. An approval answered in the agent's own dialog in the terminal is
terminal input: it refuses.

### 4.2 What Atem can't know

Atem knows sessions by where they run, not by what they touch. It can't see:

- an editor, IDE autosave or a shell the user runs outside Atem;
- another agent whose session runs elsewhere and edits these files (it has
  the user's permissions);
- processes the task's agent started that outlive its turn;
- sync tools, cron jobs, a build watcher.

The docs say so. The safety net is §4.4.

### 4.3 The rule: refuse, never part of it

| Rule | Against it |
|---|---|
| Restore only the paths the task's turn changed, each only if it still matches what the task left | Needs a second snapshot at the turn's end. For a delete of a running turn, that end is the delete itself: the snapshot is taken at the same moment as the restore, so it tells the task's changes from nobody else's. It helps only in the publishing window, which the task bundle makes rare. And a partial restore leaves a half-reverted tree (half a refactor) |
| Ask the user, then overwrite | Not this version: a refusal is final (owner decision 2026-12-14) |
| **Refuse the whole rollback on any signal** | A rollback is refused where an overwrite might have been fine |

This rule is agreed with Astation (#120 7689759379).

Refusing loses nothing: the task is cancelled either way, its turn stopped,
and the workspace stays as the task left it, with the checkpoint kept 24 h
for the owner. A fresh workspace per task, which agent-workspaces.md makes
the default (`:158-159`, `:211-212`), is what keeps rollbacks available.

### 4.4 The task's changes, kept first

Before anything is overwritten, the job takes a second checkpoint of the
same shape, `A`: HEAD, the index and the working tree as the task left them,
the same bounds (§2.6). The rollback is planned from `W` and `A` (§5.1). `A`
is also the safety net for changes Atem can't see: kept 24 h, its commit
named in `runtime.log`, as a workspace discard logs what it discards first
(agent-workspaces.md `:362-372`). When `A` can't be taken, nothing is
written: `deleted; not rolled back: its changes are too large to keep
first`.

## 5. The rollback

### 5.1 The plan

From two checkpoints of the same shape, `W` (the task's start) and `A`
(now):

- **To restore:** each path whose entry differs between `W`'s tree and `A`'s
  (`diff-tree -r -z`): changed or deleted since. A path `W` holds as raw
  bytes (it differs from `I`) is written by Atem byte for byte; a path `W`
  holds as `I` has it is checked out by Git from a temporary index of `I`'s
  entries (`checkout-index`), through the repository's own filters.
- **To delete:** each path only `A` holds: created since, not ignored now,
  not a directory, not in a nested repository or submodule. A path is
  deleted only if, once `W`'s files (its `.gitignore`s included) are back,
  `check-ignore` doesn't ignore it under `W`'s rules. So a file the
  checkpoint's rules ignored, which the task un-ignored, is never deleted.
- **The index:** back to `I` (§5.3).
- **HEAD and its branch:** back to `head_ref` and `H` (§5.4).

The same function restores any checkpoint from any other, so the failure
path (§5.5) is the plan with `W` and `A` swapped.

### 5.2 Files

- **No symlink is followed.** Each path is reached from the worktree's top
  level one component at a time (`O_NOFOLLOW`, `O_DIRECTORY`), as the roots
  are checked from `/` at every use. A symlink, or a file, standing where
  `W` needs a directory is in the plan (only `A` holds it) and is removed
  first, never written through. Any other symlinked component fails the
  write.
- **Each file is replaced atomically:** written to a hidden temporary file
  beside it (`.atem-rollback-<task_id>-<n>`), synced, renamed over it, with
  `W`'s mode (`100644`, `100755`); a symlink made under the temporary name
  and renamed.
- **A deletion never removes what a restore just wrote.** On a
  case-insensitive or normalizing filesystem (macOS) `Foo.txt` and
  `foo.txt` can be one file: a path to delete that is now the same file
  (by identity) as a restored path is left.
- **Directories are never removed.** A directory the task created is left,
  empty once its files go.
- **Never touched:** ignored files, nested repositories, submodules'
  working trees, anything outside the worktree, anything inside the Git
  directory but the index and the refs of §5.4.

### 5.3 The index

`read-tree I`, with Atem's store as an alternate for `I`'s trees. The
repository's own index lock serializes it with any Git the user runs. The
index comes back as a tree: stat data is refreshed, and marks a tree can't
hold (intent-to-add, assume-unchanged) aren't kept.

### 5.4 HEAD and branches

| At the checkpoint | Now | What the rollback does |
|---|---|---|
| On branch `b` at `H` | `b` at `T ≠ H` (the task committed, reset or rebased) | `update-ref -m "atem: rollback of task <task_id>" refs/heads/b H T` (compare and swap) |
| On branch `b` | `b` deleted | `b` made again at `H` (only if still absent) |
| On an unborn branch `b` | `b` exists (the task's first commit) | `b` deleted (compare and swap) |
| On branch `b` | HEAD on another branch, or detached | HEAD back on `b` (`symbolic-ref`), then the rows above |
| Detached at `H` | anything | HEAD detached at `H` (`update-ref --no-deref`, compare and swap) |
| On branch `b` | `b` checked out in another worktree | refused, nothing written (§1.6) |

- **Left as they are:** branches and tags the task created, the stash,
  remote-tracking refs, configuration, hooks, remotes. `runtime.log` lists
  the branches the task created.
- **Nothing is lost:** commits a reset leaves stay in the object store and
  in the branch's reflog, and `A` names the commit HEAD was at.
- **A push isn't undone.** The branch moves back locally only, so it may be
  behind its remote; a `git pull` brings the task's commits back.
- **The one write to the owner's refs** is this one, at a rollback, with a
  reflog message naming the task.

### 5.5 Atomicity

| Event | Result |
|---|---|
| A crash during the writes | Finished forward at the start (§3.5): every step makes its target equal `W`, so running it again is harmless |
| A write that fails (a permission, a full disk, Git failing) | The steps done are undone from `A` (the plan with `W` and `A` swapped): `deleted; rollback failed: <reason>; its changes are kept` |
| The undo fails too | `deleted; rollback failed: <reason>; the workspace is partly restored`; `runtime.log` lists the paths; `W` and `A` kept 24 h |

The order: files, then the index, then HEAD and its branch, since those two
decide what `git status` shows.

### 5.6 What it can't undo

Anything outside the worktree's tracked and untracked files: a push, a sent
message, a package installed elsewhere (`~/.npm`, a global install), files
outside the repository, ignored files (`node_modules/`, a build, an ignored
`.env`), a branch or tag the task created, a stash, configuration, a
database or a service the task changed.

## 6. Workspaces without Git, and sessions in none

| Session | Delete |
|---|---|
| In a workspace with no `.git` from it up to its root | Interrupt and cancel: `deleted; not rolled back: not a Git workspace` |
| Outside every root, or in a root itself (no workspace: agent-workspaces.md `:150-155`, §5 "Local launches") | Interrupt and cancel: `deleted; not rolled back: not in a workspace` |

- **Why not refuse the delete there.** The owner's rule cancels first; a
  rollback is where it can be. A refused delete would leave a running task
  that can't be stopped this way.
- **Why no rollback without Git.** A plain directory has no cheap record of
  what changed: a copy is unbounded, and a filesystem snapshot (APFS,
  btrfs) is platform-specific and needs privileges. A created empty
  workspace in which the agent ran `git init` is a Git workspace from then
  on, and its next task gets a checkpoint.
- **Outside the roots** Atem writes nothing: the roots are the owner's
  bounds (agent-workspaces.md §2).
- **Astation's confirmation stays neutral** (agreed with Astation, #120
  7689759379): its task list knows the session, not whether its workspace
  uses Git, and §4.1's refusals surface only at the delete. So it says
  "stops it and undoes its changes if Atem can", and the final detail
  (§1.6) reports the outcome. A running task's detail saying that no
  checkpoint was taken is a later option (§2.6).

## 7. Limits to state in the docs

- A rollback restores the files of the session's Git worktree only (§5.6).
- It refuses whenever another session works in the same repository, the
  session's terminal had input, or another turn ran (§4.1). A fresh
  workspace per task keeps it available.
- It can't see changes made outside Atem (§4.2). The task's changes are kept
  24 h before anything is overwritten (§4.4).
- Ignored files, nested repositories, submodules, empty directories,
  ownership, times, hard links and index marks aren't restored.
- Files over 32 MiB that aren't ignored, or more than 256 MiB or 20,000
  paths of uncommitted work, mean no checkpoint (§2.6).
- A branch is moved back locally only; a push stays.
- The agent's conversation still holds the deleted turn.
- After a restart mid-turn, a deletion whose turn can't be identified
  cancels without a rollback (§3.5).
- A turn that doesn't stop within 2 minutes is cancelled without a rollback
  (§3.3).
- A file filters convert is restored through the repository's own filters
  (Git LFS reads its local cache; `protocol.allow=never` stops any fetch).
- A store reads the repository's objects: a `gc --prune=now` after a history
  rewrite can make it incomplete (§2.5).

## 8. Alternatives considered

| Alternative | Why not |
|---|---|
| `git stash create` | No untracked files; `stash push -u` changes the working tree |
| The agent's own rewind (Claude Code's checkpoints) | Agent-specific (Codex has none), misses changes made by shell commands, and needs Atem to drive the agent's UI |
| Refs in the owner's repository | §2.5 |
| A filesystem snapshot or a copy | §6 |
| Stopping the agent before the rollback | A delete ends a task, not the session; the agent idle at its prompt writes nothing (§3.4) |
| A `rollback` flag on `work_cancel` | §1.2 |

## 9. Order of implementation (TDD)

| # | Task | Files | Size |
|---|---|---|---|
| 1 | The wire: `work_delete`, `WORK_ROLLBACK_FEATURE`, `Attached::send`'s gate, the answer's binding; vectors (the contract texts of §1.7 among them) and the independent checker; publish the SDK pin | `crates/atem-client/src/session/host_work.rs`, `designs/protocol/fixtures/host-work/requests-v1.json`, `scripts/check-r9-vectors.py`, the bindings' suites | S |
| 2 | The checkpoint (blocking): locate, refuse, `status` parsed, raw reads, `fast-import`, `I` and `W`, the store, bounds, pinned configuration. Tests on temp repositories: tracked, staged, untracked, ignored, symlinks, a nested repository, a submodule, a 33 MiB file, a merge in progress, a sparse checkout, a filter that would change bytes, a hook that would leave a marker (never runs), a partial clone (never fetches), a linked worktree, an unborn branch, the owner's repository unchanged byte for byte | `src/runtime/workspaces/checkpoint.rs`, `checkpoint_tests.rs`, `workspaces/git.rs` (a larger output bound) | M |
| 3 | The restore (blocking): the plan from two checkpoints, files (raw and through Git), deletions under `W`'s ignore rules, the identity guard, the index, HEAD and its branch, the undo from `A`, redo after a crash. Tests: each row of §5.4, directory and file swapped, a symlink in the way, a case-only rename (a case-insensitive filesystem where the runner has one), an un-ignored file never deleted, a write that fails then undone, a redo after each step | `src/runtime/workspaces/rollback.rs`, `rollback_tests.rs` | L |
| 4 | Records: the `checkpoints` and `work_deletions` tables, retention, orphans at a start, the 2 GiB budget | `src/runtime/host_work.rs` | S |
| 5 | Dispatch: the checkpoint job before the submit (v1 and delegated), the re-check, the attempt's checkpoint, the first-turn check, the shared mark on session changes | `src/runtime/host_work_bridge.rs`, `delegated/dispatch.rs`, `delegated/attempts.rs`, `workspace_lifecycle.rs`, `workspaces/lifecycle.rs` (`contains` both ways), `collab_bridge.rs` | M |
| 6 | The delete: the request and its authority, the states of §1.5 (a task whose turn ended answered unchanged), the recorded deletion and its stored detail, the interrupt (the v1 receipt in the turn check), shared `Runs`, the pass's phases, the 2-minute bound, the turn's end deferring to the deletion (with the task bundle), remote input refused during a rollback with §1.6's text in each family's field (the refusal fixture), the other ops during a deletion (§1.9), the stop flag, the settle and its details, recovery (§3.5), `restart` refused | a new `src/runtime/work_delete.rs`, `host_work_bridge.rs`, `delegated/authority.rs`, `delegated/intents.rs`, `delegated/interrupts.rs`, `delegated/resolve.rs`, `delegated/owner.rs`, `delegated/recovery.rs`, `session_protocol/host.rs` (and `host_work_tests.rs`), `host_bridge.rs`, `server.rs` | L |
| 7 | Binary tests with a fake agent editing a temp Git workspace: a v1 and a delegated delete mid-turn rolled back (an edit, a new file, a deletion, a commit on its branch, a symlink); terminal input refuses; another session refuses; a plain directory cancels without a rollback; a crash point `crash_during_rollback` finished forward; a read-only file undone; an agent that doesn't stop; a delete of an `awaiting_result` task changes nothing; remote input refused with the text in each family; `work_interrupt`, `work_cancel`, `work_resolve` and `work_complete` during a deletion and after it | a new `tests/work_delete_binary.rs`, `tests/support/delegated.rs`, `runtime/test_hooks.rs` | M |
| 8 | Documents | host-work-v1 (§1's table, §2's ops, §4 a "Delete" part, the Status table's `cancelled` and the contract texts, "Query, cancel, complete" during a deletion, §7, §11.2's `work_interrupt` and `work_resolve` during a deletion, §11.6 details), atem-session-v1 (R9.14 item 5; §7: terminal-v1's `message` for the rollback's refusal), agent-chat-api.md and shared-terminal.md (the refusal), agent-workspaces.md (§3 "Checkpoints", §7's table), agent-hosting.md, task-results.md §1.4 (the deletion's precedence), AGENTS.md, designs/README.md | M |

Task 1 lands first, as its own PR, so its SDK pin precedes a host with task
6. Tasks 2 to 4 are independent of the wire.

## 10. Readings and questions

**Answered by Astation, #120 7689759379:** every reading is agreed. Items
4 and 7 came with requests and item 9 with a note, all taken above; the
gap Astation named is filled in §1.9.
1. `work_delete {task_id}` under `notify`, feature `host.work_rollback`;
   keyed by `task_id`, no `request_id`. Agreed (a repeat while one is
   pending is already deduplicated).
2. Who: the sender with current authority holding `interrupt`; the owner for
   delegated tasks only (§1.4). Agreed: the phone is both sender and owner,
   and §3.2's revocation of its chat lease is fine.
3. Which tasks: `work_enqueue` tasks only; host senders' selector tasks
   (UUID v5) not in this version. Agreed.
4. The answer is a `work` status: `submitting` `busy`; the `deleting: …`
   details while it runs; `cancelled` for a started task, with the detail
   texts of §1.6. Agreed, with two changes, taken: the `deleting: ` prefix
   and every `cancelled` text are contract texts with vectors, the
   `deleting: …` detail stored so `work_query` returns it (§1.6, §1.7); and
   `awaiting_result`, like a settled task and the capture wait, answers its
   status unchanged, with no rollback (§1.5).
5. An `outcome_unknown` task whose process is confirmed gone may be deleted,
   ending its alert (§1.5). Agreed as host behaviour; whether the phone
   uses it is Astation's choice (§1.10).
6. The interrupt of a v1 task's turn with host authority, for `work_delete`
   only (session-v1 R9.14 item 5 extended, §3.2). Agreed.
7. Remote input to a session refused `busy` during its rollback (§3.4).
   Agreed, with a request, taken: the text and the field carrying it in
   each family (§1.6).
8. A deletion's turn not identified after a restart cancels without a
   rollback (§3.5). Agreed.
9. No rollback without Git or outside a workspace; the delete still cancels
   (§6). Agreed, with a note, taken: the confirmation stays neutral and the
   detail reports the outcome (§6); a running task's detail saying no
   checkpoint was taken is a later option (§2.6).
10. The rule of §4.3: refuse the whole rollback on any signal; no partial
    rollback. Agreed.
11. No compatibility gate: an older SDK sees known states and details only
    (§1.7). Agreed.
12. The gap: what `work_interrupt`, `work_cancel`, `work_resolve` and
    `work_complete` answer for a task being deleted. Atem's answer, §1.9:
    the status unchanged or the op's refusal, never a write that races the
    deletion. **Atem's reading, for Astation's confirmation**, in
    particular `work_resolve` refused `forbidden` from the moment a
    deletion is recorded (a new rule on top of host-work-v1 §11.2).
13. terminal-v1's `message` carrying `the workspace is being rolled back`
    for this one refusal instead of its fixed `busy; try again` (§1.6, a
    session-v1 §7 amendment). **Atem's reading, for Astation's
    confirmation.**

Open: Astation's confirmation of items 12 and 13; neither changes what
was agreed.

**Owner decisions (2026-12-14):**
1. **A refused rollback is final.** When something else may have changed the workspace (§4.1), the task is cancelled with its changes kept, and the detail says why. No later op overwrites. `runtime.log` names the kept commits for a manual restore.
2. **The agent isn't told.** After a rollback Atem writes nothing to the agent. Its conversation still shows the turn, and Astation's task marks (task-results.md §3) show the deletion.
