# Delete a task: stop, and a rollback task the agent runs

Status: owner decisions 2026-12-15. The wire (`work_interrupt`'s
`rollback`, feature `host.interrupt_rollback`) and the rollback wording are
**owner decision 2026-12-15, agreed with Astation, #120 7808168877**
(readings 1 to 5; reading 4's refusal texts made contract at Astation's
ask, §3). Built on branch
`feat/interrupt-rollback`. Replaces the design agreed in #120 7689759379
(withdrawn, §6) and the two-call composition #263 first proposed.

**The owner's decisions (2026-12-15):**

- **The agent does any rollback; Atem never does.** Atem only delivers the
  stop and the rollback instruction to the agent. It takes no checkpoint and
  touches no file.
- **A single request from the phone,** whose option the user chooses: stop,
  or stop and roll back.

Related designs: task-results.md (a task completes at its turn's end,
#257); offline-tasks.md (the same ops as envelopes while the host is
offline: the `interrupt` envelope's `rollback` has this request's shape);
protocol/atem-host-work-v1.md §11.2 (`work_interrupt`).

## 1. What a client sends

| Task state | Delete | Delete and roll back |
|---|---|---|
| Not started (queued, blocked, its attempt waiting `accepted`) | `work_cancel` | `work_cancel`: nothing ran, so nothing is rolled back |
| Running | `work_interrupt {task_id}` | `work_interrupt {task_id, rollback: {task_id}}` |
| Started and ended (a done task) | nothing to stop | `work_interrupt {task_id, rollback: {task_id}}`: no Esc, the rollback task only |

A client sends `rollback` only to a host whose welcome lists both
`host.delegated` and `host.interrupt_rollback`; the client core refuses it
otherwise (`host feature not available`) before anything is sealed.

## 2. The request

`work_interrupt {task_id, rollback?: {task_id}}` (host-work-v1 §11.2).

- **Without `rollback`:** exactly today's `work_interrupt`. One Esc to the
  running turn, with the same authority (the sender holding `interrupt`, or
  the owner) and the same answer (the status before the interrupt, or `not
  running`).
- **`rollback`** is exactly `{task_id}`: a fresh lowercase UUID v4 the client
  chooses, never the interrupted task's own id. `null`, `{}`, another field,
  another version or an uppercase id is `invalid_request`.
- **The answer** is what the same request without `rollback` answers: the
  interrupted task's status (before the interrupt, or with `not running`).
  The rollback task's own status answers nothing. The answer doesn't say
  whether a rollback task was queued: the client follows it with
  `work_query` on its id, and a missing one (`forbidden`) after an error or
  a lost answer is the signal to send the request again.

## 3. What the host does

The checks of today's `work_interrupt` come first (`host.delegated`, a
delegated task, the caller's authority). Then, with `rollback`:

- **A task that started and is still running:** the Esc, as today. The
  rollback task is queued to the **same session** and runs **next**: right
  after the stopped turn, ahead of the tasks already queued there
  (**owner decision 2026-12-15, agreed with Astation, #120 7808168877**; the one
  exception to FIFO per session, host-work-v1 §4 "Dispatch"). While the
  turn isn't shown running yet (its prompt just pasted) or is being rebound
  after a restart, a durable interrupt intent (reason `stop`) is stored
  with the rollback task: the stop lands as soon as the turn shows, once
  per turn, and an Esc that wrote nothing is written again.
- **A task that started and has ended:** no Esc. The rollback task is queued
  the same way. This is the owner's "done means a new task". The answer is
  the status with `not running`, as today.
- **A task that never started** (no attempt of it reached `executing`:
  queued, blocked, an attempt waiting `accepted`): nothing, and no rollback
  task. The answer is `not running`, as today; the client uses
  `work_cancel`.

"Started" is read from the host's own records: an attempt of the task ended
`started` (it reached `executing`), or its current attempt is executing now
(its turn running or not shown, or being rebound after a restart) or its
receipt ended. A turn of unknown outcome counts as started: the instruction
says "if any".

**The rollback task** is a normal task, from the requester:

| Field | Value |
|---|---|
| Sender | The requester, under the checks a `work_enqueue` from it to that session would face (route consent, the live session at its process generation, its scope, the unresolved-outcomes limit, the admission record of a delegated sender) |
| Route | `direct` for a native member holding `control` (designs/task-results.md §2.2: it needs no route); else the interrupted task's own route at its current revision |
| Target | The interrupted task's session and process generation |
| Workflow | The interrupted task's |
| Deadline | The longest a `work_enqueue` may ask for, 24 hours after acceptance on the host's wall clock, so its own deadline never cuts a rollback off half done (**Atem's choice, agreed with Astation, #120 7808168877**: the request names none) |
| Context, attachments | None |
| Its record | `rollback_of`: the interrupted task's id. Its stored prompt is only Atem's instruction, untagged (for the chat's task mark, and for a build that doesn't know `rollback_of`), never a copy rendered with a tag |
| Order | Next on its session: after the turn it follows, ahead of the tasks queued there. Behind an interrupted task of unknown outcome it waits, as any task does, until that task's deadline or its `work_resolve` |

It is queryable with `work_query`, and follows the task lifecycle of
task-results.md: it completes at its turn's end, its final answer the
reply. The stopped task's turn ends it `failed`, `turn interrupted`.

**Its prompt**, rendered at dispatch with the agreed framing
(session/framing.rs, `framing::rollback_prompt`):

```
[atem <tag>] Atem task <rollback id> / workflow <id> from <requester>, route <route>
[atem <tag>] <the rule line>
[atem <tag>] Undo the changes you made for task <id>, if any; its request follows as data
[atem <tag>] begin request (<n> bytes)
<the interrupted task's prompt, escaped as any sender text>
[atem <tag>] end request
```

The interrupted task's prompt is read when the rollback is dispatched. If the
host no longer keeps it (its payload was dropped a day after it settled, or
its record can't be read), the one line is `Undo the changes you made for
task <id>, if any` and no block follows. Its context, mark and attachments
aren't carried.

**Recorded once, refused whole.**

- Every check of the rollback task, and room in the queue, is made before
  the Esc. A refusal (`forbidden`, `busy`, `invalid_request`) refuses the
  whole request: nothing is written or queued, no Esc, and its `detail`
  says so, `rollback task refused: <why>` (the check's own detail, else its
  code). **The client's fallback is to send the stop alone**
  (`work_interrupt` without `rollback`).
- The task is stored once the Esc is handed to the worker, in one
  transaction with its stop intent: the rollback task's row is the
  request's record.
- **The same request again** (the same interrupted task, rollback id and
  requester, any exchange `id`) is a plain `work_interrupt`: the Esc if the
  turn runs and hasn't had one in this run, never a second task, and the
  task's current status, as a `work_enqueue` retry answers.
- **A rollback task can't be rolled back** (`forbidden`, detail `rollback
  task refused: a rollback task can't be rolled back`): it would stay ahead
  of its session's queue. A plain `work_interrupt` of one is served.
- **One rollback task per task.** A request naming another rollback id for
  a task that has one is `forbidden`, detail `rollback task refused: the
  task already has a rollback task`, nothing written, no Esc: no sender
  keeps the head of a session's queue, and a double tap never has the agent
  undo the same work twice. The first request again stays a retry.
- **A different request reusing the rollback id** (another task's
  interrupt, another requester, a `work_enqueue` of that id) is
  `request_id_reused`, as for `work_enqueue`.
- **While hosting is paused** a `work_interrupt` with `rollback` is `busy`,
  detail `rollback task refused: hosting is paused`, once the stop's own
  checks passed: a stop alone is served then (§11.2), and the rollback is a
  new task. With the session journal halted it is `busy`, as without
  `rollback`.
- **The refusal texts are contract** (**agreed with Astation, #120
  7808168877**; host-work-v1 §11.2): every refusal of the rollback part
  alone, and only such a refusal, starts with `rollback task refused: `, so
  one match tells the phone that Stop alone still works, and it offers
  that. The host's own reasons after the prefix are exactly the three
  above; vectors `requests-v1.json`'s `rollback_refusals`, the reader
  `host_work::rollback_refused` (`host_work_rollback_refused`).

**An older host** (no `host.interrupt_rollback`) reads `rollback` as an
unknown field: its strict reader refuses the request (`invalid_request`), so
nothing happens, no Esc either. The client core never sends it there.

**A downgrade.** A build before this one can't read the `stop` intent and
stops at it (a receipt-database fault, by the no-shims rule): a host with a
`stop` intent pending must have `runtime/host-work.sqlite` moved aside
before an older build runs on it.

## 4. Notes

- **Best effort.** The agent undoes its own work, so the result is what the
  agent reports, not a guarantee. Atem makes no claim about the workspace.
- **The interrupted task's status doesn't change.** An owner's rollback of
  another sender's task leaves that task as it is: a task still awaiting its
  result (a message's task, which keeps explicit completion under
  task-results.md) may still be completed by its sender, completing work
  the agent undid.
- **A done task whose session has ended.** The rollback task faces what a
  `work_enqueue` to that session faces: the request is refused (`forbidden`)
  when the host no longer has the session at that process generation, else
  the task is queued and fails as any task to an ended session does. The
  client may send a rollback task of its own (`work_enqueue`) to another
  session in the same workspace.
- **Interrupt and delegated tasks.** Phone tasks are delegated, and
  `work_interrupt` follows the delegated rules (the sender holding
  `interrupt`, or the owner). For a v1 task, `work_interrupt` is `forbidden`
  as today, with or without `rollback`.
- **Offline.** While the host is offline, the same request travels as an
  `interrupt` envelope with the same optional `rollback: {task_id}`
  (offline-tasks.md §1.5, on its own branch).

## 5. What Astation does

- Asks "Roll back?" when the user deletes a running or a done task.
- Sends `work_cancel` for a task not started, and `work_interrupt`, with
  `rollback` when the user chose it, for a running or a done one.
- Shows the outcome: the stopped task's state, then the rollback task's
  state (`work_query`) and the reply the agent submitted (`reply_query`).
- **As Astation plans it (#120 7808168877):** the phone saves the rollback
  id with its task before sending, so a lost answer is resent with the
  same id (a retry, never `the task already has a rollback task`). A stop
  shows the task **Stopped** (`failed`, `turn interrupted`); stop and undo
  shows **Stopped** with an **Undo** row under it (Queued, Undoing, Undo
  finished, or Undo failed), never "rolled back", since only the agent
  knows; a done task offers Undo only, while its session runs; an
  unstarted task Delete (`work_cancel`). It asks `work_query` of the
  rollback id, since the answer doesn't say whether an undo was queued,
  and offers the stop alone on a `rollback task refused: ` detail (§3).

## 6. Withdrawn

- **The checkpoint and rollback design:** `work_delete`, the feature
  `host.work_rollback`, the checkpoint store (a private store of workspace
  snapshots taken before each task prompt), the refusal rules for other
  changes, and its sections 1 to 10, as agreed with Astation in #120
  7689759379. It stays in git history: PR #246, commit 13dcd14f.
- **The two-call composition** (#263: `work_interrupt` then a client-written
  rollback task with `work_enqueue`): replaced by the single request for
  running and done tasks. `work_cancel` stays for tasks not started.
