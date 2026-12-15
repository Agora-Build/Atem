# Delete a task: stop, and a rollback task the agent runs

Status: owner decisions 2026-12-15. The wire (`work_interrupt`'s
`rollback`, feature `host.interrupt_rollback`) and the rollback wording are
**owner decision 2026-12-15, for Astation's agreement**. Built on branch
`feat/interrupt-rollback`. Replaces the design agreed in #120 7689759379
(withdrawn, §6) and the two-call composition #263 first proposed.

**The owner's decisions (2026-12-15):**

- **The agent does any rollback; Atem never does.** Atem only delivers the
  stop and the rollback instruction to the agent. It takes no checkpoint and
  touches no file.
- **A single request from the phone,** whose option the user chooses: stop,
  or stop and roll back.

Related designs: task-results.md (a task completes at its turn's end; held,
PR #257); offline-tasks.md (the same ops as envelopes while the host is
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
- **The answer** is the interrupted task's status, as without `rollback`.
  The rollback task's own status answers nothing; the client follows it with
  `work_query` on its id.

## 3. What the host does

The checks of today's `work_interrupt` come first (`host.delegated`, a
delegated task, the caller's authority). Then, with `rollback`:

- **A task that started and is still running:** the Esc, as today. The
  rollback task is queued to the **same session**, behind the stopped turn
  (FIFO per session), so the agent starts it only after the stop.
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
| Deadline | One hour after acceptance, on the host's wall clock (**Atem's choice, for Astation's agreement**: the request names none; a rollback that waited longer behind the session's queue would undo work the user no longer expects undone) |
| Context, attachments | None |
| Its record | `rollback_of`: the interrupted task's id and the answer the request got. Its stored prompt is only Atem's instruction, untagged (for the chat's task mark, and for a build that doesn't know `rollback_of`), never a copy rendered with a tag |

It is queryable with `work_query`, and follows today's lifecycle (it completes
at its turn's end once task results ship, held PR #257).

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
host no longer keeps it (its payload was dropped a day after it settled), the
one line is `Undo the changes you made for task <id>, if any` and no block
follows. Its context, mark and attachments aren't carried.

**Recorded once, refused whole.**

- Every check of the rollback task is made before the Esc. A refusal
  (`forbidden`, `busy`, `invalid_request`) refuses the whole request:
  nothing is written or queued, and the client may send the stop alone.
- The task is stored once the Esc is handed to the worker, in one insert: the
  rollback task's row is the request's record.
- **The same request again** (the same interrupted task, rollback id and
  requester, any exchange `id`) is answered with the answer recorded, with
  no second Esc and no second task.
- **A different request reusing the rollback id** (another task's
  interrupt, another requester, a `work_enqueue` of that id) is
  `request_id_reused`, as for `work_enqueue`.
- **While hosting is paused** a `work_interrupt` with `rollback` is `busy`:
  a stop alone is served then (§11.2), and the rollback is a new task. With
  the session journal halted it is `busy`, as without `rollback`.

**An older host** (no `host.interrupt_rollback`) reads `rollback` as an
unknown field: its strict reader refuses the request (`invalid_request`), so
nothing happens, no Esc either. The client core never sends it there.

## 4. Notes

- **Best effort.** The agent undoes its own work, so the result is what the
  agent reports, not a guarantee. Atem makes no claim about the workspace.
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

## 6. Withdrawn

- **The checkpoint and rollback design:** `work_delete`, the feature
  `host.work_rollback`, the checkpoint store (a private store of workspace
  snapshots taken before each task prompt), the refusal rules for other
  changes, and its sections 1 to 10, as agreed with Astation in #120
  7689759379. It stays in git history: PR #246, commit 13dcd14f.
- **The two-call composition** (#263: `work_interrupt` then a client-written
  rollback task with `work_enqueue`): replaced by the single request for
  running and done tasks. `work_cancel` stays for tasks not started.
