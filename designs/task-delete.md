# Delete a task: stop, and a rollback task the agent runs

Status: owner decision 2026-12-15; replaces the design agreed in #120
7689759379; for Astation's agreement on the composition. Nothing here is
built on the host, and nothing needs to be.

**The owner's decision (2026-12-15):** rollback is done by the agent. Atem
only delivers the stop and the rollback message. It takes no checkpoint and
does no rollback itself.

Related designs: task-results.md (a task completes at its turn's end; held,
PR #257); offline-tasks.md (the same ops as envelopes while the host is
offline); protocol/atem-host-work-v1.md §11.2 (`work_interrupt`).

## 1. The composition

A client's (Astation's) Delete is composed from ops the host already has:

| Task state | What the client sends | Existing op |
|---|---|---|
| Not started (queued, blocked) | cancel | `work_cancel` |
| Running, the user chooses not to roll back | stop | `work_interrupt` |
| Running, the user chooses to roll back | stop, plus a new rollback task to the same session | `work_interrupt` + `work_enqueue` |
| Done | a new rollback task | `work_enqueue` |

## 2. Notes

- **A done task can't be stopped.** Delete of a done task (completed, or any
  ended state) sends only a new rollback task, never `work_interrupt`. A stop
  applies only to a running task. A `work_interrupt` for a task that isn't
  running is answered `not running` and changes nothing, as today.

- **Order.** The rollback task queues behind the stopped turn (FIFO per
  session), so it runs only once that turn has ended.
- **The stopped task's end state.** With the turn-end rule of task-results.md,
  the interrupted task ends `failed`, detail `turn interrupted`. Until that
  ships, the current behaviour applies.
- **The rollback task's prompt is the client's text.** For example, "Undo the
  changes you made for task `<id>`: `<its prompt>`". Atem treats it as any
  task: same authority checks, route consent, deadline and framing.
- **Best effort.** The agent undoes its own work, so the result is what the
  agent reports, not a guarantee. Atem makes no claim about the workspace.
- **A done task whose session has ended.** A rollback task to that session
  can't run: it fails as any task to a gone session does. The client may send
  it to another session in the same workspace.
- **Interrupt and delegated tasks.** Phone tasks are delegated, and
  `work_interrupt` follows the delegated rules (the sender holding
  `interrupt`, or the owner). For a v1 task, `work_interrupt` is `forbidden`
  as today.
- **Offline.** While the host is offline, the same composition travels as
  envelopes: `cancel`, `interrupt` and `task` (offline-tasks.md §1.5).

## 3. What Atem does

Nothing new on the host. No op, feature name, store or welcome entry is
added. `work_cancel`, `work_interrupt` and `work_enqueue` are unchanged.

## 4. What Astation does

- Asks "Roll back?" when the user deletes a running or a done task.
- Composes the ops of §1 for the answer.
- Writes the rollback prompt from the task's id and prompt.
- Sends the rollback task to the same session (or, for a done task whose
  session has ended, to another session in the workspace the user picks).
- Shows the outcome: the stopped task's state, then the rollback task's
  state and the reply the agent submitted (`reply_query`).

## 5. Withdrawn

The checkpoint and rollback design is withdrawn: `work_delete`, the feature
`host.work_rollback`, the checkpoint store (a private store of workspace
snapshots taken before each task prompt), the refusal rules for other
changes, and its sections 1 to 10, as agreed with Astation in #120
7689759379. It stays in git history: PR #246, commit 13dcd14f.
