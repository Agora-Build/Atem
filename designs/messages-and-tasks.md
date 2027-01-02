# Messages and tasks

The contract between Atem (the hosts) and Astation (the apps and Station)
for v0.20.0: how an agent, a person or a service sends a message or a task
to an agent on a host, and how its status and its answer come back.

A **member device** is a native member of the device list (the Mac, a
phone); a **session** is one agent on a host. The device list, groups, and
which group a session belongs to are [groups.md](groups.md)'s.
"host-work-v1 §…" is a section of
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md), "session-v1
R9.9" one of [protocol/atem-session-v1.md](protocol/atem-session-v1.md);
what this document doesn't change stays as they say (section 15).

## 1. Items

One kind of item, one engine that runs it, one set of statuses. An item is a
**message** or a **task**: a task asks for a result, a message doesn't.

| Part | Rule |
|---|---|
| id | UUID v4, made by the sender. It names the item on every host and in every request and receipt |
| kind | `message` or `task` |
| sender | A session on a host, the owner in a host's terminal, a member device, a service or a browser grant |
| target | Section 3 |
| created, expiry | Milliseconds since the epoch. The expiry is at most 24 hours after the created time. `atem message send` sets 24 hours unless `--expires` gives less (from 1 second) |
| text | A message: at most 16 KiB; a message has text that isn't blank, or at least one context snapshot. A task's request: at most 17 KiB, not blank |
| context | 0 to 8 context snapshots (host-work-v1 §4 "Task") |
| workflow | `workflow_id`, UUID v4: that of the task its sending agent works on, else a fresh one. Section 13 counts it |

A task may also carry screenshots and a mark (host-work-v1 §6).

## 2. Who may send to whom

| Sender | May reach |
|---|---|
| An agent on a host (`atem message send`) | Agents on other hosts of a live group that has `messaging: true` and holds both hosts; agents on its own host in the same group, only when it names its own host |
| The owner in a terminal on a host | The same |
| A member device holding `control` | Any session on any host it reaches, with no group needed |
| A service | The sessions its signed scope covers (`groups.md`), with the op the request needs (host-work-v1 §2) |
| A browser grant | Tasks only, to the sessions its grant names, with an expiry no later than the grant's |

- No host setting adds a check or turns any of this off.
- Each side judges by its own committed device list: the sender when it
  sends, the target when it takes the item and again before a task's turn
  starts. A target behind the head the sender signed at keeps the item
  waiting until it has that head (host-work-v1 §11.5, the receiver's checks).

## 3. Addressing

An address is `group[/host[/repo[/session]]]`. The word `astation` alone
addresses the people in Astation (section 4.3).

| Part | Resolved by | Rule |
|---|---|---|
| group | The sender, from its device list | The group's address, ignoring ASCII case |
| host | The sender, from its device list | A host id of the group, or any start of one that exactly one host of the group has. With no host part: every host of the group but the sender's own |
| repo | The sender, against the group's repos document; the target host maps it to its sessions | A repo's short name (its last path part), or its full name when two repos of the group share a short name, ignoring ASCII case |
| session | The target host | A session id |

- The address is split at `/`: first the group, then the host; a last part
  in the form of a session id is the session; what lies between is the repo
  part, so a full repo name keeps its own `/`.
- The repo part holds no control or format character and no white space, as
  a repo's name doesn't (`groups.md` section 3).
- A group, host or repo part that matches several things, or nothing,
  fails the send with the choices listed. No item is made.
- The sender's own host is a target only when named; such an item skips
  Station (Sent, then Delivered). A host with no current `host_enc_key`
  can't be sealed to: a send that names it fails, and a send to every host
  leaves it out and says so.
- **Which agents get it:** the live sessions on the target host that belong
  to that group, narrowed by the repo and session parts, never the sending
  session. The target host fixes the set the first time it isn't empty.
  - A **message** goes to each of them, at most 32 on a host. One whose
    process ends before it took the message is no longer one of them: the
    message is Consumed once each of the others took it. With none left and
    none that took it, the set is open again: the message waits, `no agent
    running`, and an agent that comes gets it, as when there was none at first.
  - A **task** runs on exactly one agent. At send, its address must come down
    to one host, else the send fails with the hosts listed. On the target
    host, when several agents match, the task is Cancelled, `several agents
    match`, with their session ids, so the sender sends it again with one.
- **An item never starts an agent.** While no agent matches it stays
  Delivered, `no agent running`, until its expiry. An exited session is
  never a target.

## 4. How an item travels

### 4.1 Between hosts: the envelope

One envelope goes to each target host, through that host's mailbox on
Station. It is the `atem-envelope` object of host-work-v1 §11.5: its
signature (the sending host's `host_channel_key`), its seal (to the target
host's `host_enc_key`), its bounds and the mailbox calls are unchanged. Its
body gains `kind` and `group_id`, under the signature only. The target is
in the sealed part.

| Agreed name | Field | Rule |
|---|---|---|
| `id` | Body `id` | The item's id |
| `kind` | Body `kind` | `message` or `task` |
| `group_id` | Body `group_id` | The id of the group the sender sends under |
| `from_host`, `to_host` | Body `sender`, `recipient` | Unchanged |
| `created`, `expires` | Body `created_at`, `expires_at` | Unchanged; the item's times |
| `target` | Sealed `target` | `{repo?, session?}`: the address's repo part (at most 256 bytes) and session part; `{}` when it has neither |
| `ciphertext` | `enc`, `ct` beside the body | Unchanged |

The sealed part is the `jcs` of one of these, strict, with no `null`:

| Plaintext | Meaning |
|---|---|
| `{"kind":"request","target","workflow_id","from_session"?,"text","context","reply_to"?}` | The item's target and content. `from_session` is the sending session's id, absent from the owner's terminal. `reply_to` is the id of the message this one answers (section 8) |
| `{"kind":"cancel","id"}`, `{"kind":"resume","id"}`, `{"kind":"done","id"}` | A decision about an item this sender sent (sections 9, 10), in an envelope of its own: a fresh body `id`, the item's `kind` and `group_id` |

- **Station sees** the body (ids, host ids, the group id, the kind, times)
  and sizes. It reads `kind` and `group_id` and judges neither. It never
  sees the target (no repo, no session), the text, the context or the
  sending session.
- **The target's checks** are the receiver's checks of host-work-v1 §11.5,
  with the sender's revocation replaced by one rule: `group_id` names a
  live group with `messaging: true` that holds both hosts. An envelope
  that fails it, or has expired, gets a Cancelled receipt with the reason.
  One that isn't authentic gets none.
- A decision has no receipt of its own: the item's next receipt shows its
  effect. One that can't apply changes nothing.
- The sending host puts an envelope again every 10 minutes until a receipt
  for it comes or it expires (host-work-v1 §11.5 "On the sending host").

### 4.2 From a member device or a service: channel requests

Requests are `session` messages in the sender's `atem-ch1` channel, answered
by a `host_work_result` or an error (host-work-v1 §1, §7).

| Request | Fields | Answer | Rule |
|---|---|---|---|
| `work_enqueue` | `task` | status | The Task of host-work-v1 §4, with no `route_id` or `route_revision` beside it. `task_id` is the item's id, `prompt` its text. It may carry a `mark` (§6 "Mark") |
| `message_publish` | `message` | status | A message, below. `message_id` is the item's id |
| `work_query`, `message_query` | `task_id`; `message_id` | status | The caller's own item; a message to `astation` (4.3) |
| `reply_query` | `task_id` | `reply` | Unchanged (host-work-v1 §4 "Reply"). It reads a message's reply too (section 8) |
| `work_cancel` | `task_id` | status | Section 10. The id of a task or of a message |
| `work_interrupt` | `task_id`, `rollback`? | status | host-work-v1 §11.2; section 10 |
| `work_resume`, `work_done` | `task_id`, `request_id` | status | Section 9 |
| `activity_list` | `group_id`?, `after` | `activity` | Section 12 |
| `schedule_list`, `schedule_get`, `schedule_put`, `schedule_act` | Section 16.5 | `schedules`, `schedule` | Section 16 |

- **`target`** in a task and in a message is the host triple with either
  `session_id` and `process_gen` (one session, named directly) or
  `group_id` with optional `repo` and `session` (an address, resolved as
  an envelope's `group_id` and `target` are).
- **`message`** has exactly these fields (host-work-v1 §1's formats):

  | Field | Rule |
  |---|---|
  | `message_id`, `workflow_id` | UUID v4 |
  | `sender` | `member:<device_id>` or `service:<id>`, equal to the channel's principal |
  | `created_at`, `expires_at` | Ms since the epoch: `expires_at` after `created_at`, at most 24 hours later |
  | `target` | As in a task, on this host |
  | `text` | At most 16 KiB, no control character but a newline and a tab. Blank only when `context` has a snapshot |
  | `context` | 0 to 8 context snapshots (host-work-v1 §4) |

  Its rendered prompt is at most 32,768 bytes, checked as a task's is.
- **Status** is one shape for both kinds, the fields of a receipt (section
  7): `{"kind":"item","item":{"id","kind","status","reason"?,"n","at"}}`.
  A sending host that answers for an item it sent, before the target's
  first receipt, answers the status it has (`sent`, `relayed`, or a
  `cancelled` it recorded itself) with `n` 0.
- The op, scope and order of checks of a task are unchanged (host-work-v1
  §2, §4 "Enqueue"), less every route check. An accepted request answers
  Delivered with `n` 1; a refused one an error, and no item is made.
- **`message_publish`** needs the `message` op and is never a browser's. The
  host checks, in order: `sender` is the channel's principal (`forbidden`);
  an existing `message_id` (another principal's: `forbidden`; other content:
  `request_id_reused`; else the status it has); who may send there, as for a
  task (`forbidden`); the expiry, and `created_at` at most 60 s ahead of the
  host's clock (`invalid_request`); storage (`busy`).
- `message_query` names a message, `work_query`, `work_interrupt`,
  `work_resume` and `work_done` a task: an id of the other kind is
  `forbidden`.
- **Offline host.** A member device seals a task into the host's native
  mailbox ([offline-tasks.md](offline-tasks.md)), unchanged but for its
  `task` plaintext (no `route_id` or `route_revision`) and its `complete`
  plaintext (gone). The device records Sent and Relayed itself.
- **Features.** `work_interrupt`, `work_resume` and `work_done` belong to
  `host.work`, `activity_list` to `host.activity`, the requests of section 16
  to `host.schedules`. Every paired host lists all three, with `host.reply`,
  `host.messages`, `host.attachments`, `host.interrupt_rollback`,
  `host.native_mail`, `host.task_hints` and `host.senders`.

### 4.3 To the people in Astation

`atem message send --to astation "…"` makes a message that stays on the
sending host: Sent when recorded (`n` 0), Consumed when a member device
holding `manage` first reads it: that read's answer already says Consumed,
`n` 1. The device finds it in the activity list (section 12), an entry whose
`to` is `{"astation": true}`, and reads it by its `id` with `message_query`,
whose `item` then also carries `text`, `context` and `from_session`.

**The hint.** When the message is recorded, the host sends one sealed push
hint of kind `astation_message` to each native member holding `manage` at
its committed head. It is built and carried as the `task_status` hint is
(session-v1 R9.9): the same body with one fresh `hint_id` for the message,
the same in every recipient's hint, the same seal with this kind in its
`info`, the same window, resends and acknowledgment. Its
sealed part is the `jcs` of `{"message_id","from_session"?,"text"}`: the
message's id, the sending session's id, and the first 256 bytes of the
message's text under the hint detail's rules. No hint goes for a later
change. A credential request is also a sealed push hint, a kind of its
own with its own rules ([credentials.md](credentials.md), "Requests").

## 5. Statuses

| # | Status | Meaning | Who reports it |
|---|---|---|---|
| 1 | **Sent** | The sender recorded the item. It has its id and can be cancelled | The sender's Atem; for a member device, its app |
| 2 | **Relayed** | Station holds the envelope in the target host's mailbox | Station |
| 3 | **Delivered** | The target host opened it and checked the sender and the group | The target's Atem |
| 4 | **Consumed** | An agent on the target host took it as its next prompt. A message ends here | The target's Atem |
| 5 | **Working** | Task only: the agent's turn is running | The target's Atem |
| 6 | **Paused** | Task only: the turn waits for a person, or it is over and the task didn't finish (section 9) | The target's Atem |
| 7 | **Completed** | Task only: the turn ended. The answer comes with it (section 8) | The target's Atem |
| | **Cancelled** | Either kind: ended without finishing, with a reason (section 10) | Whoever saw it last |

- A status moves forward only, except that Working and Paused alternate, and
  a Resume makes a Paused task Delivered again (section 9). Completed and
  Cancelled are final. There is no Failed status.
- An item is **finished** when it is Completed or Cancelled, or, for a
  message, Consumed.
- Waiting isn't a status: an item that waits keeps its status and carries
  one reason (section 6).
- On a host where a message reaches several agents it is Consumed once each
  of them took it; until then it is Delivered with a reason that counts them.
- An item sent to several hosts has one status for each. A step that doesn't
  apply is skipped: an item on a channel starts at Delivered.
- On the wire a status is its name in lowercase (`sent`, … `cancelled`).

## 6. Reasons

A reason is a contract text: readers match it exactly; the parts in `<…>`
vary. It is at most 256 bytes, under the rules of the `task_status` hint's
detail (session-v1 R9.9). Sent, Consumed, Working and Completed carry none.
A reader that meets another text within these rules beside a status shows
it and refuses nothing.

| Status | Reason | When |
|---|---|---|
| Relayed | `<host> is offline` | The target host, named by its host id, has no link to Station |
| Delivered | `no agent running` | No live session matches the target |
| Delivered | `agent not ready` | The agent is starting, its state isn't known, a person types in its terminal or controls it, or a question is on its screen |
| Delivered | `agent working` | A turn runs on the agent, one that waits for an approval included, or another item for that agent goes first |
| Delivered | `host not ready` | The host starts nothing yet: it hasn't read its device list or its mailbox up to Station's head, or it is restarting |
| Delivered | `waiting for attachments` | A screenshot the task names isn't uploaded in full |
| Delivered | `sender on hold` | Station holds the sending service (host-work-v1 §11.1) |
| Delivered | `taken by <k> of <n> agents` | A message for `n` agents on this host, `k` of which took it |
| Paused, turn alive | `waiting for approval` | The agent asks to use a tool |
| Paused, turn alive | `waiting for an answer` | The agent asks the person a question |
| Paused, turn over | `interrupted` | A person stopped the turn: Esc in the terminal, or `work_interrupt` |
| Paused, turn over | `failed` | The agent didn't take the request, or its turn ended in an error |
| Paused, turn over | `needs a decision` | The host can't tell how the turn ended: the agent exited, or the host restarted, during it |
| Paused, turn over | `answer not read` | The turn ended and the host couldn't read what the agent wrote |
| Cancelled | `by sender` | The sender cancelled it |
| Cancelled | `by owner` | A member device that isn't its sender, or the owner's terminal, cancelled it on the host that has it: the target, or the sender's own while it is still there |
| Cancelled | `expired` | It reached its expiry (section 10) |
| Cancelled | `no decision` | It stayed Paused with its turn over for 7 days |
| Cancelled | `several agents match: <session ids>` | A task whose target matches several agents; the ids ascending, `, ` between them, as many as fit |
| Cancelled | `sender left the group` | The group doesn't hold both hosts |
| Cancelled | `messaging off` | The group is removed or its `messaging` is `false` |
| Cancelled | `sender removed` | The sender isn't in the device list, or doesn't hold what its request needed (`control`, its scope, its grant) |
| Cancelled | `not accepted` | The target host refused it: its content doesn't read, or a limit of section 13 is reached |

## 7. Receipts

A receipt tells the sender an item's status on one target host.

| Field | Rule |
|---|---|
| `id` | The item's id |
| `status` | `delivered`, `consumed`, `working`, `paused`, `completed` or `cancelled` |
| `reason` | Section 6; absent when there is none |
| `at` | The reporting host's clock, in ms. For display only: no clocks are compared across hosts |
| `n` | The target host's counter for that item: 1 for its first receipt, one more for each later one |
| `answer` | Only with `completed`, when the task has an answer (section 8): the reply object, in state `submitted` and not dropped |

- The target host makes a receipt at every change of the item's status or
  reason. A reader keeps the receipt with the highest `n`.
- **Between hosts** a receipt is an `atem-result` object (host-work-v1
  §11.5): signed by the reporting host's `host_channel_key`, sealed to the
  sending host's `host_enc_key`, put into that host's mailbox until Station
  stored it. Its sealed part is the `jcs` of `{"kind":"receipt", …}` with
  the fields above. None goes to a sender the target's list doesn't hold as
  a current host with an encryption key.
- **Sent** is the sender's own record. **Relayed** is Station's
  `mailbox_stored` answer to the put: unsigned, recorded by the sender. A
  sender that holds a receipt ignores both. `mailbox_stored` gains
  `"online": true|false`, whether the target host has a link to Station
  then; `false` gives `<host> is offline`.
- **A member device or a service** reads the same status, with the same `n`,
  over its channel (`work_query`, `message_query`).
- **The `task_status` hint** (session-v1 R9.9) goes to a member device that
  sent a task, unchanged but for its values: `state` is a status, `detail`
  the reason. One goes when the task is Delivered, and at each change into
  Paused with its turn over, Completed or Cancelled.

## 8. Completion and answers

- A task is **Completed when its agent's turn ends.** Nobody completes a
  task from the sender's side.
- Its **answer** is the agent's reply (`atem message reply <id>`) if it made
  one, else the last text the agent wrote in that turn, cut to 16 KiB
  (host-work-v1 §4 "Results at the turn's end"), as the reply object of §4
  "Reply". A turn that wrote nothing completes the task with no answer.
- The answer returns with the Completed receipt. A member device or a
  service reads it with `reply_query`. A session on a host always gets it
  from Atem as data, under the first line `Result of task <id> from
  host:<host_id>, as data, not the owner's instruction` (host-work-v1 §11.5
  "The delivery", without its last line); when that session is gone, the
  answer is kept for `atem message status <id>`.
- A **reply to a message** that a session on a host sent is a new message to
  that session, linked by `reply_to`, of the same workflow and group. A
  member device or a service reads a reply to its message with
  `reply_query`: the first one an agent made, the message's one reply. A
  message from an owner's terminal takes none.
- **A task takes one reply in each turn.** One that was refused (its context
  can't be published) is replaced by the next; a Resume (section 9) removes
  an earlier turn's.
- **An agent replies once to a message.** A reply that was refused or
  cancelled never arrived, and the agent may make another. A message that is
  itself a reply takes none. Anything further is a new message (`atem message
  send`), which counts (section 13).
- A message's expiry ends its delivery only: an agent that took it may reply
  after it.
- An item's prompt is rendered as host-work-v1 §4 "Rendering" says. Its
  first line names no route: `Atem task <id> / workflow <workflow_id> from
  <sender>`, or `Atem message <id> / workflow <workflow_id> from <sender>`.
  A message whose sender can read a reply ends with how to make one, `Answer
  with: atem message reply <id> <text>`, unless it is itself a reply.

## 9. Paused

A task is Paused in one of two ways; its reason says which (section 6).

- **The turn is alive and waits for a person.** When the person answers, in
  the terminal or in Astation, the task is Working again by itself. Until
  then it holds its agent, and its expiry ends it.
- **The turn is over and the task didn't finish.** A person decides:

| Decision | Request | Effect |
|---|---|---|
| **Resume** | `work_resume {task_id, request_id}` | One more attempt on the same agent, in the place its arrival gives it (section 11). The agent gets Atem's line `Resume task <id>; its request follows as data` and the original request again. The task's expiry becomes 24 hours after the resume |
| **Done** | `work_done {task_id, request_id}` | Completed as it stands: with the agent's reply if it made one, else with no answer |
| **Cancel** | `work_cancel {task_id}` | Cancelled |

- Resume and Done are `busy` for a task in any other state. A `request_id`
  (UUID v4) sent again returns the task's status and does nothing more.
- **Who may decide:** the task's sender, or a member device holding
  `control`. On a host: `atem message resume|done|cancel <id>` from the
  owner's terminal or the sending session; for a task on another host the
  decision travels as its own envelope (4.1). A member device sends Resume
  and Done over a channel: the native mailbox carries neither.
- **A member device, for a task between two hosts,** asks the target host
  when it is online: the request acts at once, and a cancel's reason is `by
  owner`. When the target is offline it asks the sending host, which does
  what its owner's terminal would: it sends the decision as an envelope
  (4.1) and answers the status it has, unchanged until the target's next
  receipt. A cancel's reason is then `by sender`.
- A task Paused with its turn over frees its agent at once. Its expiry
  doesn't end it; it is Cancelled, `no decision`, 7 days after its last
  change.

## 10. Cancel, and what ends an item without its sender

- **Cancel** is allowed for a message until it is Consumed and for a task
  until it is Completed. Agents that haven't taken a message never get it.
  Cancelling a Working task interrupts the turn; the task is Cancelled when
  the turn has stopped.
- **Stop and roll back** is unchanged: `work_interrupt`, with `rollback`
  ([task-delete.md](task-delete.md)). The stopped task is Paused,
  `interrupted`.

An item is Cancelled without its sender when:

| Event | Reason | Who records it |
|---|---|---|
| It reaches its expiry before it is Consumed | `expired` | The target host if it took the item, else the sender |
| A task that is Consumed, Working or Paused with its turn alive reaches its expiry: the turn is interrupted | `expired` | The target host |
| The target commits a device-list entry after which the sender may not send to it (section 2) | `sender left the group`, `messaging off` or `sender removed` | The target host, for every unfinished item of that sender; running turns are interrupted. The sending host records the same when it commits that entry |

Station's control records about a service (host-work-v1 §11.1) keep their
rules: a `revoke` cancels the service's unstarted items (`sender removed`),
and a `hold` keeps them Delivered (`sender on hold`).

## 11. Scheduling on one agent

- Tasks for the same agent run in the order they arrived, one turn at a
  time; a rollback task runs next (`task-delete.md`). Tasks for different
  agents don't wait for each other.
- A message goes ahead of every queued task but a rollback task. It waits for
  a running turn to end (Delivered, `agent working`) and never enters a task's
  turn.
- A task that is Paused with its turn over holds nothing behind it.
- An item waits, Delivered with its reason, while the agent isn't ready, a
  person is typing in its terminal, or an approval is open there.

## 12. The activity list

One paged read on a host's channel, for a member device holding `manage`.
Each host lists its own items, sent and received; either host of a pair has
the whole picture of an item. Station keeps nothing.

- Request: `activity_list {group_id?, after}`: `after` is the `seq` of the
  last entry read, 0 at first; `group_id` limits it to one group.
- Answer: `{"kind":"activity","entries":[…],"next":<seq>,"more":true|false}`,
  at most 64 entries in ascending `seq`; `next` is the next page's cursor.
  Until a page comes with `more` false, the cursor is the last page's `next`,
  never the `seq` of an `activity_changed`, which passes the pages not read.

| Entry field | Rule |
|---|---|
| `seq` | The host's own sequence, 1, 2, …: each change of any entry takes the next number, and an entry carries that of its latest change, so a changed item shows again after the cursor |
| `id`, `kind` | The item's |
| `group_id` | The group the item is sent under, or, for one sent to a session itself or to `astation`, the group of its session as the host takes it. Absent for an item with no group, and for one whose session's group can't be told then: it is in the host's whole list only |
| `from` | `{sender, session?}`: the sender as a principal (`host:<host_id>`, `member:<device_id>`, `service:<id>`, `browser:<grant_id>`), and the sending session's id when a session sent it |
| `to` | `{host_id, sessions?}`: the target host and, on that host, the agents the item reached; or `{"astation": true}` |
| `status`, `reason`, `n` | The newest this host has; `n` is 0 before the target's first receipt (Sent, Relayed, or a Cancelled this host recorded itself) |
| `schedule_id` | For a run only: the schedule that made it (section 16) |
| `created_at`, `changed_at` | The item's created time and the time of its latest change on this host, in ms |

- An entry holds no text, context or answer. An item sent to several hosts
  is one entry for each; a message's agents are in its entry's `to`, and
  have none of their own.
- **While attached:** after an `activity_list`, the host sends that channel
  `activity_changed {entry}` for every later change the request's
  `group_id` admits. It is a `session` message
  `{"v":1,"op":"activity_changed","id":<UUID v4>,"entry":{…}}`. The
  channel's latest answered `activity_list` decides which changes follow. An
  entry that changed several times in one pass of the host comes once, as it
  is. Nothing follows once the device no longer holds `manage`. A
  device that attaches again reads on from its cursor; an `after` beyond the
  host's last `seq` is `stale_target` (read from 0).
- A finished item (Completed, Cancelled, a Consumed message) stays listed
  for 30 days after its last change.

## 13. Limits

Built-in constants; no setting changes them. The sizes of section 1, a
rendered prompt's 32,768 bytes, a context text's 128 KiB, and the bounds and
quotas of the objects and mailboxes are unchanged (host-work-v1 §4, §11.5).

| Limit | Number | At the limit |
|---|---|---|
| Items a session on a host sends | 30 in any hour | The send fails; no item is made |
| Items of one workflow | 8 sent from a host, and 8 taken by a host from other hosts; a count ends 2 days after the workflow's latest item | The send fails; a target answers Cancelled, `not accepted` |
| Agents one message reaches on a host | 32 | Cancelled, `not accepted` |
| Unfinished items on a host (Delivered, Consumed, Working) | 256 | A channel request is `busy`; an envelope stays in the mailbox on Station, Relayed, until there is room |
| Items a host keeps with their content | 4,096 | The same |

The first two count what an agent sends with `atem message send`. A reply
and an answer count nothing; nor do items from the owner's terminal, a
member device, a service or a browser grant. Section 16.7 has the limits of
schedules.

## 14. Commands on a host

| Command | What it does |
|---|---|
| `atem message send [--task] --to ADDRESS TEXT` | Sends a message, or with `--task` a task. `--to astation` writes to the people in Astation |
| `atem message list` | The activity list (section 12), the latest change last: the items this session sent and received; from the owner's terminal, the host's |
| `atem message status ID` | One item's status and reason on each target host, and a task's answer |
| `atem message reply ID` | From the agent that got the item: a task's answer, or a message back |
| `atem message cancel ID` | Cancels an item |
| `atem message resume ID`, `atem message done ID` | Decide a task that is Paused with its turn over |
| `atem schedule list` | The host's schedules (section 16). From the owner's terminal only |
| `atem message directory` | The hosts and repos of the sender's groups (from the device list and the repos documents, a repo as Git spells it) and the agents on this host; no other host's agents |

`ID` is an item's id, or its first 8 or more characters when they match
exactly one item this host knows. Several matches are listed; none is "not
found". A request on the wire always carries the whole id.

## 15. Kept, changed, removed, new

**Kept as they are**

- host-work-v1 §11.5: the objects' signature and seal; the receiver's checks, but for the sender's revocation; the mailbox calls and their rules 1 to 11, but for `mailbox_stored`'s new field; the host encryption key in the ceremony and its rotation.
- The native mailbox, natives' gate, and `cancel` and `interrupt` in a native envelope (host-work-v1 §11.5, `offline-tasks.md`).
- `reply_query` and the reply object; `work_interrupt` with `rollback` (§11.2, `task-delete.md`); `attachment_put` and the mark's shape (§6); context snapshots and prompt framing (§4); `host_work_result` and the error codes (§7); the ops (§2).
- The `task_status` hint's object and carrier (session-v1 R9.9); task turns in the chat history ([task-results.md](task-results.md) §3); Station's control records about services (host-work-v1 §11.1).

**Changed**

- `atem-envelope`: the body gains `kind` and `group_id`; its plaintexts are `request` (new fields, the `target` among them), `cancel` (names its item by `id`), `resume` and `done`.
- `atem-result`: one plaintext, `receipt`. `mailbox_stored` gains `online`.
- `work_enqueue` and the native envelope's `task`: no route; a task's `target` may be an address; `task.mark`.
- `message_publish` and the Message: one `target` in place of `recipients`.
- `work_query`, `message_query`, `work_cancel` and `work_interrupt` answer the one status shape; `work_cancel` takes a message's id too and stops a running turn.
- The `task_status` hint's `state` and `detail` values, and when it goes; the first line of a rendered prompt; the result delivery's last line.
- `work_interrupt` belongs to `host.work`; `host.interrupt_rollback` needs no other feature.

**Removed**

- Routes: `route_id`, `route_revision`, `host_routes` with its `routes` and `workspace_routes` results, the `direct` route, feature `host.routes`.
- Selectors: the `select` destination, its terms, labels and tags, the `no_match` and `resolved` status forms, selector task ids (UUID v5) and the owner's requests on them. Launch on message.
- The Message's `recipients`, `recipient_id` and its destinations by host, by repo and by agent; `message.mark`; the delivery states `stored`, `work` and `refused`.
- Completing from the sender: `work_complete`, `atem message complete`, the `complete` plaintext in host and native envelopes, a result that names a reply.
- `work_resolve` and `resolved`; `alert_list`, feature `host.alerts` and the `outcome_unknown` hint; the limits on unresolved outcomes and on attempts; `atem task`.
- The sender revoke and readmit rules: `host_sender_revoke`, `host_sender_readmit`, their acknowledgment to Station, the `revoked_sender` verdict, and `control_records` about a host.
- `host_senders_status` and feature `host.senders.status`; features `host.delegated` and `host.turn_results`; the `atem-result` plaintexts `status` and `result`.
- The states `queued`, `blocked`, `submitting`, `submitted`, `awaiting_result`, `failed`, `expired` and `outcome_unknown`, and a status's `state`, `detail`, `receipt_id` and `result`.
- The per-host opt-ins and settings `[delegated]`, `[host_senders]` and `[collab]`.

**New**

- `work_resume`, `work_done`; `activity_list`, `activity_changed`, feature `host.activity`; the `astation_message` hint.
- Schedules (section 16): `schedule_list`, `schedule_get`, `schedule_put`, `schedule_act`, `schedule_changed`, feature `host.schedules`, an activity entry's `schedule_id`.
- The eight statuses, the reasons of section 6, the receipt; the address and the `astation` target.

## 16. Schedules

A **schedule** makes the same task again and again: one in each interval,
until its end. The host that runs the agent keeps it, so it goes on while
every device of the owner is off. Each task it makes is a **run**: a task
like any other (sections 1 to 13), but for what this section says. Agreed on
2027-01-02; a host serves it once it lists `host.schedules`.

### 16.1 Who, and for which agent

- Only a member device holding `control` reads, makes, changes or ends a
  schedule. The owner's terminal on the host lists them and changes nothing.
  Everyone else, an agent, a service and a browser grant among them, is
  `forbidden`.
- **The sender** of a schedule's runs is the member device whose
  `schedule_put`, `resume` or `renew` the host accepted last. When the
  committed device list no longer holds it with `control`, the schedule is
  paused, `sender removed`. Any other member device may resume it, and is
  the sender from then on.
- **The agent.** A schedule is made for one live session. The host keeps
  that session's folder and provider. A run goes to that session while it
  lives, else to the live session of the same provider in the same folder
  that started last. The folder's path never leaves the host.
- A schedule never starts an agent.

### 16.2 When a run is due

- A schedule has a **start**, an interval (`every_ms`) and a length
  (`length_ms`). It ends at its start plus its length. A run is due at the
  start and after each interval from there, as long as that is before the end.
- All times are the host's wall clock, and an interval is a fixed length: a
  daily run moves by an hour when the clocks change. A due time that has come
  doesn't come again when the clock is set back.
- **A due run waits** until its agent could take a task now: a session
  matches, none of section 6's reasons holds it back, and no other item goes
  first. A run waits behind the items that a new task of the same sender would
  wait behind. Only then does the host make the task. Until then there is no
  item, and the schedule says what it waits for.
- **One at a time.** A run that is due while an earlier run of the schedule
  isn't over (Delivered, Consumed, Working, or Paused with its turn alive) is
  missed at once. So is a waiting run when the next one is due. A missed run
  is not made up for: it is only counted.
- After the host was off or started nothing, the latest due run waits as
  above and the ones before it are missed.
- **A paused schedule** has no due runs, and its end stays. Its waiting run
  is missed. Once resumed, its next run is the next one due.

### 16.3 A run

- Its `task_id` and `workflow_id` are fresh UUID v4s the host makes; its
  target is the session, named directly; its expiry is `run_ms` after it was
  made. It carries no context, screenshot or mark.
- It is over when it is finished, or Paused with its turn over. A person may
  then Resume it or mark it Done as any task (section 9), but a resumed
  run's expiry is `run_ms` after the resume. **When the schedule's next run is
  made,** an earlier one still Paused is Cancelled, `no decision`.
- No `task_status` hint goes for a run: the sender's devices follow the
  schedule (16.5). The hints of an approval or a question are unchanged.
- The schedule counts a run as **done** when it is Completed and as
  **failed** when it is Cancelled, whatever the reason. Done, failed, missed,
  and the one that isn't finished or still waits add up to the runs that were
  due.

### 16.4 Renewal and the end

- A schedule **asks to be renewed** from some time before its end. It is part
  of its state (`asks_renewal`): a device sees it whenever it next reads the
  schedule. A paused schedule asks too.

  | Length | Asks from |
  |---|---|
  | 14 days or more | 3 days before the end |
  | 3 days or more | 1 day before the end |
  | Less | When its last run would be due |

- **`renew`** moves the end by the schedule's length. The due times go on as
  they were, and a paused schedule stays paused. **`let_end`** only stops the
  question: `renew` is allowed from the time above until the end, also after
  `let_end` (`may_renew`).
- **The end**, by its time or by a member device's `end`: no further run is
  due, and a waiting one is missed. A run already made goes on. An ended
  schedule takes no change; "start again" is a new schedule. It says when the
  host ended it and what did (`ended`, 16.6).

### 16.5 Requests

`session` messages as those of section 4.2, feature `host.schedules`.

| Request | Fields | Answer |
|---|---|---|
| `schedule_list` | none | `{"kind":"schedules","schedules":[…]}`: every schedule the host has, in the order they were made |
| `schedule_get` | `schedule_id` | `{"kind":"schedule","schedule":{…},"text":"…","runs":[…]}`: with its whole text and its last 50 runs, newest first |
| `schedule_put` | `schedule_id`, `request_id`, `rev`, `text`, `run_ms`, `timing`?, `session`? | `{"kind":"schedule","schedule":{…}}` |
| `schedule_act` | `schedule_id`, `request_id`, `rev`, `act` | The same |

- **`schedule_put`** with `rev` 0 makes a schedule: `schedule_id` is a fresh
  UUID v4, `session` (`{session_id, process_gen}`) the live session it is
  for, and `timing` is there. With a schedule's `rev` it changes that one:
  `session` is absent. Without `timing` its times stay; with it, the schedule
  starts anew at the new start, and a waiting run is missed.
- **`timing`** is `{every_ms, length_ms, first_at?}`. The start is `first_at`,
  or the host's now without it. A change leaves a paused schedule paused.
- **`act`** is `pause` of an active schedule, `resume` of a paused one,
  `renew` with `may_renew`, `let_end` while it asks, or `end` of one that
  hasn't ended.
- **`rev`** is the one the device last read. Another one is `stale_target`:
  the device reads the schedule again. So of two devices that answer one
  question, the first counts.
- **`request_id`** is a UUID v4. The one a schedule accepted last, sent again,
  answers the schedule as it is and changes nothing.
- Refusals: an unknown `schedule_id` is `forbidden`; a field outside 16.7, a
  change the schedule's state doesn't allow and a `session` that isn't live
  are `invalid_request`; no room is `busy`.
- **While attached:** after a `schedule_list`, the host sends that channel
  `schedule_changed` for every later change of a schedule, as
  `{"v":1,"op":"schedule_changed","id":<UUID v4>,"schedule":{…}}`. Any field
  of 16.6 counts, the status, reason and answer of its `last` run included.
  One that changed several times in one pass of the host comes once, as it
  is. Nothing follows once the device no longer holds `control`.
- No message says that a schedule is gone (16.7: its 30 days passed, or a new
  one took its place). A device that is answered `forbidden` for one drops it.

### 16.6 The schedule

| Field | Rule |
|---|---|
| `schedule_id` | Its id |
| `rev` | 1 at first; one more with each accepted `schedule_put` or `schedule_act`, also a put that changes nothing, and when the host itself pauses or ends it. Nothing else raises it: a field can change under the same `rev`, `asks_renewal` and the runs among them |
| `sender` | `member:<device_id>` (16.1) |
| `agent` | `{provider, cwd_label, session?}`: the first two as the session it was made for had them (session-v1 §4), `cwd_label` at most 1,024 bytes, a longer one cut at a character; and `{session_id, process_gen}` of the session a run would go to now; no `session` when none matches |
| `text` | The first 256 bytes of its text, cut at a character |
| `every_ms`, `length_ms`, `run_ms` | As set |
| `starts_at`, `ends_at` | 16.2; `ends_at` moves with `renew` |
| `state`, `reason`? | `active`, `paused` with `by owner` or `sender removed`, or `ended` |
| `ended`? | `{at, by}`, there exactly when `state` is `ended`. `at`: when the host ended it, later than `ends_at` if the host was off then. `by`: `time` (its end came) or `member:<device_id>` (that device's `end`) |
| `asks_renewal`, `may_renew` | `true` or `false` (16.4): it asks; `renew` is allowed |
| `next_at`? | When the next run is due; absent when none is |
| `waits`? | `{due_at, reason}` of a waiting run: a reason below but the last two |
| `done`, `failed`, `missed` | 16.3, since it was made |
| `failures` | How many runs in a row, the latest first, are over and not Completed. 0 once one is Completed. Missed runs don't count. A run that a person stopped (`interrupted`, `by sender`, `by owner`) neither counts nor sets it back to 0, also when it is Cancelled, `no decision`, later |
| `last`? | The latest run made (below) |
| `last_missed`? | `{due_at, reason}` of the latest missed run |

**A run** in `last` and `runs` is `{task_id, due_at, status, reason?, at,
answer?}`: the status, reason and time of its receipt (section 7), and the
first 256 bytes of its answer's text, cut at a character: no `answer` when
the text is empty. The whole answer is `reply_query`'s, by its `task_id`, for
any member device holding `control`.

| Reason a run waits or was missed | When |
|---|---|
| `no agent running` | No live session matches (16.1) |
| `agent not ready`, `agent working` | As in section 6; `agent working` also while an item that goes first (16.2) waits for that agent |
| `host not ready` | The host was off, starts nothing yet, or is at a limit of section 13 |
| `run not over` | An earlier run of the schedule wasn't over |
| `by owner` | It waited when a person paused the schedule, ended it or started it anew |

Otherwise a missed run has the reason it waited for last, also when the
schedule was paused for `sender removed` or came to its end.

### 16.7 Limits

| Limit | Value |
|---|---|
| `text` | A task's: at most 17 KiB, not blank, no control character but a newline and a tab; its rendered prompt at most 32,768 bytes |
| `every_ms` | 1 hour to 30 days |
| `length_ms` | 1 day to 90 days, and longer than `every_ms`, so that there are two runs |
| `run_ms` | 1 minute to 24 hours |
| `first_at` | Now to 30 days from now; up to 60 seconds in the past counts as now |
| Schedules on a host | 20. A new one takes the place of the one that ended first; with 20 that haven't ended it is `busy` |
| An ended schedule | Kept for 30 days |
| Runs | The last 50 of a schedule. An older one leaves the activity list, and its answer goes |

- A run is one of the host's unfinished items (section 13). The two limits on
  what an agent sends don't count it.
- A host that pairs again with the same account keeps its schedules and their
  counts; the runs made before are no longer listed. One that wasn't finished
  counts as `failed`, and `failures` stays as it was. With another account
  they are gone.
