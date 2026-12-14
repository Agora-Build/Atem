# Task bundle: results at the turn's end, the direct route, task turns in the history

Status: proposal, 2026-12-13; agreed with Astation, #120 7689758065 (notes taken 2026-12-14). Built: task 1 (#252), task 5 (§2, the `direct` route) and task 6 (§3, task turns in the history; as built, §3.7); the rest is planned (§4). Read on main `4915bee3`; every `file:line` cites that tree.

**Owner decisions, 2026-12-13 (#120 7676079373):**
- A task completes at its turn's end, with the turn's final answer as its
  result. That is the default for `work_enqueue` tasks, with no opt-in. The
  agent needs no `atem message reply` ("it is task, not message"). Messages
  keep explicit replies and completion.
- Native members holding `control` need no route to send tasks. Routes stay
  the consent for scoped services, host senders and local agent
  collaboration.
- Task turns are marked in the history (Astation's ask 2, #120 7670670254).

## 0. The choices in brief

| Item | Choice |
|---|---|
| Which tasks complete at the turn's end | `work_enqueue` tasks of every channel sender (natives, services, browser grants), v1 and delegated. Not message tasks, local tasks, deliveries or host senders' tasks |
| The answer | The turn's last assistant text in the retained chat history, redacted, control characters dropped, cut to 16 KiB at a character boundary, stored as the task's one reply (a `results` row) |
| `work.result` | The snapshot that names the task's own reply, `ContextSnapshot::naming_reply` (§11.5's form, already in the core). No new field anywhere |
| The answer's reader | `reply_query`, unchanged |
| Interrupted turn | `failed`, `turn interrupted`. At the deadline: `expired`, `interrupted at deadline` |
| `awaiting_result` | Reached by a task only while an explicit reply's context is still publishing after the turn ended |
| Features | `host.turn_results` (host work), `chat.task_turns` (session) |
| No route for natives | One implied route, id `direct`, revision 1, listed by `host_routes` to a native holding `control` (and only it, to such a caller), matching every live session |
| History marks | `task: {task_id, prompt}` on the chat-v1 user message of a task's prompt; chat-v1 readers ignore unknown fields, so no lenient reader is needed first |

The one tension: `work.result`'s new form is no new field, but a reader
released before this change refuses it and drops the channel. With no opt-in
(owner, 2026-12-13), the SDK pin ships before a host of this build (§1.10).

## 1. Results at the turn's end

### 1.1 Which tasks

| Task | Rule | Why |
|---|---|---|
| `work_enqueue`, any channel sender (`member:`, `service:`, `browser:`), v1 or delegated | New: completes at the turn's end | The owner's decision |
| A message's agent recipient (`message_publish`) | Today's: `awaiting_result`, explicit `work_complete` | Messages keep explicit replies |
| Local collaboration (`local`), its result deliveries | Today's | Same |
| Host senders' tasks (`host:`) | Today's: one result per submitted reply, sent back (§11.5) | Same |

The host tells them apart from the record. A `work_enqueue` task has no
`message` frame and a channel principal (`host_work.rs:1107-1113` documents
`message: None` for `work_enqueue` and local tasks; host senders' tasks carry
one, `delegated/admit_pass.rs:1622`). A new `WorkRecord::is_task()` is
`message.is_none() && principal != "local"`, and, as built, never a `host:`
principal's, whatever its record holds. It reads records written before
this build too.

The prompt needs no change. A remote task's rendering has no closing line
(the `collab.rs:1320-1336` test: no `Answer with`), so the agent is never
asked to reply. That is why the physical test's task stayed `awaiting_result`
(#120 7670670254).

### 1.2 The wire

`work.result` is a context snapshot exactly when `completed`
(`host_work.rs:1237-1252`). A channel reader takes only `memory` or `vault`
snapshots (`ContextSnapshot::valid`, `host_work.rs:118-120`). No honest
memory or vault snapshot carries a turn's answer, so a task completed at its
turn's end needs another form. The core already has one: the snapshot that
names a task's own reply (`naming_reply`, `host_work.rs:122-144`), which a
host sender's `complete` carries (§11.5; `names_reply_of`,
`host_work.rs:145-166`).

```json
{"kind":"work","work":{"task_id":"T","receipt_id":"R","state":"completed",
 "detail":"turn done; its final answer is the reply",
 "result":{"kind":"result","id":"result:<result_id(T)>","version":1,"digest":"<sha256 of text>",
           "text":"{\"digest\":\"<the reply's digest>\",\"result_id\":\"<result_id(T)>\",\"task_id\":\"T\"}"}}}
```

- With a reply, `text` is `jcs({digest, result_id, task_id})`. Without one
  (a silent turn, an unreadable history), `jcs({result_id, task_id})`: §11.5
  already defines this as "completed without one".
- **The reader change.** `WorkStatus::valid` takes, on a `completed` status,
  `result.valid() || result.names_reply_of(&task_id)`. Nothing else in the
  status changes. `message_query`'s progress already takes a `result`
  reference named `result:<result_id(task_id)>` (`messages.rs:396-407`), and
  the independent checker has `names_reply` (`check-r9-vectors.py:2714`).
- **Requests don't change.** `work_complete` still carries a `memory` or
  `vault` snapshot only (`host_work.rs:795-797`).
- **Feature `host.turn_results`.** Listed with the other host-work features
  (hosting on and healthy, host-work-v1 §1). It names no op. It tells a
  client that this host completes `work_enqueue` tasks at their turn's end:
  a client seeing it offers no "Complete" for tasks, and one not seeing it
  (an older host) knows tasks wait for `work_complete`.
- Core constants: `host_work::TURN_RESULTS_FEATURE = "host.turn_results"`.

### 1.3 Where the answer comes from

The receipt is the anchor. A completed prompt receipt journals the turn's
`turn_id` and `user_message_id` (session-v1 r8 §D; `host_bridge.rs:4716-4741`
reads `user_message_of` at the turn's end; `session_protocol/host.rs:5069-5098`).
The turn's messages are in the session's retained chat history, read by
`chat::history::turn_replies` (`history.rs:288-309`), which already gives the
turn's assistant messages in timeline order (cards left out) and the turn's
coverage (`turn_coverage`, `history.rs:263-283`).

A new pure function, `chat::history::turn_answer(chat, turn_id,
user_message_id) -> Answer`:

1. Walk the turn's assistant messages newest first, approval cards left out
   (`is_card`, `history.rs:247`). The first with text parts is the
   candidate: its `Text` parts' markdown joined with `\n`. This is the rule
   the silent-turn report's `final_message` already uses
   (`collab_bridge.rs:1092-1124`).
2. **A hole after the candidate** within the turn (a hole whose `after` is
   the candidate or a later message of the turn, or a hole at the live edge,
   `before: None`, after it; `session.rs` `Hole`): `Unreadable`. The final
   answer may be in the hole.
3. **No text in what is retained:** `None` (no answer) when the turn's
   coverage is `complete`; `Unreadable` when it is `partial` or
   `unavailable` (eviction goes oldest first, so a turn whose retained part
   has no text may have lost its last text with an evicted part).
4. Else `Text(candidate)`.

| History | Answer |
|---|---|
| The turn retained whole | its last text, or none |
| Oldest messages of the turn evicted, its last text retained | that text |
| A hole after the last retained text, or at the live edge | unreadable |
| Nothing of the turn retained (`unavailable`) | unreadable |
| A history reload in flight for the session | the capture waits (below) |

The capture wait, a `submitted` task whose turn ended while its answer is
read, reports the detail `turn ended; reading its answer` (§1.4). A client
may match it to hide Stop.

- **A reload in flight.** When the worker's backlog dropped items, the
  broker reloads its history (`history_requested`, `broker.rs:202`,
  `broker.rs:1025-1096`). The capture waits while that session's reload is in
  flight: the task stays `submitted` (its receipt already completed) and is
  decided at the first pass after the reload is answered or fails (a failed
  reload leaves a hole, then rule 2 or 3 decides). The task's detail is
  `turn ended; reading its answer` until then (§1.4).
- **An adopted worker's chat** (as built): the capture also waits while a
  live worker that offers chat hasn't sent its `chat_snapshot` (after a
  restart, its chat is the broker's empty one until then; the arrival
  `reconcile_host_work` reads), so the crash row of §1.4 reads the history
  restored from that snapshot. A worker offering no chat, one gone and one
  whose agent ended send none, and are never waited on: a worker adopted
  after its agent exited sends no snapshot, so a capture a crash cut off
  there reads `turn done; its answer could not be read`.
- **The wait is bounded by the task's deadline** (as built; Atem's
  reading, for Astation's agreement): once the deadline passes (on `D` for
  a delegated task), the task is decided. A history still settling then
  isn't read (while a reload is in flight it may lack the turn's last text,
  so an older one would pass for the answer): the task completes `turn
  done; its answer could not be read`, with no reply. So a worker that never
  answers holds neither the task nor its session's queue past its
  deadline.
- **Chat not available.** A task is dispatched only to a session with chat
  that is `ready` (`host_work_bridge.rs:3437-3442`; delegated,
  `delegated/dispatch.rs:626-628`), and a prompt receipt without chat is
  rejected. A chat withdrawn or an agent that exited mid-turn leaves the
  turn `unavailable` or the receipt `outcome_unknown`; the rows below cover
  both.
- **Late content.** chat-v1 says a late `message` for an ended turn is
  possible. The adapters read the log before a tick's turn end, so the final
  text precedes `complete`. A message that still comes later is in the
  history, not in the reply.

### 1.4 Each turn ending

| What happens | `work_enqueue` task | Today |
|---|---|---|
| Receipt `completed`, outcome `done` | `completed`, its reply as §1.8 says | `awaiting_result` |
| Receipt `completed`, outcome `interrupted` (session-v1 `interrupt`, Esc, a deny at the agent's prompt, `work_interrupt`) | `failed`, `turn interrupted`. No automatic reply; an explicit one stays readable | `awaiting_result`, `turn interrupted` |
| The same, the deadline's interrupt (delegated, design I.4.4) | `expired`, `interrupted at deadline` | `awaiting_result`, `interrupted at deadline`, then `expired` |
| Receipt `rejected` | `failed`, the receipt's detail | Unchanged |
| Receipt `outcome_unknown` | `outcome_unknown`. A submitted explicit reply makes it `completed` with that reply; else it expires (v1) or waits for its resolution (delegated, I.4.6) | `outcome_unknown`; a reply made it `awaiting_result` |
| A `submitted` task's receipt gone | `outcome_unknown`, `receipt no longer available`, then the row above | Unchanged |
| A broker restart mid-turn, v1 sender | The session host makes the receipt `outcome_unknown` (r8 §I), then the row above | Unchanged |
| A broker restart mid-turn, delegated | Reconciled from the adopted worker's chat (`host_bridge.rs:3060-3093`): a turn that ended completes its receipt with its outcome and turn ids, then the rows above; a turn still running goes on; else `outcome_unknown` | Unchanged up to the receipt |
| A crash after the receipt completed, before the capture | The next pass captures from the history as it is then (restored from the worker's snapshot); unreadable gives `completed` without a reply | (none) |
| A delegated attempt withdrawn | Unchanged: a withdrawal happens only before the turn starts | Unchanged |
| `work_resolve` | Unchanged (`done` keeps the resolver's `memory`/`vault` snapshot) | Unchanged |

**Details** (display text, exact; the texts marked matchable are contract
texts: clients may match them, and the vectors pin them, §1.12):

| State | `detail` | When |
|---|---|---|
| `completed` | `turn done; the agent's reply is the result` | an explicit reply submitted |
| `completed` | `turn done; its final answer is the reply` | the automatic answer |
| `completed` | `turn done; its final answer is the reply, cut to 16 KiB` | the same, cut. Matchable: Astation points to the full answer in Chat |
| `completed` | `turn done; its final answer is the reply (the agent's reply was refused: <reason>)` | an explicit reply refused for good, replaced (§1.8) |
| `completed` | `turn done without an answer` | no assistant text. Matchable: `reply: null` |
| `completed` | `turn done; its answer could not be read` | `Unreadable`. Matchable: `reply: null`, and other words than the row above |
| `submitted` | `turn ended; reading its answer` | the capture wait (§1.3): the receipt completed, the answer is not yet read or stored. Matchable: Stop is then answered `not running` (`work_interrupt`: no turn runs), so a client may hide it. The next detail is one of the `completed`, `failed` or `expired` rows |
| `failed` | `turn interrupted` | an interrupted turn. Matchable, and exact for every interrupt: Esc, a denial at the agent's prompt, another viewer's interrupt, session-v1 `interrupt` and `work_interrupt` alike |
| `expired` | `interrupted at deadline` | the deadline's interrupt |
| `awaiting_result` | `reply received; publishing its context` | the publishing window (§1.5), today's text |

- **An interrupted turn with an explicit reply** still fails: Astation's
  Stop shows as Stopped (#120 7670670254). The reply stays readable with
  `reply_query`. Agreed with Astation, #120 7689758065 (the phone moves
  from Stopped for `awaiting_result` to `failed` with `turn interrupted`,
  keeping Read result).
- **Matched texts.** Astation matches `turn interrupted`, `turn done without
  an answer`, `turn done; its answer could not be read` and `cut to 16 KiB`
  exactly (#120 7689758065); the two plain `turn done; …` texts it only
  shows. Atem's reply on #120 made the four, and `turn ended; reading its
  answer`, contract texts: a change needs a new feature name, not a quiet
  edit.
- **`outcome_unknown` with an explicit reply.** A reply proves the prompt
  ran, not that the turn ended. It completes the task all the same: the
  owner's rule says an explicit reply takes precedence, and a submitted
  reply is final. A delegated task past its deadline unresolved is moved by
  no reply, as today (`collab_bridge.rs:67-82`).
- **A turn that ends `done` after the task's deadline** (Atem's reading, for
  Astation's agreement) completes the task as any turn done does: the work
  finished and its answer is valid. A v1 turn isn't interrupted at its
  deadline; a delegated one is, but a turn that ends `done` before the
  deadline's Esc reaches it (or with the Esc never delivered) is `done`,
  not `interrupted at deadline`.

### 1.5 States

- **`awaiting_result`** stays reachable for a task in one case: its turn
  ended while its explicit reply's context was still publishing (§1.8). It
  holds no session's queue, as today (`host_work_bridge.rs:3379`), and
  expires at the deadline as today (`expired awaiting a result`). Publication
  retries with backoff while the relay is unreachable
  (`collab_bridge.rs:555-565`).
- **`work_complete` on a completed task.** Today's rule: the same result
  returns the status, another is `request_id_reused`
  (`host_work_bridge.rs:2766-2779`). A request can't carry a `result`
  snapshot, so every `work_complete` of a task completed at its turn's end
  is `request_id_reused`. Never the status: the client core binds a
  `work_complete` answer only to a status carrying the asked result
  (`host_work.rs:1643-1650`), and an unbound result drops the channel
  (`connect.rs:1324-1333`).
- **`work_complete` in the publishing window** completes with the sender's
  snapshot, as from `awaiting_result` today.
- `work_cancel` and `work_interrupt` don't change. A completed task no longer
  counts toward the 256 unfinished tasks.

### 1.6 `reply_query`

No new state word, no new field (`ResultReply`, `host_work.rs:1337-1368`).

| Task | `reply` |
|---|---|
| In its turn, no explicit reply | `null` |
| In its turn, an explicit reply | as today (`publishing`, `submitted`, `refused`) |
| Completed with the automatic answer | `submitted` at once: `context: []`, `submitted_at` the capture's time, `digest` over the text (`Reply::digest`, `collab_results.rs:218-236`), `result_id` the task's |
| Completed without a reply | `null` (the naming snapshot has no `digest`) |
| After retention | `dropped: true`, `text: ""` (§1.8) |

A client can check that the reply is the result: the naming snapshot's
`digest` equals the reply's.

### 1.7 The redactor and the 16 KiB cut

- chat-v1 redacts at ingestion: assistant parts (`redact_part`,
  `session.rs:474-489`) and user messages (`session.rs:491-499`), with
  `redact` (`session.rs:410-412`). The capture applies `redact` again (it is
  idempotent on `[redacted]`), as the silent-turn report does
  (`collab_bridge.rs:1115-1124`).
- Control characters other than newline and tab are dropped: the reply's
  reader refuses them (`host_work.rs:1353-1368`).
- Then the text is cut to `MAX_REPLY_TEXT_BYTES` (16 KiB,
  `host_work.rs:68`) at a character boundary (`truncate_at`'s rule,
  `session.rs:463-472`), with no marker in the text; the detail says it was
  cut. A text blank after this is no answer.
- The live framing tag is no concern: the turn is over and the next prompt
  draws a new tag (host-work-v1 §4, "Rendering").

### 1.8 Storage, retention and explicit replies

- **The automatic answer is a `results` row**, the shape `atem message reply`
  writes (`collab_results.rs:165-184`): `Reply{binding{task_id, session_id,
  process_gen, turn_id}, text, references: [], context: []}`, `submitted` at
  once (`ResultRow::new`, `collab_results.rs:266-291`). An internal flag
  `turn: true` (serde default `false`) marks it for details and tests; it is
  never sent.
- **One transaction.** A new `Store::complete_task(record, reply)` writes the
  row and the task's `completed` in one `BEGIN IMMEDIATE`. A crash before it
  leaves the task `submitted` and the next pass decides again.
- **Retention.** A v1 task's reply goes with its payloads, a day after the
  task settled past its deadline (`host_work.rs:2927-2981`). A delegated
  task's reply is kept 30 days after the task settles, in the 64 MiB budget:
  `write_work` sets `retain_until_ms` when the task settles with a row
  present (`host_work.rs:3144-3162`), and `drop_payloads` keeps it
  (`host_work.rs:2957-2981`). Written together, the row gets its 30 days.
- Host senders' triggers fire only for `host:` principals' tasks
  (host-work-v1 §11.5), so a row for a channel sender's task sends nothing.

**Explicit replies.** The agent may still run `atem message reply` during
the turn (`collab_reply`, `collab_bridge.rs:277`).

| Explicit reply at the turn's end | Task |
|---|---|
| `submitted` | `completed`, the result naming it |
| `publishing` | `awaiting_result`, `reply received; publishing its context`. Once published: `completed`, naming it. Refused for good: the automatic answer replaces it (a refused row is replaceable, `collab_results.rs:464-494`), read from the history then, and the task completes |
| `refused` | The automatic answer replaces it; `completed` |
| None | The automatic answer, or none; `completed` |

- `apply_reply` (`collab_bridge.rs:67-82`) is the one hook every reply
  transition already calls (submit, publish, refuse, reconcile:
  `collab_bridge.rs:403`, `545-547`, `576-578`;
  `host_work_bridge.rs:3741`, `3759`). For a task it completes it from
  `outcome_unknown` and from the publishing window. The refusal path also
  reads the history, so it runs in the bridge, not in `apply_reply`. When
  that history is still settling (§1.3), the refusal moves the task from
  `awaiting_result` back to `submitted` (`turn ended; reading its answer`)
  for the next pass to capture: its `work_waits` row goes, and it holds its
  session's queue again until it is decided (as built).
- After the task completed, `atem message reply` for it is refused: a
  completed task takes no reply (`takes_reply`, `collab_bridge.rs:89-97`),
  as today.

### 1.9 What the documents change

| Document | Change |
|---|---|
| host-work-v1 §1 | `host.turn_results` in the features table |
| host-work-v1 §4 "Status" (`:1031-1058`) | `awaiting_result`: a task only in the publishing window; `completed`: a task at its turn's end, with the naming snapshot; `failed`: an interrupted task's turn; `expired`: `interrupted at deadline`; `result` is a memory or vault snapshot, or the naming snapshot of the task's own reply |
| host-work-v1 §4 "Dispatch" (`:1077-1085`) | "completed → awaiting_result" holds for message tasks; a task follows §1.4 |
| host-work-v1 §4 "Query, cancel, complete" (`:1087-1102`) | `work_complete` of a completed task: `request_id_reused` |
| host-work-v1 §4 "Reply" (`:1104-1167`) | A task's reply in its turn becomes its result at the turn's end; else the turn's final answer is stored as its reply |
| host-work-v1 §4 "Observable behaviour" (`:1169-1272`) | The bullets on `turn interrupted`, `outcome_unknown → awaiting_result` and the explicit-result detail, for tasks |
| host-work-v1 §11.2 (`work_interrupt`) | The turn's end makes a task `failed`, `turn interrupted` |
| host-work-v1 §11.6 "The deadline interrupt" (`:7292-7307`) and "Details" (`:7392-7410`) | The row `awaiting_result`, `interrupted at deadline` becomes `expired`. `delegated/details.rs:37-39` and its table test (`details.rs:82-120`) follow |
| agent-collaboration §10 "Lifecycle" (`:797-814`) | Rows "Sender offline", "Interrupt" and "Lost receipt": a note that a remote sender's `work_enqueue` task completes at its turn's end (§1.4) and fails on an interrupt; the rest is unchanged |
| delegated-host-work I.4.5, I.4.7 | A note: a task's reply may be the turn's final answer; retention unchanged |
| agent-hosting §7, AGENTS.md ("Host work extension", "Shared Task Queue") | "Turn-end waits for an explicit result" holds for message tasks only |

### 1.10 Compatibility

| Combination | Effect |
|---|---|
| A host of this build, an SDK before the reader change | The first `completed` status of such a task is refused by `WorkStatus::valid`, the result is malformed (`connect.rs:1324-1333`) and the channel drops. So the SDK pin ships first, as for `LaunchStatus.detail` (host-work-v1 `:204-226`, the project's rule of no backward compatibility) |
| A new SDK, an older host | Tasks still wait in `awaiting_result`; no `host.turn_results` says so |
| Tasks in flight at the upgrade | A `submitted` task's turn end follows the new rule. An `awaiting_result` task (its turn ended before the upgrade) follows it from its next reply transition, as built: its agent's reply, once submitted or published, completes it, its result naming the reply; a reply refused for good is replaced by the turn's answer read from the history then (`completed`), or the task fails `turn interrupted` when its turn had ended so. Until then `work_complete` completes it with the sender's snapshot and it expires at its deadline, as today. With `host.turn_results` listed, Astation offers no Complete for tasks, so a reply is how such a task completes |
| A downgrade | Records are additive (`WorkRecord`, `Reply`, `ChatMessage` deny no unknown field), but an older host serves a stored naming result to its readers. Move `runtime/host-work.sqlite` aside, as for every downgrade |

### 1.11 What Astation changes

Release gate (Atem's commitment on #120, for #120 7689758065): Astation's
SDK under its apps, and its Station, refuse the new completed `result`
(`ContextSnapshot::valid` in pin `atem-client-sdk-600b421abbbb`) and drop the
channel; a phone repeats that on every reconnect, since each attachment
re-queries every tracked task. So task 4 (§4) stays off Astation's test
hosts Truck and Genie and out of any CLI release until Astation says its
Mac and phone builds carry task 1's pin. Tasks 1 to 3, 5 and 6 aren't gated.

- Take the SDK pin with the reader change before the host release: Apple,
  Android and the Station (`relay-server/Cargo.toml`) move to task 1's pin,
  fixture copies refreshed; Astation says here when the Mac and phone builds
  carry it. Its own decoders take the result unchanged (`RemoteWorkResult`
  reads `kind` as a string; Android reads state and detail; Flutter never
  sees `result`).
- It won't check the digest; Read result stays `reply_query`.
- The "answered in Chat" note for `awaiting_result` stays only for hosts
  without `host.turn_results`; a `dropped` reply reads as no longer kept.
- With `host.turn_results`: show `completed` as done, read the answer with
  `reply_query` (`null`: no answer), and offer no Complete for tasks.
- `failed`, `turn interrupted` is Stopped, muted. Hide Stop for a `submitted`
  task with `turn ended; reading its answer` (optional; else it gets `not
  running`, which Astation already shows).

### 1.12 Tests

- **Core** (`host_work.rs` tests; `requests-v1.json` `results` and `answers`;
  `check-r9-vectors.py` `work_status_ok`; the Swift, Kotlin and JS suites run
  them): a completed status with the naming snapshot, with and without
  `digest`, valid; one naming another task, another version or a copy of the
  reply refused; a `work_complete` answer still bound only to its own result.
- **`turn_answer`** (`chat/history_tests.rs`): the table in §1.3, several
  text parts, a last message of tool parts only, cards left out, a
  multibyte character at the 16 KiB cut, control characters, a blank text.
- **Bridge, v1** (`host_work_bridge.rs` local tests, the in-process rig): a
  turn done completes with the answer and `reply_query` returns it; a silent
  turn; an interrupted turn fails; a task `submitted` after its turn ended
  reads `turn ended; reading its answer` and `work_interrupt` answers `not
  running`; an explicit reply wins; the publishing
  window, then published and then refused; `work_complete` after completion;
  a message task and a local task keep `awaiting_result`; a crash between the
  receipt and the capture.
- **Bridge, delegated** (`delegated/lifecycle_tests.rs`, `recovery_tests.rs`,
  `intents_tests.rs`, `work_interrupt_tests.rs`, `alerts_tests.rs`): the
  deadline interrupt expires; `work_interrupt` fails it; a restart mid-turn
  reconciled to done completes from the restored history; `outcome_unknown`
  plus a reply completes and ends the alert; the kept reply's 30 days.
- **Binary** (`tests/delegated_binary.rs`, fake agent): a native's task runs
  and completes with the agent's last text; `reply_query` reads it.
- **Vectors** (the build adds them to `requests-v1.json`, with the independent
  checker; the file comes with the build): the contract texts, case to
  expected detail.

  | Case | State, `detail` |
  |---|---|
  | Esc, a denial, another viewer's interrupt, `work_interrupt` | `failed`, `turn interrupted` |
  | The deadline's interrupt | `expired`, `interrupted at deadline` |
  | A turn with no assistant text | `completed`, `turn done without an answer`, `reply: null` |
  | `Unreadable` | `completed`, `turn done; its answer could not be read`, `reply: null` |
  | An answer over 16 KiB | `completed`, `turn done; its final answer is the reply, cut to 16 KiB` |
  | The capture wait | `submitted`, `turn ended; reading its answer` |

## 2. No route for natives: the `direct` route

**Built (§4 task 5).** One reading of Atem's, beside §2.3's: a live session
whose launch record the host hasn't read yet isn't listed on `direct`, since
`work_enqueue` refuses it (`forbidden`, as for a configured route); named,
the reply then has no route.

### 2.1 The choice

`work_enqueue` keeps `route_id` and `route_revision`, so Astation's flow
(`host_routes`, then `work_enqueue`) is unchanged. The host lists one implied
route to a native member holding `control`: id `direct`, revision 1, whose
sessions are every live session the host has.

| Form | Against it |
|---|---|
| One per profile | Misses sessions outside every root and hosts without profiles, though a native can prompt them in chat; lists one session under every profile of its provider |
| One per live session | Up to 16 routes beside the 64 a `runtime.toml` holds (`MAX_ROUTES`, `host_work.rs:48`); a route id that follows the registry; still needs a profile id it doesn't have |
| **One, `direct`** | Needs a profile id too (below); nothing else |

The reader needs an opaque `profile_id` and a label (`route_valid`,
`host_work.rs:909-924`). A route of no profile gives `profile_id: "direct"`
and `label: "Any session"`. Agreed with Astation, #120 7689758065 (its
three route readers take it; the phone shows a picker only when more than
one route is listed). Nothing in the reader changes: an SDK of today takes it.

### 2.2 The wire

```json
{"kind":"routes","routes":[{"id":"direct","revision":1,"profile_id":"direct","label":"Any session",
  "sessions":[{"session_id":"ses-abcdefghijkl","process_gen":"22222222-2222-4222-8222-222222222222"}]}]}
```

- **To a native holding `control`**, `host_routes` lists `direct` and no
  configured route, so Astation always has one route to select (Atem's
  reading, agreed with Astation, #120 7689758065: the phone takes the first
route listed, so a remembered configured route falls back to `direct`).
`work_enqueue` still takes a
  configured route whose `principals` name the native, for tasks composed
  before.
- **To a service or a browser grant**, never `direct`; configured routes as
  today. So no caller sees more than 64 routes.
- **Named session:** `direct` with that session, if it is live at that
  process generation; unknown, ended or another generation is `forbidden`,
  as today (`host_work_bridge.rs:1549-1556`).
- **`include_workspace: true`:** only sessions in a workspace, as today
  (`WorkspaceRouteSession` requires `workspace_id`;
  `host_work_bridge.rs:1596-1613`). A session in no workspace (launched
  outside every root, or adopted from an older build) shows only in the
  ordinary form. Agreed with Astation, #120 7689758065, in a simpler way
  than asking twice: tasks don't read `workspace_id`, so Astation's
  named-session `host_routes` drops `include_workspace`
  (`RemoteHostWork.swift`, `MobileHostTasks.kt`). Today such a session
  shows "No task route" on the phone.
- **`work_enqueue`** names `route_id: "direct"`, `route_revision: 1`. Another
  revision is `forbidden`.
- **Messages** don't take `direct`: an agent recipient's route is looked up
  in `runtime.toml` (`host_work_bridge.rs:3083`), so it is `forbidden`.
- Core constant: `host_work::DIRECT_ROUTE = "direct"`.

### 2.3 Consent and the checks that still apply

`direct` admits a caller whose channel is a native member's
(`ClientKind::Native`) holding `control` (`Authority::allows`,
`principal.rs:803-806`, `819`: a native's `notify` and `prompt` come with
`control`). A native without `control` never gets here: the channel refuses
`notify` before decoding (host-work-v1 §2 "Ops"). Services, browser grants,
`local` and host senders are never admitted by `direct`.

What still applies, in `work_enqueue`'s order (`host_work_bridge.rs:2541-2667`):
- the request names this host (`stale_target`);
- an existing `task_id`: the same principal and digest return the status;
- the target is a registered session at the task's `process_gen` whose
  launch record the host has read (`projects.project_of`,
  `host_work_bridge.rs:1444`), so the task's project is recorded; no
  provider, workspace or `paths` match. As for a configured route, it need
  not be live (`host_routes` lists only live sessions): a task for a session
  that ended is queued and waits until it expires;
- the expiry, then storage and the unresolved-outcome capacity (I.4.6);
- at dispatch: readiness, unsent input, the lease, open approvals
  (`host_work_bridge.rs:3437-3471`); a v1 sender's `control_gen`, recorded at
  enqueue and compared;
- the device list's state, as for any sender.

The record keeps `route_id: "direct"`, `route_revision: 1`, `profile_id:
"direct"`, `profile_revision: 1`. **No launch on message.**

**One resolver.** Today each check looks up `runtime.toml` itself:
`route_admits` (`host_work_bridge.rs:4132-4136`), `work_route_allowed_as`
(`:1391-1424`), `work_allowed` (`:1329-1366`), `session_matches`
(`:1437-1446`), `host_routes` (`:1538-1659`), the enqueue (`:2547`),
`Config::route_changed_as` (`host_work.rs:808-820`) and the delegated
session check (`delegated/dispatch.rs:612-620`). A `TaskRoute` enum
(`Configured(&Route, &Profile)` or `Direct`), from one
`Config::task_route(id)`, gives each its rule, so `direct` can't be missed in
one of them.

**`route changed`.** `Config::route_changed_as` reports no change for
`direct` while the consent principal is a `member:`. A demotion is caught
elsewhere: a v1 task fails `sender's authority changed` (`control_gen`), a
delegated one `sender's authorization narrowed` (the start check's ops,
`delegated/start.rs:445-448`).

### 2.4 Delegated tasks and the start check

- A native is delegated as today (`classify`). The admission freezes route
  `direct`, revision 1 (`host_work_bridge.rs:1232-1271`;
  `delegated/mod.rs:168-206`).
- Condition 4 goes through `route_changed` (`delegated/start.rs:442-444`):
  `direct` passes it.
- Condition 6 (`delegated_session_blocker`, `delegated/dispatch.rs:598-639`)
  skips the provider and route match for `direct`; the process generation,
  the recorded project and readiness stay.

### 2.5 `runtime.toml`, `atem runtime check`, docs

- `direct` is reserved: `Config::validate` refuses a route or a profile with
  that id (`host_work.rs:709-711`, `744-745`): "route `direct`: the id is
  reserved for native members' tasks; rename the route". The owner rewrites
  such a file; hosting stays off until then (no backward compatibility).
- `atem runtime check` prints, before the routes (`host_work.rs:3824`):
  `Tasks from native members holding control: any live session (route
  direct; no route needed).`
- host-work-v1 §2 "Work" (`:112-116`), §4 "Routes for a task composer"
  (`:726-875`) and "Enqueue" (`:1011-1029`); agent-hosting §4's table
  (`:403-410`) and §7 (`:624-660`); AGENTS.md "Host work extension".

### 2.6 Compatibility, Astation, tests

- An older host lists no `direct`; a `work_enqueue` naming it is `forbidden`
  (unknown route), and the client reads `host_routes` again.
- Astation needs no change: it selects the one route listed. It drops any
  setup that asks the owner for `[[routes]]` for phones.
- Tests: `host_routes_tests.rs` (`direct` to a native with `control`, never
  to a service or a browser grant, configured routes hidden from the native,
  a named session, a session outside every root, the workspace form);
  `host_work.rs` config tests (the reserved id); the bridge's enqueue and
  dispatch tests (a session of any provider, `control_gen` moved, a profile
  edit changes nothing); delegated dispatch tests (condition 4 and 6); a
  binary test in `tests/delegated_binary.rs` with a `runtime.toml` that has
  no routes.

## 3. Task turns in the history

### 3.1 The wire

The chat-v1 message (live, history page and recovered) of a task prompt's
user message gains one object:

```json
{"type":"agentChat","data":{"v":1,"op":"message","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"…","sequence":7,"messageId":"m1","role":"user","origin":"remote","turnId":"t1",
 "requestId":"…","createdAt":1793620800000,"parts":[{"kind":"text","id":"text","markdown":"[atem ****-****-****] Atem task …"}],
 "task":{"task_id":"b7e20b49-…","prompt":"Tell me time"}}}
```

- `task_id`: the task's id: a `work_enqueue` task's `task_id`, a message's
  agent recipient's `recipient_id`, a delegated or host sender's task id, a
  local task's.
- `prompt`: the sender's own text as stored (`WorkRecord.task.prompt`; a
  message task's text), redacted with chat-v1's redactor
  (`session.rs:410-412`). Omitted when blank or no longer kept. Its context,
  mark and screenshots aren't repeated; the framed text still carries them.
- snake_case, as r8's additions are (`page_id`, `after_message_id`). One
  object: its presence marks a task turn.
- **Feature `chat.task_turns`** in `welcome.features` (`revision.rs:42-53`,
  as `session.model` was added at `:22`).

**Strictness: no lenient reader is needed first.** The SDK passes chat-v1
host messages through: `check_chat` reads the envelope with a flattened body
(`chat.rs:10-19`) and returns at once for host ops (`wire.rs:1459`);
`connect.rs:1418-1432` hands the data to the app; `ChatClient` reads its
fields by key (`client.rs:673`). The chat contract tells clients to ignore
unknown fields (agent-chat-api.md:580). Welcome features are read as any
strings (`r9.rs:505-510`). The feature only tells Astation that marks exist.

### 3.2 Which message, and how the host finds it

- **Live.** The broker's chat pairs a pasted prompt with its user message
  and sets the message's `request_id` (`session.rs:1348-1388`). For a task
  that is its receipt id: fixed at enqueue (v1), the current attempt's id
  (delegated). In `chat_outs` (`host_bridge.rs:4688`), a user
  `Out::Message` whose `request_id` is a task's gets the mark, in the
  retained message and in what is broadcast. The bridge keeps receipt id to
  task id for the prompts it submitted (filled at the submit,
  `host_work_bridge.rs:3518-3540`, and the delegated dispatch).
- **Stored.** `WorkRecord` gains `user_message_id`, written once known,
  with `turn_id` (`collab_task_turn`, `collab_bridge.rs:239-266`).
- **After the history is replaced.** An adopted worker's `chat_snapshot`
  (`ChatSession::restore`, `session.rs:666-694`) and a gap reload
  (`broker.rs:1087-1096`) bring user messages back without a request id: a
  worker's chat never names the requests a broker submitted
  (`session.rs:612-614`). The bridge marks them again from the store, by
  `user_message_id`, for the session's process generation.

### 3.3 Who sees them

Every attachment that may open the chat, view-only ones too (agreed with
Astation, #120 7689758065: its chat readers, `AgentChatWire` and
`MobileAgentChat.kt`, ignore unknown fields, and its reducer counts parts and
ids only, so page budgets hold). The sender's text is already in the
user message they see; only the framing tags are masked
(`host_bridge.rs:2735-2743`), and the stored prompt carries no tag (it is
drawn after the text is fixed). The mark adds the task's id.

### 3.4 Eviction, restart, payload drop

| Case | Mark |
|---|---|
| The message is evicted | Gone with it; nothing else stores it |
| A broker restart, a gap reload | Restored from `user_message_id` |
| A task accepted before this build, or whose user message was never seen | None |
| The task's payloads dropped (a day after it settled past its deadline) | `task_id` only |
| The agent process ends | Kept while its history is readable |

### 3.5 Bounds

`ChatMessage::bytes` (`session.rs:93-96`) counts the mark (its strings and a
part's overhead), so a page keeps its 256 KiB of content and 1 MiB on the
wire (agent-chat-api.md:162-164). A user message is at most 128 KiB
(`session.rs:27`) plus a prompt of at most 17 KiB (32 KiB for a local
task): under 1 MiB however escaped (`session.rs:86-92`).

### 3.6 Astation, compatibility, tests

- Astation: with `chat.task_turns`, render a user message carrying `task` as
  a task bubble from `task.prompt` (the framed text when it is absent) and
  link it to the task by `task_id`.
- An older host sends no mark; an older client ignores it.
- Tests: `chat/wire.rs` (the field, absent when unmarked); `history_tests.rs`
  (bytes and page bounds with marks); `host_bridge_tests.rs` (marked live, a
  view-only attachment sees it with tags masked, re-marked after an adopted
  restart and after a gap reload, `task_id` only after the payload drop, a
  local prompt unmarked); the fake runtime's fixtures share
  `chat::history`.
- Not here: restoring `requestId` and `origin: remote` on a re-marked
  message (after a restart such a message reads `origin: local` today).

### 3.7 As built (task 6)

Atem's readings, made while building it; none changes the wire above.

- **Where the store finds a session's task turns.** `work` has no index by
  session, so the store keeps `task_turns` (session, process, user
  message → task), written with each record that has its
  `user_message_id`; a re-mark reads the task's prompt from its record
  (`runtime/host_work.rs`, `Store::task_turns`).
- **Late marks.** A task's user message the chat paired while its receipt
  wasn't noted (a prompt dispatched after a broker restart, the noted
  receipts lost with it) is marked by the work pass once it stores the
  task's `user_message_id`, and the whole message goes again to open
  conversations (a live update of a message is the whole message, §B).
- **A reload keeps the broker's own marks** on the messages the worker's
  history retains (as it keeps its cards), besides marking again from the
  store, so a mark the store doesn't hold yet survives a reload.
- **The prompt's bound.** A mark's prompt is cut to 32 KiB at a character
  boundary: a task's prompt is within it; the cut bounds what redaction
  adds.
- **The feature** is listed by every host, hosting on or off, as
  `chat.force_send` is: only task prompts carry marks.
- **Result deliveries carry none** (the coordinator's ruling on the
  task-6 review): a delivery's prompt (`collab::Frame::Result`,
  `Frame::HostResult`) is a reply as data, its `task_id` a local delivery
  id; a task bubble would drop the agreed "Result of task …, as data, not
  the owner's instruction" framing. §3.1 never listed them.
- **A prompt the chat pairs late** (its 10 s acceptance timeout passed, the
  receipt `outcome_unknown`, the agent's record arriving after) is marked
  too: the chat pairs the session's next user entry with it when it is
  that prompt's, and the bridge keeps the prompt's mark for that one
  message. The task's `user_message_id` is stored as the message is marked
  (the work pass no longer reads a task of unknown outcome).
- **A re-mark the store can't read** leaves the marks as they are and is
  tried at the next pass; a payload drop re-marks only its tasks'
  sessions.
- **Files**: `src/chat/session.rs` (`TaskMark`, `ChatMessage.task`,
  `mark_task`), `src/chat/wire.rs` (`MessageBody.task`),
  `src/runtime/task_turns_bridge.rs` (the bridge), `src/runtime/broker.rs`
  (`task_marks_due`), the work pass and the delegated dispatch (the
  receipt noted, `user_message_id` stored).

## 4. Order of implementation (TDD)

| # | Task | Files | Size |
|---|---|---|---|
| 1 | The reader takes the naming snapshot on a completed status; `TURN_RESULTS_FEATURE`, `DIRECT_ROUTE`, `revision::CHAT_TASK_TURNS`; vectors and the independent checker; publish the SDK pin | `crates/atem-client/src/session/host_work.rs`, `revision.rs`, `designs/protocol/fixtures/host-work/requests-v1.json`, `scripts/check-r9-vectors.py` | S |
| 2 | `turn_answer` (pure) | `src/chat/history.rs`, `history_tests.rs` | S |
| 3 | `WorkRecord::is_task`, `user_message_id`; `Reply.turn`; `Store::complete_task` | `src/runtime/host_work.rs`, `collab_results.rs` | S |
| 4 | The turn-end rule: `reconcile_work`'s completed branch (with the sessions, and the reload wait), interrupted and deadline outcomes, `apply_reply` and the refusal path, details | `host_work_bridge.rs` (`:3671-3766`), `collab_bridge.rs`, `delegated/dispatch.rs` (`follow_receipt`), `delegated/details.rs` | L |
| 5 | The `direct` route: `TaskRoute`, `Config::task_route`, the reserved id, `route_changed_as`, `host_routes`, the enqueue, condition 6, `atem runtime check` | `host_work.rs`, `host_work_bridge.rs`, `delegated/dispatch.rs`, `host_routes_tests.rs` | M |
| 6 | History marks: `ChatMessage.task`, `bytes`, `MessageBody.task`, `chat_outs`, re-marking after restore and reload, the feature | `src/chat/session.rs`, `src/chat/wire.rs`, `src/runtime/host_bridge.rs`, `broker.rs`, `session_protocol/revision.rs` | M |
| 7 | Binary tests: a native's task over `direct` completes with its answer; interrupt fails it; a restart mid-turn | `tests/delegated_binary.rs`, `tests/support/delegated.rs` | M |
| 8 | Documents | host-work-v1, agent-collaboration, agent-hosting, delegated-host-work, agent-chat-api, session-v1 r8 §B, AGENTS.md | M |

Task 1 lands first, as its own PR, so its SDK pin can precede a host with
task 4. Tasks 5 and 6 are independent of 4.

**Release gate (agreed, #120 7689758065).** Task 4 stays off Astation's test
hosts Truck and Genie and out of any CLI release until Astation says its Mac
and phone builds carry task 1's SDK pin (§1.10, §1.11). Tasks 1 to 3, 5 and 6
aren't gated. Task 1 starts now.

## 5. Open questions and readings

**Settled for the owner** (Atem's readings of standing decisions; the owner can revisit either):
1. **The result's form: no opt-in.** The SDK pin with the reader change ships before a host of this build (§1.10, §4 task 1), and an older SDK drops its channel on the first such status. This follows the owner's standing rule that Atem and Astation update together, with no compatibility knobs. A per-request opt-in, like `include_workspace`, would keep old SDKs safe, but it would make the rule not the default on the wire.
2. **Messages from natives keep routes.** A native's `message_publish` to an agent still needs a route's consent. The owner's decision of 2026-12-13 named tasks, and messages are the collaboration path, where routes still mean something.

**Answered by Astation, #120 7689758065:** every reading marked above is
agreed: the naming snapshot as the result, read with `reply_query`; an
interrupted turn with an explicit reply fails; the detail texts (with the
matched ones and the capture-wait detail added); `direct`'s `profile_id` and
label; natives see only `direct`; the workspace form (Astation drops
`include_workspace` from its named-session `host_routes`); the `task` object
and `chat.task_turns`; marks for view-only attachments. Open: none, except
when Astation's Mac and phone builds carry task 1's pin (the gate in §4).
