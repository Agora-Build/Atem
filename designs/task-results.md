# Task bundle: results at the turn's end, task turns in the history

Status: built. Agreed with Astation, #120 7689758065 (2026-12-14).

**Owner decisions, 2026-12-13 (#120 7676079373):**
- A task completes at its turn's end, with the turn's final answer as its
  result, with no opt-in. The agent needs no `atem message reply`; when it
  made one, that reply is the answer. Every task with an agent turn follows
  the rule, whoever sent it, and nobody completes a task from the sender's
  side (owner decision 2026-12-24, [messages-and-tasks.md](messages-and-tasks.md) §8).
- Task turns are marked in the history (Astation's ask 2, #120 7670670254).

## 1. Results at the turn's end

The rule, what each turn ending makes of the task and what its receipt
carries are [messages-and-tasks.md](messages-and-tasks.md) §5, §7 and §8 and
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §4 ("Results at
the turn's end", "Reply"). Here is how the host finds the answer and keeps it.

### 1.1 Which tasks

| Task | Rule | Why |
|---|---|---|
| `work_enqueue`, any channel sender (`member:`, `service:`, `browser:`) | Completes at the turn's end; its answer read with `reply_query` | The owner's decision |
| Local collaboration (`local`) | Completes at the turn's end; its answer delivered once, as data, into the sending session under the reply delivery's conditions (its return grant), else kept and shown by `atem message status` | Same |
| Host senders' tasks (`host:`) | Completes at the turn's end; its answer the task's one result, sent back to the sending host (§11.5), which delivers it into the sending session | Same |
| A result delivery (a reply carried into the session that sent its task) | No task with an answer: its turn's end settles it, nothing captured, nothing sent back | It carries an answer, it asks for none |

The host tells a result delivery from its record: a `local` task that a
reply's delivery names (`collab_results::delivered_by`), or another host's
reply's (`results_back::delivery_of`).

The prompt needs no change. A remote sender's task has no closing line, so
its agent is never asked to reply; one sent on this host keeps its closing
line (`Answer with: atem message reply <id> <text>`). Whoever sent the task,
a reply the agent makes is its answer.

### 1.3 Where the answer comes from

The receipt is the anchor. A completed prompt receipt journals the turn's
`turn_id` and `user_message_id` (session-v1 r8 §D).
The turn's messages are in the session's retained chat history, read by
`chat::history::turn_replies`, which gives the
turn's assistant messages in timeline order (cards left out), with the turn's
coverage (`turn_coverage`).

`chat::history::turn_answer(chat, turn_id,
user_message_id) -> Answer` (pure):

1. Walk the turn's assistant messages newest first, approval cards left out
   (`is_card`, `history.rs:247`). The first with text parts is the
   candidate: its `Text` parts' markdown joined with `\n`.
2. **A hole after the candidate** within the turn (a hole whose `after` is
   the candidate or a later message of the turn, or a hole at the live edge,
   `before: None`, after it; `session.rs` `Hole`): `Unreadable`. The final
   answer may be in the hole.
3. **No text in what is retained:** `None` (no answer) when the turn's
   coverage is `complete`; `Unreadable` when it is `partial` or
   `unavailable` (eviction goes oldest first, so a turn whose retained part
   has no text may have lost its last text with an evicted part).
4. **The candidate is the agent's word for an error** that ended the turn:
   `Failed`, no answer. Claude Code marks such a message in its transcript
   (`isApiErrorMessage`: a refused login, a limit, a service that stays
   down); the mark goes with the message in the worker's chat (host only,
   chat-v1 doesn't carry it). Codex's rollout says nothing of the kind.
5. Else `Text(candidate)`.

| History | Answer |
|---|---|
| The turn retained whole | its last text, or none |
| Oldest messages of the turn evicted, its last text retained | that text |
| A hole after the last retained text, or at the live edge | unreadable |
| Its last text an error the agent reported | failed |
| Nothing of the turn retained (`unavailable`) | unreadable |
| A history reload in flight for the session | the capture waits (below) |

- **A reload in flight.** When the worker's backlog dropped items, the
  broker reloads its history (`history_requested`, `broker.rs`). The capture
  waits while that session's reload is in
  flight: the task stays Working (its receipt already completed) and is
  decided at the first pass after the reload is answered or fails (a failed
  reload leaves a hole, then rule 2 or 3 decides).
- **An adopted worker's chat**: the capture also waits while a
  live worker that offers chat hasn't sent its `chat_snapshot` (after a
  restart, its chat is the broker's empty one until then; the arrival
  `reconcile_host_work` reads), so a crash between the receipt and the
  capture reads the history
  restored from that snapshot. A worker offering no chat, one gone and one
  whose agent ended send none, and are never waited on: a worker adopted
  after its agent exited sends no snapshot, so a capture a crash cut off
  there leaves its task Paused, `answer not read`.
- **The wait is bounded by the task's expiry** (Atem's reading,
  for Astation's agreement): past it (on `D`), a history still settling isn't
  read (while a reload is in
  flight it may lack the turn's last text, so an older one would pass for
  the answer): the task is Paused, `answer not read`. So a worker that never
  answers holds neither the task nor its session past the task's expiry.
- **Chat not available.** A task is dispatched only to a session with chat
  that is `ready` (`delegated/dispatch.rs`), and a prompt receipt without
  chat is rejected. A chat withdrawn or an agent that exited mid-turn leaves
  the turn `unavailable` or the receipt `outcome_unknown`: Paused, `answer not
  read` or `needs a decision`.
- **Late content.** chat-v1 says a late `message` for an ended turn is
  possible. The adapters read the log before a tick's turn end, so the final
  text precedes `complete`. A message that still comes later is in the
  history, not in the reply.

### 1.4 The redactor and the 16 KiB cut

- chat-v1 redacts at ingestion: assistant parts (`redact_part`,
  `session.rs:474-489`) and user messages (`session.rs:491-499`), with
  `redact` (`session.rs:410-412`). The capture applies `redact` again (it is
  idempotent on `[redacted]`).
- Control characters other than newline and tab are dropped: the reply's
  reader refuses them (`host_work.rs:1353-1368`).
- Then the text is cut to `MAX_REPLY_TEXT_BYTES` (16 KiB,
  `host_work.rs:68`) at a character boundary (`truncate_at`'s rule,
  `session.rs:463-472`), with no marker. A text blank after this is no answer.
- The live framing tag is no concern: the turn is over and the next prompt
  draws a new tag (host-work-v1 §4, "Rendering").

### 1.8 Storage, retention and explicit replies

- **The automatic answer is a `results` row**, the shape `atem message reply`
  writes (`collab_results.rs`): `Reply{binding{task_id, session_id,
  process_gen, turn_id}, text, references: [], context: []}`, `submitted` at
  once (`ResultRow::new`). An internal flag
  `turn: true` marks it; it is never sent.
- **One transaction.** `Store::complete_task(record, reply)` writes the
  row and the task's Completed in one `BEGIN IMMEDIATE`. A crash before it
  leaves the task Working and the next pass decides again.
- **Retention.** A task's reply is kept 30 days after the task settles, in
  the 64 MiB budget, past the day its other payloads go.
- **An answer owed to another host** goes back in the task's Completed
  receipt (host-work-v1 §11.5).
- **A local task's automatic answer** is delivered as its agent's reply is:
  once, as data, into the sending session while its return grant is live;
  else it is kept, and `atem message status` shows it. Completing the task doesn't end its return grant.

**Explicit replies.** The agent may still run `atem message reply` during
the turn (`collab_reply`, `collab_bridge.rs`).

| Explicit reply at the turn's end | Task |
|---|---|
| `submitted` | Completed with it |
| `publishing` | Working, its agent free. Once published, Completed with it; at its expiry Cancelled, `expired`, and the reply refused. Refused for good: the automatic answer replaces it (a refused row is replaceable), read from the history then |
| `refused` | The automatic answer replaces it; Completed |
| None | The automatic answer, or none; Completed |

- `apply_reply` (`collab_bridge.rs`) is the one hook every reply
  transition calls (submit, publish, refuse, reconcile). The refusal path also
  reads the history, so it runs in the bridge, not in `apply_reply`. When
  that history is still settling (§1.3), the next pass reads it, and the task
  holds its session again until it is decided.
- After the task completed, `atem message reply` for it is refused: a
  completed task takes no reply (`takes_reply`, `collab_bridge.rs`).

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

- `task_id`: the task's id.
- `prompt`: the sender's own text as stored (`WorkRecord.task.prompt`),
  redacted with chat-v1's redactor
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
  that is its current attempt's id. In `chat_outs` (`host_bridge.rs:4688`), a user
  `Out::Message` whose `request_id` is a task's gets the mark, in the
  retained message and in what is broadcast. The bridge keeps receipt id to
  task id for the prompts it submitted (filled at the submit).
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
| A task whose user message was never seen | None |
| The task's payloads dropped (a day after it settled past its expiry) | `task_id` only |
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
  (the work pass no longer reads a Paused task whose turn is over).
- **A re-mark the store can't read** leaves the marks as they are and is
  tried at the next pass; a payload drop re-marks only its tasks'
  sessions.
- **Files**: `src/chat/session.rs` (`TaskMark`, `ChatMessage.task`,
  `mark_task`), `src/chat/wire.rs` (`MessageBody.task`),
  `src/runtime/task_turns_bridge.rs` (the bridge), `src/runtime/broker.rs`
  (`task_marks_due`), the work pass and the dispatch (the
  receipt noted, `user_message_id` stored).
