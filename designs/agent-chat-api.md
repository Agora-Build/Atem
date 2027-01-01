# Building on Agent chat

A developer guide for clients of Atem's agent chat: Astation's native chat, a
mobile app, a Discord-style bot, a headless tool. It tells you what to send,
what you get back and what to do when something goes wrong.

This is a guide, not the contract. The contracts are
[protocol/atem-session-v1.md](protocol/atem-session-v1.md) (its appendices "r8"
and "r9" win over the text before them) and
[agent-chat-host.md](agent-chat-host.md), the host's side of chat-v1.
[protocol/README.md](protocol/README.md) lists the protocols and says where their
tests run. The message types are in `src/chat/wire.rs`.

## 1. Model

```
agent process (claude / codex, in an atem worker)
   └─ session  ses-xxxxxxxxxxxx      the original agent process and its conversation
        ├─ terminal-v1               canonical screen (not covered here)
        └─ chat-v1 conversations     up to 8 views of the same session
Atem runtime (host) ── Atem's link ── relay ── your client
                       (your atem-ch1 channel, end to end, rides it)
```

- **Session** = one original agent process the user launched with
  `atem agent launch`, or a client launched from one of the host's profiles. Chat never starts another agent or session. The session
  id is `ses-` + 12 base32 characters and is also the chat `agentId`.
- **Conversation** = a client's view of a session, named by your own
  `conversationId` (1-128 bytes). It holds no state of its own: closing it
  loses nothing, and the session keeps running with no conversation open.
- **Generation** = the agent process (`process_gen`, a UUID). Every chat event
  carries `generation` and a per-conversation `sequence` (1, 2, ...). A restart
  is a new generation.
- **Messages** have `messageId`, `role` (`user`/`assistant`), `turnId`,
  `createdAt` (unix ms), `parts`. User messages carry `origin`: `local` (typed
  in the terminal) or `remote` (a chat/session-v1 prompt, then also with
  `requestId`). The user message of a task's prompt also carries `task`
  (feature `chat.task_turns`, section 2.2).
- **A `!` command** is a user message with `command: true` and the text `!…`; what
  it printed is one more part of it, `{"kind":"output","id":"output","text":"…",
  "exit_code":0}`. `text` is plain (line breaks and tabs only), stderr after
  stdout where the agent keeps them apart, without credentials' values, and at
  most 16 KiB: of a longer one the middle is cut, with a line that says how much
  is missing. It is empty when nothing was printed. `exit_code` (0 to 255) is
  there only where the agent says it. Without the part the host doesn't know the
  output.
- Content comes from the agent's own session log (Claude transcript, Codex
  rollout), never from the screen. Atem never infers "done" from silence.
- Chat rides your channel's session-v1 attachment. The channel is end to end
  (`atem-ch1`, authorized by the account's device list); the relay
  only routes its envelopes over Atem's one outbound link.

Envelopes:

```json
{"type":"session","data":{"v":1,"op":"…","id":"<uuid>", …}}
{"type":"agentChat","data":{"v":1,"op":"…","conversationId":"c1","agentId":"ses-aaaaaaaaaaaa", …}}
```

Unknown fields are ignorable everywhere; new fields are always optional.

## 2. Lifecycle

### 2.1 Attach and discover

1. Open your `atem-ch1` channel (session-v1 R9.7, R9.8; `atem-client` does
   it for you): its `hello` is the handshake's `finish` and carries
   `"revision": 9`, its proof and the device-list carriage. A `hello`
   without `revision: 9` gets `error{code:"unsupported_version", revision: 9}`
   as the channel's first record and no attachment. No host welcomes a
   clear `hello` on Atem's link, outside any channel (v0.9.0, #128): on a
   link Astation authenticated it gets `error{code:"unsupported_version",
   revision: 9}`; on a link that has only proved its route (R9.7b) it is
   dropped with no reply, so don't wait for one. A host with no device list
   pinned admits no channel at all. Each channel gets its own attachment
   (`attachment_gen`) and `controller_session`, and holds no lease.
   `welcome` (the first record) has `revision: 9`, `features` (r8's nine:
   `chat.history_end`, `chat.history`, `chat.lookup`, `chat.coverage`,
   `receipt.result`, `approval.session_rules`, `approval.card_reason`,
   `chat.send_acquire`, `approval.lease_free`; r9's `membership.carry`,
   `push.sealed`, `approval.seen`, `grant.revoke`, `recovery.wait`; and
   host work's while hosting is on; use only what is
   listed), `account_id`, `atem_device_id`, `host_trust_gen`, `runtime_gen`,
   `controller_session`, `attachment_gen`, `principal`, `client_kind`
   (`native`, `service`, `browser`), `permissions` (`view`, `control`),
   `scope` (a service's or browser's), `head`, `pending_recovery`,
   `channel_id`, `authorization_ms_left`, `server_time` and `verifier`.
   Refuse a `welcome` without `revision: 9` (`atem-client` does).
   Only an attachment with `control` can submit, answer approvals or see
   approval cards. r8's messages run unchanged inside the channel; a
   `hello` there is no request (`error{code:"invalid_request"}`, nothing
   else): to start over, open a new channel.
2. `list` -> `sessions`, then `session_changed` events (`seq` per attachment;
   a gap or lower `runtime_epoch` rules are in session-v1 section 4).

```json
{"session_id":"ses-abcdefghijkl","process_gen":"22222222-2222-4222-8222-222222222222",
 "provider":"claude","cwd_label":"Atem","state":"running","activity":"ready",
 "activity_since":1760500000000,"controller":null,
 "capabilities":["terminal-v1","chat-v1"],"created_at":1760490000000}
```

A host listing `session.last_message` adds the session's newest message
with text or files (files alone preview their names) as your chat history shows it (omitted while there is none):
`"last_message":{"message_id":"…","role":"assistant","at":1760500100000,"preview":"All 42 tests pass."}`.
`preview` is one line of plain text, at most 160 Unicode scalar values cut
back to a whole character (add your own ellipsis); a remote prompt reads as
its sender's text (Atem's framing lines and Claude Code's own notes left out),
and a command as it was sent, never what it printed. A message of tool use
only and an approval card, pending or final, never count: they move
neither `message_id`, `at` nor the preview, and send no update, so a
working agent's tool steps don't mark a chat unread (`activity` shows it
working; agreed with Astation, #120 7689564172). A message that gains its
first text later counts from then, with its first `at`. It is per viewer:
a prompt's framing tags masked without `control`; credentials redacted. It
changes only when a message with text is final, so it never streams. Key
unread state by `(session_id, process_gen, message_id)`: `message_id` is the
id chat history gives the message, and ids start afresh with a new
`process_gen` (session-v1 section 4).

Show chat for a session only when `capabilities` contains `chat-v1` (per
descriptor, not per provider). Codex has it only when the user allowed Atem's
Codex hooks; without it, a prompt is `rejected` with "chat is not available
for this agent; use the terminal".

Every message that targets a session carries a `binding`:

```json
{"target":{"account_id":"account-a","atem_device_id":"host-a","host_trust_gen":1,
           "session_id":"ses-abcdefghijkl","process_gen":"22222222-…"},
 "attachment_gen":"33333333-…","lease_epoch":7}
```

`lease_epoch` is present on mutations under your lease (a submit without
`acquire`, `renew`, `release`, terminal input) and absent on reads (`open`,
`history`, `close`, `receipt_query`), on `acquire`, on an acquiring Send and
on approval answers and rule revokes (ignored if sent). A mismatch of
anything else is `stale_target`: re-list.

### 2.2 Open a conversation

```json
{"type":"agentChat","data":{"v":1,"op":"open","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

Reply, in order: `opened` (sequence 0), the newest page as
`message{history:true}` events, then a sequenced `history_end`, then a
`waiting` for each message that waits (section 2.3).

```json
{"v":1,"op":"opened","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"22222222-…","sequence":0,
 "status":{"state":"ready","since":1760500000000},
 "unavailable":["streaming","reasoning"],"approvalRules":[]}
{"v":1,"op":"message","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"22222222-…","sequence":1,"messageId":"m1","role":"user","origin":"remote",
 "turnId":"t1","requestId":"4444…","createdAt":1700000000000,
 "parts":[{"kind":"text","id":"p1","markdown":"run the tests"}],"history":true}
{"v":1,"op":"history_end","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"22222222-…","sequence":2,
 "page":{"selector":"newest","count":1,"content_bytes":120,"wire_bytes":640,"end":true,
         "coverage":"complete","oldest_retained":"m1","truncated":false,"holes":[]}}
```

- A conversation is **one ordered stream**: pages and live events share its
  `sequence`, and a page is built in one host step, so nothing of that
  conversation comes between its envelopes. Keep per `messageId` the version
  with the highest sequence (a message that grows is sent whole again and
  replaces the earlier version); a page never replaces a newer version. Pages carry whole messages.
- Older pages and lookups:

```json
{"type":"agentChat","data":{"v":1,"op":"history","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"22222222-…","page_id":"p7","before":"m40",
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

  Exactly one selector: `before` (a retained `messageId`; the page ends just
  before it), `turn_id`, `request_id` (the turn whose user message carries
  it) or `next` (the token from the last `history_end`). `page_id` is yours
  (1-64 bytes `[A-Za-z0-9._:-]`) and comes back on every page message and
  the `history_end`. The reply is `message{history:true, page_id}` then
  `history_end{page_id, page}`, all sequenced.
- Bounds per page: 50 messages, 256 KiB of content, 1 MiB serialized
  (`history_end` included). `newest`/`before` go backwards (each page lists
  its messages oldest first; `next` continues with older ones); `turn_id`/
  `request_id` go forwards from the turn's oldest retained message to its
  newest one when the first page was taken (later messages of the turn come
  live). `end: true` means the selection is exhausted (no `next`).
- `next` is opaque and bound to this attachment, conversation, session,
  process, selector and history snapshot. Used elsewhere, altered, after
  the history was reloaded or evicted past it, or after a runtime restart:
  `error{code:"stale_target", page_id}`; start a new selection. A `before`
  Atem no longer retains is `stale_target` too. A lookup with nothing
  retained is an empty page (`count: 0`, `end: true`, `coverage:
  "unavailable"`).
- Field errors (no selector, two, a malformed value) are
  `error{code:"invalid_request", page_id}` (the `page_id` only when it was
  valid), sequenced; nothing resets. More than 8 valid `history` requests a
  second per conversation is `busy`.
- **Coverage.** `page.coverage` is `complete`, `partial` (some of the
  selection was evicted or lies in a hole) or `unavailable`.
  `truncated: true` once anything of this process's history was evicted
  (500 messages / 8 MiB); `oldest_retained` names the oldest retained
  message. `holes: [{after_message_id, before_message_id, count?}]` are gaps
  inside the retained timeline (≤ 16, then `holes_more: true`). Show them;
  never reopen because of them. Without `control` you never see card ids
  here: holes are named by the messages you can see, a hole before
  everything you can see is reported as `truncated: true` instead, and
  `oldest_retained` is the oldest one you can see; a `before` naming a card
  is `stale_target`.
- `open.before` and `open.generation` (the 2026-10-17 paging form) are
  removed: `error{code:"unsupported_version"}`, nothing opened or reset.
  There is no `status.page` marker any more.
- `open` on an open conversation resynchronizes it: a new `opened` at
  `sequence` 0 and the newest page; replace your cache.
- `opened.unavailable` lists what this agent's chat can't provide:
  `streaming` (no partial text), `reasoning`, `error_details` (no model/API
  error behind a failed turn). Hide the matching UI. Unknown names are
  ignorable.
- `opened.waiting` lists the request ids of the messages that wait for the
  agent (section 3.2), in their order; it is left out when none waits.
- `opened.approvalRules` lists the session's active Atem session rules
  (`[{rule_id, label, scope}]`, section 5.5); `[]` without `control`.
- Approval cards (messages with an `approval` part) appear in history and live
  only for attachments with `control`.
- **Task turns** (`chat.task_turns`; agreed with Astation, #120 7689758065):
  the user message of a task's prompt carries
  `"task":{"task_id":"b7e20b49-…","prompt":"Tell me time"}`, live, recovered
  and in every page, for view-only attachments too. `task_id` is the item's
  id (a `work_enqueue` task's `task_id`, a message's id, the same for each
  agent that took it, a host sender's item's, a local one's; a result
  delivery, a reply delivered as data, carries none); `prompt` is the
  sender's own text, redacted, without Atem's framing, absent when blank or
  no longer kept (a day after the task settled past its deadline). The
  message's text stays the framed prompt. Show such a message as a task
  bubble from `task.prompt` (the framed text when it is absent), linked to
  the task by `task_id`. The mark counts in `content_bytes`. After a broker
  restart the host marks the adopted history again (such a message then
  reads `origin: local`, without `requestId`); a task turn whose user
  message the host never saw carries none.
- **Commands**: the user message of a `/` command sent from a device
  (section 3.7) carries `"command": true` and a `turnId` of its own; that of a
  `!` command (section 3.8) `"command": true` and its turn's `turnId`.
- If chat is not available for a running session the answer is
  `error{code:"busy", text:"chat is not available for this agent: <reason>"}`
  and no conversation. An exited agent's history stays readable.
- A ninth open conversation closes the least recently opened one with
  `close{reason:"evicted"}`.

### 2.3 Live events

All carry `generation` and `sequence` (apply only `last + 1`):

| op | fields |
|---|---|
| `message` | the message above (a new user or assistant message, or a later version of one, always whole: replace what you had for that `messageId`) |
| `status` | `state` (`ready`/`working`/`waiting`/`unknown`), `since`, optional `detail`, `menu: true` while a menu of the agent's is open (section 3.7; `opened` has it inside `status`), `waiting: {n, reason}` while messages wait (how many, and what the agent does meanwhile: `task`, `typing`, `approval`, `question`, `menu` or `agent`; not the state `waiting`, which is an open permission prompt), in it `anyway: true` when `send_anyway` is possible (section 3.2); re-sent at once when one of them changes, and every 15 s with the original `since` |
| `waiting` | `requestId`, `text`, `files` (as in `message`, absent when none), `at` (Unix ms, when the host took it): a message waits. One for each after the open's `history_end`, and one whenever another is kept |
| `waiting_gone` | `requestId`, `outcome`: it no longer waits. `given`: written to the agent, its `message` follows; `cancelled`: somebody took it back; `not_sent`: any other reason (ask for the receipt when it is yours, section 3.5, and put the text back into the box). At the session's end it comes before `close` |
| `cancel_result` | `requestId`, `outcome` (`cancelled`, `given`, `unknown`): the answer to your `cancel` (section 3.2), after the `waiting_gone`; only to you |
| `send_anyway_result` | `outcome` (`done`, `not_possible`), optional `draft` (`back`: the typed text is in the input again; `set_aside`: a key brings it back, Ctrl+S in Claude Code, Up in Codex): the answer to your `send_anyway` (section 3.2); only to you |
| `accepted` | `requestId`: your prompt reached the agent; `lease{lease_epoch, ms_left}` when your submit carried `acquire` (section 3.2) |
| `history_end` | `page_id` (absent on the open's page), `page` (section 2.2) |
| `coverage` | `oldest_retained`, `truncated`, `holes` (≤ 16, `holes_more`): sent after a burst of agent output was reloaded and something stayed missing |
| `complete` | `turnId` (none for a command, section 3.7), optional `requestId`, `outcome`: `interrupted` when the turn ended interrupted (Esc, a deny at the agent's prompt, Codex's `turn_aborted`), else `done`; for your own submit it comes from the receipt, whose `detail` keeps the outcome, so a duplicate after a broker restart says the same |
| `error` | `text`, optional `requestId`, optional `page_id` (a history request's), and `code` on host-made errors: `rejected`/`outcome_unknown` (your submit's receipt), a session-v1 admission code (`stale_target`, `stale_lease`, `lease_held` with `controller{controller_session, lease_epoch}` and the text "another controller holds this session", `forbidden`, `session_closed`, `busy`, `paused`, ...), `invalid_request` (a field rule), `unsupported_version` (malformed or removed message), `busy` (open without chat, too many history requests). The chat's own notices (agent restarted, conversation switched, chat withdrawn) have no `code` |
| `rules` | `approvalRules`: the whole list of active Atem session rules, when it changed (conversations with `control` only) |
| `close` | the conversation ended; `reason`: `switched`, `withdrawn`, `restarted` or `evicted` (not sequenced) |
| `message{history:true, after_message_id}` | a message recovered after a burst of agent output was reloaded: place it after `after_message_id` (`null`: no retained message precedes it); the key's presence marks it as recovered |

`complete` means the execution turn ended, not that nothing more can arrive: a
late `message` for the same `turnId` is possible. Accept it.
Message parts (`kind`):

```json
{"kind":"text","id":"p1","markdown":"CommonMark, no raw HTML"}
{"kind":"tool","id":"p2","name":"Bash","summary":"npm test"}
{"kind":"approval","id":"approval","approval_id":"8888…","tool":"Bash","summary":"npm test",
 "always_rules":[{"rule_id":"r-npm-test","label":"Bash(npm test:*)","scope":"this project"}],
 "state":"pending"}
{"kind":"approval","id":"approval","approval_id":"9999…","tool":"Bash","summary":"npm test",
 "always_rules":[],"state":"auto_allowed","rule_id":"s-0123456789abcdef"}
```

The `name` of an MCP server's tool is `mcp__<server>__<tool>`. Codex may name one a
little differently on the approval card (a connector's tool, a very long name).
Its `summary` in a tool part is what the call asks: the first text that isn't blank
under `query`, `q`, `search`, `question`, `prompt`, `text` or `url`, in the input or
in an object of a list there (`queries[0].query`), else the input as one line of
JSON. What the server answers is never sent. Codex records a call once it is over,
and its part comes then.

Claude's questions and plans come as approval parts with `questions` or `plan`,
and an answered question with `answers` too (section 5.6).

An approval part may also carry `reason` (every final card, r8
`approval.card_reason`: the `approval_closed` reason, e.g. `answered_remote`
on an `allowed` card), `rule_id` (an `auto_allowed` card: the Atem
session rule that allowed it) and `note` (for example on an `allowed` card
whose session rule wasn't kept: "allowed once; the rule wasn't kept: this
session already holds 32 rules").

(`approval_id` and `always_rules` keep snake_case inside `parts`; envelope
fields are camelCase.) Messages are capped at 131 072 bytes (a truncation part
marks the cut). Text and summaries pass the credential redactor.

### 2.4 Close, reopen, and what ends a conversation

| Event | What you get | What to do |
|---|---|---|
| You send `close` (with or without `binding`; without it, your attachment's own conversation of that id closes) | nothing | -- |
| Your channel ends (Atem's link drops or Astation re-authenticates it, its lifetime ends, or a fence ends it) | all your conversations close, leases end, pending replies are dropped | a new channel, `list`, `open` again |
| A `hello` inside your open channel | `error{code:"invalid_request"}`, nothing else (the channel and its attachment stay as they were) | none; to start over, open a new channel |
| Link/broker restart (new `runtime_gen`) | all attachments and leases invalid | same; receipts stay queryable |
| Agent restarted | `error` "the agent was restarted; reopen the chat", then `close{reason:"restarted"}`; new `generation` | open again, expect new history |
| Another session resumed inside the agent (`/resume`, Codex `/new`) | `error` "the conversation was switched; reopen the chat", `close{reason:"switched"}`; same `generation` | open again; the earlier turns are history only |
| Agent exits | status `unknown`, errors to open conversations, generation retired | history stays readable |
| Chat withdrawn (log format changed) | `error`, `close{reason:"withdrawn"}`; descriptor loses `chat-v1` | fall back to the terminal view |
| Atem dropped chat items before they reached the runtime (a huge burst of agent output) | the runtime reloads the worker's history and sends what was missing as `message{history:true, after_message_id}`; if something stays missing, a `coverage` event with the hole; no `error`, no `close` | keep consuming; show the hole |
| Ninth conversation opened | `close{reason:"evicted"}` for the oldest | -- |

A new `open` always restores status and the newest page. Reopen only on a
sequence gap, another `generation`, a fenced attachment or a `close` with a
`reason`; truncation, holes and `coverage` events never need one. Atem keeps
the newest 500 messages / 8 MiB per agent process.

## 3. Sending prompts

### 3.1 Lease

Control is one lease per session, 15 s long, held by one attachment.

```json
{"type":"session","data":{"v":1,"op":"acquire","id":"<uuid>","binding":{…no lease_epoch…},"takeover":false}}
```

Reply `lease{binding (with lease_epoch), ms_left}`. A chat Send can take the
lease with its prompt instead (section 3.2). Renew every 5 s (`renew`),
never after your own monotonic estimate of expiry (compute the deadline from
the request's send time + `ms_left`). `lease_held` means someone else has it (it names `controller`);
`takeover:true` (needs `control`) takes it and moves the other holder to
viewer. Local typing on the host revokes any remote lease
(`lease_changed{reason:"local_input"}`). A renew after expiry is `stale_lease`:
acquire again. Release with `release` when done.

### 3.2 Submit

Two equivalent forms; the chat form answers in chat ops.

```json
{"type":"agentChat","data":{"v":1,"op":"submit","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"22222222-…","requestId":"44444444-…","text":"run the tests",
 "binding":{"target":{…},"attachment_gen":"33333333-…","lease_epoch":7}}}
```

```json
{"type":"session","data":{"v":1,"op":"submit","id":"<uuid>","binding":{…,"lease_epoch":7},
 "request_id":"44444444-…","kind":"prompt","payload":{"text":"run the tests"}}}
```

- `requestId` is a fresh UUID per prompt and is unique per agent session, not
  per conversation. The host computes the payload digest itself
  (sha256 of the canonical JSON payload); you never send one.
- Same `requestId` and same content: returns the recorded receipt, executes
  nothing. Same `requestId` with different content: `request_id_reused`.
- A chat submit hears back only in chat ops, never as a session `receipt`.
- **Send that acquires** (r8 `chat.send_acquire`): either form may carry
  `"acquire": true` instead of `lease_epoch`. Nobody holds the lease: the
  prompt is accepted and the lease granted to you in one step. You hold it:
  it submits under your lease (same epoch, deadline not extended). Someone
  else holds it: `lease_held` with `controller`, nothing recorded; after
  the user confirms "Take over and send", resend with the **same**
  `requestId` plus `"takeover": true` and `"expected_controller"` (the
  `controller` you were shown); a holder that changed meanwhile is
  `lease_held` again. The admitting reply (`receipt{state:"accepted"}` or
  chat `accepted`) carries `lease{lease_epoch, ms_left}`: apply it as an
  `acquire` reply sent when the submit was sent, only if that submit is
  still outstanding on your current attachment, the epoch isn't lower than
  one you saw since, and the deadline is still ahead. Only prompts acquire;
  `interrupt`, `stop` and rule revokes with `acquire` are
  `invalid_request`. A duplicate `requestId` returns its receipt and never
  acquires.
- **Messages that wait** (`chat.queue`, session-v1 form only): `"deliver":
  "queue"` beside a `prompt`, sent only when the welcome lists
  `chat.queue` (the rule for any `deliver: "X"`: the welcome lists
  `chat.X`). A ready agent runs it as any prompt. A working one gets it
  written at once: the receipt is `completed` with `detail: "delivered
  while busy"` and no `result` (show it as **Delivered**);
  `outcome_unknown` means it may not have reached the agent. One the agent
  can't take yet is kept, its receipt `accepted`, and goes by itself when the
  agent can take it: the chat gets `waiting` and `waiting_gone` (section 2.3).
  While a task of the host holds the lease, the message is taken without it: its
  receipt has no `lease`, and there is nothing to take over.
  A chat-v1 `submit` carrying `deliver` is refused `invalid_request`.
- **Taking a waiting message back**: `cancel` with its `requestId` and a
  `binding` without `lease_epoch`, in an open conversation:

```json
{"type":"agentChat","data":{"v":1,"op":"cancel","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "requestId":"44444444-…","binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

  `cancel_result` says whether the text is yours again (`cancelled`: put it
  into the box) or it was too late (`given`). An own device with `control` may
  cancel any message that waits, an integration or a browser grant only its own
  (`forbidden`). When another device cancelled yours, your receipt is `rejected`
  with `cancelled`: don't put the text back.
- **Send Anyway**: while `status.waiting` has `anyway: true`, the messages wait
  only for text that somebody typed in the terminal and didn't send.
  `send_anyway`, with the fields of `cancel` except `requestId` and none else,
  sends all that wait and puts the typed text back; `send_anyway_result` tells.
  Only an own device with `control` may (`forbidden`). The rules of both:
  [session-v1 §J](protocol/atem-session-v1.md#j-chat-messages-that-wait-chatqueue).

- **Files**: upload them first (`file_open`, then `file_put` in order until
  `ready`), then name them in the prompt: `"files": ["<file_id>", …]`, beside
  `text` in the chat form and in `payload` in the session form. The text may be
  blank then. Up to 10 files of up to 50 MB each; they need `control` and no
  lease, so upload before asking for it. Hash the file before `file_open` and
  read it from a copy, so it can't change on the way. Keep at most 4 pieces
  unanswered. After a lost connection, or 20 s without an answer, send
  `file_open` again and go on from `received`. `files_not_ready` names the
  files the host doesn't have (`file_ids`): upload those and send the same
  `requestId` again. `digest_mismatch`: the file changed, start it anew.
  `no_space`: the host is full. Cancel with `file_drop`. Files are kept for 7
  days from when the message was given to the agent; its `files` say
  `removed: true` after that. The rules: [session-v1 §6](protocol/atem-session-v1.md#files).
- **Opening a message's file** is for the account's own devices, not for an
  integration or a browser grant (`forbidden`). Each file of a `message` has its
  `digest` (SHA-256): a device that has no such file reads it with `file_get`,
  piece by piece, `view` being enough. `file_gone`: it isn't on the host any
  more, or the host can't read it; `file_changed`: the agent changed it. The same
  section has the rules.

### 3.3 Receipt states and their chat form

| Receipt state | chat-v1 | Meaning |
|---|---|---|
| `accepted`, `executing` | `accepted{requestId}` | admitted and durable (and then pasted, or kept while the agent can't take it, section 3.2); not yet seen by the agent |
| `completed` | `complete{requestId, turnId, outcome}` | the agent's turn ended; a `/` command was typed (no `turnId`, section 3.7). A `!` command's receipt says that it was typed, its `complete` that it is over (section 3.8) |
| `rejected` | `error{requestId, code:"rejected", text}` | refused with proof nothing was typed |
| `outcome_unknown` | `error{requestId, code:"outcome_unknown", text}` | may or may not have been typed (write interrupted, agent exited, restart, no acceptance in 10 s: "delivery unknown; check the terminal") |

The prompt is pasted once, as a bracketed paste plus Enter. It counts as
accepted for the agent only when its own prompt hook and its own log entry both
show the same text. Never resend after an error or timeout: query the receipt
(section 3.5).

### 3.4 Refusals (nothing is typed)

Reported as `rejected`/`error` with these texts. A message sent with `deliver:
"queue"` waits instead of being refused for a busy agent or unsent input.

| Text | Why |
|---|---|
| `the agent was restarted; reopen the chat` | `generation` is old |
| `the agent exited; start it again` | session ended |
| `prompt too long (max 32768 bytes)` | 32 768 UTF-8 bytes |
| `prompt contains control characters` | only printable, `\n`, `\t` (ESC is refused, not stripped) |
| `prompt is empty` | blank, and without files |
| `a file is no longer on this host; send it again` | it went between the prompt's acceptance and its turn |
| `the agent doesn't know this command` | a command (section 3.7) the agent refused |
| `a command is one line` | a command with a line break in it |
| `this session was started by an older Atem; reopen the session to send commands` | a command to an agent whose worker is of an older build; for a `!` command it ends `to send ! commands` |
| `the agent didn't take the command`, `Claude Code reads a \ at the end as a new line`, `Atem restarted before the command was typed` | a `!` command (section 3.8) |
| `the agent is busy; wait for the current turn to finish` | status not `ready`, or another prompt waits for acceptance |
| `the terminal has unsent input; finish or clear it there` | someone typed in the terminal and didn't send it, a command typed there (`/model`) is still open, or an Esc before the answer began put the prompt back; for a `!` command also a draft that was set aside there (Ctrl+S) |
| `type a first prompt in the terminal: Codex reports nothing before it (and Atem's Codex hooks must be trusted in its /hooks)` | Codex before its first hook (status `unknown`) |
| `cancelled` | the message waited, and somebody took it back (section 3.2) |
| `the session ended; not sent` | the message still waited then |
| `chat is not available for this agent[: <reason>]` | no `chat-v1` capability (Codex hooks off, Claude hooks inactive) |

Admission errors (not receipts) use session-v1 codes: `forbidden` (no
`control`), `stale_lease`, `stale_target`, `session_closed`, `busy` (also
"too many requests in flight", 64 per attachment, messages that wait not
counted; `20 messages wait already`; `other messages wait` for a prompt without
`deliver` or a command while any wait), `paused`
(authorization expired), `unauthorized`. In chat form they arrive as `error{requestId, code, text}`.

Codex asks some things while it reads `ready`: "Implement this plan?" and
its rate-limit prompt ("Approaching rate limits") after a turn has ended,
and a question it doesn't wait for (section 5.6) when somebody opens it in
the terminal. Any prompt's or `model` switch's Enter would answer it (on the
plan prompt, start coding). So every prompt without `deliver` (session-v1 or
chat-v1) and every `model` switch is refused `busy` at admission, nothing
recorded and the lease untouched, with `the agent is asking a question in
the terminal; answer it there, then send`; one already on its way is held at
the terminal and comes back `rejected`. Keep the text in the composer.
Codex's other questions (its `request_user_input` view, its permissions,
network-access and send-input-to-terminal prompts) and Claude's show only
during a turn and refuse only commands (sections 3.7 and 3.8).

### 3.5 Unsure? Query, do not resend

```json
{"type":"session","data":{"v":1,"op":"receipt_query","id":"<uuid>","binding":{…no lease_epoch…},
 "request_ids":["44444444-…"]}}
```

Reply `receipts` (<= 64 ids, only those bound to that exact target). Receipts
survive broker restarts and stay for 7 days after the session closed: ask about
your own requests then too, also when the session is no longer in the list. The
target names the `process_gen` they were sent to, so keep it with your copy of a
message. A session-v1 `receipt` has `request_id`, `target`,
`kind`, `state`, `detail?`, `updated_at`. A `completed` `prompt` receipt's
`detail` is the turn's outcome: `"done"` or `"interrupted"` (the same as the
chat `complete.outcome`; the journal keeps only that word, never prompt or
reply text), a `/` or `!` command's `"sent as a command"`. A prompt's also carries
`result` (r8 `receipt.result`):

```json
"result":{"turn_id":"turn-7","user_message_id":"turn-7-u","outcome":"done",
          "reply_message_ids":["turn-7-a-0001","…"],"more":true,"replies":"complete"}
```

`reply_message_ids` are the turn's assistant messages in timeline order, at
most 32 (`more: true`: fetch the rest with `history{request_id}`), without
approval cards. `replies` is the turn's coverage (`partial` when part of the
turn was evicted, lies in a hole, or an id couldn't be named). The ids are
journaled, the replies computed from the retained history each time, so
they can change. Every completed prompt carries it; the user message id stays
known after the message itself was evicted (`replies` is then `partial`, or
`unavailable` when nothing of the turn is retained). No `result` on other
receipts, nor in the one case where the agent's own turn or message id isn't a
valid id (1-128 bytes of `[A-Za-z0-9._:-]`). Work executing across a broker restart
becomes `outcome_unknown` and is never retried. Replay after a reconnect of the
same chat submit is safe because the same `requestId` returns the recorded
outcome, but the right first move is `receipt_query`.

### 3.6 Interrupt and stop

Session-v1 `submit` with `kind:"interrupt"` or `kind:"stop"` and `payload: {}`
(under the lease; these never acquire):

- `interrupt` writes Esc only while the status is `working` or `waiting`;
  completes when the turn ends (chat `complete` with outcome `interrupted`).
  In `ready`/`unknown` it completes at once with detail "no turn was running" and
  nothing written. While a menu is open it only closes that (section 3.7). With
  no turn state (no chat) it is `rejected`: "no turn state; use the terminal".
  `outcome_unknown` ("no interrupt observed") after 10 s.
- `stop` stops the agent; completes at its exit. `rejected` "stop failed", or
  `outcome_unknown` "process still running" after 10 s.

### 3.7 Commands of the agent (`/`)

A prompt whose first character that isn't blank is `/` is a command of the
agent's own; blank is white space and what shows nothing (such as U+FEFF or
U+2800; session-v1 R9.19). It is sent as any prompt is (either form, with
`acquire` where you use it), without `files` (`invalid_request`). It is one line,
typed without what is blank around it; one with a line break in it is refused (`a
command is one line`).

- **Who may.** A native device with `control`. A service or a browser grant only
  when its ops have all five of `prompt`, `interrupt`, `stop`, `launch` and
  `approval`; else `forbidden`, nothing recorded and no lease moved. Messages of
  other agents, tasks and host work never run one.
- **At once.** It is typed into the agent whether that is ready or works, or
  refused; it never waits, and `deliver` changes nothing. It is refused `busy`,
  nothing recorded, during a task (`a task is running; send when it ends`), an
  approval (`an approval is waiting; answer it, then send`), a question on the
  screen (`the agent is asking a question in the terminal; answer it there, then
  send`), an open menu (below) and while messages wait (`other messages wait`);
  and like a prompt with unsent text in the terminal or a terminal viewer in
  control, and while the agent runs a `!` command (section 3.8).
- **`/model NAME`** is the `model` submission of that name, or its refusal.
  `/model` alone opens the agent's menu.
- **Its receipt** is `completed` with the detail `sent as a command` and no
  `result` (chat form: `complete` with `outcome: "done"` and no `turnId`).
  `rejected`, `the agent doesn't know this command`: nothing is left in the
  agent's input. The host waits up to 2 s to tell the two apart; a message sent
  meanwhile waits for that. Claude Code tells of an unknown command that was
  sent while it worked only once its turn has ended: such a one is `completed`.
- **In the conversation** it is a `message` with `role: "user"`,
  `origin: "remote"`, its `requestId`, `command: true` and a `turnId` of its
  own, which is never a turn's; live, in every page, on every device.
  `/model NAME` has it once the switch was made, a refused command never. A
  command that starts work (a skill, a command of the project, `/compact`) is
  followed by that turn as usual, without a second user message. One that
  changes the agent's conversation does what it does from the terminal: after
  `/clear` the chat goes on, `/resume` and Codex's `/new` end it
  (`close{reason:"switched"}`).
- **What a command prints** (`/context`, `/status`) is on the agent's screen,
  not in the chat.
- **An open menu.** `/config`, `/model` and others open a menu that takes the
  keys. While one is open, `status` carries `menu: true` (also in `opened`),
  whatever the `state`; it is told before anything is refused for it. A
  message sent with `deliver: "queue"` waits and goes by itself once the menu is
  closed. Any other prompt, a command and a `model` switch are refused `busy`
  with `a menu is open in the agent; close it, then send`. Nothing is recorded:
  the same `requestId` may go again. One accepted before the menu opened is
  `rejected` with the same words. Work from other agents and tasks waits as
  while the agent works.
- **Closing it.** While a menu is open, `interrupt` closes it and stops nothing
  else: Escape, and again only while the agent's input box isn't back. It
  completes with the detail `the menu is closed`, also within 2 s after the menu
  closed, or is `rejected` with `the menu didn't close; use the terminal`.
- A menu that somebody opened at the terminal isn't told; it refuses a prompt,
  and makes a message wait, as unsent input does (section 3.4).

### 3.8 Shell commands (`!`)

A prompt whose first character that isn't blank (as in section 3.7) is `!` is a
shell command: the agent runs it, as if typed at its terminal, and reads what it
printed. Claude Code then answers; Codex only keeps it for the next message. What
is sent, who may send it, the owner's confirmation, every refusal with its place
in the order, and what to do after a lost connection are in session-v1
[R9.19](protocol/atem-session-v1.md) ("`!` in the chat"). The rest:

- **Only to an agent that is `ready`**, with nothing in the way: `busy`
  otherwise, with the words of section 3.4 (`the agent is busy; …`, `the terminal
  has unsent input; …`) and 3.7 (a task, also a rollback that runs next, an
  approval, a question, an open menu, messages that wait). It never waits, so ask
  for the confirmation only while `status` is `ready`. A command in the CMD tab may
  run beside it.
- **Its receipt** is `completed` with the detail `sent as a command` and no
  `result`, as soon as the agent took it; it doesn't say that the command is
  over. In the chat form that is `accepted`. `rejected` means that it never ran:
  `the agent didn't take the command`, known after a few seconds as a rule, `Claude
  Code reads a \ at the end as a new line` (a command to Claude that ends in `\`;
  nothing was typed), or `Atem restarted before the command was typed`. Atem takes
  the text out of the agent's input then; where it can't, the terminal has unsent
  input. `outcome_unknown`: the agent ended, or Atem did, before it was known.
- **In the conversation** its `message` is there at once, on every device:
  `role: "user"`, `origin: "remote"`, its `requestId`, `command: true`, the text
  as it was sent. It comes again, whole and with the same `messageId`, when the
  agent has named its turn (another `turnId`) and with what the command printed
  (the part `output`, section 1): replace what you had. Both agents write a
  command down only when it is over. Without the part the host doesn't know the
  output.
- **`status` is `working`** until the command is over and Claude's answer, if one
  comes, has ended. Then come `complete` with its `requestId`, in both forms, and
  `ready`. A chat message (`deliver: "queue"`) sent meanwhile waits, with the
  reason `agent`, until the output is there or the command was stopped, and then
  goes by itself; a `/` command is `rejected` meanwhile (`the agent is busy; …`).
- **Stop** is `interrupt` (section 3.6): `complete` with the outcome
  `interrupted`. In Claude the message then has no part. In Codex the part says
  `command aborted by user`, and a program that the command started may go on:
  Codex ends only the shell.
- **Typed at the terminal**, a command shows in the same way, with `origin:
  "local"` and no `requestId`, once it is over. One that was ended with Escape in
  Claude doesn't show at all.

## 4. Status semantics

| State | Meaning |
|---|---|
| `ready` | the agent finished its last turn and takes a prompt |
| `working` | a turn runs (prompt, tool, or Codex's own turn start) |
| `waiting` | a permission prompt is open (card, or the agent's own dialog) |
| `unknown` | Atem can't tell: before the first hook, chat withdrawn, agent exited |

- `since` is the time of the event that set it; the repeat every 15 s keeps it.
  A long `working` stays `working`.
- Process state and activity are different. The session descriptor has both:
  `state` (`running`, `exited`, `interrupted`, `recovery_required`, `closed`,
  `removed`) and `activity`. The status dot follows the process: an `exited`,
  `recovery_required` or unavailable session is not "ready", and `unknown` is
  grey, never green. Presence is not liveness.
- Delivery, activity and outcome are separate. `accepted` is delivery,
  `status` is activity, `complete.outcome` is outcome of a turn.
- Compaction turns produce no `complete`.

## 5. Approvals

When the agent asks for permission, Atem opens an approval for every
attachment with `control` (whoever holds the lease), and sends each native
member holding `control` a sealed push hint through the relay (session-v1 R9.9).
Answering needs `control`, never the lease (r8 `approval.lease_free`).

### 5.1 Cards in chat and session-v1

A chat card is an assistant message `approval-<approval_id>` with one `approval`
part (section 2.3). When its state changes the whole message is sent again with
the same `messageId`: replace it. `state`: `pending`, `allowed`,
`always_allowed`, `denied`, `answered`, `answered_terminal`, `expired`, `closed`, and
`auto_allowed` (final on arrival: an Atem session rule allowed the request
without asking; nothing to answer, section 5.5).

Session-v1 form (after each `sessions` snapshot, and live):

```json
{"type":"session","data":{"v":1,"op":"approval_request","id":"…","approval_id":"88888888-…",
 "session_id":"ses-aaaaaaaaaaaa","process_gen":"22222222-…","tool":"Bash","summary":"npm test",
 "created_at":1760500000000,
 "always_rules":[{"rule_id":"r-npm-test","label":"Bash(npm test:*)","scope":"this project"}]}}
{"type":"session","data":{"v":1,"op":"approval_closed","id":"…","approval_id":"88888888-…","reason":"answered_terminal"}}
```

`summary` is redacted and shows the first line of the command, a file path, a web
page's address or what is searched for, never file contents. For an MCP server's tool it shows all that the call sends,
since all of it is allowed: the text, when that is the input's only field, else the
input as one line of JSON, and the tool's name when it has no fields. A cut one ends
in `…`. Key by `approval_id`; a repeat replaces.

### 5.2 Answering

A `kind:"approval"` submission, from chat with `approval` in place of `text`:

```json
{"type":"agentChat","data":{"v":1,"op":"submit","conversationId":"c1","agentId":"ses-aaaaaaaaaaaa",
 "generation":"22222222-…","requestId":"45454545-…",
 "approval":{"approval_id":"88888888-…","decision":"allow_once"},
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

- `decision`: `allow_once`, `allow_always` (needs `rule_id` from the card's
  `always_rules`), `deny` (optional `message`, <= 2048 bytes, handed to the agent
  with the denial), `answer` (section 5.6). `rule_id` only with `allow_always`; `message` only with
  `deny`; anything else is refused. A submit carries `text` or `approval`, never both.
  `message` (owner decision 2026-11-08, #129) is
  accepted only from a principal that also holds `prompt` (a native member
  with `control`, a service or browser grant with `prompt` in its ops);
  from any other it is refused `invalid_request`, nothing recorded, the
  approval still pending. A `deny` without `message` is always fine; show no
  text field to a principal without `prompt`.
- No lease: the binding's `lease_epoch` is optional and ignored (a stale one
  is fine), an answer never takes, renews or moves the lease, and `acquire`
  (in the payload or beside it) is refused `unsupported_version`. A phone
  tap that arrives with no lease just answers. The first answer Atem admits
  wins, whoever holds the lease; a later one is `stale_target`.
- A closed, answered or unknown approval, or a `rule_id` it did not offer, is
  `stale_target` ("already answered"); nothing is applied.
- Receipt: `accepted`, `executing` (approval closed everywhere,
  `answered_remote`, decision handed over), `completed` (agent applied it),
  `rejected` (could not hand over), `outcome_unknown` (terminal answered too,
  agent ended, or no confirmation within 630 s).
- The terminal can always answer first; first answer wins. Anything else
  (failure, timeout, nobody) is "no decision": the agent asks in its own dialog.
  Atem never allows by itself.

### 5.3 Close reasons

`answered_remote`, `answered_terminal`, `interrupted`, `timed_out`,
`released` (Atem gave the prompt back: for Codex any input first releases the
hook, and that input is consumed; or its runtime restarted), `process_ended`.
Lease changes never close an approval; a takeover keeps it pending, and an
answer from the previous holder is still admitted (the epoch is ignored).
The final card carries the reason as `reason`.

### 5.4 Notifications

The host sends the relay (not you) sealed `push_hint`/`push_seen` messages
(appendix "r9", §R9.9); relays and apps use them for push notifications. A
hint ends when the agent gives up, and after 15 minutes at the latest: Claude
waits on for 24 hours, and the approval stays in the app. Best effort: a
notification may linger, and a tap on it then returns `stale_target`.

### 5.5 Differences and work in progress

- Claude offers its own suggested "always allow" rules (`scope` such as "this
  project"); Claude applies them itself.
- **Atem session rules** (Codex, which can't take a persistent rule). A Codex
  card for a shell command offers one rule, `{rule_id: "s-<16 hex>", label:
  "Always allow `<command>` in <cwd> for this session", scope: "session"}`.
  Commands only: file changes get none (Allow once / Deny), nor does a
  command whose input carries anything besides `command` and `description`.
  Answer it like any rule: `allow_always` with that `rule_id`.
- The worker then keeps the rule for the rest of that agent process (at most
  32; a respawn has none). A later request of the same session's own Codex
  with the byte-equal full command and cwd is allowed without asking: no
  `approval_request`, no push, no lease; you get an `auto_allowed` card with
  `rule_id`. Anything else still asks (one byte more, another cwd, a nested
  `codex`). An `apply_patch` run as a shell heredoc is a command like any
  other: its rule matches only that exact patch again.
- Active rules: `opened.approvalRules`, chat `rules` on change, session-v1
  `approval_rules{session_id, process_gen, rules}` (after each `sessions`
  snapshot and on change; `[]` when the process ends). All only with `control`.
- Revoke (r7.3: needs only `control`, not the lease; `lease_epoch` optional
  and ignored, `acquire` refused, the lease never taken or moved; view-only
  is `forbidden`): chat `submit` with
  `"approval_rule_revoke":{"rule_id":"s-…"}` in place of `text`, or session-v1
  `submit` with `kind:"approval_rule_revoke"`, `payload:{"rule_id":"s-…"}`.
  It completes once the worker dropped the rule (chat `complete`); a rule not
  active for that exact process is `stale_target`. An allow the worker wrote
  for it that Codex hasn't taken yet is withdrawn (Codex's dialog asks).
- A full session (32 rules) offers none; one that fills up before Codex takes
  the answer allows once and the card ends `allowed` with a `note`.
- Rules are bound to the account, device and host trust generation they were
  granted under. A change of any of them drops every rule. Rules survive a
  broker restart, but are inactive until the new host confirms them under the
  same identity and trust: meanwhile a matching request asks as usual (a
  normal card), and rules of another identity (`atem unpair` then
  `atem pair`, another account or device) are dropped, not listed again.

### 5.6 Questions and plans

When the agent asks the person something (Claude's `AskUserQuestion`, Codex's
`request_user_input` and `request_user_input_async`) or shows its plan (Claude's
`ExitPlanMode`, Codex's "Implement this plan?", after the turn's `complete`), the
card carries it: `questions` or `plan` (session-v1 §6a "Questions and plans" has
the fields, their bounds, the answer's form, and what differs with Codex). Show a
question's options as choices, with a text field for the person's own words if the
principal holds `prompt`; show a plan as Markdown.

- A question: `"approval":{"approval_id":"…","decision":"answer",
  "answers":[{"options":[1]}]}`, one entry for each question, in order. Several
  options only with `multi_select`. `allow_once` is refused `invalid_request`.
- A plan: `allow_once` is the yes; what the person wants changed goes as the
  `message` of a `deny`, and the agent plans again.
- `deny` without a `message`: the person doesn't answer.
- `invalid_request` leaves the card pending, its `detail` says what doesn't fit.
- `busy` leaves it pending too: somebody is answering in the terminal, an answer
  is stuck there, or the answer would be a message and one can't go in now. With a
  stuck answer (`an answer is stuck in the terminal; finish it there`) a `deny`
  without a `message` and Stop still work: offer them.
- Codex works on, or is ready, while a card with `request_user_input_async` is
  pending: the status isn't `waiting`, there may be several, and messages go in. The
  answer shows as the user's message.
- The final card's state is `answered` with the `answers`, `allowed` or `denied`;
  with Codex also `answered_terminal` with the `answers`.

## 6. Per-agent differences

| | Claude Code | Codex |
|---|---|---|
| Chat availability | `chat-v1` once its hooks produced SessionStart (15 s wait; late one still enables) | only with `[codex] hooks = true` and hooks trusted in Codex's `/hooks` |
| Content source | transcript JSONL | rollout JSONL |
| `unavailable` | `["streaming","reasoning"]` | `["streaming","reasoning","error_details"]` |
| Reply shape | whole messages; a later content block of the same reply sends the message again, whole | whole messages (commentary and final answer are separate messages; a command is a `Bash` tool part); a message that gains a part is sent again, whole |
| Status before first prompt | `ready` after SessionStart | `unknown` until the first prompt typed in the terminal |
| First remote prompt | allowed when `ready` | refused until a first prompt was typed locally (the "type a first prompt" text) |
| Always allow | agent's `permission_suggestions` as `always_rules` | an Atem session rule, shell commands only (section 5.5) |
| Approval `waiting` | from Notification and open approvals | only from approvals this session has open (no native event), but for a question it doesn't wait for |
| A message written during a turn (sent with `deliver: "queue"`, or typed in the terminal) | queued: during a tool, a message **in the running turn** (answered in the same reply); during text, **a turn of its own** once the turn ends (for a sent one the status stays `working` across that end; those queued together may come back as one entry, shown as one message each) | steered **into the running turn** (answered in the same reply) |
| What makes a message wait while the agent works (reason `question`: an Enter would answer it) | `AskUserQuestion`/`ExitPlanMode` (hooks and screen) | `request_user_input` (hooks and screen), "Implement this plan?" (rollout and screen), a question it doesn't wait for while it is open in the terminal, the rate-limit model switch, the permissions and network-access requests, sending input to a terminal (screen only, by the UI strings of its program) |
| An approval waits, its card pending | at most 24 h, also over a restart of the runtime | a permission 300 s; a question or a plan as long as Codex waits; a question it doesn't wait for stays for 24 h; both also over a restart |

A message written during a turn shows as the user's, `origin: "remote"` with
the submit's `requestId` (`"local"` when typed in the terminal), where
the agent put it (the table's row; Atem's reading, for Astation's
agreement): it neither starts nor ends a turn by mistake, and the prompt that
began a turn still completes at that turn's end. A turn may therefore hold
more than one user message.

A message that gains a part (for example a tool part after text) is sent again
whole by the shared chat state (`ChatSession`) for both agents, replacing the
earlier version (r8; there is no `delta` any more). It is not a token stream. No agent streams partial text today, and both
declare it in `unavailable` (`streaming`): Claude's transcript holds whole
content blocks, Codex's rollout whole messages. Treat both as "parts arrive
whole", and never animate text as a stream.

## 7. Recipes

Common rules for every client:

1. Never resend on a timeout, close or error: `receipt_query` first, then decide.
2. Track `generation` and `sequence`: apply `last + 1`, ignore a repeat, and on
   a gap or a different `generation` reopen (`open`) and replace your cache.
3. Ignore unknown fields, ops, part kinds, `unavailable` names and card states.
4. Cache by `messageId`/part `id`; later messages with the same id replace.
5. After any reconnect: a new channel (its `hello`), `list`, `open`. A
   conversation does not survive its attachment.

### (a) A mobile chat screen

Ops: the channel's `hello` (`revision: 9`), `list` (session picker, activity dot,
each chat's `last_message` preview and unread state), `open`,
`history` (`before`/`next` for scroll-back, `request_id` to recover a reply),
`submit` (session form, `deliver: "queue"`, and `acquire:true` to send without a
separate Take Control), `cancel`, `send_anyway`, `renew`/`release`, `close`,
`receipt_query` on resume, approval answers (no lease).

- Open only for sessions with `chat-v1`; render markdown as CommonMark without
  HTML, `tool` parts as chips, approval parts as cards. Render `origin: local`
  user messages as the user's own, labelled as typed on the computer.
- Take the lease only by sending (`acquire:true`); renew every 5 s while the
  composer is focused, release when it closes. Do not hold control while idle.
  On `lease_held` offer "Take over and send" (same `requestId`, `takeover`,
  `expected_controller`).
- A send button state: enabled whatever `status.state` says, when there is no
  draft refusal: the host gives the message to the agent or keeps it. Only a
  command needs `ready` or `working` and no open menu, and Codex a first prompt
  at the terminal (`unknown`: show its `detail`). While `status.menu` is on,
  offer to close the menu (an `interrupt`, section 3.7).
- Show the messages that wait below the conversation, with the reason
  (`status.waiting`), a way to take each back (`cancel`) and, while it has
  `anyway`, one to send them now (`send_anyway`). Keep your own copy of a sent
  text with its `requestId` and `process_gen` until its receipt is final: after
  `not_sent`, or a `rejected` receipt other than `cancelled`, put it back into
  the box.
- Pitfalls: backgrounding kills the socket; on foreground do the full
  reconnect sequence and `receipt_query` your in-flight `requestId`s instead of
  resending. A notification tap on a resolved approval gets `stale_target`:
  show "already answered". Do not show a typing indicator for partial text (no
  streaming); use `working`.

### (b) A Discord bridge

Ops: the channel's `hello` (`revision: 9`), `list`, `open`, chat `submit`, `acquire`/`renew`/`release`,
approval answers, `receipt_query`, `close`. One bot attachment, one `conversationId`
per Discord channel or thread, a mapping channel/thread <-> `ses-...` kept by
the bot.

- User message -> check `status == ready` then `submit` with a UUID
  `requestId` (store it with the Discord message id). `accepted` -> a reaction;
  `error` -> reply with `text`.
- Assistant `message` (not `history`) and `complete` -> bot reply. Send text
  parts as replies (split to Discord's length limits; the host caps a message
  at 128 KiB), tool parts as one short line. Post once per turn on `complete`
  when you would otherwise flood the channel, but accept late messages after it.
  Do not echo your own prompt back: its user `message` has `origin:"remote"`
  and your `requestId`.
- Approval card -> a message with buttons (Allow once, Deny, and one button per
  `always_rules` entry when present; for a question one button per option). A click is an approval submit (no
  lease); edit the message when the card state changes (`allowed`,
  `denied`, `answered_terminal`, ...). Authorize who may click: the bot's
  attachment has `control`, so any click acts with it.
- `status` -> presence or typing indicator: typing while `working`, a
  "waiting for approval" presence for `waiting`, idle for `ready`, grey for
  `unknown`/`exited`.
- Shared channel and leases: the bot's attachment is one controller. Send with
  `acquire:true` (without `takeover`), serialize prompts in the bot (one in flight per
  session; queue the rest in Discord order), and renew only while a prompt is
  pending. On `lease_held` tell the user a person or another client is in
  control, and do not `takeover` automatically. Local typing revokes the lease
  (`lease_changed`, `local_input`): the next send acquires again.
- Mapping several users to one session is the bot's problem: Atem sees one
  controller. Never interleave two prompts; a second user message while
  `working` is refused ("the agent is busy").
- Pitfalls: Discord retries and gateway reconnects produce duplicate events: key
  by Discord message id to `requestId`. On a restart of the bot, `receipt_query`
  every stored in-flight `requestId`. Do not post history on `open` as new
  replies (`history:true`). Terminal output is not exposed through chat: no
  replies from screen diffs.

### (c) A headless API/CLI client

Ops: the channel's `hello` (`revision: 9`), `list`, chat `open`/`submit` or session-v1 `submit`
(`kind:"prompt"`, `acquire:true`), `receipt_query`, `history{request_id}`,
`release`.

- Session-v1 `submit` with `kind:"prompt"` returns receipts you can poll with
  `receipt_query` (and no conversation needed). Chat gives you the content;
  use it when you need the reply text.
- A script flow: submit with `acquire:true`; wait for `complete` or the receipt
  `completed`; its `result` names the turn and its reply ids; fetch them with
  `history{request_id}` (or collect live `message`s by `turnId`); release.
- Exit codes should tell `rejected` (nothing happened, safe to retry later with
  a new `requestId`) from `outcome_unknown` (do not retry: check the terminal).
- Pitfalls: a CI script must not retry `outcome_unknown` with a new
  `requestId`, which would run the prompt twice. Handle `complete` before
  `accepted` ordering on reconnect (a duplicate returns both). Treat a 15 s lease
  as hostile to long waits: renew every 5 s while you wait for a turn, or let
  it lapse (accepted work continues without you).

## 8. Limits and what's not there yet

- No output of a `/` command (section 3.7).
- **Not implemented:** files in a prompt while the host is offline, and files
  the agent made.
- A host without a pinned device list serves no chat at all. A host with one
  (`designs/account-trust.md`) admits several devices, services and browsers at once, each in its own
  end-to-end `atem-ch1` channel the relay can't read.
- Remote session launch (v0.8.2) only from the host's profiles (the two
  built in, and `runtime.toml`'s), in a folder `runtime.toml` lists (contract
  [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md)); otherwise
  sessions start locally with `atem agent launch` (or the bare `atem` menu)
  and clients attach to what is already running. A paired host's runtime
  starts with the machine through its per-user service
  ([agent-hosting.md](agent-hosting.md), section 3).
- Sizes: prompt 32 768 bytes, with up to 10 files of 50 MB (5 GB of files per
  host); message 131 072 bytes (≤ 2048 parts); a history
  page 50 messages / 256 KiB of content / 1 MiB serialized (older pages and
  lookups with `history`, 8 a second); `receipt.result` 32 reply ids; 8
  conversations per session (the oldest is
  closed); 500 messages / 8 MiB kept per agent process; 64 in-flight requests per
  attachment; inbound chat/session messages 1 MiB (larger are dropped with an
  `unsupported_version` error); `receipt_query` 64 ids; 16 pending approvals per
  session; deny `message` 2048 bytes; questions, plans and their answers:
  session-v1 §6a.
- No semantic turn-completion signal beyond the agent's own turn end; no
  reasoning; no Discord adapter in Atem (the bridge above is yours).
- A restart of the runtime: Claude's approvals wait on, with the same
  `approval_id` and card; Codex's end (session-v1 §6a). A card whose request
  ended meanwhile becomes `closed` with the note "Atem's runtime restarted; look
  in the terminal". Atem session rules survive, inactive until the new
  host confirms them (section 5.5). Chat history (500 messages / 8 MiB)
  survives a broker restart whole.
