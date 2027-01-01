# atem-session v1: sessions, control leases, receipts and approvals

How a client (Astation's apps, a service, a browser) sees and controls the agent
sessions of an Atem host. This is the contract for everything remote.

The document is one base text and two appendices, and the later part wins where they
differ:

| Part | What it has |
|---|---|
| §0 to §9 | The base: identities, the session registry, control leases, submissions and receipts, approvals |
| Appendix "r8" | Features, chat history pages, receipt results, chat Send that takes the lease, approval answers without a lease, chat messages that wait, the control fence, the one persistence rule |
| Appendix "r9" | The signed device list, principals and scopes, the end-to-end channel `atem-ch1`, the host route, recovery, push hints, and the ops that run only there |

Remote sessions are served only over r9: r8's rules are the protocol inside the
channel, and the Astation link carries no session message ("Channels only").
Atem implements it in `atem-client` (with its Swift, Kotlin and WASM bindings) and in
the runtime host. The shared fixtures and where they run: [README.md](README.md).

## 0. Layering and activation

```
+-----------------------------------------------------------------+
| atem-session v1 (this doc): registry, leases, receipts          |
| terminal-v1 / chat-v1 streams, bound to this doc's targets      |
+-----------------------------------------------------------------+
| secure channel (§9 gate): endpoint keys, E2EE, freshness        |
+-----------------------------------------------------------------+
| transport: the relay (atem_id + connection_id)                  |
+-----------------------------------------------------------------+
```

- The relay is a thin transport; the host deduplicates messages across
  connections.
- The messages run only inside an r9 `atem-ch1` channel (appendix "r9",
  "Channels only").
- **One session authority.** Every remote mutation of a session
  (terminal input, resize and stop, chat submit, interrupt) is a session-v1
  message, or a terminal-v1 or chat-v1 request, carrying `binding` and the
  current lease, after `welcome`. session-v1 `list` is the only registry, and
  terminal ids are session ids only (no `claude`/`codex` aliases).
- An op or a message family the host doesn't know is refused
  `invalid_request`, a request that doesn't decode (one without its `binding`
  included) `unsupported_version`; neither has an effect (§7). Fixture
  `malformed-requests-have-no-effect`.
- Local terminal input on the host revokes any remote lease first (§5).

## 1. Representation

| Item | Rule |
|---|---|
| Envelope | `{"type":"session","data":{"v":1,"op":"…","id":"<uuid>", …}}`; replies carry `re` |
| UUID | lowercase canonical v4 (`8-4-4-4-12`), validated |
| `session_id` | `ses-` + exactly 12 chars `[a-z2-7]` |
| Opaque ids (`account_id`, `atem_device_id`, `client_device_id`) | 1–128 bytes, `[A-Za-z0-9._:-]` |
| Counters (`host_trust_gen`, `lease_epoch`, `runtime_epoch`, `seq`) | JSON integers 0 ≤ n ≤ 2^53−1; a value that would exceed it is refused (`error{code:"unsupported_version"}` for peers, fatal for the host's own counters: it stops admitting and asks for re-pairing) — never wraps |
| Times | integer milliseconds since the Unix epoch; **display/estimation only** — authority uses monotonic clocks (§5) |
| Digest | SHA-256, lowercase hex, 64 chars |
| Bounds | message ≤ 1 MiB after decoding; `payload` ≤ 64 KiB canonical; prompt text ≤ 32 768 bytes; `receipt_query.request_ids` ≤ 64; `detail` ≤ 512 bytes; ≤ 64 in-flight requests per attachment (excess → `busy`; a message that waits, §J, is none); approvals (§6a): `tool` 1–128 bytes, `summary` ≤ 512 bytes, ≤ 8 `always_rules`, rule `label`/`scope` 1–256 bytes each, deny `message` ≤ 2048 bytes, questions and plans: §6a; a prompt's files: §6 "Files" |
| Display text | approval `tool`, `summary`, rule `label`/`scope` are one line: no control characters (C0, DEL, C1); a deny `message` may contain `\n` and `\t` and no other control character; questions, plans and their answers: §6a |
| Unknown fields | ignored; unknown `v` → `unsupported_version` |
| Parsing | bounds checked before allocation; duplicate object keys, non-integer numbers where integers are required, and out-of-range values are rejected |

## 2. Identities, target and binding

| Field | Meaning |
|---|---|
| `account_id` | account owning the data |
| `atem_device_id` | this Atem device/profile |
| `host_trust_gen` | increments durably on unpair/rebind; older values rejected |
| `runtime_gen` | UUID, new each broker (runtime) start |
| `session_id` | one agent session, stable for its life |
| `process_gen` | UUID, one agent process; replacement/resume = new value |
| `controller_session` | UUID, logical controller identity assigned by the host |
| `attachment_gen` | UUID, one live attachment of a controller to the host; new on every connect |
| `lease_epoch` | per session, increments on every grant, transfer, expiry, release, revoke |

Every request that targets a session carries one **binding** object:

```json
{"target":{"account_id":"account-a","atem_device_id":"host-a","host_trust_gen":1,
           "session_id":"ses-abcdefghijkl","process_gen":"22222222-2222-4222-8222-222222222222"},
 "attachment_gen":"33333333-3333-4333-8333-333333333333",
 "lease_epoch":7}
```

- Session ops (§4–§6) carry it as `data.binding`. terminal-v1 and chat-v1
  carry it as `data.binding` too — inside `data`, next to the family's own
  fields, never inside a nested payload and never beside the outer envelope.
  Their own ids must agree with it: terminal-v1 `terminal_id` = chat-v1
  `agentId` = `binding.target.session_id`; terminal-v1 `generation` = chat-v1
  `generation` (both are the agent process's generation) =
  `binding.target.process_gen`. A disagreement is `stale_target`. Exact
  envelopes:

```json
{"type":"terminal","data":{"v":1,"op":"subscribe","terminal_id":"ses-aaaaaaaaaaaa","generation":"22222222-2222-4222-8222-222222222222",
  "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
{"type":"terminal","data":{"v":1,"op":"input","terminal_id":"ses-aaaaaaaaaaaa","generation":"22222222-…","stream_id":"…","sequence":0,"bytes":"aGkN",
  "binding":{"target":{…},"attachment_gen":"33333333-…","lease_epoch":7}}}
{"type":"terminal","data":{"v":1,"op":"resize","terminal_id":"ses-aaaaaaaaaaaa","generation":"22222222-…","stream_id":"…","rows":40,"cols":120,
  "binding":{"target":{…},"attachment_gen":"33333333-…","lease_epoch":7}}}
{"type":"terminal","data":{"v":1,"op":"stop","terminal_id":"ses-aaaaaaaaaaaa","generation":"22222222-…","stream_id":"…",
  "binding":{"target":{…},"attachment_gen":"33333333-…","lease_epoch":7}}}
{"type":"agentChat","data":{"v":1,"op":"open","conversationId":"…","agentId":"ses-aaaaaaaaaaaa",
  "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
{"type":"agentChat","data":{"v":1,"op":"submit","conversationId":"…","agentId":"ses-aaaaaaaaaaaa","generation":"22222222-…",
  "requestId":"44444444-…","text":"run the tests",
  "binding":{"target":{…},"attachment_gen":"33333333-…","lease_epoch":7}}}
```

  The binding's epoch is the lease; a chat `submit` is the §6 `submit` with
  `kind:"prompt"`, `request_id = requestId`, `payload = {"text": text}`.
- `lease_epoch` is required for mutations, absent for reads; an
  `approval_rule_revoke` submission (§6a) may carry it or not, and it
  is ignored.
- Any mismatch → `error{code:"stale_target"}` with **no** current values; the
  client re-lists (§4). Errors never reveal another target's ids, paths or
  receipts; an unauthorized or unknown session is `unknown_session` either way.

## 3. Attachments

An attachment is one r9 channel's. The channel's `hello` is judged by the r9
admission, and its `welcome` names the attachment (R9.8):

| op | dir | fields |
|---|---|---|
| `welcome` | H→C | `account_id`, `atem_device_id`, `host_trust_gen`, `runtime_gen`, `controller_session`, `attachment_gen`, `client_kind` (as authenticated), `permissions` (`view`, `control`; `control` also answers approvals, §6a), `authorization_ms_left`, `server_time`, and R9.8's |

- The client's device and kind come from the authenticated channel, never from
  `hello` fields or relay labels. A `controller_session` UUID is not a credential.
- Each attachment is welcomed once, with a new `attachment_gen` and
  `controller_session`, and holds no lease. A client that reconnects opens a
  new channel: a lease of its old attachment is left to expire (§5), anything
  naming the old `attachment_gen` is `stale_target`, its receipts stay
  queryable, and pending approvals are sent to it as to any new attachment.
- A session op before `welcome` is refused `unsupported_version`.
- A broker restart (new `runtime_gen`) invalidates all attachments and leases;
  workers and receipts stay addressable by `session_id`/`process_gen`.

## 4. Session registry

| op | dir | fields |
|---|---|---|
| `list` | C→H | — |
| `sessions` | H→C | `runtime_gen`, `runtime_epoch`, `seq`, `sessions: [descriptor]` |
| `session_changed` | H→C | `runtime_gen`, `runtime_epoch`, `seq`, `descriptor` |

Descriptor:

```json
{"session_id":"ses-abcdefghijkl","process_gen":"…","provider":"claude",
 "cwd_label":"Atem","state":"running","activity":"ready","activity_since":1760500000000,
 "controller":{"controller_session":"…","lease_epoch":7}|null,
 "capabilities":["terminal-v1","chat-v1"],"created_at":1760490000000}
```

- Every descriptor field is **required** in both `sessions` and
  `session_changed` (a change carries the complete new descriptor, never a
  patch); `controller` is `null` when no lease is held and `capabilities` may be
  `[]`. Decoders reject a descriptor with a missing field. A removal is a
  complete descriptor with `state:"removed"` (its last values).
- The exceptions are three optional fields
  ([../agent-auth.md](../agent-auth.md) §4, §5), omitted when absent and
  never `null`: `model` (the model Atem last set, a model name), `models`
  (1–32 distinct names a controller may switch to) and `sign_in` (only
  `"needed"`). No feature gates them; readers ignore descriptor fields they
  don't know, and read a value of these three they don't know (an unknown
  `sign_in`, a name that isn't a model name, `null`) as absent: the client
  core never refuses a descriptor for them.
- And `group_id`: the id (a lowercase UUID v4) of the group the
  session belongs to ([groups.md](../groups.md) §4), judged by the host
  against its committed list. Omitted when it belongs to none, never `null`:
  a reader refuses the descriptor for any other form, as for a required
  field's. No feature gates it. A change is a `session_changed`.

  ```json
  "group_id": "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3"
  ```
- And `last_message` (feature `session.last_message`): the session's newest
  message with text or files as this viewer's chat history shows it, for a
  chat list's preview and unread state (why not tool steps: #120 comment
  7689564172). Optional, omitted while the session has no such message the
  viewer may see, never `null`:
  ```json
  "last_message": {"message_id": "<the id chat history gives it>", "role": "user",
                   "at": 1765584000000, "preview": "Run the relay tests again"}
  ```

  - `message_id`: the id chat-v1 history gives the message (an opaque id,
    §1), stable within one agent process, across history pages and
    reconnects. After a respawn `process_gen` changes and ids start afresh,
    so a client keys a chat's unread state by `(session_id, process_gen,
    message_id)`. A message that gains a part keeps its `message_id`; a
    message whose id isn't an opaque id (history can't name it) is passed
    over for an older one.
  - `role`: `user` for any prompt, typed at the terminal or sent remotely;
    else `assistant`.
  - `at`: integer ms since the epoch: the message's `createdAt` in chat
    history, when it first became final. A message that grows keeps its
    first time, also one that gains its text later (below).
  - `preview`: plain text on one line. Markdown's markers removed, link and
    code text kept; all white space, newlines included, collapsed to single
    spaces and trimmed; at most 160 Unicode scalar values, with no ellipsis
    (the client adds its own). **The newest message with text gives it**: a
    message with a `text` part that leaves something once this section's rules
    apply (a prompt's framing lines and what Claude Code adds in tags of its own
    left out, the credential redactor, Markdown's markers removed, the cut). A user message of files without such a
    text counts too: their names give it, joined by `, `. "With text" below
    includes it. These move neither `message_id`, `at` nor `preview`, for any
    viewer:
    - a message of tool use only, or with any other parts but no text;
    - an approval card, pending or final;
    - a message whose text leaves nothing (empty, only what Claude Code adds,
      such as the news of a background task, or Atem's truncation marker alone).

    On a phone each tool step would otherwise mark a working chat unread,
    while the session's `activity` already shows the agent working. A
    session with no message with text yet shows none. A message that
    first came as tool use only and later gains a text part (a message is sent
    whole again when it gains a part) counts from then on, with its own
    `message_id` and its first `at`: it gives the preview when no later message
    has text. A value whose message chat history no longer holds (evicted: it
    keeps 500 messages and 8 MiB, so a long run of tool steps can push the
    newest message with text out) stays until a newer message with text replaces
    it, its preview masked again as the tags change; no update clears it. An
    ordered list's number stays, as rendered; the cut backs up to the last whole
    character (extended grapheme cluster boundary) at or before the 160th
    scalar, so no letter loses its combining mark, no regional indicator is left
    alone and no joiner dangles, and a first character longer than 160 scalars
    on its own is cut at its 160th scalar; bidirectional controls (U+061C,
    U+200E, U+200F, U+202A–U+202E, U+2066–U+2069) are left out (a joiner stays);
    a prompt's own lines of Atem's (its framing lines, found by the session's
    tags before any masking) are left out, so a remote prompt or task previews
    its sender's text, not `[atem ****-****-****] Atem task …`.
  - **Per viewer.** It never shows a viewer more than its chat history
    would. A prompt's framing tags read `****-****-****` for an attachment
    without `control`, as in chat-v1 (`runtime/prompt_tags.rs`), and the
    credential redactor applies to every preview. Each attachment's
    `sessions` snapshot carries its own value; a change reaches each
    attachment whose own value changed and whose scope covers the session
    as its `session_changed`, in its sequence, and no other attachment (an
    attachment out of scope is sent no `last_message` update and spends no
    `seq` on one, as on any other change of a session it can't see:
    "Per-attachment sequence" below). A running session whose chat isn't
    open (chat-v1 serves it no history) shows none, while an exited
    agent's history stays readable and so does its `last_message`.
  - **Cadence.** It changes only when a message with text is final: a
    prompt accepted into the transcript, an assistant message's part that
    changes its text (Atem's chat carries whole parts, never partial text),
    a message's first text part. A message of tool use only, a part that
    leaves the text as it was, and a card, pending or final, change
    nothing a chat list shows, so no `session_changed` goes out for
    `last_message`. Never per token, so `session_changed` goes out no more often
    than messages with text do; a final message read with a change of the host's
    own (a turn's end and its `activity`) goes out in that one update.
  - **Audience.** Only inside the authenticated member channel (`atem-ch1`),
    to attachments that may view the session: never in relay-visible
    metadata, logs or the Station.
  - **Reading it.** Strict JSON is checked first, as for any session message
    (§1): a duplicate key, a lone surrogate or an integer literal past
    2^53−1, inside `last_message` too, refuses the whole message. Only a
    well-formed `last_message` that breaks its own rules (each field as
    above; a preview of 1–160 scalars on one line, words one space apart,
    no other white space and no control character) reads as absent, as does
    `null`; its unknown fields are left out; the descriptor is never refused
    for it. Vectors:
    [fixtures/session/descriptors-v1.json](fixtures/session/descriptors-v1.json)
    (with `model`, `models`, `sign_in` and `group_id`).
- `state`: `running`, `exited`, `interrupted`, `recovery_required`, `closed`,
  `removed`. `activity`: `ready`, `working`, `waiting`, `unknown`.
- **Runtime fencing.** `runtime_epoch` is a host-persisted counter incremented
  at every broker start (with `runtime_gen` its UUID). A client accepts a
  snapshot or change only if its `runtime_epoch` ≥ the highest it has accepted
  from this host; a higher epoch replaces all state (a snapshot at `seq` 1 of
  epoch 8 replaces `seq` 100 of epoch 7); anything from a lower epoch is
  discarded, so a delayed old-runtime snapshot can never switch the client back.
  Each accepted epoch has one fixed `runtime_gen`; the same epoch with a
  different `runtime_gen` is rejected. After accepting a new epoch from a
  change (not a snapshot), the client sends `list` and applies nothing from
  that epoch until its snapshot arrives.
- **Per-attachment sequence.** `list` subscribes the attachment. The host then
  sends, on that attachment's single ordered stream, one `sessions` snapshot
  (its reply, `re` the `list`'s `id`) followed by `session_changed` events
  and, when a session leaves its scope, an unsolicited `sessions` snapshot
  ("Scope gap" below). `seq` counts the messages *this attachment* received
  in this epoch (snapshot = n, next change or snapshot = n+1, …), so
  changes to sessions it can't see (out of its scope, R9.6) never create
  gaps: none of them, the host's own (`activity`, `model`, a lease) included,
  is sent to it or spends its `seq`. A session that comes into its scope
  (it came to belong to a listed group, R9.6) is sent as a `session_changed`.
  A session's removal reaches every attachment that saw it.
  Within an epoch the client
  applies a change only if `seq == last + 1`; `seq ≤ last` is a duplicate and is
  ignored; `seq > last + 1` is a gap: it sends `list` and, until the new
  snapshot arrives, discards every change with `seq` ≤ that snapshot's `seq`.
  A snapshot, a `list`'s reply or not, replaces the list at any `seq` not
  lower than the last applied one; one whose `seq` is lower (same epoch) is
  discarded.
- **Scope gap: an unsolicited snapshot.** A session that leaves an attachment's
  scope (it no longer belongs to a listed group, R9.6) leaves that
  attachment's list at once: the host sends that attachment, and no other, an
  unsolicited `sessions` snapshot in its sequence, listing every session the
  attachment sees now, the one that left not among them.
  - **The form.** The snapshot goes at the attachment's next `seq`
    (`last + 1`), with a fresh `id` and no `re` (it answers no `list`):

    ```json
    {"type":"session","data":{"v":1,"op":"sessions","id":"<a fresh UUID v4>",
     "runtime_gen":"…","runtime_epoch":8,"seq":43,"sessions":[…]}}
    ```

    Each descriptor is complete and carries this attachment's own
    `last_message`, as in any snapshot. A client reads it as any snapshot,
    by epoch and `seq`, never by `re` (the shared core's registry does). A
    client that lists again on its own, on a gap or for any other reason, keeps
    working: the unsolicited snapshot ends its wait, and its reply comes at a
    later `seq` and applies too. A client that takes only a `list`'s reply as a
    snapshot finds the gap at its next registry message and lists again.
  - **Batching.** When several sessions' scopes change at once (one pass of
    the host's reading of its sessions' groups), an attachment that lost
    sight of any of
    them gets one such snapshot, which also lists those it came to see,
    with no `session_changed` for them; one that only came to see some
    gets a `session_changed` for each.
  - **Approvals catch up.** After the snapshot, or after the
    `session_changed`s of sessions that only came into sight, an
    attachment that may answer approvals (`control`, and a scoped
    principal's `approval` op) is sent the pending `approval_request`s
    (in their opening order) and the non-empty `approval_rules` of each
    session it came to see, as after a `list`'s snapshot. A client drops
    a session's approvals when the session leaves its registry, so a
    session that comes back into sight brings them back. The session that
    left loses its own; the approvals of sessions it kept seeing aren't
    sent again (it got them live).
- **New attachment.** `seq` belongs to one attachment. On every `welcome`
  (reconnect) the client clears its registry state — sessions, last `seq`,
  removals and held changes — keeping only its highest accepted
  (`runtime_epoch`, `runtime_gen`) as the fencing floor; the new attachment's
  first snapshot applies at any `seq`.
- **Removal.** A removed session is sent as `state:"removed"`; applying it
  deletes the session, and a later change for that `session_id` is only accepted
  with a higher `seq` in the same epoch and a different `process_gen` — never
  as a resurrection of the removed one. (Tombstones are kept 10 minutes host-side
  only to answer late requests with `unknown_session`.)
- **Pending approvals** (§6a) follow the snapshot: after every `sessions`
  reply the host sends one `approval_request` per pending approval, so a
  viewer that (re)connects and lists sees them (and, for a session that
  comes into its scope, those of that session: "Scope gap" above); while
  subscribed it gets new ones and their `approval_closed` live. They are
  not registry messages and carry no `seq`; a client keys them by
  `approval_id` (a repeat replaces) and keeps only those of a session
  process it holds.
- The registry and every response are filtered by the attachment's view
  permission: `list` without `view` is `forbidden`; an op with a `binding`
  from an attachment without `view` is `unknown_session`. `cwd_label` is the last path component only; clients show
  `session_id` when labels repeat. Presence is never liveness evidence.

## 5. Control lease

| op | dir | fields | result |
|---|---|---|---|
| `acquire` | C→H | `binding` (no `lease_epoch`), `takeover` | `lease` or `error` |
| `renew` | C→H | `binding` | `lease` or `error` |
| `release` | C→H | `binding` | `lease_released` |
| `lease` | H→C | `binding` (with the current `lease_epoch`), `ms_left` | — |
| `lease_changed` | H→viewers | `session_id`, `process_gen`, `controller` (or null), `lease_epoch`, `reason` (`granted`, `takeover`, `local_input`, `expired`, `released`, `revoked`, `process_ended`) | — |

Normative rules:

- **Duration**: a lease lasts 15 s from its grant/renewal on the host's
  monotonic clock (expired when `now >= grant + 15 000 ms`), capped by the attachment's remaining authorization. Clients
  renew every 5 s and never after their own monotonic estimate of expiry.
  `ms_left` is for estimation only.
- **Fencing**: a lease is held by one (`controller_session`, `attachment_gen`).
- **Epochs**: `lease_epoch` strictly increases per session and may skip values
  (the host reserves epochs durably in blocks, so after a restart the next
  grant can be well above the last one seen); clients compare, never count.
- **Recipients**: `lease_changed` goes to every welcomed attachment with `view`
  except the one whose own request caused the change (it gets the direct
  reply: `lease` or `lease_released`). Expiry, local input, revocation and
  process end have no requester, so the holder gets `lease_changed` too.
- **Reply correlation and the client deadline** (normative for clients):
  1. A `lease` reply is applied only if its `re` equals one outstanding
     `acquire`/`renew` request id, and each outstanding request consumes at most
     one reply; replies with an unknown, already consumed or duplicate `re` are
     dropped, even when the binding matches.
  2. Before applying it, the client checks its previously acknowledged local
     deadline on the monotonic clock; if that deadline has passed (`now >=
     deadline`, whether or not a UI timer fired), the reply is dropped, the
     client becomes a viewer, and only an explicit new `acquire` can regain
     control.
  3. Otherwise the new deadline = the request's monotonic **send** time +
     `ms_left` from the reply (never the reply's arrival time + 15 s), and never
     later than the authorization deadline.
  4. For a repeat `acquire` while already holding control, the new deadline =
     `min(previous deadline, request send time + ms_left, authorization
     deadline)`: it never extends and honours a shorter remaining lifetime.
  5. Expiry is `now >= deadline`, on both host and client. A client that computes
     a deadline already reached when it applies a reply disables control and input
     immediately (it never holds control with zero remaining lifetime). An explicit `acquire` after expiry is
     a new operation (rule 2 still discards replies to requests sent before it).
  Fixture `late-renew-reply-does-not-resurrect-control` (acquire at t=0, renew
  at t=5000, reply delivered at t=17000 with no timer tick; a duplicate earlier
  reply while a later renew is pending; a repeat-acquire reply near expiry).
- **Renew** after expiry → `stale_lease` (it never re-acquires).
- **Repeat acquire** by the current holder on the same attachment returns the
  current lease unchanged (same epoch, host deadline unchanged, `ms_left` = what
  remains); on another attachment of the same controller → `stale_lease`
  (resume first).
- **Takeover** (`takeover: true`, needs `control`) moves the lease to the caller
  with a new epoch; the previous holder gets `lease_changed{reason:"takeover"}`
  and stays a viewer. Without takeover a held lease → `lease_held`.
- **Local input wins**: local terminal input on the host revokes any remote lease
  (new epoch, `reason:"local_input"`) before that input is written.
- **Input epoch**: the worker's PTY writer checks the session's input epoch at
  write time for every queued chunk. Transfer, expiry, release, local input and
  revoke bump that epoch first, so already-queued remote bytes are dropped, not
  written. Raw keystrokes are never replayed after reconnect.
- **Restart**: leases are not persisted. A worker restart (new `process_gen`) or
  broker restart (new `runtime_gen`) invalidates them; the epoch counter itself
  is persisted per session so it never repeats.
- **Scope**: the lease governs terminal input/resize/stop, chat submission,
  interrupt and future mutations, not approval answers (appendix §G). A chat
  Send may acquire the lease with its prompt (§F). Disconnect stops renewal;
  the lease then expires.

## 6. Submissions and receipts

| op | dir | fields |
|---|---|---|
| `submit` | C→H | `binding` (with `lease_epoch`), `request_id`, `kind`, `payload` |
| `receipt` | H→C | `request_id`, `target`, `kind`, `state`, `detail?`, `updated_at` |
| `receipt_query` | C→H | `binding` (no `lease_epoch`), `request_ids` (≤ 64) |
| `receipts` | H→C | `receipts: [receipt]` (only those bound to that exact target) |
| `file_open`, `file_put`, `file_drop` | C→H | a prompt's files ("Files" below) |
| `file_state` | H→C | `file_id`, `received`, `ready` |
| `file_get` | C→H | a piece of a message's file ("Files" below) |
| `file_data` | H→C | `file_id`, `offset`, `data` |

Kinds and payloads (v1):

| kind | payload | completes when |
|---|---|---|
| `prompt` | `{"text": string, "files"?: [file_id], "command"?: {"statement", "signature"}}` ("Files" below; `command`, two strings: a `!` command, R9.19) | the provider confirms the turn ended (chat-v1 `complete`); `detail` is the turn's outcome, `"done"` or `"interrupted"`. A command of the agent's own (`/`) or a `!` command: once it was typed ([../agent-chat-api.md](../agent-chat-api.md) §3.7, §3.8) |
| `interrupt` | `{}` | the provider reports the turn interrupted, or the turn was already over (`detail`); while a command's menu is open, the menu closed |
| `stop` | `{}` | the agent process exits |
| `approval` | `{"approval_id", "decision", "rule_id"?, "message"?, "answers"?}` (§6a) | the agent reports it applied the decision |
| `approval_rule_revoke` | `{"rule_id"}` (§6a; needs `control`, not the lease) | the runtime dropped the rule |
| `model` | `{"model": string}`, exactly, a model name (feature `session.model`; scope op `prompt`; needs the lease) | the host wrote `/model <name>` and Enter; no `detail` ([../agent-auth.md](../agent-auth.md) §5) |

- **Digest**: the host computes `payload_digest = sha256(JCS(payload))`, JCS =
  RFC 8785 over the supported domain (objects, arrays, strings, booleans, null,
  integers in the safe range; no floats). It covers a prompt's `files` and
  `command`. A client-supplied digest is not used.
  Known-answer vectors: `fixtures/digest-vectors.json`.
- **Immutable request**: (`request_id`, `account_id`, `atem_device_id`,
  `host_trust_gen`, `session_id`, `process_gen`, `kind`, `payload_digest`).
  Same `request_id` with every bound value equal → the recorded receipt (needs
  current view permission for the target; no lease, no re-execution). Same
  `request_id` with any value different → `request_id_reused`.
- **Admission** of a new request — and every lease-scoped mutation
  (terminal input/resize/stop) — is checked in this order: `control`
  permission (`forbidden`), then a session that accepts work
  (`session_closed`, even when the lease is also stale), then the current
  lease (`stale_lease`; skipped for an approval answer and for
  `approval_rule_revoke`, which need no lease). If the durable write of
  `accepted` fails, the reply is `error{code:"busy"}`, a definitive refusal:
  the journal halts, and the request is resolved `rejected` "acceptance not
  confirmed" at restart and never executed (appendix §I).
- A duplicate `submit` names the current target: one naming an earlier
  `process_gen` of the session is `stale_target`, while `receipt_query` for
  that earlier target still returns its receipts.
- **Messages that wait** (feature `chat.queue`, appendix §J): a `prompt` may
  carry `deliver: "queue"`, an admission parameter like §F's: to a
  ready agent it is the prompt above; to a working one it is written at
  once and `completed` with `detail` `delivered while busy` and no
  `result`; one the agent can't take yet is kept, its receipt `accepted`,
  and given when the agent can take it.
- **Scheduling**: `prompt`s are serialized per session (one paste at a time;
  later ones stay `accepted` until the previous one leaves `executing`; a
  command isn't, [../agent-chat-api.md](../agent-chat-api.md) §3.7);
  `interrupt`, `stop`, `approval` and `approval_rule_revoke` are dispatched
  immediately.
- **States and transitions** (all others are invalid and never happen):

| from | to | when |
|---|---|---|
| — | `accepted` | admitted and durably recorded (fsync) — then the reply |
| — | `rejected` | refused at admission (nothing recorded as accepted) |
| `accepted` | `executing` | durably recorded before the first external side effect |
| `accepted` | `rejected` | before any side effect: session closed, trust generation changed, or the durable write of `executing` failed |
| `executing` | `completed` | the kind's completion (table above) observed |
| `executing` | `rejected` | dispatch failed **with proof that no side effect happened** (see below) |
| `executing` | `outcome_unknown` | dispatch failed after a possible partial effect, the agent process ended before the kind's completion, or crash/restart and reconciliation can't establish the outcome |

  `completed`, `rejected` and `outcome_unknown` are final. Every exit from
  `executing` is persisted (fsync) before it is reported; a receipt never stays
  `executing` because of an ordinary failure.
- **Dispatch failures** (normative, per kind):
  - `prompt`: the paste is one PTY write of all chunks reserved together. If the
    reservation/enqueue fails, no byte reached the PTY → `rejected`,
    `detail:"could not write to the terminal"`. If the writer reports an error
    after some bytes may have been written → `outcome_unknown`,
    `detail:"write interrupted"`. If the agent process ends before the turn
    completes → `outcome_unknown`, `detail:"agent exited"`.
  - `interrupt`: the interrupt key could not be enqueued → `rejected`; written
    but no interrupted/ended turn observed within 10 s → `outcome_unknown`,
    `detail:"no interrupt observed"`.
  - `stop`: the signal could not be delivered (e.g. `ESRCH`/`EPERM`) and the
    process is still alive → `rejected`, `detail:"stop failed"`; delivered but
    the process hasn't exited within 10 s → `outcome_unknown`,
    `detail:"process still running"` (a later observed exit doesn't change it).
  - `approval`: the decision could not be handed to the agent's waiting
    prompt → `rejected`, `detail:"could not hand the decision to the agent"`;
    see §6a for the other outcomes.
  - `approval_rule_revoke`: the runtime could not be asked → `rejected`,
    `detail:"could not revoke the rule"`; the rule was no longer active
    there → `rejected`, `detail:"the rule is no longer active"`.
  - A failure that cannot be classified as "no side effect" is
    `outcome_unknown`. Neither final failure state is ever retried
    automatically; a duplicate `submit` returns the recorded final receipt. A receipt's
  `request_id`, target, kind and digest never change; replies carry the same
  values through recovery.
- **Crash boundaries**: `accepted` is persisted (fsync) before the reply;
  `executing` is persisted before the first external side effect (e.g. the
  paste). After a crash, two cases stay distinct:
  `accepted` work has provably not started any side effect, so it may still be
  dispatched — once, under its original target, and only if the previous run
  ended with a clean close, the host trust generation is unchanged (else
  `rejected`, `detail:"host trust changed"`) and its submitter principal's
  control is confirmed in the new run at the recorded `control_gen`; after any
  other end it is `rejected` "authorization history unknown" (appendix §H; an
  own device's message that waits goes on after either). A
  request on the refusal list is `rejected` first (§I). `executing` work may
  have started a side effect: it is never dispatched again; it is reconciled
  with the worker/provider, and if that can't establish the outcome it becomes
  `outcome_unknown`.
- Controller disconnect and lease expiry don't cancel accepted work.
- **Retention**: receipts live for the session's life and 7 days after it closes.
  All that time `receipt_query` answers a sender about its own requests, also
  when the session is no longer in the list (§4): the binding then names the
  `process_gen` they were sent to, which a client keeps with its copy of a
  message. For a session out of the list, others' requests are absent from the
  answer, and one the asker sent nothing to is `unknown_session`.
  An accepting session's receipts are never evicted; at its limit new
  submissions get `receipt_limit`. Closed sessions answer `session_closed`.
- chat-v1: its `submit.requestId` is this
  `request_id`, it carries `binding`, and its `accepted`/`complete` follow this
  receipt's `accepted`/`completed`.

### Files

A prompt may come with files. The client uploads them first and then sends the
prompt that names them, so the host never holds a prompt that waits for a file.
Every host takes them.

| op | dir | fields |
|---|---|---|
| `file_open` | C→H | `binding` (no `lease_epoch`), `file: {file_id, name, size, digest, media_type}`: starts an upload, or finds the one there is |
| `file_put` | C→H | `binding` (same), `file_id`, `offset`, `data` (standard padded base64): the next piece |
| `file_drop` | C→H | `binding` (same), `file_id`: removes a file no prompt has named; one that isn't there is dropped already |
| `file_state` | H→C | the answer to all three: `file_id`, `received` (bytes the host has), `ready` (whole, on the disk, and its digest right); after a drop `0` and `false` |
| `file_get` | C→H | `binding` (same), `file_id`, `offset`: the piece of a message's file that starts there |
| `file_data` | H→C | its answer: `file_id`, `offset`, `data` (standard padded base64) |

```json
{"type":"session","data":{"v":1,"op":"file_open","id":"<uuid>","binding":{…},
 "file":{"file_id":"<uuid v4, the client's>","name":"report.pdf","size":123456,
         "digest":"<SHA-256 of the file, hex>","media_type":"application/pdf"}}}
```

- **Who**: an attachment with `control` (scope op `prompt`); no lease. A
  session that ended takes `file_drop` only.
- **Bounds**: a file is 0 to 52,428,800 bytes (an empty one is ready at
  `file_open`), a piece 1 to 98,304. `name` is 1 to 255 bytes of UTF-8 in NFC,
  without `/`, control characters, invisible formatting characters or line and
  paragraph separators, and is neither `.` nor `..`; `media_type` is 1 to 127
  printable ASCII characters, shown again and never trusted. The shared core
  has these rules (`session/files.rs`), and `file_name` makes a name that keeps
  them. Fields of `file` it doesn't know are ignored.
- **Pieces go in order**: `offset` is what the host has (`received`). A client
  keeps at most 4 pieces unanswered and sends one file at a time: the
  Station's queue to the host is shared by all of the account's devices.
- **Going on**: after a lost channel, a restart of the host or no answer for
  20 s, `file_open` again with the same `file`, and on from `received`, which
  may be lower than the last answer said. `request_id_reused` when the id is
  another file's, or a message's file that is gone from the host: a new
  `file_id` then.
- **The prompt** carries `files`, 1 to 10 different `file_id`s, in either form
  (session: in `payload`, so the digest covers them; chat: beside `text`), one
  with `deliver` too. Its `text` may be blank then. Each file must be `ready`,
  uploaded for this session by the same principal; else `files_not_ready` with
  the others' ids in `file_ids`: nothing is recorded, no lease moves, and the
  same `request_id` may be sent again. This check comes after the lease's, so
  files stay for a Send that was `lease_held`.
- **On the host** ([../agent-chat-host.md](../agent-chat-host.md) "Files"): a
  file is kept for 7 days from when the prompt that last named it was given to
  the agent, and as long as that prompt waits (§J); one no prompt named for 24 h
  from its first `file_open`. From the prompt's acceptance on `file_drop`
  refuses it (`invalid_request`). A file that went between a prompt's acceptance
  and its dispatch rejects that prompt.
- **In the chat**, the user message carries `files: [{file_id, name, size,
  media_type, digest?, removed?}]`, live and in history, for every viewer:
  `digest` as `file_open` named it, or `removed: true` once the file is no
  longer on the host; neither when the host has lost what `file_open` said of it.
  Its text is the sender's own; a message of files alone has no parts.
- **Reading a message's file** (`file_get`), on a device that has no file with
  its `digest`:
  - **Who**: a native member that sees the session (`view`; no `control`, no
    lease), never a service or a browser (`forbidden`). The session may have
    ended, but the host still lists it. The file may be one of an older session
    whose conversation this one continues.
  - **Pieces**: `data` holds the bytes from `offset` to the end, at most 98,304;
    an `offset` at or after the end is `invalid_request`, so an empty file has
    nothing to ask for. The host keeps nothing for a read: after a lost channel
    the device goes on with the bytes it hasn't.
  - **Pace**: the device reads one file at a time and keeps at most 2 requests
    unanswered, so that messages and the terminal go in between. `busy`: more
    than that or than its channel takes now, or the file was written to just
    then; ask again once the pieces before it came, or after a second when none
    is due.
  - **The bytes are the ones that were sent.** The host compares the file with
    its digest before the first piece and again whenever the disk says it was
    written to, before or during a read. Else the answer is `file_changed`, also in
    the middle of a file: the agent may edit it, and the host keeps no other copy.
    `file_gone`: this host has no such file of a message, or can't read it. The
    device compares the whole with the `digest`, too, and drops what differs.
- Files don't go through the host's mailbox: a prompt with files needs the host
  online.

Vectors: `fixtures/session/files-v1.json` and `submit-v1.json`.

## 6a. Approvals

The agent's permission prompt (Claude Code's and Codex's `PermissionRequest`
hook) can be answered remotely, bound to that exact prompt. The terminal
always keeps its own prompt: whichever answers first wins, and the host never
auto-allows. Any failure, timeout or missing runtime means "no decision" — the
agent's own prompt asks. Delivery is independent of control: every approval
opens a card for all attachments with `control` and is pushed to the account's
devices, whoever holds the lease. An answer needs only an attachment with
`control` and the exact pending request; it never takes, needs or moves the
lease (appendix §G).

| op | dir | fields |
|---|---|---|
| `approval_request` | H→C | `approval_id` (UUID), `session_id`, `process_gen`, `tool`, `summary`, `created_at`, `always_rules: [{rule_id, label, scope}]`, and `questions` or `plan` when the agent asks one (below) |
| `approval_closed` | H→C | `approval_id`, `reason`: `answered_remote`, `answered_terminal`, `interrupted`, `timed_out`, `released`, `process_ended` |
| `submit` | C→H | §6 with `kind:"approval"`, `payload: {approval_id, decision, rule_id?, message?, answers?}` |
| `approval_rules` | H→C | `session_id`, `process_gen`, `rules: [{rule_id, label, scope}]` (≤ 32) |
| `submit` | C→H | §6 with `kind:"approval_rule_revoke"`, `payload: {rule_id}`; `control` only, `lease_epoch` optional and ignored |

```json
{"type":"session","data":{"v":1,"op":"approval_request","id":"…","approval_id":"88888888-…",
  "session_id":"ses-aaaaaaaaaaaa","process_gen":"22222222-…","tool":"Bash","summary":"npm test",
  "created_at":1760500000000,
  "always_rules":[{"rule_id":"r-npm-test","label":"Bash(npm test:*)","scope":"this project"}]}}
{"type":"session","data":{"v":1,"op":"submit","id":"…","binding":{…},
  "request_id":"44444444-…","kind":"approval",
  "payload":{"approval_id":"88888888-…","decision":"allow_always","rule_id":"r-npm-test"}}}
```

- **Opening.** The host opens an approval for the session's current process
  whoever holds the lease (or nobody); ≤ 16 pending per session. Lease
  changes — expiry, release, takeover, local input, a trust change — never
  close one.
- **What it shows.** `tool` and a short redacted `summary` (the command's
  first line, the file path, a web page's address or what is searched for) —
  never full inputs such as file contents. Only
  of a call to an MCP server (`mcp__…`) it is the whole input, on one line and
  cut at the bound: nothing else says what goes out.
  `always_rules` are the agent's own suggested rules, exactly as the agent
  proposes them (Claude: the hook's `permission_suggestions`); `label` says
  what the rule allows and `scope` where it is saved, so the card shows both
  before the tap. `[]` when the agent offers none (the card then offers
  Allow once and Deny only). For an agent whose hook can't take a persistent
  decision (Codex) the host offers one Atem session rule instead (below).
  Bounds §1.
- **Questions and plans.** What the agent asks the person comes as an approval
  too: Claude Code's `AskUserQuestion` and `ExitPlanMode`, Codex's
  `request_user_input` and `request_user_input_async` and its "Implement this
  plan?" (`tool: "plan"`), more on these below. The card has one of two more
  fields, never both and never `null`, and `always_rules: []`:

| field | bounds |
|---|---|
| `questions` | 1 to 4 of `{header, question, multi_select, options}` |
| `header` | the topic in a word or two: 0–64 bytes, one line |
| `question` | 1–2048 bytes, may contain `\n` |
| `multi_select` | `true`: any number of options may be chosen |
| `options` | 1 to 8 of `{label, description}`: `label` 1–256 bytes, one line; `description` 0–1024 bytes, may contain `\n` |
| `plan` | the plan, in Markdown: 1–32 768 bytes, may contain `\n` and `\t` |

  ```json
  {"approval_id":"88888888-…","tool":"AskUserQuestion","summary":"Which tests should run?",…,
    "always_rules":[],"questions":[{"header":"Tests","question":"Which tests should run?",
    "multi_select":true,"options":[{"label":"Unit tests","description":"About a minute"},
    {"label":"Program tests","description":""}]}]}
  {"approval_id":"88888888-…","decision":"answer","answers":[{"options":[0],"text":"and clippy"}]}
  ```

  `summary` is the first question, or the plan's first line that isn't empty.
  Secrets are taken out of every text; one over its bound is cut at a
  character's edge and ends with `…`. The agent gets its own texts back, whole.
  The terminal asks alone, without a card, when a card couldn't show all there
  is to choose or an answer couldn't name it: more questions or options than the
  bounds, none of either, an empty question, label or plan, two questions with
  the same text, two options of a question with the same label, or a form the host
  doesn't know.

  A question is answered with `decision: "answer"` and `answers`, one `{options,
  text?}` for each question in the card's order. `options` holds the numbers of
  the chosen options, from 0, rising. `text` is the person's own words: 1–2048
  bytes, no control character but `\n` and `\t`, left out when there are none.
  Without `multi_select` an answer is one option or a text; with it any options,
  a text or both, but not nothing. A yes to a plan is `allow_once`. With Claude it
  gives no more rights than there were before the plan: the host sets the mode
  `default` with it. Only when the last prompt that wasn't sent in plan mode was
  sent in a mode that asks less (`auto`, `acceptEdits`, `bypassPermissions`), it
  sets none, and Claude goes back to that mode by itself. (Known limit: no hook
  tells the host of a switch to `default` after which no prompt was sent before
  plan mode.) `deny` refuses either; a wish for the plan is its `message`. The app
  and the host check an answer against its card with one function of the shared core.
- **Codex's question** stops it, and Atem types the answer into Codex's own view
  in the terminal. So:
  - The card comes once the question is on the screen; `multi_select` is `false`.
  - While somebody at the terminal is answering (another option is marked, a text
    begun, a later question of the card open), an answer is refused `busy` with
    `detail: "somebody is answering in the terminal"`, and the card stays. When
    they begin while Atem types, the receipt is `rejected` with that `detail` and
    the question comes again as a new approval.
  - When the terminal doesn't show what a key of Atem's should have done, the
    `detail` of that `rejected` is `an answer is stuck in the terminal; finish it
    there`. The new approval refuses an answer with it too (`busy`), until nothing
    of the first one is left on the screen: Atem takes words out again that Codex
    shows otherwise; the rest is for the person at the terminal. Without one, a
    `deny` that has no `message` still ends the question, and so does an
    `interrupt`. While Codex may still take a key of the first answer, such a
    `deny` is `rejected` with the same `detail`, and the question comes again.
  - `deny` is an Escape: Codex ends its turn. The `message` of a `deny` is the
    answer to each question of the card, as own words, and Codex works on.
  - Own words of blanks only are `invalid_request` with `the text is empty`, and a
    `message` of blanks is none: Codex takes them for no answer. So it is for the
    next kind too.
  - The chat card has what Codex got, `answers` beside `answered_terminal` too.
    There an entry may be an option with words, or nothing.
  - It waits until it is answered. Outside Plan mode Codex would go on after 2
    minutes; Atem stops that countdown when the card comes. If Codex goes on all
    the same, that is `timed_out`.
- **A question Codex doesn't wait for** (`tool: "request_user_input_async"`) leaves
  it at work, and the answer goes to it as a message. So:
  - Each question with choices has a card of its own: several at once for one turn,
    answered in any order. One without choices has none: it is a message of Codex's
    in the chat, and any message answers it. A session has 8 of these cards at most;
    a question beyond them is in the chat only.
  - The status stays `working` or `ready`, a task's `working`, and no message, `!`
    command or task waits for the card. It stays when the turn ends, and when the
    terminal shows the question no more.
  - The answer goes into the running turn, or starts one. The chat shows it as the
    user's message: `> ` with the question, an empty line, the answer. `completed`
    says that it was written.
  - It isn't kept as a message is. What a message would wait for refuses it `busy`,
    with the `detail` a command gets then (§J), or `the terminal has unsent input;
    finish or clear it there`; only a task doesn't, since the question may be its
    own. The card stays. If something comes in its way after the admission, the
    receipt is `rejected` with `somebody is answering in the terminal`, and the
    question comes again as a new approval.
  - `deny` closes the card and nothing goes to Codex. The `message` of a `deny` is
    the answer, as own words.
  - Without an app it closes `answered_terminal` with the `answers`, `timed_out`
    after 24 h, or `process_ended`, also when Codex begins another conversation.
- **Codex's plan** has its menu in the terminal after the turn, and Atem types the
  answer there, as for the question (`busy` too). So:
  - The card comes after the turn's `complete`. The status is `waiting` until it is
    answered.
  - `allow_once` is "Yes, implement this plan": Codex leaves Plan mode and starts a
    turn with the message "Implement the plan."
  - `deny` is "No, stay in Plan mode". Its `message` goes in as the next prompt,
    before the messages that wait. A command or shell mode there (`/`, `!`) is
    `invalid_request`.
  - "Yes, clear context and implement" is for the terminal only. A yes there closes
    the card with `answered_terminal`, a no with `interrupted`.
- **Recipients.** `approval_request` and `approval_closed` go to every
  attachment subscribed by `list` with `control` (a view-only attachment
  gets neither); after each `sessions` snapshot the pending ones are sent
  again to such an attachment (§4); the chat-v1 card likewise appears only
  in conversations of attachments with `control`, live and in history — the
  same audience the push targets. An approval belongs to one
  (`session_id`, `process_gen`).
- **Push (host → relay).** A device that is offline is told only by the
  sealed hints of R9.9 (`push_hint`, `seen`),
  one per native member with `control`; the relay and Astation own
  credentials, device tokens, delivery and the notification UI. A push never
  blocks or changes an approval.
- **Payload** (strict; anything else is `unsupported_version`): `approval_id`
  a UUID; `decision` one of `allow_once`, `allow_always`, `deny`, `answer`;
  `rule_id` present iff `allow_always` (an opaque id); `message` only with `deny`
  (given to the agent with the denial; its sender needs `prompt`, §G); `answers`
  present iff `answer`, with 1 to 4 entries that some card could take. No other
  field. The binding's `lease_epoch` is optional and ignored.
- **Admission**, in order: §G. An approval that isn't pending for exactly the
  binding's `session_id` and `process_gen` (closed, answered or unknown: a late
  tap on a resolved notification) is `stale_target`: nothing recorded, nothing
  handed over. An answer that doesn't fit its card (`answer` where no question
  is asked, `allow_once` for a question, another number of answers, an option
  that isn't there, more than one choice without `multi_select`) is
  `invalid_request` with the reason as `detail`: nothing recorded, and the
  approval stays pending. So it is with `busy` for a question of Codex's (above).
- **Lifecycle of the receipt:**

| state | when |
|---|---|
| `accepted` | admitted and durable (§6) |
| `executing` | durable, then the approval closes for every attachment with `control` (`approval_closed{answered_remote}`, push resolved) and the decision is handed to the agent's waiting prompt |
| `completed` | the agent reported it applied the decision |
| `rejected` | the approval closed before the hand-off, the runtime restarted before it, or the decision could not be handed over |
| `outcome_unknown` | the terminal's answer and the remote answer crossed (`detail:"the terminal answered too; which answer won is unknown"`), the agent ended (`"agent exited"`), or it never confirmed (`"the agent did not confirm the decision"`) |

- **How long it waits.** Claude's request 24 h, its dialog in the terminal
  beside the card. A background agent's dialog comes to the terminal only after
  the wait: 10 minutes, and the input box on the screen, or the prefix and `a`
  there (below). Until then it is answered from an app. A permission request of
  Codex's 300 s: it shows its dialog only afterwards. An answer in the last seconds
  is `rejected`. Codex's question and plan wait until they are answered; the
  card of a question it doesn't wait for stays for 24 h.
- **Closing without the remote answer** (`approval_closed`, the card goes
  away, push resolved): `answered_terminal` (answered in the agent's own
  prompt first, below), `interrupted` (Esc or a plain no there, or the hook was
  killed),
  `timed_out` (the wait above), `released` (Atem gave the prompt back to the agent:
  input reached a Codex session, which hides its prompt while the hook
  waits, so any input — local, or the lease holder's — first answers the
  hook "no decision"; that input is consumed, never written, since the user
  never saw the dialog it brings back: a remote `input` is answered
  `written` with an error, a prompt or interrupt is `rejected`, and input
  after it is consumed too while the released hooks still run, at most
  500 ms; or the runtime of a Codex session ended; or the host got another
  identity), `process_ended` (the process
  exited, was replaced, or the session closed or was removed).
  `answered_remote` is the host's own reason; the runtime reports the
  others.
- **Answered in the terminal.** The agents name no call in their permission
  request, so a permission's tool result ends no wait. Atem learns of the
  answer:
  - from the local user: the prefix, then `a`;
  - in Codex from a dismissal ([agent-chat-host.md](../agent-chat-host.md),
    "Status");
  - from Claude's screen: a dialog stands in the place of its input box. Once a
    request's dialog was up and the input box has been back for 2 s, the request
    is over, whatever ended it: a yes, a no with words, `/clear`, a turn stopped
    from an app. The main agent's next request ends the one before at once, when
    the box was there in between;
  - from the result of a question or a plan, which closes its card at once;
  - when Claude's main agent, whose call it was, finishes its turn.

  Claude's dialog says whether a subagent asks, not which one. So the screen
  closes a subagent's card only when no other subagent waits. A card may close
  late. It never closes while its dialog waits.
- **A takeover keeps the approval**: it moves the lease, and the approval stays
  pending.
- **Hand-off deadline.** A handed-off answer the agent hasn't confirmed
  within 630 s becomes
  `outcome_unknown` ("the agent did not confirm the decision"), which frees
  its in-flight slot. A decision that could not be handed over (`rejected`)
  also releases the waiting prompt ("no decision").
- **Restart of the runtime.** Claude's dialog and what Codex asks don't depend
  on the runtime, so the request waits on in the session's worker. The new runtime
  opens it again as the same approval, with its `approval_id`, `created_at` and
  card. A card whose request ended meanwhile is `closed`. A permission request of
  Codex's gets "no decision" when the runtime ends, and Codex shows its dialog. An
  `accepted` answer that
  wasn't handed over is `rejected`; the card can be answered again.
- A later answer to a closed approval is `stale_target` and is never applied;
  a duplicate of the answer that was handed over returns its receipt.
- Local input to Claude needs no release (its dialog stays visible; first
  answer wins); it still revokes the remote lease (§5) without closing the
  approval.
- **Atem session rules.** For an agent whose hook can't keep a rule (Codex:
  `updatedPermissions` fails closed) `always_rules` holds one rule the host
  offers itself: `{rule_id, label: "Always allow `<command's first line,
  redacted>` in <cwd> for this session", scope: "session"}`, only for a shell
  command request: a string `command` with no other `tool_input` key than
  `description` (any other key, such as a working directory or environment,
  could change what runs: no rule), and the hook's `cwd` — the agent session's
  working directory as the hook reports it, not a per-command directory.
  File-change requests (patches) never get one: their cards offer Allow once and
  Deny. An `apply_patch` the agent runs as a shell heredoc is a shell command
  like any other: its rule is byte-exact on the whole command, patch text
  included, so it matches only that exact patch again. Answering `allow_always`
  with it allows this request (the agent gets a plain allow) and, once the agent
  took the answer, the runtime keeps the rule for that agent process: at most 32
  per session (a full session offers none); gone when the process ends (a
  respawn has none); kept across a broker restart (the worker owns it). The
  match uses the full, unredacted request: tool, the exact full command
  (byte-equal) and the exact cwd — no prefix, glob or normalisation — and only
  the session's own agent (never a nested or foreign process of the same agent).
  A matching request is allowed by the runtime without opening an approval: no
  `approval_request`, no push, no lease; it appears in chat-v1 as a card in
  state `auto_allowed` naming `rule_id`, and in the runtime's log as one line
  without the command. The runtime does this only while a broker is connected;
  otherwise "no decision" as ever. The active rules go to every subscribed
  attachment with `control` as `approval_rules{session_id, process_gen, rules}`
  whenever they change, after each `sessions` snapshot (only for sessions that
  have any), and with `rules: []` when the process ends. Revoking one is a §6
  `submit` with `kind:"approval_rule_revoke"` and `payload: {rule_id}` (strict:
  exactly that field, an opaque id) from any attachment with `control`, with or
  without the lease: admission is `forbidden` (no `control`: view-only
  attachments can't revoke), `session_closed`, then the rule must be active for
  exactly the binding's process, else `stale_target` (nothing recorded or
  dispatched). The lease plays no part: the binding's `lease_epoch` is optional
  and never checked (a stale or someone else's epoch is not refused), and a
  revoke never takes, renews or moves the lease, nor changes who holds control.
  `acquire` is refused, not ignored: the payload is exactly `{rule_id}`, so
  `{rule_id, acquire}` fails to decode (`unsupported_version`, nothing recorded)
  — a client must never believe a revoke gave it control. Revoking only narrows
  what runs unattended, so it needs no serialization with the controller's
  input. The receipt is journaled like any other; a duplicate returns it and the
  same `request_id` with other content is `request_id_reused`. It is dispatched
  to the runtime and completes once the runtime dropped the rule; the new list
  follows. An allow the runtime wrote for that rule and the agent hasn't taken
  yet is withdrawn ("no decision": the agent's own prompt asks). A rule the
  session can't keep at the moment the agent takes the answer (it already holds
  32) is not kept: the request is allowed once and its chat-v1 card ends
  `allowed` with a `note` saying so. Rules are bound to the host's identity:
  each is kept with the account, device and host trust generation it was granted
  under. When any of them changes while the host runs, every runtime worker
  drops all its rules (viewers get `rules: []`). After a broker restart the
  adopted workers' rules are inactive (matching requests ask as usual) until the
  new host has checked them: it accepts only rules granted under its current
  account, device and trust generation, which allow and are listed again; the
  worker drops every other one (e.g. after `atem unpair` then `atem pair`, or
  another account or device).

  ```json
  {"type":"session","data":{"v":1,"op":"approval_rules","id":"…","session_id":"ses-aaaaaaaaaaaa",
    "process_gen":"22222222-…","rules":[{"rule_id":"s-0123456789abcdef",
    "label":"Always allow `npm test` in /home/user/proj for this session","scope":"session"}]}}
  {"type":"session","data":{"v":1,"op":"submit","id":"…","binding":{"target":{…},"attachment_gen":"…"},
    "request_id":"46464646-…","kind":"approval_rule_revoke","payload":{"rule_id":"s-0123456789abcdef"}}}
  ```
- **chat-v1 card.** A chat-v1 conversation shows each approval of its session
  as an assistant `message` (`messageId` `approval-<approval_id>`) with one
  part `{id:"approval", kind:"approval", approval_id, tool, summary,
  always_rules, questions?, plan?, state, answers?}`; `state` is `pending`, then
  `allowed`, `always_allowed`, `denied`, `answered` (answered remotely: set when
  the answer is handed over; `answered`, a question's, comes with its `answers`
  as they were sent, secrets taken out), `answered_terminal` (a question of Codex's
  with its `answers` too), `expired` (timed out), or `closed`
  (interrupted, released, the process ended, or a remote answer the agent
  didn't take or whose outcome is unknown, including at the 630 s hand-off
  deadline); `auto_allowed` is a request a session rule allowed without asking,
  final when it arrives, with the part's `rule_id` naming the rule and
  `always_rules: []`. A state change re-sends the whole `message` (same
  `messageId`; the client replaces it). Answering from chat is a chat-v1
  `submit` with `approval` (the payload above) instead of `text`, its binding's
  `lease_epoch` optional and ignored; its `accepted`/`complete`/`error` follow
  the receipt as for prompts. chat-v1 `opened` carries `approvalRules` (the
  active session rules; `[]` for an attachment without `control`) and a
  `rules{approvalRules}` event follows each change; a chat-v1 `submit` with
  `approval_rule_revoke: {rule_id}` instead of `text` revokes one (`control` is
  enough; its binding's `lease_epoch` is optional and ignored).

## 7. Errors

`error{re, code, detail?}`; `detail` is human-readable, bounded, and never
contains secrets, paths, raw OS errors or other targets' identifiers.

Errors are answered in the family of the request:

- session-v1 requests: session `error{re, code, detail?}`.
- A valid terminal-v1 request that is refused: terminal-v1
  `error{terminal_id, stream_id?, code, message}` (`stream_id` when the
  request carried one; `message` is fixed text per code).
- chat-v1: `error{requestId?, code, text}`. A chat `submit` hears about its
  request only through chat-v1 ops mapped from its receipt, never a session
  `receipt`: `accepted`/`executing` → `accepted{requestId}`; `completed` →
  `complete{requestId, turnId?, outcome}` (`outcome` is the receipt's `detail`
  for a prompt, `"done"` or `"interrupted"`; `"done"` for the other kinds);
  `rejected` → `error{requestId, code:"rejected", text: detail}`;
  `outcome_unknown` → `error{requestId, code:"outcome_unknown", text: detail}`.
  Refusals at admission use the §7 code.
- A request that doesn't decode, of any family, gets a session
  `error{code:"unsupported_version"}`, without `re` when it had no readable
  `id`, and has no effect.
- An unknown op is `invalid_request`: in terminal-v1 and chat-v1 in the
  family's own `error`, in the `session` family and an unknown family as a
  session `error` with the request's `id` as `re`. It has no effect.

| code | when |
|---|---|
| `unsupported_version` | unknown `v`, a request that doesn't decode, or an out-of-range representation |
| `unauthorized` | not authenticated, attachment fenced, or authorization expired |
| `forbidden` | missing permission |
| `stale_target` | trust generation, session or process generation mismatch; approval not pending (closed, answered or unknown) or `rule_id` not offered, or a revoked `rule_id` not active (§6a) |
| `unknown_session` | unknown or not visible to this attachment |
| `lease_held` | another controller holds the lease (no takeover) |
| `stale_lease` | wrong, expired or other-attachment lease epoch |
| `request_id_reused` | same request id, different bound values |
| `receipt_limit` | the session's receipt journal is full |
| `session_closed` | the session no longer accepts submissions |
| `busy` | the agent or attachment can't take it now |
| `paused` | authorization freshness deadline passed; viewing/control paused |
| `no_space` | the host has no room for the file (§6 "Files"); nothing older is removed to make room |
| `digest_mismatch` | the bytes aren't the file `file_open` named; the host dropped them |
| `files_not_ready` | a prompt names files the host doesn't have ready from this principal for this session; `file_ids` lists them |
| `file_gone` | a `file_get`: this host has no such file of a message, no longer, or can't read it |
| `file_changed` | a `file_get`: the file on the host isn't the one that was sent |

## 8. Fixtures

One JSON file per scenario in `fixtures/`, schema `fixtures/schema.md`:

```json
{"name":"lease-expires-without-renewal",
 "setup":{"sessions":[{"session_id":"ses-aaaaaaaaaaaa","process_gen":"…"}],"clients":["c1"]},
 "steps":[
   {"send":"c1","json":{"type":"session","data":{"v":1,"op":"acquire",…}}},
   {"expect":"c1","match":{"op":"lease","binding.lease_epoch":1}},
   {"advance_ms":15001},
   {"expect_all":{"op":"lease_changed","reason":"expired"}},
   {"send":"c1","json":{…"op":"renew"…}},
   {"expect":"c1","match":{"op":"error","code":"stale_lease"}},
   {"assert":{"pty_writes":0,"dispatches":0}}]}
```

The setup fixes the host context (`account_id`, `atem_device_id`,
`host_trust_gen`, `runtime_gen`, `runtime_epoch`) and each client's
authenticated identity and permissions; nothing is derived from message fields.
Actions (deterministic clock, see `fixtures/schema.md`): `send`, `expect`,
`expect_none`, `advance_ms`, `hold`/`deliver` (delay and reorder a specific
message), `disconnect`, `resume`, `local_input`, `crash_worker`,
`restart_runtime`, `fail_next_fsync`, `change_trust_gen`, `assert` (host
counters: PTY writes, resizes, stops, dispatches, receipts visible per client;
client state for client-side fixtures: `controls`, `deadline_ms`, registry). Negative scenarios assert both the
error and the absence of writes, dispatch, disclosure or resurrection. The
`r8-*` and `r9-*` scenarios are listed in `fixtures/schema.md`.

## 9. Gate: trust, freshness, channel and browser grants (joint)

The r9 appendix is this gate: the pinned device list is the trust anchor
(R9.2), its entries carry native membership and bounded management delegation,
the host commits a new trust generation at unpair, revocations are ordered in
the signed log (R9.3), the channel binds endpoint keys, account, roles,
permissions and generations against replay and downgrade (R9.7), and a browser
grant is bound to its QR (R9.6). The 24 h window starts at a validated authority
proof, never at relay presence, reconnection, an old signature or a relay
timestamp.

## Appendix: r8

This appendix holds where it differs from the text above. Its fixtures are the
`r8-*` files (`fixtures/schema.md`, "r8 fixtures").

### A. Revision and features

The envelope stays `v: 1`. The channel's `hello` names the revision, 9, and
its `welcome` the host's and `features: [string]` (R9.8): the features below,
with r9's.

- `features` lists what this host implements. The client enables only the
  advertised features it knows (unknown names are ignored) and never sends
  an op of a feature it didn't see; an operation that needs a missing
  feature is shown unavailable. A host never advertises a feature before its
  fixtures pass; an op of an unadvertised feature is `unsupported_version`.
  Per-session abilities stay in the descriptor's `capabilities`.

| feature | adds |
|---|---|
| `chat.history_end` | `open` ends with a sequenced `history_end` (§B) |
| `chat.history` | `history{before|next}` pages in the sequenced stream (§B) |
| `chat.lookup` | `history{turn_id|request_id}` (§B) |
| `chat.coverage` | `oldest_retained`, `truncated`, `holes`, `coverage`, the `coverage` event, `close.reason` (§C) |
| `receipt.result` | `result` on completed `prompt` receipts (§D) |
| `approval.session_rules` | Atem session rules (§6a) |
| `approval.card_reason` | final cards carry `reason` (the `approval_closed` reason) |
| `chat.send_acquire` | a `prompt` submit may acquire the lease with the prompt (§F) |
| `approval.lease_free` | approval answers need `control`, never the lease (§G) |
| `session.model` | a `model` submission (§6; [../agent-auth.md](../agent-auth.md) §5). Every host lists it; a session without `models` in its descriptor rejects every `model` submission (`model is not offered by this session`) |
| `session.last_message` | each descriptor's `last_message` (the session's newest message with text or files), per viewer (§4). Every host lists it; a client that doesn't know it reads the descriptor without it |
| `chat.queue` | a `prompt` submit's `deliver: "queue"` (§J): given to the agent at once when it can be, also while it works, else kept until it can; chat-v1's `waiting`, `waiting_gone`, `cancel`, `cancel_result`, `send_anyway` and `send_anyway_result`. Every host lists it; a client sends `deliver: "X"` only when the welcome lists `chat.X` |
| `chat.task_turns` | the chat-v1 user message of a task's prompt carries `task: {task_id, prompt}` (§B, "Task turns"). Every host lists it; a client that doesn't know it reads the message without it |

- Refused with `unsupported_version` and no effect, never read as another
  form: a chat `open` carrying `before` or `generation` (an open conversation
  is not reset and no new one opens), and `acquire` with an approval answer, in
  the payload or beside it (§G).

### B. History pages in the ordered conversation stream

**Ordering guarantee.** A conversation is one ordered stream with one
`sequence` counter. The host builds a page in a single step of its
single-threaded broker pass: it snapshots the retained history and enqueues
the page's envelopes with consecutive sequences, and no live event of that
conversation is enqueued between them. Every live event produced after the
snapshot has a higher sequence. (Atem: `src/chat/history.rs` builds every
page, the open's included, in one step from `ChatSession`'s retained
history and numbers its envelopes with the conversation's next sequences;
the runtime and the fixtures' fake runtime share it.)

Each message envelope's `sequence` is its position: a message version
carried at a higher sequence is newer. A client keeps, per `messageId`, the
version with the highest sequence and never lets a page replace a newer
version. A live update of a message is the whole `message` again (it
replaces the previous version; there is no `delta`). No per-message revision is
needed because the stream is the order. Astation, which returns pages over HTTP
and changes over SSE, attaches its own replay cursor (the conversation sequence)
to each page and applies the same rule. A reopen starts a new stream (`opened`
at 0), so positions are compared within one `opened` only.

`open` (no `before`, no `generation`) replies `opened` (sequence 0), the
newest page as `message{history: true}`, then `history_end`. Older pages
and lookups:

```json
{"type":"agentChat","data":{"v":1,"op":"history","conversationId":"conv-1","agentId":"ses-aaaaaaaaaaaa",
 "generation":"22222222-2222-4222-8222-222222222222","page_id":"p7","turn_id":"turn-9",
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

- **Selectors**: exactly one of `before` (a retained `messageId`: the page
  ends just before it), `turn_id`, `request_id` (the turn whose user message
  carries it) or `next` (a continuation token, which carries its selector).
  None, two or more → chat `error{code:"invalid_request"}`.
- **Validation**: `before`, `turn_id`: 1–128 bytes of `[A-Za-z0-9._:-]`;
  `request_id`: lowercase v4 UUID; `next`: 1–512 bytes of base64url;
  `page_id`: 1–64 bytes of `[A-Za-z0-9._:-]`, chosen by the client;
  `generation` must equal `binding.target.process_gen` and the conversation
  must be open on this attachment (`stale_target`). At most 8 valid history
  requests a second per conversation (`busy`); invalid ones aren't counted.
- **`close`** may omit `binding`: it then closes only the sender
  attachment's own conversation of that id. With a binding it is checked
  like a read.
- **Reply**: `message{history: true, page_id}` envelopes, then
  `history_end`, all sequenced:

```json
{"type":"agentChat","data":{"v":1,"op":"history_end","conversationId":"conv-1","agentId":"ses-aaaaaaaaaaaa",
 "generation":"22222222-…","sequence":58,"page_id":"p7",
 "page":{"selector":"turn_id","count":28,"content_bytes":168000,"wire_bytes":1017000,
         "end":false,"next":"<opaque>","coverage":"complete",
         "oldest_retained":"m-0001","truncated":true,"holes":[]}}}
```

  `page_id` is absent on the open's `history_end` (`selector: "newest"`).
- **Order**: `newest`/`before` pages go backwards (each page lists its
  messages oldest first; `next` continues with older ones). `turn_id`/
  `request_id` pages go forwards from the turn's oldest retained message to
  its newest message at the first page's snapshot; later messages of the
  turn arrive live.
- **Bounds** (every page, lookups included): ≤ 50 messages, ≤ 256 KiB of
  content (message bytes as counted by `ChatSession`: the message's ids,
  each part's text and id plus 64 bytes per part, 1 KiB per approval card
  and the texts of its questions, plan and answers,
  a task turn's `task_id` and `prompt` plus 64 bytes),
  and ≤ 1 MiB serialized (the sum of the page's envelopes, its
  `history_end` included, so Astation can return it as one body;
  `wire_bytes` reports that sum); a page stops before the message that would pass any bound and
  holds at least one message when one remains (a message is ≤ 128 KiB of
  content and ≤ 2048 parts, the last then a truncation marker, plus a task
  turn's mark of ≤ 32 KiB, < 1 MiB however escaped). Cards filtered out for a
  view-only attachment don't count.
- **`end`**: `true` when the selected result is exhausted (no older retained
  message, or the turn's last message at the snapshot was sent); then there
  is no `next`.
- **`next`**: opaque, made by the host (MAC under a key of this runtime),
  binding the attachment, `conversationId`, full target (session and
  `process_gen`), selector and value, the continuation point and the history
  snapshot (the history's reload count). Used in another conversation,
  attachment or target, altered, after its continuation point was evicted,
  after a history reload, or after a runtime restart → chat
  `error{code:"stale_target", page_id}`; the client starts a new selection.
- **`before` not retained**, or naming a card a view-only attachment can't see →
  `stale_target`. A `turn_id`/ `request_id` with nothing retained is not an
  error: `count: 0`, `end: true`, `coverage: "unavailable"`.
- Errors for a history request are sequenced in the conversation and carry
  its `page_id` when that was valid; nothing else is sent and nothing resets.

**Task turns (`chat.task_turns`;
[../task-results.md](../task-results.md) §3).** The chat-v1 user message of a
task's prompt (live, recovered, and in every page) carries one object, `task`,
whose presence marks a task turn:

```json
{"type":"agentChat","data":{"v":1,"op":"message","conversationId":"c1","agentId":"ses-abcdefghijkl",
 "generation":"…","sequence":7,"messageId":"m1","role":"user","origin":"remote","turnId":"t1",
 "requestId":"…","createdAt":1793620800000,"parts":[{"kind":"text","id":"text","markdown":"[atem ****-****-****] Atem task …"}],
 "task":{"task_id":"b7e20b49-…","prompt":"Tell me time"}}}
```

- `task_id`: the item's id (a `work_enqueue` task's `task_id`, a message's
  id, the same for each agent that took it, a host sender's item's, a local
  one's). A result delivery (a reply delivered as data to the
  session that sent its task, local or another host's) is no task turn and
  carries none. `prompt`: the sender's own text as the host stores it, without
  Atem's framing (the message's text keeps that, with the task's context, mark
  and screenshots), redacted as chat-v1 text is; absent when blank or no longer
  kept (a day after the task settled past its deadline, its payloads dropped).
- Every attachment that may open the chat gets it, view-only ones too:
  the sender's text is in the message they see, and the stored prompt
  carries no framing tag (a tag is drawn after the text is fixed; a tag
  masked for them is masked in `task` too).
- How the host finds the message: the prompt's receipt (the task's current
  attempt) names the user message the chat pairs with it, a late one too
  (the chat's acceptance timed out, the receipt `outcome_unknown`, and the
  agent's record of the prompt arrived after: the chat still pairs it with
  the prompt); the host then stores the task's `user_message_id`. A history
  the host replaced from its worker's (an adopted worker after a broker
  restart, a reload, §C), which never carries marks, is marked again from
  what it stored, for the session's process. A task turn whose user message
  the host never saw (evicted before it was stored) carries none; an evicted
  message takes its mark with it.
- **Bounds**: `content_bytes` counts the mark (its strings plus 64 bytes),
  and the 1 MiB serialized bound holds: a user message is ≤ 128 KiB of
  content, its mark's prompt ≤ 32 KiB.
- Not here: after a broker restart a re-marked message reads `origin:
  local` without `requestId` (the worker never names a broker's
  requests).

### C. Coverage: truncation and holes

- **`coverage`** of the selected result: `complete` (every message of it is
  retained), `partial` (some were evicted or fall in a hole; for a lookup,
  the turn's oldest messages were evicted or a hole lies inside the turn),
  `unavailable` (none is retained). A turn is `partial` when its oldest
  messages were evicted (the newest evicted message belonged to it) or a
  hole touches it (either neighbour is in the turn).
- **Truncation** is persistent: `oldest_retained` (the oldest retained
  `messageId`, `null` when empty) and `truncated: true` once anything of this
  process's history was evicted (retention 500 messages / 8 MiB, or an
  adoption cut). It is shown, never a reset; clients keep consuming the
  stream and never reopen because of it.
- **Holes** are gaps inside the retained timeline: items the worker's
  backlog dropped (`gap`) that a reload of the worker's history could not
  restore. `holes: [{after_message_id, before_message_id, count?}]` names the
  retained neighbours (`before_message_id: null` at the live edge until the
  next message); `count` when known. A `history_end` lists the holes whose
  `before_message_id` is in its page (≤ 16, then `holes_more: true`); holes
  older than `oldest_retained` become truncation. Holes are persistent and
  no reopen repairs them. A view-only attachment never sees card ids in
  this metadata: its holes are named by their nearest visible neighbours,
  a hole with no visible message before it is left out and reported as
  truncation (`truncated: true`, so the selection's `coverage` is `partial`),
  and its `oldest_retained` is the oldest message it can see.
- **Backlog gap.** When a worker chunk has `gap > 0` the broker reloads the
  worker's history, sends each recovered message to open conversations as a
  sequenced `message{history: true, after_message_id}` (timeline order;
  `after_message_id` is the retained message it follows, `null` when none
  precedes it; the key is always present), and reports what stayed missing in a
  sequenced event, with no `error` or `close`:

```json
{"type":"agentChat","data":{"v":1,"op":"coverage","conversationId":"conv-1","agentId":"ses-aaaaaaaaaaaa",
 "generation":"22222222-…","sequence":9,"oldest_retained":"m-0001","truncated":false,
 "holes":[{"after_message_id":"m-0004","before_message_id":"m-0006","count":1}]}}
```

  A reload that fails (worker gone, over the reload bound) reports the gap as
  a hole with `count` when known (Atem: never, since the worker's `gap`
  counts items, not messages). The `coverage` event carries the session's
  whole hole list (≤ 16, then `holes_more`) and follows a reload only when
  a hole was recorded; a reload that restores everything sends none.
- **Resync** (reopen) only on: a sequence gap in the conversation, a fenced
  conversation (`stale_target` for its attachment, a new attachment), another
  `generation`, or `close` with a `reason`: `switched` (`/clear`, resume,
  `/new`), `withdrawn` (chat withdrawn), `restarted` (new process), `evicted` (a
  ninth conversation), `fenced`, `reset` (any other host reset); Atem sends the
  first four (a fenced attachment's conversations end with its transport).
  Truncation, holes and `coverage` events never ask for one.

### D. `receipt.result`

```json
{"type":"session","data":{"v":1,"op":"receipt","request_id":"44444444-…","target":{…},"kind":"prompt",
 "state":"completed","detail":"done","updated_at":1760600000000,
 "result":{"turn_id":"turn-7","user_message_id":"turn-7-u","outcome":"done",
           "reply_message_ids":["turn-7-a-0001","…","turn-7-a-0032"],"more":true,"replies":"complete"}}}
```

- On `completed` `prompt` receipts only. `turn_id`, `user_message_id` and
  `outcome` (`done`|`interrupted`, equal to `detail`) are journaled with the
  `completed` transition (ids only, never text); the user message id is
  the one recorded when the prompt was accepted, retained or not (only ids
  that aren't opaque ids can't be journaled: that receipt has no
  `result`). `reply_message_ids` (the turn's assistant messages, timeline order,
  approval cards left out (a view-only `receipt_query` must not learn their ids;
  `history{request_id}` pages them to attachments with `control`), **at most
  32**; an id that can't be named is dropped and makes `replies` `partial`),
  `more` (true when more replies are retained) and `replies`
  (`complete`|`partial`| `unavailable`, the turn's coverage as in §C) are
  computed from retained history each time the receipt is sent, so they may
  change with late content or eviction. The rest come from
  `history{request_id}`; nothing is ever re-run to recover replies. An
  `outcome_unknown` prompt has no `result`.
- Bounds: a receipt with `result` is ≤ 6 KiB (32 ids ≤ 128 bytes each, plus
  §1's bounds); a `receipts` reply holds ≤ 64 receipts (`request_ids`' bound),
  so ≤ 384 KiB, below the 1 MiB message bound without continuation.

### F. Chat Send acquires the lease with the prompt (`chat.send_acquire`)

Chat and the remote terminal share one lease per session; viewing
either needs none. Remote terminal input needs an explicit Take
Control (§5 `acquire`). A chat Send needs no separate step:

| ownership at admission | Send |
|---|---|
| nobody | acquires and submits in one host operation |
| this attachment | submits under its current lease |
| another attachment | refused `lease_held` naming the holder; only an explicit, confirmed takeover takes it |
| host work (R9.14) | with `deliver: "queue"` (§J) taken without the lease; any other as for another attachment |

**Wire.** A §6 `submit` of kind `prompt`, or a chat-v1 `submit` with
`text`, may carry `acquire: true`, and with it `takeover: true` plus
`expected_controller`, the lease the user confirmed taking over, in the
descriptor's `controller` shape (§4). Its binding then carries no
`lease_epoch` (as for §5 `acquire`):

```json
{"type":"session","data":{"v":1,"op":"submit","id":"…",
 "binding":{"target":{…},"attachment_gen":"33333333-…"},
 "request_id":"44444444-…","kind":"prompt","payload":{"text":"run the tests"},
 "acquire":true}}
{"type":"session","data":{"v":1,"op":"submit","id":"…",
 "binding":{"target":{…},"attachment_gen":"66666666-…"},
 "request_id":"44444444-…","kind":"prompt","payload":{"text":"run the tests"},
 "acquire":true,"takeover":true,
 "expected_controller":{"controller_session":"…","lease_epoch":7}}}
{"type":"agentChat","data":{"v":1,"op":"submit","conversationId":"…","agentId":"ses-aaaaaaaaaaaa",
 "generation":"22222222-…","requestId":"44444444-…","text":"run the tests","acquire":true,
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

- **Field rules** (each `invalid_request`, nothing recorded, no lease
  change): `acquire` and `takeover` appear only as `true`; `takeover` needs
  `acquire` and `expected_controller`, and `expected_controller` needs
  `takeover`; `acquire` excludes `binding.lease_epoch`. Only `prompt` (chat:
  `text`) may acquire. `interrupt`, `stop` and `approval_rule_revoke` with
  `acquire` are `invalid_request`; an approval answer with `acquire` is
  `unsupported_version` (§G). Without the advertised feature, `acquire` is
  `unsupported_version` (§A).
- **Why `prompt` only.** `interrupt` acts on the turn the current controller
  started: an acquiring interrupt from someone else is exactly the silent
  ownership change Send must never make, and on an unowned session an explicit
  Take Control first loses nothing (a raced interrupt is refused `stale_lease`,
  never misapplied). `stop` ends the process and with it every lease
  (`process_ended`), so acquiring for it means nothing.
- **Without `acquire`** a `prompt` is §6's: the current lease
  (`lease_epoch`) is checked and a wrong one is `stale_lease`. A
  client that holds the lease sends this form; a client that doesn't (or no
  longer knows) sends `acquire: true`.

**Request identity.** `acquire`, `takeover` and `expected_controller` are
admission parameters, like `binding.lease_epoch` and `attachment_gen`: they
are in neither the payload digest nor the immutable request (§6 unchanged:
`payload` is `{"text"}`). A duplicate `request_id` returns the recorded
receipt whatever flags it carries; it never acquires, takes over, renews or
re-executes. Why: a retry must be safe whatever the client believed about
ownership when it resent. The client keeps the `request_id` and text from
the first Send through a `lease_held` refusal, the takeover confirmation
and any uncertain delivery. If the first attempt was in fact accepted (its
reply lost), the confirmed retry gets the original receipt instead of
`request_id_reused`, which would tempt a new id and a second run. Flags in
the digest would buy nothing, since a duplicate never acts on them. A
refused Send records nothing, so the retry is a new admission. Before
offering a new Send or a takeover after an uncertain delivery, the client
checks the receipt (`receipt_query`). Neither a query nor a duplicate
acquires.

**Admission** (one step of the broker's single-threaded pass, so no other
admission, local input or lease change comes between its checks and its
commit; `SessionHost::submit`):

1. Binding (attachment, full target, trust and process generation):
   `unauthorized`/`stale_target`/`unknown_session` as §2.
2. Decode and field rules: `unsupported_version`/`invalid_request`.
3. Duplicate `request_id`: the recorded receipt (view only, no `lease`
   field) or `request_id_reused`.
4. `control` → `forbidden`: the attachment's principal holds `control`
   now (§H). Control authorizes the operation; the lease only coordinates
   writers.
5. A session that accepts work → `session_closed`; one whose descriptor
   lacks `chat-v1` → `busy` ("chat is not available for this agent"), so
   nobody takes control for a prompt that can't run.
6. Ownership, on the host's monotonic clock at this instant (a lease with
   `now >= deadline` has expired: the host applies the expiry first, with
   its `lease_changed{expired}`, as on any clock step). Never as Astation
   last displayed it:
   - held live by this attachment: **own**, no lease change;
   - held by this `controller_session` on another attachment: `stale_lease`
     (as §5 `acquire`);
   - held by host work (R9.14 item 1) and the prompt carries `deliver:
     "queue"` (§J): taken **without the lease**, no lease change (`takeover`
     changes nothing: nobody takes over a task to send a message);
   - held by another, no `takeover`: `lease_held`;
   - held by another, `takeover` with an `expected_controller` other than
     the current (`controller_session`, `lease_epoch`): `lease_held` (a
     stale confirmation never authorizes a different takeover);
   - held by another, `takeover` matching: a **takeover** is planned;
   - nobody: a **grant** is planned (also with `takeover`: nobody's control
     is taken, so the confirmation isn't needed).
7. The prompt's static checks: text ≤ 32 768 bytes after trimming, and for host
   work not starting with `!` or `/` (`ChatSession`'s `clean_prompt`; another
   sender's `/` command: [../agent-chat-api.md](../agent-chat-api.md) §3.7, its
   `!` command: R9.19), now at admission → `invalid_request` with the check's
   text.
   Dynamic ones (status ready, no unsent terminal input, the same
   generation) stay at dispatch (`rejected` with the adapter's text; a
   `deliver: "queue"` waits instead, §J).
8. `receipt_limit`; the attachment's in-flight bound, and §J's 20 messages →
   `busy`.
9. A planned grant or takeover reserves its epochs durably (§5 epoch
   blocks). Failure → `busy`.
10. `accepted` is written durably (fsync), with the submitter principal
    and its `control_gen` (§H). A failure here or in step 9 is §I: `busy`,
    no lease change, nothing executes, the journal halts, and after the
    restart the request is `rejected` ("acceptance not confirmed"); a
    resend uses a new `request_id` (§I.5). Epochs reserved in step 9 may
    then be skipped, which §5 allows.
11. **Commit.** Only now the lease moves: a grant or takeover gives this
    attachment a new epoch with the full 15 s (capped by its authorization);
    a takeover also raises the input epoch, so the previous holder's queued
    bytes are dropped at the write boundary. Every other attachment with
    `view` gets `lease_changed{granted|takeover}` and subscribers get
    `session_changed`. Then the reply, then scheduling as any prompt (§6).

**Reply.** The reply that admits the Send carries the sender's lease:
session `receipt{state:"accepted", …, lease:{lease_epoch, ms_left}}`, or
chat-v1 `accepted{requestId, lease:{lease_epoch, ms_left}}`. That covers a
grant, a takeover and own. For own the epoch is unchanged and `ms_left` is
what remains: a Send never extends a lease (§5 rule 4). The client applies
it as the reply to an `acquire` sent when the Send was sent (§5 rules 2–5:
deadline = send time + `ms_left`). No other receipt carries `lease`: not
`executing`/final ones, duplicates or `receipts`, nor the `accepted` of a
message taken while host work holds the lease (step 6): its sender holds none
and needs none. A client whose admitting
reply was lost doesn't control. If the registry shows it as controller, an
explicit `acquire` (the repeat-acquire rule) returns the current lease
unchanged.

**Refusal.** `lease_held` names the holder in the descriptor's shape so the
UI can offer "Take over and send":

```json
{"type":"session","data":{"v":1,"op":"error","re":"…","code":"lease_held",
 "controller":{"controller_session":"…","lease_epoch":7}}}
{"type":"agentChat","data":{"v":1,"op":"error","conversationId":"…","requestId":"44444444-…",
 "code":"lease_held","text":"another controller holds this session",
 "controller":{"controller_session":"…","lease_epoch":7}}}
```

Every `lease_held` carries `controller`, the §5 `acquire` refusal included. The
host names only the opaque `controller_session`. Mapping it to a person or
device is Astation's job (its link is one attachment, and it arbitrates its own
clients before they reach the host). Nothing in a refusal is recorded or
executed, and no takeover happens.

**Renewal and release.** The lease is the attachment's, as after §5
`acquire`: it lasts 15 s and its holder renews it every 5 s (§5). Astation
owns renewal. The native app renews while that session's chat or terminal
view is in the foreground on the device whose user sent. It stops when the
view closes, the app goes to the background or the device sleeps, and then
sends `release` (best effort; otherwise the lease expires). For the
protected local API, the caller holds the lease explicitly: Astation renews
only while that caller keeps renewing through the API and releases when the
caller's API session ends. An abandoned caller loses control within 15 s.
The host renews nothing implicitly: not chat `open`, `history`, terminal
`subscribe`, `receipt_query`, a duplicate submit, a Send under the own
lease, nor execution of an accepted prompt. Expiry, release, local input or
a takeover don't cancel accepted work (§6).

**What else holds.** Local terminal input revokes any remote lease before it is
written (`local_input`, §5). A Send queued behind a running turn is then refused
at dispatch by the adapter's unsent-input check; one with `deliver: "queue"`
waits (§J). A Send's prompt is a §6 receipt
with every check and transition of it. Process replacement ends the lease
(`process_ended`) and rejects accepted prompts (`session closed`); a trust
change rejects them (`host trust changed`). A principal that loses `control` is
fenced durably (§H): leases held by any of its attachments are revoked
(`lease_changed{revoked}`), and its `accepted` work not yet `executing`, from
any of its attachments, live or gone, is rejected (`detail:"control revoked"`),
now or at dispatch after a restart; executing work isn't cancelled. This happens
when the principal's grant is removed or lapses, before a new attachment of it
is welcomed.

Fixtures: `r8-send-acquires-an-unowned-session`,
`r8-send-under-the-own-lease-checks-the-epoch`,
`r8-send-refused-while-another-holds-then-takeover`,
`r8-two-simultaneous-sends-acquire-once`,
`r8-ownership-is-checked-at-admission-not-as-displayed`,
`r8-local-input-wins-over-a-send`,
`r8-stale-takeover-confirmation-is-refused`,
`r8-duplicate-send-never-reacquires-or-replays`,
`r8-disconnect-right-after-acceptance`,
`r8-failed-persistence-changes-no-lease`,
`r8-expired-lease-is-checked-at-admission`,
`r8-revoked-control-refuses-the-send-and-its-queued-prompt`,
`r8-process-replaced-before-dispatch`, `r8-send-acquire-wire-rules`,
`r8-delayed-send-reply-does-not-regrant-lost-control` and, client side,
`r8-client-delayed-send-reply-never-restores-control`.

**Client rule for the reply's `lease`** (normative; §5 rules 1–5 apply as
to an `acquire` reply). The `lease` on an admitting receipt is applied only
if (a) its `re` is a submit still outstanding on the current attachment (a
reply to a submit sent on a replaced or fenced attachment is dropped: the
receipt state may be shown, the lease never), (b) its `lease_epoch` is not
lower than the highest `lease_epoch` the client has seen for that session
since the submit was sent (from `lease_changed`, `session_changed`,
`sessions` or another `lease`): a lower one was superseded by local input,
takeover, expiry, release or revocation while the reply was in flight, and
(c) the deadline it gives (submit send time + `ms_left`) is still ahead
(`now < deadline`). Otherwise the client stays a viewer; only an explicit
`acquire` or a new Send regains control. On the host a superseded grant is
already gone, so the old epoch is `stale_lease`.

### G. Lease-free approval answers (`approval.lease_free`)

Answering a permission prompt is a decision about that prompt, not writer
coordination: it doesn't need the lease and never moves it.

- **Payload** (strict): `{approval_id, decision, rule_id?, message?, answers?}`.
  `acquire` is refused `unsupported_version`, with no effect: in the payload or
  beside it (§F's submit field). The binding's `lease_epoch` is optional and
  ignored, as for `approval_rule_revoke`: a stale epoch or someone else's
  isn't refused. chat-v1 answers (`submit` with `approval`) follow the same
  rules.
- **Own words need `prompt`** (#129). The text of a `deny` reaches the agent as
  the denial reason (the hook prints `{"behavior":"deny","message":…}`, and
  Claude Code shows the model that message:
  [account-trust.md](../account-trust.md) §6a). Without this rule any principal
  that may answer approvals could attach up to 2 KiB of its own words,
  including one that holds `approval` but not `prompt` (a scoped service, a
  browser grant), which would turn approvals into a prompt channel. A `deny`
  carrying `message` is admitted only from a principal that also holds `prompt`:
  a native member with `control` (it holds every op), a service whose
  `scope.ops` has `prompt`, a browser grant whose `ops` has `prompt`. From any
  other principal the request is refused `invalid_request`, like the other
  field-rule refusals of §F: nothing is recorded and the approval stays pending.
  The same `deny` without `message` is admitted (the agent is told "Denied from
  Astation"). The text is refused, not dropped: the payload digest covers it,
  and a sender must not believe its words reached the agent. The check sits with
  the op scope check (R9.6) and comes after it, so a principal without
  `approval` is still `forbidden`; it applies to the session-v1 and the chat-v1
  form alike. The refusal's `detail` is `deny text needs the prompt permission`
  (session `error`). The same holds for a `text` in `answers`, whose refusal's
  `detail` is `own words need the prompt permission`; options alone need no
  `prompt`. Clients show no text field to such principals.
- **Admission**, in order: a duplicate `request_id` returns its receipt
  (view only); `control` → `forbidden` (a verified attachment with
  `control`; view-only ones get no card and can't answer); a session that
  accepts work → `session_closed`; the approval pending for exactly the
  binding's `session_id` and `process_gen`, and an `allow_always`
  `rule_id` it offered, else `stale_target`; an answer that fits its card, else
  `invalid_request` (§6a). No lease check of any kind.
- **Never moves the lease.** No grant, takeover, renewal or release, no
  `lease_changed`, no `session_changed`. The holder keeps its epoch and
  deadline, and its queued input isn't fenced. A non-holder's answer is
  handed over like the holder's.
- **First answer wins.** The first answer the host admits while the request
  is pending wins. In the same step it goes `executing` and the approval
  closes (`approval_closed{answered_remote}`, push resolved). A later
  answer, from the holder or anyone, is `stale_target` and nothing of it is
  recorded; so is one to a request already closed (`answered_terminal`,
  `timed_out`, `interrupted`, `released`, `process_ended`). Holding the
  lease gives no priority. A duplicate of the winning answer returns its
  receipt. The terminal's own prompt races it (§6a: `outcome_unknown` when both
  crossed).
- **Rules** are granted only with the exact rule and scope the card showed
  (`allow_always` names an offered `rule_id`). A rule revoke needs `control`,
  no lease, and refuses `acquire`.
- §6a has the rest: delivery to every attachment with `control` whoever
  holds the lease, push, the receipt lifecycle, the 630 s hand-off deadline,
  release on Codex input, restart behaviour, and lease changes never
  closing an approval.

Fixtures: `r8-approval-answer-by-a-non-holder-leaves-the-lease`,
`r8-approval-answer-keeps-the-holders-deadline` (answers by the holder
and a non-holder at t = 6000/9000 leave the holder's deadline at 15 000,
its queued input is written, and an answer with no holder grants
nothing), `r8-approval-answer-with-acquire-is-refused`,
`r8-approval-answers-crossing-first-wins`,
`r8-approval-answer-to-a-closed-request-is-stale-target`.

### H. Submitter principal and the control fence

Control is a permission of an authenticated principal, not of an attachment, and
accepted work keeps the authority it was accepted under only while that
principal keeps `control`.

- **Principal.** The authenticated identity an attachment speaks for, set
  by the host from the channel's authentication, never from message fields
  and never from the relay (relay labels are display only). Each device with a
  signed grant on the account is its own principal (its verified device id,
  `../account-trust.md` §3.3); Astation's native and API callers stay inside
  Astation's principal, and Astation arbitrates them (§F). `attachment_gen` and
  `controller_session` are not principals: every connect or re-authentication
  makes new ones for the same principal.
- **Control generation.** Per principal the host keeps, durably in the
  journal, whether it holds `control` and a `control_gen`: an integer from
  1 that never decreases and is never reset (kept like the lease-epoch
  floors). Every revocation of `control` raises it by one. Granting
  `control` again keeps the raised value; it never restores an old one.
- **Recorded at acceptance.** The `accepted` record carries the submitter
  `principal` and its `control_gen` at admission. Like `attachment_gen`
  this is admission metadata: it is in neither the payload digest nor the
  immutable request (§6), so duplicates and `request_id_reused` are
  unchanged (a duplicate needs only view).
- **Revocation is a durable fence.** When the host learns that a principal
  lost `control` (its grant is removed or lapses,
  `../account-trust.md` §3.4), it does in one step of the pass:
  1. write the fence `control_revoked{principal, control_gen}` (the raised
     value) durably (fsync);
  2. fence the principal's live attachments that had `control`, and revoke
     a lease held by any of its attachments (`lease_changed{revoked}`; the
     input epoch rises, so queued bytes are dropped);
  3. reject each of its `accepted` requests not yet `executing`, whichever
     of its attachments submitted it, live or gone (`rejected`,
     `detail:"control revoked"`, each persisted);
  4. only then welcome the new attachment.

  Executing work isn't cancelled (§6).
- **A failed revocation write.** If any write of that step fails (the fence in
  step 1, or a rejection in step 3), whatever the rollback did, the host goes on
  in memory, in the same step: it fences the principal's live attachments that
  had `control` and revokes the lease as in step 2 (the input epoch rises, so
  the worker drops queued remote bytes at the write boundary; the epoch of that
  `lease_changed` is not persisted, which is harmless: clients order by
  `runtime_epoch` first, and the restart starts a new one), and marks every one
  of the principal's `accepted` requests not yet `executing` `rejected`,
  `detail:"control revoked"`, in memory, sent to any live attachment entitled to
  the receipt. The journal halts (§I): every later session request is `busy`
  "journal halted; restart Atem", an `init` is answered with that `error` and
  its channel closes (the link stays), and **nothing queued is dispatched after
  a journal halt**, of any principal (nor any remote terminal input admitted),
  until the restart. These in-memory rejections aren't persisted; the restart
  rejects the same requests anyway, because a halted run never writes a clean
  close (Recovery, below), so they can never run.
- **Clean close.** At an orderly shutdown (SIGTERM/SIGINT, idle exit,
  replacement) whose journal is healthy (not halted, no failed write in
  this run), after admission has stopped and the last other journal write
  is durable, the host writes `<journal>/clean_close`
  (`{"runtime_epoch": n}`, the run's own epoch; temp, fsync, rename,
  directory fsync). A crash, a kill, a halted journal or a failed write
  (including a failed fence) means no clean close. At startup the host
  reads it before incrementing `runtime_epoch`: the previous run ended
  cleanly only when the file exists, parses and names the stored epoch.
  Then it removes the file (and the incremented epoch supersedes it in any
  case, so a removal that fails can't vouch for a later crash). An
  unreadable or stale file counts as no clean close.
- **Dispatch check.** Before an `accepted` request becomes `executing`
  (queued in this run, or recovered after a broker restart or worker
  adoption) the host checks its recorded principal: it must hold `control`
  now, with `control_gen` equal to the recorded one. Otherwise `rejected`,
  `detail:"control revoked"`, never executed. Kinds dispatched in the step
  that admits them (`interrupt`, `stop`, approval answers, rule revokes)
  pass trivially.
- **Same principal, new connection.** A disconnect, a reconnect, a
  re-authentication with the same permissions or an attachment replacement
  leaves `control_gen` unchanged, so accepted work goes on, as it does
  after lease expiry or release (§6). A principal that regains `control`
  after a revocation has no authority over work accepted before it: that
  work carries the older `control_gen` and was rejected at the fence, or is
  at dispatch.
- **Recovery** (broker restart, with worker adoption). Before anything is
  dispatched, every recovered `accepted` request not yet `executing` is
  resolved in this order, each resolution persisted:
  1. on the refusal list (§I.3) → `rejected`, with the detail its entry
     records: `acceptance not confirmed` for a failed admission write,
     `withdrawn by the host` for the `host-work` principal's withdrawal
     (R9.14 items 4 and 6);
  2. the previous run did **not** end with a clean close → `rejected`,
     `detail:"authorization history unknown"`, for every principal but
     `host-work` (R9.14 item 6, below), whatever the journal holds (a
     fence on disk or not: a failed write may have left it, so what
     reached the disk never changes the outcome);
  3. after a clean close: host trust changed → `host trust changed` (§6);
     `control_gen` below its principal's durable one → `control revoked`;
     the rest is dispatched only once its principal's control is
     confirmed in this run: when an attachment of that principal is welcomed
     with `control` (welcomed without it, the fence is written first and the
     work is `control revoked`). Not confirmed 60 s after the host's start
     (`now >= start + 60 000`) → `rejected`, `detail:"control not confirmed"`.

  `executing` work is unaffected: reconciled, else `outcome_unknown`
  (§6). The `host-work` principal's requests follow R9.14 item 6 instead
  of steps 2 and 3: every other recovered `accepted` one is `rejected`,
  `withdrawn at recovery`, and its `executing` prompts are reconciled
  from the adopted worker's chat. If a resolution can't be persisted, the
  host starts with remote sessions disabled (`welcome.host_error`) and
  dispatches nothing.

  **An own device's message that waits** (§J; its principal is a
  `member:<device_id>`) waits on, in its order, after a clean close and after a
  crash: steps 2 and 3 don't wait for the device. The signed device list, which
  the host keeps with every change of it, says whether the device still holds
  `control`; one that lost it is `control revoked`. A changed host trust rejects
  it as in step 3. An integration's or a browser grant's message that waits is
  resolved by steps 2 and 3 like any other work, so an absent sender holds up
  the messages behind its own for 60 s at most.

  Requests already `rejected` in the journal keep their detail; the
  in-memory rejections of a failed revocation write (above) were never
  persisted, so the same requests come back `rejected` with step 2's
  detail. Only the state is final; a detail is the best the journal can
  establish.

  Why rule 2: a clean close proves every revocation this host observed is
  durably fenced, so the stored `control_gen` is a complete history of
  them. Without one, a revocation may have been observed and lost (the fence
  write fails, the host restarts, control is restored before the principal next
  authenticates, and a current `control` flag can't show the missed revocation),
  so no recovered queued work runs but the messages above. The cost: after a
  crash, other queued prompts that never started must be sent again by the
  client, with a new `request_id` (the old one is final, §I.5).

  Why the 60 s confirmation stays (after a clean close only): rule 2
  covers revocations the host saw; confirmation covers those that happen
  while it is down, learned only from the principal's next
  authentication (welcomed without `control`, the fence is written before
  anything of it runs), and the bound keeps a prompt from running long
  after its sender went away. The restart disconnected every client anyway; they
  reconnect and query.

Fixtures: `r8-revoked-control-refuses-the-send-and-its-queued-prompt`,
`r8-revoked-control-fences-work-across-reconnect-and-restart`,
`r8-control-fence-holds-when-a-rejection-write-fails`,
`r8-failed-fence-write-rejects-queued-work-at-once`,
`r8-failed-fence-write-then-control-restored-never-runs`,
`r8-crash-rejects-queued-work-whose-history-is-unknown`,
`r8-clean-close-runs-queued-work-once-its-principal-is-confirmed`,
`r8-recovered-work-needs-its-principal-confirmed`.

Conformance obligations (implementation tests, not wire fixtures): fault the
fence write with both rollback outcomes and the rejection writes; check that a
halted journal also blocks queued raw terminal writes at the PTY write boundary
(they don't pass through the `accepted` → `executing` transition); fault the
refusal-list write and its atomic replacement, with crashes before and after its
rename and before and after the `rejected` transition is durable: replaying or
clearing the list is idempotent and never lets a refused request run; and crash
before, during and after the clean-close write and its removal.

### I. Admission persistence: one rule

It applies to every kind and to both forms of submit (session `submit`, chat-v1
`submit`): a request answered `busy` never executes. `FileJournal` does an fsync
per transition, cuts the log back after a failed write, and refuses every later
append until the journal is reopened.

1. **Accepted means durable.** A request is accepted only when its
   `accepted` record is written and fsync'd. Only then does anything act
   on it: the lease moves (§F step 11), the reply is sent, the work is
   scheduled.
2. **A failed admission write is a definitive refusal.** If a journal
   write of an admission fails (the epoch reservation, §F step 9, or the
   `accepted` record, step 10): no lease change, no `lease_changed` or
   `session_changed`, no receipt, nothing scheduled. The journal halts:
   until the runtime restarts and reopens it, every session request is
   `busy` (`detail:"journal halted; restart Atem"`) and nothing
   becomes `executing`, which needs a durable write too. Before replying,
   the host records the refusal durably apart from the failed log: the
   request's immutable values (§6; no payload) go on the journal's refusal
   list (`<journal>/refused`, replaced atomically: temp, fsync, rename,
   directory fsync). Then the reply: `error{code:"busy", detail:"acceptance
   not recorded"}`. The list holds one entry per `request_id`: the first
   one stays, whoever submitted it, and an entry for an id already listed
   writes nothing. It never grows past what a restart reads back (its JSON
   within 8 MiB, `MAX_RECORD_BYTES`): an entry that would is refused, and
   nothing is written (R9.14 item 4 says what that means for a withdrawal;
   a failed admission write has halted the journal first, so it never
   meets a full list in practice).
3. **Resolved at restart, never executed.** When the journal reopens,
   before recovery dispatches anything, each request on the refusal list
   is made durably `rejected`, with the detail its entry records
   (`acceptance not confirmed` for a failed admission write; `withdrawn by
   the host` for the `host-work` principal's withdrawal, R9.14 item 4): a
   `Transition` when its `accepted` record is on disk after all (the write
   failed after a partial or complete write, or the rollback failed), else
   a receipt recorded directly as `rejected` (— → `rejected`, nothing
   accepted) with its immutable values. Then the list is cleared. If that
   can't be done, the host starts with remote sessions disabled
   (`welcome.host_error`, as for a damaged `runtime_epoch`) and dispatches
   nothing. What reached the disk never changes the outcome, so every
   implementation agrees on it.
4. **No durable refusal, no `busy`.** If the refusal can't be recorded
   either, the host doesn't answer `busy`: it closes the link with no
   reply and stays halted, and the client treats the request's delivery as
   uncertain. After the restart the journal decides: nothing (the request
   was never accepted), or, when the `accepted` record reached the disk, an
   accepted request that §H's recovery rejects (`authorization history
   unknown`: a halted run never ends with a clean close). The same holds
   for a crash after the `accepted` record became durable and before the
   lease moved or the reply was sent. Either way it never runs and no
   lease is granted:
   leases aren't persisted, and a lease is only ever granted in the step
   that sends the admitting reply. The client follows §F: `receipt_query`
   before any new Send or takeover.
5. **Resending.** Before the restart a retry is `busy` (halted). After it,
   a duplicate of the refused request returns its recorded `rejected`
   receipt (view only, no `lease`) whatever flags it carries, and is never
   re-admitted. To send the same text again the client uses a **new**
   `request_id`. Why: the old id is final and can only ever return
   `rejected`, and a new id can't run the prompt twice because the old one
   is durably refused. It is the one case where the client changes ids,
   and only once the old id is known to be final; §F keeps the id through
   `lease_held`, the takeover confirmation and uncertain delivery because
   there the old id may still run. A client that doesn't know why it got
   `busy` queries after reconnecting: `rejected` (whatever the detail:
   "acceptance not confirmed", "authorization history unknown") → a new
   id; nothing recorded → the same id.
6. As in §6: a failed `executing` write rejects the request before any effect,
   and every exit from `executing` is persisted before it is reported; any
   failed write halts the journal as in 2.
7. **Which detail wins at restart.** "acceptance not confirmed" (the
   refusal list) is resolved first and wins over §H's "authorization
   history unknown": the client was told `busy`, and the detail confirms
   that refusal. Both are `rejected`, final and never executed, so the
   choice changes no outcome (§H, Recovery, gives the full order). A
   withdrawal's entry wins the same way: `withdrawn by the host` over
   `withdrawn at recovery` (R9.14 item 6).

Fixtures: `r8-failed-persistence-changes-no-lease` (single failure, the
retry with the same id while halted, then the restart: `rejected`, the
same id returns that receipt and isn't re-admitted, a new id is),
`r8-double-write-failure-takeover-never-runs` (a confirmed takeover while
another holds the lease: the write and its rollback fail, so the record
may be on disk; no lease change, `rejected` after the restart, never
executed, the same id returns the receipt),
`r8-crash-after-durable-acceptance-grants-no-lease` (durable, then a
crash before the grant: no lease, and after the restart `rejected`
"authorization history unknown", never executed).

### J. Chat messages that wait (`chat.queue`)

The host always takes a chat message. It gives it to the agent at once when it
can, also while the agent works; else it keeps it and gives it when it can.
Astation marks every chat prompt but a `!` command `deliver: "queue"` when the
welcome lists `chat.queue`.

**Send.** A §6 `submit` of kind `prompt` may carry `deliver`, a JSON
string naming how the prompt meets a busy agent:

```json
{"type":"session","data":{"v":1,"op":"submit","id":"…",
 "binding":{"target":{…},"attachment_gen":"33333333-…"},
 "request_id":"44444444-…","kind":"prompt","payload":{"text":"also run the linter"},
 "acquire":true,"deliver":"queue"}}
```

- `queue` (feature `chat.queue`) is the only value a host takes. The rule for
  clients: send `deliver: "X"` only when the welcome lists `chat.X`
  (atem-client refuses before sealing otherwise, "host feature not
  available", a hand-built submit too).
- **Field rules** (`invalid_request`, nothing recorded, checked before any
  lease or session state, as §F's are): a value this host doesn't take, or
  `deliver` beside a kind other than `prompt`. A `deliver` that isn't a JSON
  string doesn't decode (`unsupported_version`). Without `deliver` the prompt
  is §6's (refused while the agent works).
- **Request identity.** `deliver` is an admission parameter like
  `acquire`: in neither the payload digest nor the immutable request. A
  duplicate `request_id` returns the recorded receipt whatever it carries.
- Rights, `acquire` (and a confirmed `takeover`, §F) and files (§6 "Files") are
  as for any prompt. The lease counts when the message is sent. The agent
  process must be the same when it is given.
- **The sender must keep its right** as long as its message waits, also while it
  is away: `control` at the same generation, a service's or grant's expiry,
  its issuer (R9.6), and the session in its scope. Once one of them is lost, the
  message is `rejected`, `control revoked`. While the group of the session can't
  be told (after a restart, or a group's changed repos not read yet) nothing is
  lost: the message waits.
- **While host work holds the lease** (as while a task runs, R9.14), the message
  is taken without it: its `accepted` receipt carries no `lease`, and there is
  nothing to take over. Held by another device it is `lease_held`, as any Send
  (§F).
- **Order.** While a message is kept, later ones line up behind it, whoever sent
  them. Tasks and other agents' messages wait until none is kept; only a
  rollback task goes before the messages (host-work-v1 §4 "Dispatch"), also while
  it waits for the host (after a start, until the Station is synced). Not while its
  sender is on hold, nor while another device has control, as an open chat keeps it:
  the rollback waits for that itself, and the messages go. A change
  of control after a message was taken doesn't hold it back, and drops nothing
  of it while it is being written.
- **Never kept**, refused as a prompt is (§6, §F): a sender without the right
  (`forbidden`), the lease (`lease_held`, `stale_lease`), a text over 32 KiB
  (`invalid_request` with `acquire`, else `rejected`),
  a session that isn't running (`session_closed`) or has no chat (`busy`), and
  Codex before its first prompt at the terminal (`rejected`: the message would
  wait for somebody at the machine). And with 20 messages kept for the session,
  one more: `busy`, detail `20 messages wait already`, nothing recorded, no
  lease moved.
- **A text that starts with `/`** is a command of the agent: it is typed at once
  or refused, never kept, and `deliver` changes nothing
  ([../agent-chat-api.md](../agent-chat-api.md) §3.7).
- **A text that starts with `!`** is a command for the agent's shell: it is never
  kept either, and one with `deliver` is refused (R9.19 "`!` in the chat").
- A prompt without `deliver` is never kept, and neither it nor a command passes
  the messages that wait: `busy`, detail `other messages wait`.
- chat-v1's text `submit` takes no `deliver` (Astation sends chat through
  session-v1): one carrying it is refused `invalid_request`, nothing
  recorded.
- Vectors: `fixtures/session/submit-v1.json` (each case decoded or not,
  `deliver` as read, the payload digest, a host's verdict; for a `!` command, the
  first rule its submit breaks).

**The receipt:**

| the message | its receipt |
|---|---|
| given to a ready agent with no prompt pending: exactly §6's prompt, accepted when the agent records it | follows the turn: `completed` with `done`/`interrupted` and its `result` (§D) |
| given while the agent works, or a prompt is pending: its text written as one paste plus Enter, through the same fenced write | `completed`, `detail` `delivered while busy`, no `result`, once the worker reports the write; `outcome_unknown` (`write interrupted`) when the write's fate is unknown; `rejected` when nothing was written (`could not write to the terminal`, or the worker's reason when it held the write at the write boundary because an approval or a question took the screen meanwhile) |
| kept | stays `accepted`, for days if need be, until the message is given; then as above |
| cancelled while it was kept | `rejected`, `detail` `cancelled` |
| the session ended while it was kept | `rejected`, `detail` `the session ended; not sent` |
| it can't be given any more: the sender lost the right, a file is gone | `rejected` with that `detail`, as for any prompt |

The receipt makes no claim about which turn handles the text (below). Its
changes aren't pushed to a new connection, so a device that was away asks with
`receipt_query` when it is back, up to 7 days after the session closed (§6). It
puts a text that wasn't sent back into its box from its own copy, by
`request_id`, but not one that was `cancelled`: whoever cancelled it has it.

**Why messages wait.** The reason belongs to the agent, not to a message: all
wait for the same thing.

| `reason` | the agent |
|---|---|
| `task` | runs a task, whoever sent it (its turn may run, also after a restart). A turn that only takes something in, such as another agent's message, a reply or a result, is no task: the message joins it as any working turn. Also, when no reason below applies, while a rollback task is next, which goes before the messages ("Order") |
| `typing` | has text in its terminal's input that nobody has sent, which the message would join. A draft set aside in Claude Code (Ctrl+S) holds nothing up while the input is empty. Claude Code may put it back after the next message, so the one after that waits until the input is seen: with the draft, which is such text, or still empty |
| `approval` | waits for an approval, a card or its own dialog |
| `question` | asks something else on its screen, which an Enter would answer: Claude's `AskUserQuestion` or `ExitPlanMode` selector; Codex's `request_user_input` view, its "Implement this plan?" and "Approaching rate limits" prompts, a question it doesn't wait for (§6a) while somebody has it open there, its permissions and network-access requests and its prompt to send input to a terminal |
| `menu` | has a menu open in its terminal ([../agent-chat-api.md](../agent-chat-api.md) §3.7). An `interrupt` closes it, and the message then goes by itself |
| `agent` | isn't ready for another reason, such as starting; or runs a `!` command from the chat (R9.19), whose output isn't there yet |

**What an open chat gets** (chat-v1, H→C). These carry `generation` and
`sequence` like every live event.

```json
{"op":"opened", …,"status":{"state":"working","since":1760500000000,
                            "waiting":{"n":2,"reason":"task"}},
 "waiting":["44444444-…","55555555-…"]}
{"op":"waiting", …,"requestId":"44444444-…","text":"also run the linter","at":1760500000100}
{"op":"waiting_gone", …,"requestId":"44444444-…","outcome":"given"}
```

- `opened.waiting` lists the request ids of the messages that wait, in order,
  without their texts. It is left out when none waits.
- `waiting` `{requestId, text, files?, at}` comes once for each of them after
  the first page's `history_end`, and whenever another message is kept. `text`
  and `files` are as in `message` (a viewer without `control` sees what
  `message` would show it), `at` is when the host took it (Unix milliseconds).
- `waiting_gone` `{requestId, outcome}` tells every open chat that one no
  longer waits:
  - `given`: its text has been written to the agent, not before. The `message`
    with the same `requestId` comes as for any prompt.
  - `cancelled`: somebody took it back.
  - `not_sent`: any other reason, such as a dialog that took the screen as it
    was being written, or the end of the session (then it comes before `close`).
    The sender asks for its receipt, which says why, and puts the text back.
- `status`, live and in `opened`, carries `waiting: {n, reason}` while any
  waits: how many, and why. It is sent at once when one of them changes.
  `waiting` also has `anyway: true`, only while the reason is `typing`, the
  typed text can be set aside without losing anything ("Send Anyway") and no
  rollback task is next.

**Cancel** (chat-v1, C→H): takes a waiting message back. It needs the `prompt`
op and no lease, and carries a read's `binding` (no `lease_epoch`), as `history`
does.

```json
{"type":"agentChat","data":{"v":1,"op":"cancel","conversationId":"…","agentId":"ses-aaaaaaaaaaaa",
 "requestId":"44444444-…","binding":{"target":{…},"attachment_gen":"33333333-…"}}}
```

- The conversation must be open, else `stale_target`.
- The answer is `cancel_result` `{requestId, outcome}`, only to the one who
  asked, with `generation` and `sequence`: `cancelled` (the text is the
  asker's, for its box; again `cancelled` when asked again), `given` (too late,
  it is in the chat) or `unknown`. Every open chat, the asker's too, gets
  `waiting_gone` before it. While the message is being written, the answer comes
  after the write: `given`, or `unknown` when the write failed (then the sender
  has the text).
- An own device with `control` may cancel any message that waits, an integration
  or a browser grant with `prompt` only its own; another's is `forbidden` (an
  `error` with the `requestId`).

**Send Anyway** (chat-v1, C→H): the messages that wait go in spite of the text
somebody typed in the terminal, which is set aside and put back. It carries a
read's `binding`, as `cancel` does, and no other field.

```json
{"type":"agentChat","data":{"v":1,"op":"send_anyway","conversationId":"…","agentId":"ses-aaaaaaaaaaaa",
 "binding":{"target":{…},"attachment_gen":"33333333-…"}}}
{"op":"send_anyway_result", …,"outcome":"done","draft":"back"}
```

- Only an own device with `control` may; else `forbidden`. The conversation must
  be open, else `stale_target`.
- Every message that waits when the host gets it goes, in order; then the typed
  text is put back, once. If a dialog opens halfway, the rest waits for that
  reason. An `interrupt` ends it at once and stops the turn: the rest waits again,
  and the typed text may stay set aside.
- What is typed in the terminal meanwhile goes in after the text once that is
  back. If it isn't, or a dialog is up, only the text of it goes into the input,
  not its Enter: it is never sent alone, and it answers nothing.
- The answer is `send_anyway_result` `{outcome, draft?}`, only to the one who
  asked, with `generation` and `sequence`. `outcome` is `done` when at least one
  message went, else `not_possible`, also when the reason isn't `typing` (any
  more). `draft` says
  where the typed text is: `back` in the input, or `set_aside`, where a key
  brings it back (Ctrl+S in Claude Code, Up in Codex; the app names it).
- The typed text is never sent, never thrown away and never in an answer.

**After a restart of the runtime** the messages that waited still wait, in
order: the journal has them. An own device's waits on without the device being
back, also after a crash; an integration's or a browser grant's is `rejected`
when its sender isn't back within 60 s, or after a crash (§H).

**Files.** A kept message's files stay while it waits and for 7 days from when
it was given (§6 "Files").

**Every other prompt held**. Codex asks some things while it reads `ready`:
"Implement this plan?" and its rate-limit prompt ("Approaching rate limits")
after a turn has ended, and a question it doesn't wait for (§6a) when somebody
opens it in the terminal. Any Enter answers it (on the plan prompt, Codex starts
coding). While one of them is on the screen, every §6 prompt without `deliver`,
every chat-v1 text `submit` and every `model` switch is refused `busy` at
admission with `the agent is asking a question in the terminal; answer it there,
then send`, nothing recorded, no lease moved, as an approval dialog holds them;
one already on its way is held at the terminal's write boundary and comes back
`rejected`. Host work waits meanwhile. A question of a running turn refuses only
commands: such a prompt or `model` switch is taken as at any time while the
agent works (§6).

**Where the message shows** (chat-v1 history and `session.last_message`). The
agent records a text given while it works as the user's message, `origin:
"remote"` with that submit's `requestId`, wherever the agent put it; the message
neither starts nor ends a turn by mistake, and the turn's own prompt still
completes at that turn's end:

- **Claude Code 2.1.302** queues it (its `UserPromptSubmit` hook fires at
  once). Written during a tool, Claude takes it at the next tool boundary:
  a message **inside the running turn** (its record is a `queued_command`
  attachment), answered in the same reply. Written while Claude writes
  text, it waits for the turn's end and becomes **a new turn** of its own
  (that turn's `requestId` is the message's); the session stays `working`
  across that end (at most 10 s without the entry). Several messages given
  during text may come back as one entry, their texts joined by newlines (from
  the 2.1.302 binary, not captured): one message each, its own sender's.
- **Codex CLI 0.173** steers it **into the running turn**: a user message
  of that turn, answered in the same reply; one `task_complete` ends both.

A prompt (§6) the agent takes into a running turn the same way (pasted as
the agent was ready, but a turn had begun) completes with that turn: the
turn's own prompt, or beside it, with the same outcome.

A message `executing` at a restart is reconciled as §6 says
(`outcome_unknown`).

Known limits: Esc in Claude's terminal while Claude holds a message in its own
queue may put it back in Claude's composer (no record of it comes; its mark is
forgotten 10 s after a turn's end held for it); a long, multi-line message given
while Claude works may come back in its `queued_command` as a paste placeholder
rather than its text (it then shows as `local`).

Further known limits:

- A Claude `queued_command` written at a new turn's start with no user
  entry of its own (if Claude does that after Esc) would be placed in the turn
  that just ended.
- A multi-line terminal prompt whose lines equal the texts of messages given
  while the agent works and not yet recorded is split into those messages.
- A turn that never ends leaves the receipts of the requests taken into it
  `executing`, as its own request already is.
- `task` fails closed: messages wait while a task prompt is queued, or its
  outcome is unknown, until the task prompt's pause ends.

### E. Errors (with §7's)

| code | when |
|---|---|
| `unsupported_version` | also: `open.before`/`open.generation`; an op of an unadvertised feature; `acquire` on an approval answer (§G) |
| `invalid_request` | a well-formed message of a known op whose fields break its rules (history selector count, field formats or lengths; §F's `acquire`/`takeover`/`expected_controller` rules and a prompt's static checks; §J's `deliver` rules, and `deliver` on a chat-v1 `submit`) |
| `stale_target` | also: a `next` token used out of its context or stale; a `before` no longer retained; a `cancel` or `send_anyway` in a conversation that isn't open (§J) |
| `busy` | also: a message to a session that keeps 20 already (`20 messages wait already`, §J); a prompt without `deliver`, or a command, while messages wait (`other messages wait`, §J); a prompt without `deliver`, a command or a `model` switch while Codex's plan or rate-limit prompt is on the screen (§J) or a command's menu is open ([../agent-chat-api.md](../agent-chat-api.md) §3.7); more than 8 history requests a second in a conversation; an acquiring Send to a session without `chat-v1` (§F); a failed admission write (`detail:"acceptance not recorded"`, a definitive refusal) and every request after it, or after any other failed journal write such as a revocation's (§H), until restart (`journal halted; restart Atem`) (§I) |
| `rejected` receipt details | `control revoked` (the submitter principal lost `control`, §H), `control not confirmed` (recovered work whose principal wasn't confirmed within 60 s after a clean close, §H), `authorization history unknown` (recovered work not yet executing after a run that didn't end with a clean close, §H; it also covers a lost or older `principals` file: a recovered request whose principal the host's durable control history doesn't name at the request's `control_gen` or higher), `acceptance not confirmed` (a request refused `busy` for a failed write, resolved at restart, §I), `cancelled` and `the session ended; not sent` (a message that waited, §J) |
| `lease_held` | carries `controller{controller_session, lease_epoch}` (also for §5 `acquire`); also: an acquiring Send while another holds the lease, or a takeover whose `expected_controller` is no longer the holder (§F). A `deliver: "queue"` isn't refused for host work's lease (§F) |
| `forbidden` | also: a Send or approval answer from an attachment without `control`, checked before any lease state (§F, §G); a command (`/`, or `!`: R9.19) from a service or a browser grant without all its ops ([../agent-chat-api.md](../agent-chat-api.md) §3.7); a service's or a browser grant's `cancel` of a message that isn't its own, and a `send_anyway` from anyone but an own device with `control` (§J) |

## Appendix: r9

A host without a pinned list serves no remote client ("Channels only", below).
r9's remote clients reach Atem independently of the Mac: native
members (Mac, iPhone, iPad, Android), scoped bots (`service`) and short
browser grants, all over one end-to-end channel (`atem-ch1`) whose
authority is a signed membership log pinned at pairing. The design:
[../account-trust.md](../account-trust.md). Fixtures: `fixtures/r9-*.json`
(`requires: "r9"`; run by atem-client's tests and, host side, against the
real runtime), format in `fixtures/schema.md` "r9 fixtures".

**What r9 keeps.** Every r8 operation, error and journal rule (§A–§I)
holds inside the channel: atomic Send acquire, confirmed takeover, 5 s renew /
15 s expiry, local input wins, lease for interrupt/stop/terminal writes,
lease-free first-answer-wins approvals, receipts, `receipt_query`, whole-message
history pages, the §H principal fence and the §I persistence rule. r9 says who a
principal is, how it is authenticated, and how revocation reaches the host.

**The Mac is a client like any other**: the genesis member, over the same
channel (over Atem's link to the relay, inside the channel envelope of R9.7a).
Its link is for pairing, `cred unlock`, the envelopes and relay messages.

**Channels only.** Atem serves remote sessions only over r9 (why: #128). The
Astation link itself isn't end to end through the relay, and Atem doesn't
authenticate Astation on it, so it carries no session message: a client's
session comes through its own `atem-ch1` channel, which authenticates both ends.

- **The link has no session authority**: no attachment, no principal of its
  own and no 24 h authorization. Text on it of a type Atem doesn't read, a
  session-family message included, is dropped unanswered.
- **`SessionHost` welcomes an attachment only as an r9 channel** (R9.8), the
  conformance harness's included.
- **A host without a pinned list serves no remote client** until one is
  pinned: r9 channels need the list. Local agents, the terminal and the
  Astation operations (`atem pair`, `atem cred …`) are unaffected.
- **`atem pair` pins one.** On a verified pairing with no
  device-list file at all it verifies again, a verification like any
  other: the host moves to its
  next trust generation, so the paired Astation's earlier
  sessions on it end (leases revoked, queued work not started rejected,
  session rules dropped) when the list is pinned or, after a cancelled or
  failed verification, at the link's next connection; the ceremony is
  commit-then-reveal with fresh device keys, and the list
  the certificate carries is pinned (R9.2 "Pairing"). A list in any state
  (frozen, held, damaged) is never verified over, a host that froze on a list
  before is refused offline, and a `verifyCommit` unanswered within 15 s
  fails. `atem unpair`, then
  `atem pair`, also works.
- **Atem says why.** `atem status` shows `Authorization: not authorized (no
  device list pinned; Atem serves remote sessions only over r9: run atem
  pair)`, `r9 only (each client's channel is authorized by the device
  list)` with a list, or `not authorized (the device list failed to open;
  see Device list)` with one that failed to open. On a paired host
  runtime.log gets one line at start and again when a list goes away
  (`atem runtime: no device list pinned; remote sessions are served only
  over r9 (run atem pair)`; an unpaired host says nothing: `atem
  pair` comes first).
- **r8's rules are the inner protocol**: §A to §I hold inside the channel
  ("What r9 keeps").

### R9.1 Encodings and signed objects

| Item | Rule |
|---|---|
| `enc(fields)` | `src/memory/encoding.rs`: each field is a 4-byte big-endian length then its bytes, the label first. Integers inside `enc` are 8-byte big-endian (`u64(n)`); hashes inside `enc` are their 32 raw bytes, never hex |
| JSON bodies | I-JSON parsed with `parse_strict` (`src/session_protocol/canonical.rs`: no duplicate keys, integers ≤ 2^53−1, no `null`, absent = omitted, no unknown fields in signed bodies); canonical form `jcs(body)` = RFC 8785 |
| Binary in JSON | base64url without padding (`b64u`) for keys, signatures, nonces and ciphertexts; lowercase hex (64 chars) for hashes |
| Signed object | wire `{"body":{…},"sig":"<b64u>"}` (a `set_recovery_key` entry with `kit: "current"` also carries `kit_sig`, R9.5); signing input `enc([label, jcs(body)])` with the label of the body's `type` (table below); the verifier takes the key and `alg` from where the body names its signer, never from the object |
| `p256` | ECDSA P-256/SHA-256 over the signing input, SEC1 uncompressed 65-byte public key, 64-byte `r‖s`, **low S required** (`verify_astation`). Signers normalize S; RFC 6979 or hedged nonces are both valid |
| `ed25519` | RFC 8032 pure Ed25519 over the signing input, 32-byte key, `verify_strict` (`verify_device`) |
| `x25519` | 32-byte public key; encryption only, never signing |
| Size | a signed body's `jcs` ≤ 4096 bytes |

| `type` | label (signing input) | signed by |
|---|---|---|
| `atem-membership-entry` | `atem-membership-entry-v1` | a manager at `seq-1`, or the current recovery key (R9.5) |
| (`kit_sig` beside a `set_recovery_key` entry with `kit: "current"`) | `atem-recovery-cosign-v1` over the same `jcs(body)` | the current recovery key (R9.5) |
| `atem-browser-grant` | `atem-browser-grant-v1` | a native member with `control` (R9.6) |
| `atem-push-hint` | `atem-push-hint-v1` | the host's `host_channel_key` (R9.9). The kinds: the approval hints, open and resolved; `unlock_requested`, open and resolved (R9.15); `key_needed`, open and resolved (R9.16); `cred_requested`, open and resolved (R9.17); `task_status`, designs/offline-tasks.md §4.4, sent by every host listing `host.task_hints`; and `astation_message`, designs/messages-and-tasks.md §4.3, sent by the same hosts |
| `atem-seen` | `atem-seen-v1` | the host's `host_channel_key` (R9.9) |
| `atem-host-route` | `atem-host-route-v1` | the host's `host_channel_key` (R9.7b) |
| (`enc_sig` inside a `host_enc_key` entry, R9.2 "The host encryption key") | `atem-host-enc-key-v1` over fields, never a body: `enc([label, account_id, genesis_hash, host_id, u64(host_trust_gen), enc_pub])` | the host's `host_channel_key` (its newest `add_host`'s `host_key`) |
| `atem-host-work-control` (control records, host-work-v1 §11.1) | `atem-host-work-control-v1` | the principal's own key (a service: an `auth_key` it had in the list, the one the body's `principal_key` names; the Station that hosts the integration holds it), any action; or a native member holding `manage` at the verifier's head (`member:<device_id>`), `revoke` and `interrupt_running` only. A host's key signs none |
| `atem-envelope` (a host sender's request, cancel, resume or done, host-work-v1 §11.5) | `atem-envelope-v1`; its sealed part's HPKE `info` begins with the seal label `atem-envelope-seal-v1` | the sending host's `host_channel_key` (its newest `add_host`'s `host_key`) |
| `atem-result` (the status or result sent back, host-work-v1 §11.5) | `atem-result-v1`; seal label `atem-result-seal-v1` | the `host_channel_key` of the host that ran the work |
| `atem-station-binding` (a native manager's Station binding proof; delegated host-work III.5 (b)) | `atem-station-binding-v1` | a current native member holding `manage` at the verifier's head (`member:<device_id>`), its `auth_key`, with a fresh confirmation every time; the body is the Station's challenge, exactly (`atem_client::station_binding`). A host signs none |
| (account Credentials' statements; e2e-encryption.md "Credentials formats (build step 5)"; `atem_client::credentials`) | `atem-cred-row-v1`, `atem-cred-manifest-v1`, `atem-scope-directory-v1`, `atem-cred-grant-v1`, each over fields, never a body: the statement is `enc([label, f1, …])` exactly as that section lists its fields | a current native member holding `manage` at the verifier's committed head, whose `auth_key` is P-256, named by the statement's `signer`, with a fresh confirmation every time. The exception is a commit the shared core's builder found routine, whose statements are signed with no confirmation: one of the writes credentials.md says need none ("A new key from the service", "A connection ticked as a whole", "A tick of the agent tools or of an MCP server", and the ended sessions taken away under "For one session"), and nothing else in it. A host signs none |
| (`atem-host-lock-v1`, a host's lock by hand and its automatic unlock's off switch; designs/credentials.md "Unlock", "Lock by hand, and the off switch"; `atem_client::credentials::host_lock`) | `atem-host-lock-v1` over fields, never a body: `enc([label, account, signer, host_id, u64(counter), locked, auto, u64(time)])` | a current native member holding `manage` at the verifier's committed head, whose `auth_key` is P-256, named by the statement's `signer`: with no confirmation when no flag moves toward access against the host's previous statement (`locked` set, `auto` cleared, or both as they were), with a fresh confirmation when one does (`locked` cleared, or `auto` set), as the shared core's builder says. The host judges at its committed head whatever its list's state (a frozen list too), and also takes a statement with `locked` set or `auto` clear from a device that held `manage` at an earlier entry of its list. A host signs none |
| (`atem-command-v1`, a shell command of the owner's, in the CMD tab or with `!` in the chat, or the switch that allows them on a host; R9.19; `atem_client::commands`) | `atem-command-v1` over fields, never a body: `enc([label, account, signer, host_id, channel_id, u64(age_ms), kind, session_id, process_gen, run_id, text])` | the device of the channel it goes over: a current native member holding `control` at the host's committed head, and `manage` too for the switch, whose `auth_key` is P-256, named by the statement's `signer`, with a fresh confirmation every time. A host signs none |
| `atem-custody` (a host's copy of its storage key for one unlock custodian; e2e-encryption.md "Unlock custody (#234)"; `atem_client::custody`) | `atem-custody-v1`; its sealed part's HPKE `info` begins with the seal label `atem-custody-seal-v1` | the host's `host_channel_key`: the `host_key` of its newest `add_host`, whose generation the body names (an older generation's copy is refused by the Station and by custodians) |
| (`atem-unlock-grant-v2`, an unlock custodian's grant; the same section; `atem_client::custody::unlock`) | `atem-unlock-grant-v2` over fields, never a body: `enc([label, account, signer, device_id, storage_kid, request_hash, sealed_hash])` | a custodian: a current native member holding `manage` at the host's committed head, whose `auth_key` is P-256, named by the statement's `signer`, with a fresh confirmation every time. A host signs none |
| (`atem-unlock-request-v1`, a host's unlock request; e2e-encryption.md "Wire messages (build step 2a)"; `atem_client::custody::unlock`) | `atem-unlock-request-v1` over fields, never a body: `enc([label, account, device_id, boot_id, ticket, e_pub, nonce, u64(time), storage_kid])` | the host's unlock-auth key (Ed25519), which a custodian takes from the copy it holds (`unlock_auth_pub`) |
| (`atem-machine-proof-v1`, a host's proof, beside an unlock request, that it runs on the machine it registered; designs/credentials.md "Unlock", "The machine proof"; `atem_client::custody::unlock`) | `atem-machine-proof-v1` over fields, never a body: `enc([label, account, host_id, request_hash])` | the host's hardware key (P-256), the `machine` of its newest `add_host` with kind `secure_enclave` or `tpm2`; a `fingerprint` signs nothing |
| (`astation-custody-read-v1`, reserved; the same section; in the shared core as a reserved string only, `domain::ASTATION_CUSTODY_READ`, no signing label: the challenge's format is Astation's) | `astation-custody-read-v1` over the Station's short-lived read challenge | an unlock custodian's `auth_key`, a routine signature with no owner confirmation, to read its custody copies |
| (`astation-rows-request-v1`, reserved; designs/memory-and-vault-scopes.md; in the shared core as a reserved string only, `domain::ASTATION_ROWS_REQUEST`, no signing label: the request is Astation's format and the apps build it) | `astation-rows-request-v1` over an app's request to its Station for memory, skill and vault rows | the app's device `auth_key` (a manager's) |
| (`astation-host-unlocked-v1`, reserved; designs/credentials.md "Unlock"; in the shared core as a reserved string only, `domain::ASTATION_HOST_UNLOCKED`, no signing label: the report is Astation's format) | `astation-host-unlocked-v1` over a custodian's report to its Station that a host accepted its grant and was unlocked | an unlock custodian's `auth_key` |
| (`atem-account-state-v2` and `atem-grant-v2`, K rotation v2's statements; e2e-encryption.md "K rotation v2 (#234)"; `atem_client::account_key`, read by the host's cred agent) | `atem-account-state-v2` over fields, never a body: `enc([label, account, signer, mode, kid])`; `atem-grant-v2`: `enc([label, account, signer, device_id, device_pub, kid, sealed_hash])` | a current native member holding `manage` at the host's committed head, whose `auth_key` is P-256, named by the statement's `signer` (the custodian rule); both routine signatures with no confirmation (`SigningPurpose::KeyState` and `KeyGrant`). A host signs none |

Other domain strings (never signing inputs of another kind):
`atem-membership-hash-v1`, `atem-browser-grant-hash-v1`,
`atem-ch1-th2`, `atem-ch1-th3`, `atem-ch1-th4`, `atem-ch1-host-sig-v1`,
`atem-ch1-client-sig-v1`, `atem-ch1 finish c2h`, `atem-ch1 ap c2h`,
`atem-ch1 ap h2c`, `atem-ch1-finish`, `atem-ch1-rec`,
`atem-push-seal-v1`, `atem-enc-kid-v1`, `atem-k-backup-v2`,
`atem-recovery-kit-v2`, `atem-recovery-kit-tag-v1`,
`atem-k-backup-hash-v1`, `atem-recovery-sign-v1`, `atem-safety-code-v2`; the
mailbox seals `atem-envelope-seal-v1` and `atem-result-seal-v1` (host-work-v1
§11.5); account Credentials' `atem-cred-v1` and `atem-cred-name-v1` (associated
data), `atem-cred-grant-info-v1` (HPKE `info`), `atem-idx-name-v1` and
`atem-idx-scope-v1` (HKDF `info`) (e2e-encryption.md "Credentials formats (build
step 5)"); the custody seal `atem-custody-seal-v1` (HPKE `info`) and
`atem-custody-key-check-v1` (a hash; e2e-encryption.md "Unlock custody (#234)");
`atem-unlock-info-v1` (the HPKE `info` of a storage key released to an unlock
request's `e_pub`); and K rotation v2's `atem-grant-info-v2` (HPKE `info`),
`atem-migration-complete-v2` (the migration report's proof input) and
`atem-migration-proof-v1` (its HKDF `info`) (e2e-encryption.md "K rotation v2
(#234)"). A label is never reused, those of formats that are gone included:
`atem-host-route-proxy-v1`, `atem-signer-report-v1`, `atem-unlock-grant-v1`,
`atem-account-state-v1`, `atem-grant-v1`, `atem-grant-info-v1`,
`atem-migration-complete-v1`, `atem-storage-rotate-v1`, `atem-storage-ack-v1`,
`atem-storage-confirm-v1`, `atem-storage-abandon-v1`,
`atem-storage-key-info-v1`, `atem-recovery-seal-v1` and `atem-k-backup-v1`. Vectors: `r9-vectors-encoding`, `r9-vectors-keys`;
control records: `r9-vectors-host-work-control`; the envelopes and results,
`r9-vectors-host-envelope`; account Credentials:
`designs/protocol/fixtures/credentials/credentials-v1.json`; credential requests
and the machine proof: `credentials/cred-requests-v1.json`; the owner's
commands: `session/commands-v1.json`; approvals with questions and plans:
`session/approvals-v1.json`; unlock custody:
`designs/protocol/fixtures/custody/custody-v1.json`; K rotation v2:
`designs/protocol/fixtures/keys/keys-v1.json`.

### R9.2 The membership log

One log per account device list, keyed by its `genesis_hash`. Entry
body (every field required unless marked `?`):

```json
{"type":"atem-membership-entry","v":1,"account_id":"acct-test-1",
 "genesis_hash":"<hex, absent in genesis>","seq":3,"prev_hash":"<hex of entry seq-1>",
 "action":"add","signer":"dev-mac","signed_at":1792400002000,
 "member":{"device_id":"dev-phone","kind":"native",
           "auth_key":{"alg":"p256","pub":"<b64u 65 bytes>"},
           "enc_key":{"alg":"x25519","pub":"<b64u 32 bytes>"},
           "roles":["control","manage","view"]}}
```

`entry_hash = SHA-256(enc(["atem-membership-hash-v1", jcs(body)]))`, hex.
**The signature is not hashed:** a body re-signed (P-256 nonces differ)
is the same entry; two entries at one `seq` conflict only when their bodies
differ.

| `action` | fields beside the common ones | rules |
|---|---|---|
| `genesis` | `member` (native, roles `["control","manage","view"]`), `recovery_key{alg:"ed25519",pub}` | `seq` 1, `prev_hash` 64 × `0`, no `genesis_hash`, `signer` = `member.device_id`, self-signed. `genesis_hash` = its `entry_hash` |
| `add` | `member` | `device_id` never used before in this log (ids are never reused, even after `remove`) |
| `remove` | `device_id` | a current member; at least one native manager remains |
| `set_roles` | `device_id`, `roles`, `scope?`, `expires_at?` | a current member; same kind rules as `add`; at least one native manager remains. **Always a revocation** (R9.3) |
| `add_host` | `host{host_id, host_trust_gen, host_key{alg:"ed25519",pub}, machine?}` | `host_trust_gen` greater than every earlier `add_host` of that `host_id`; the newest one is the host's only valid key. `machine` (the machine proof the host revealed at pairing) is checked for its form only ([groups.md](../groups.md) §1) |
| `remove_host` | `host_id` | a current host |
| `recovery_add` | `member` | R9.5; `signer` is exactly `"recovery"`, verified with the current recovery key. **Pending** for 24 h on each host's clock (R9.5) |
| `set_recovery_key` | `recovery_key{alg:"ed25519",pub}`, `kit` (`"current"` or `"lost"`) | R9.5; a manager signs; a key never used in this log before. `current`: the wire object also carries `kit_sig` by the current recovery key, in effect at once. `lost`: no `kit_sig`, **pending** like a `recovery_add` |
| `recovery_approve` | `target` (hex `entry_hash`) | R9.5; `target` is a `recovery_add` or a `kit: "lost"` `set_recovery_key` in this log; a manager other than the target's signer. Ends the wait at once |
| `recovery_veto` | `target` | R9.5; same `target` rule; any manager. Cancels the target if it is still pending on this host |
| `k_backup` | `k_backup{blob_version, kids, recovery_key, backup_hash}` | R9.5; a manager; `blob_version` above every earlier one; `recovery_key` current or pending. Records the newest K backup (the restore's version floor) |
| `group_set` | `group{id, name, address, hosts, messaging, repos_hash?}` | [groups.md](../groups.md) §2. The group's whole new state |
| `group_remove` | `group_id` | groups.md §2. A live group |
| `host_enc_key` | `host_id`, `host_trust_gen`, `enc_key{alg:"x25519",pub}`, `enc_sig`, `retire_previous?` (only `true`) | "The host encryption key" below. A current host; `host_trust_gen` its newest `add_host`'s; `enc_sig` by that `add_host`'s `host_key`; `enc_key` not the host's current key |

`member`: `device_id` (opaque id, 1–128 bytes `[A-Za-z0-9._:-]`, never
`recovery`), `kind`:

- `native`: `auth_key` (`p256` or `ed25519`), `enc_key` (`x25519`,
  required: push hints are sealed to it), `roles` ⊆ {`control`, `manage`,
  `view`}, must contain `view`.
- `service`: `auth_key`, no `enc_key`, `roles` exactly `["service"]`,
  `scope` and `expires_at` required (R9.6), `expires_at` ≤ `signed_at` +
  7 776 000 000 (90 days).

**Arrays**. Every array in a signed body (entry, grant, push hint, seen) and in
the K-backup envelope and its plaintext is one of two kinds, fixed per field, so
one meaning has one encoding:

| kind | fields | rule |
|---|---|---|
| **set** | `member.roles`, `set_roles.roles`, `scope.hosts`, `scope.groups`, `scope.sessions`, `scope.ops`, a grant's `ops`, `group.hosts` | sorted ascending by bytes (UTF-8), no duplicates |
| **sequence** | `k_backup.kids` (entry), the envelope's `kids` and its plaintext `keys` (R9.5) | in meaning order: the current key first, then retained previous generations newest first; no duplicate kid; never sorted. The entry's `kids`, the envelope's `kids` and the plaintext's `keys[].kid` are the same sequence |

A set that isn't sorted, or any array with a duplicate, is invalid
(for an entry `membership_invalid`, detail `array_not_canonical`; for an
envelope `backup_invalid`); a field not in the table can't be an array. A verifier checks a sequence's length and
duplicates and never reorders it (`KB7`, `KB8` and `KB8_stale` keep
their current kid first). `signed_at` is the signer's display time,
never authority (R9.6 says which times are).

**Verifying entry `n` against a chain `C` whose head is `n-1`:** strict
parse; `type`, `v`; `account_id` and `genesis_hash` equal the pin;
`seq = n`; `prev_hash = C[n-1].entry_hash`; the action's rules above;
the signer: `"recovery"` only for `recovery_add`, verified with the
**current** recovery key (genesis, or the newest `set_recovery_key` in
effect on this host; a replaced key is refused, `recovery_key_retired`);
otherwise a `native` member of `C` holding `manage` and in effect on this
host (a member whose `recovery_add` is pending or cancelled here holds
nothing), verified with its `auth_key` under its pinned `alg`. Anything
else is invalid, with two exceptions. An entry whose only problem is
that it depends on an entry still pending on this host is **deferred**,
not invalid (R9.3, R9.5). An entry that links to the head, that a native
manager in effect signed, and whose well-formed `action` the verifier
doesn't know **holds** the verifier at it: neither invalid nor a
conflict ([groups.md](../groups.md) §8). The `alg` of a key is fixed
when it enters the log; a new key is a new member (or a new `add_host`).
Re-verifying a device keeps its device id. A new id is a new member, and the old
one is removed explicitly: a replacement is never inferred from a hostname, a
relay room or a login.

Log limits: ≤ 1024 entries, ≤ 256 members, ≤ 64 hosts. A full log is
`membership_invalid` "device list full; re-pair to start a new one".

*Capacity (non-normative, D23: no compaction).* Ids are never reused and
every renewal or removal takes an entry, so signers pace themselves; the
host accepts every valid entry regardless. The member limit counts
members in effect and the subjects of pending `recovery_add`s (removed
and cancelled ones free their place); the host limit counts current
hosts. A list is *nearly full* at ≥ 90 % of any limit (922 entries, 231
members, 58 hosts). A full member list (like a full log) also refuses a
Recovery Kit's `recovery_add`, the account's way back after losing every
managing device: keep expired or unused services removed so a place
stays free. Signer guidance (`atem_client::membership::check_change`,
`MembershipLog::check_change` in the bindings): draft nothing on a full
log, no `add` or `recovery_add` with full members, no `add_host` of a
new host with full hosts, and no service `set_roles` that grants
anything new (a later `expires_at` included) within 24 h of that
service's last grant (its `add`, or a `set_roles` that granted something
new; a narrowing doesn't restart the clock) by `signed_at` (a product
default, `SERVICE_CHANGE_MIN_INTERVAL_MS`); narrowing and `remove` are
never paced; no `k_backup` that drops a listed kid (R9.5, "Signers"). `signed_at` is the signers' own clock: the guard is
advisory by design, never a verifier rule. Managing devices show a
warning from nearly full (`MembershipLog::capacity`); `atem status`
shows `N/1024 entries, M/256 members, H/64 hosts` and a warning per
limit at nearly full or full; runtime.log gets one line naming the
limits when a commit moves a limit into nearly full or full, and one
when a list opens already there.

**Groups, the hold and the device check** are
[groups.md](../groups.md)'s: the group entry and its repos
document (§2, §3), a service scope's `groups` (§7), the hold at an
action a verifier doesn't know (§8), and the device check a signer makes
before it signs a group entry or a service's `launch`, `message` or
`notify` (§9). The shared core's verifier (`atem_client::membership`)
is version 3 and knows the fourteen actions of the table above. Atem
signs no entry.

*How a verifier reports itself*. A verifier describes itself with an inventory
`{version, actions}`, so a signer can tell which verifiers accept
which entries:

- `actions`: the actions the verifier accepts, 1 to 64 names, sorted by
  bytes, each once. A name is 1–32 bytes of `[a-z0-9_]`, the first a
  letter.
- `version`: an integer from 1 to 2^32 − 1 naming that action set and the
  rules the verifier applies to it. Any change to either is a new version.
  For the rules, that means any entry of a known action whose verdict or
  derived state differs, whether or not a vector covered it before: an
  entry accepted where it was refused, refused where it was accepted,
  another refusal reason, or another derived state. The device-list
  vectors (`r9-vectors-membership-log`, `r9-vectors-recovery`, the
  `r9-chain-*` fixtures) then pin the new rule. A verifier never forgets
  an action: one that a released version accepted stays known to every
  later version for the life of the list (groups.md §8).
  - Version 3 is the fourteen actions of the table above with this
    appendix's rules and groups.md's. It is the shared core's, and the
    lowest any verifier of a list reports: every account's list begins at
    its own v0.20.0 genesis.
- The shared core gives every consumer its own inventory:
  `atem_client::membership::VERIFIER_VERSION` and `known_actions()`, and
  `verifier_inventory()` in the bindings. (Informative: `known_actions()`
  is built from an exhaustive match over the core's actions, so a new
  action can't be left out of it.)
- An Atem host reports its own verifier in every r9 `welcome` as
  `verifier` (R9.8). It is no feature: `features` doesn't change.
  (Atem's display, informative: `atem status` shows the runtime's
  version on its `Device list:` line as `verifier v3`, and
  `atem --version` shows this build's as `device-list verifier v3 (14
  actions)`.)
- A reader takes the field strictly. It is either absent (never `null`),
  or exactly `version` and `actions` as above. Anything else refuses the
  whole welcome.
  - A reader checks the shape only. A name it doesn't know is no refusal,
    because a newer verifier knows more, and it never checks a `version`
    against the names listed.
  - `verifier`'s shape and bounds are fixed: two fields, at most 64
    names, the name grammar, a u32 version. A form that outgrows them goes
    in a new welcome field, which released readers ignore. The host then
    omits `verifier`, which reads as unconfirmed.
- What it proves: the channel authenticates the welcome, so the relay can
  neither forge nor strip it. It is the host's own claim about its own
  verifier at that welcome. It says nothing about member devices or
  Station, nor about the host after a later update. What counts for a
  signer is the device check's (groups.md §9).
- *The device check's helper.* Which entries wait for every verifier's
  confirmation, and what counts as one, is groups.md §9. The shared
  helper gives a signer each entry's requirement, so no app keeps its own
  table of actions and ops:
  `atem_client::membership::required_version(body)`, in the bindings
  `membership_required_version(body_json)` (JS
  `membershipRequiredVersion`). It takes the entry's unsigned body as
  JSON text, reads it strictly and gives it the same `SignedObject` and
  `Entry` parse as a received entry (after the strict parse and JCS). It
  returns no requirement for an entry that doesn't wait for the check, or
  `{action, minimum_version}`: the entry's action and the first version
  that accepts it:
  - version 3 for `group_set` and `group_remove`, and for a service
    `add` or `set_roles` whose scope carries `launch`, `message` or
    `notify`;
  - none for every other entry, among them a `host_enc_key` (one of a
    group's batch waits with its `group_set`, on that entry's
    requirement), a native member's `add` or `set_roles` and a service's
    whose scope carries only R9.6's seven ops.

  A body that doesn't parse as an entry is refused with the verifier's
  reason (`Invalid`; in the bindings `Membership{membership_invalid,
  detail}`), never read as needing none. An action the helper's build
  doesn't know is `malformed`, like any malformed field: a signer tells
  it from a damaged body by the body's `action` against
  `verifier_inventory()`. The helper checks no signature or chain,
  authenticates no verifier and confirms no inventory: every other
  condition of the check stays the signer's. A new verifier version
  changes it with its rules (`VERIFIER_VERSION`'s doc). Vectors:
  `r9-vectors-required-verifier` (R9.12).
- Vectors: `r9-vectors-delegated-wire`. Its `verifier` is this release's
  own (version 3). Its `welcome` cases cover:
  - a welcome with a `verifier`, and one without;
  - a newer host's, naming an action this release doesn't know;
  - the bounds: 64 actions, a 32-byte name, the largest version;
  - one refused case per rule.
- *A member's signed verifier report* (`atem_client::member_report`, in every
  binding). How a verifier that isn't a host (a native app, an SDK process, a
  service bot) reports its inventory to a signer. The primitive is
  Atem's; carriage, challenge storage and single use, the roster of slots
  and every lifecycle rule are Astation's.
  - The minter (the signer, or a Station on its behalf) issues and stores
    a single-use challenge `{signer, slot, origin, connection, nonce,
    issued_at, expires_at}`: `signer` `member:<device_id>` or
    `service:<device_id>`; `slot` 1–128 bytes of `[A-Za-z0-9._:-]`;
    `origin` the Station, exact as `normalize_relay` writes it;
    `connection` the slot's generation, 1 to 2^53 − 1; `nonce` 32 random
    bytes, base64url; `0 < expires_at − issued_at ≤ 30000` ms. A challenge
    is read strictly, in at most 4,096 bytes.
  - The reporter answers with a signed object in R9.1's form: type
    `atem-verifier-report`, `v` 1, label `atem-verifier-report-v1`, the
    body `{account_id, genesis_hash, head{seq, hash}, signer, slot,
    process, challenge{origin, connection, nonce, issued_at, expires_at},
    verifier{version, actions}}`. `signer` and `slot` sit at the top and the
    rest of the challenge is echoed in `challenge`. The body's `jcs` is at
    most 4,096 bytes and the object 16 KiB; no `kit_sig`, no `null`, no
    field beyond these at any level, and no duplicate key (escaped ones
    included). `verifier` is read for its shape only, as a welcome's is.
  - Signers: a current `native` member with its own `auth_key`, or a
    current, unexpired `service` with its own key, under the algorithm
    the list pins. Nothing else: no browser grant, host, `recovery` or
    delegation; none reports for another member. A native member whose
    roles changed is still a current native member and reports; the
    subject of a `recovery_add` still waiting is no current member
    (`unknown_signer`).
  - The builder takes nothing that matters from its caller. The head,
    account and genesis are the reporter's own verified log's (a frozen log
    refuses; a client's log has no held state, held being a host's
    recorded device-list fault (R9.3), so only frozen refuses); `verifier` is
    the loaded core's `VerifierInventory::ours()`; `process` is 16 CSPRNG bytes
    drawn once per loaded core (per process image, per WASM instance), readable
    for logs. A process image means what it says: a child forked without `exec`
    shares its parent's `process`; a native app never forks, and an SDK consumer
    that forks workers after loading the core must not count them as separate
    reporters. It refuses a challenge whose `origin` isn't its configured
    Station normalized (`origin_mismatch`, a refusal of the reporter's own that
    the verifier never gives), whose `signer` isn't itself or whose `slot` isn't
    its configured slot, whose lease is out of range, or that has expired. The
    signing purpose `VerifierReport` never prompts: the provider signs only with
    a key that needs no interaction (R9.6 rule 3's live window included), else
    it returns `Cancelled` and the slot stays unconfirmed. Before it signs
    without a prompt, the provider checks that the request's `label` is
    `atem-verifier-report-v1` and its `purpose` `VerifierReport`, and it never
    signs a request of any other label without its prompt. Nothing creates,
    rekeys or enrolls a key for it, and the report API builds the signing input
    only from its typed body.
  - The verifier, `verify_verifier_report(log, report, expected challenge,
    now_ms)`, reads membership and keys at its own current head. The first
    failure is the code: `malformed`, `frozen`, `wrong_account` (account
    or genesis), `unknown_signer`, `signer_expired`, `bad_signature`,
    `stale_log`, `fork`, `signer_mismatch`, `slot_mismatch`,
    `challenge_mismatch` (any other challenge field), `expired` (`now_ms ≥
    expires_at`). A cryptographically valid report for another member or
    slot fails. It returns `{signer, kind (native or service), slot,
    process, connection, head, at_head, inventory, expires_at}`; a report
    at an ancestor head verifies with `at_head: false`, and the consumer
    decides whether that suffices (Astation's signer requires `at_head`).
  - What it proves: the member key's authority over that report, for that
    challenge, at that head. Not process uniqueness: two processes in one
    slot, a missing slot, a replaced process and the single use of a
    challenge are the consumer's to judge. A live browser grant runs the
    verifier and has no report, so it stays unconfirmed.
  - Freshness is the minter's. The primitive checks only the lease and
    `now_ms < expires_at` on the caller's clock: the builder on the
    reporter's, the verifier on the minter's. It doesn't compare
    `issued_at` with the reporter's clock, so a challenge whose
    `issued_at` is far from it would still be signed; such a challenge is
    the minter's never to mint. The minter's stored expectation and its
    own monotonic deadline for the challenge are what bound how long a
    report counts.
  - Vectors: `r9-vectors-verifier-report` (R9.12).

*Groups.* `group_set` and `group_remove` are
[groups.md](../groups.md) §2's: the fields and their rules, the
refusal details and their order, and what `remove_host` and `add_host`
do to a group. A native manager signs each, like every entry but
`recovery_add` (the recovery key signing one is
`recovery_signer_action`), with a fresh confirmation bound to the body
shown (R9.6 rule 4). Every rule is judged at `seq-1`, on the state the
chain before the entry derives. From them a verifier derives the live
groups, each with the state its newest `group_set` gave it less the
hosts removed since (`Membership::groups`, `group`,
`group_by_address`, `host_groups`), and whether two hosts may send
each other messages and tasks (`Membership::may_message`; groups.md
§6: both current hosts in one live group whose `messaging` is `true`,
never a host and itself).

*Hosts.* The **membership epoch** of a host is the `seq` of its first
`add_host` after its last `remove_host` (its first `add_host` if it was
never removed); none while it is removed. What each entry about a host H
does to what a verifier derives:

| entry | H current | groups | encryption keys | membership epoch |
|---|---|---|---|---|
| H's first `add_host` | yes | none | none | `seq` |
| a newer `add_host`, no removal (H paired again) | yes, new `host_key` | unchanged | voided | unchanged |
| `remove_host` | no | H leaves every one | voided | none |
| `add_host` after `remove_host` | yes, new `host_key` | none until a `group_set` lists H | none | this `seq` |
| `host_enc_key` | unchanged | unchanged | set (below) | unchanged |
| `group_set`, `group_remove` | unchanged | as the entry sets them | unchanged | unchanged |

*The host encryption key.* `host_enc_key{host_id, host_trust_gen,
enc_key{alg:"x25519",pub}, enc_sig, retire_previous?}`. Its shape, at
parse: `host_id` an id (R9.2 `member`'s id grammar), `host_trust_gen` an
integer ≥ 1 and `enc_sig` base64url of exactly 64 bytes, each
`malformed` otherwise; `enc_key` pinned to `x25519` (`wrong_alg`
otherwise). A `host_id` outside the id grammar is `malformed` for every
action that carries one (`remove_host`, `host_enc_key`); only an id
inside `group.hosts` is `bad_group`. Then, against the chain, in
this order:

1. `host_id` is a current host, else `not_a_host`.
2. `host_trust_gen` is that host's newest `add_host`'s generation; older
   or ahead is `host_trust_gen_not_current`.
3. `enc_sig` is the host vouching for its key: pure Ed25519 by that
   `add_host`'s `host_key` over `enc(["atem-host-enc-key-v1",
   account_id, genesis_hash, host_id, u64(host_trust_gen), enc_pub])`,
   with `genesis_hash` as its 32 raw bytes (R9.1). One that doesn't
   verify is `bad_enc_sig`, kept apart from the entry's own
   `bad_signature`.
4. `enc_key` is no key a `host_enc_key` set for that host since its
   newest `add_host` (the current key at `seq-1`, the previous one, a
   retired one or one no longer kept), else `enc_key_reused`. The `enc_sig`
   binding proves the host vouched for the key in this generation, not
   that it is the host's newest, and every entry body is public: anyone
   holding the log holds a valid `{enc_pub, enc_sig}` for each earlier
   key. Refusing reuse keeps a retired key retired (and setting the
   current key again would make the previous key the live one). Keys are
   compared as the 32 bytes written: another encoding of the same X25519
   point needs its own `enc_sig` from the host. Across generations a
   replay is already refused by rule 2: `enc_sig` names
   `host_trust_gen`, so a key of an earlier generation comes back only if
   the host vouches for it again with the new `host_key`, as a new key
   (the set is empty after each `add_host`). Every verification (a first
   pairing's or an existing pairing's) makes a new key, so nothing legitimate sets one again.

`retire_previous` has one form: absent (false) or `true`. Present as
`false`, or as anything but `true`, it is `malformed`, so each meaning
has one `entry_hash`. The valid entry's key becomes the host's current key, and the
key it replaces (one, if any) the **previous** key, which drops any
older one (dropped, yet still never set again, rule 4): retired at once
when the entry carries `retire_previous: true` (a suspected compromise),
otherwise kept by the receiving host for 24 h on its own clock from when
it applied the entry (the host's rule, not the verifier's).
`retire_previous: true` with no previous key is valid and retires
nothing. A newer `add_host` of the host and its
`remove_host` void both keys; an entry for the new generation starts
with no previous key. The key id is R9.9's `enc_kid`.

*On a host.* These entries are carried, verified, committed and frozen
like every entry (R9.3, R9.4; a conflicting alternative is judged
against `C[..seq-1]` with the states above at that position). They
fence nothing: a host principal has no attachments. What a group
entry or a `remove_host` does to another host's messages and tasks on
this host (the unstarted ones stopped, a running turn interrupted) is
host work's, written with its applied device-list `seq` (host-work-v1
§11.6, "Host senders on the receiving host").

*Signers.* `check_change` never paces these actions. Beside the full
log it refuses to draft a `group_set` of an id that isn't live while
64 groups are (`groups_full`; the verifier's `too_many_groups`),
and a `host_enc_key` of a key already set for that host since its
newest `add_host` (`enc_key_reused`: two managers handed the same key).
The typed builders (`group_set`, `group_remove`, `host_enc_key`)
produce exactly the verifier's forms: a canonical `hosts` set,
`repos_hash` and `retire_previous` omitted when absent or false.
`Membership::group_address(name)` gives an app an address for a new
group from its name, free among the live groups (vectors:
`r9-vectors-membership-log`'s `addresses`).

Details of `membership_invalid` for these actions: `bad_group`,
`group_removed`, `not_a_host` (`group_set`, `host_enc_key`, as for
`remove_host`), `address_taken`, `too_many_groups`, `not_a_group`,
`host_trust_gen_not_current`, `bad_enc_sig` and `enc_key_reused`; shape
errors as for every action (`malformed`, `unknown_field`, `wrong_alg`,
`bad_key`, `array_not_canonical`, `too_large`).

Vectors: `r9-vectors-membership-log` (E1–E6 and the alternatives used
by the scenarios; the `P*` and `F*` groups, `H7_machine_*` machine
proofs, `SV7_*` service scopes, `U*` unknown actions and `EK*` host
encryption keys, each naming its `chain` after L and, when valid, the
state a verifier derives, `expect`);
`r9-vectors-pairing` (`verifyCommit` and its `host_trust_gen` cases).

**Pairing.** `verifyCommit` carries `host_trust_gen`: the binding's host trust
generation, public, a JSON integer with 1 ≤ n ≤ 2^53−1 (R9.1):
`{"type":"verifyCommit","data":{"device_id":"<atem_device_id>",
"commitment":"<base64>","host_trust_gen":3}}`. It is required: Astation refuses
(`verifyAbort`) a `verifyCommit` without it, or with a value that isn't an
integer in that range, and copies it unchanged into the signed `add_host`. Both
sides capture it with the commitment for that verification attempt and never
change it while the owner's confirmation is pending; the attempt is void after a
reconnect of the link or a new pairing (`atem pair`, `atem unpair`) on either
side. No secrecy or commitment binding is needed: Atem compares the `add_host`
it receives with its own host id, key and generation and refuses any other.
`verifyKeys` carries `genesis_hash` (lowercase hex); `verifyReveal` carries
`host_channel_pub` (the 32-byte Ed25519 key, R9.6, in base64url without padding
as R9.1 says; the ceremony's other keys and nonces are standard base64), inside
the commitment: `C = SHA-256(enc(["atem-verify-commit-v1", device_pub,
device_sign_pub, unlock_auth_pub, host_channel_pub, nonce_a]))`, and the
required `machine`, outside it, which Astation copies into the `add_host`
(designs/credentials.md, "The machine proof"); the safety code is
`base32(SHA-256(enc(["atem-safety-code-v2", device_pub, device_sign_pub,
unlock_auth_pub, host_channel_pub, astation_sign_pub, astation_enc_pub,
recovery_sign_pub, genesis_hash, nonce_a, nonce_s])))[:12]`. After Touch ID the
pairing manager appends `add_host{host_id = atem_device_id, host_trust_gen,
host_key, machine}` (relay CAS, R9.4) and `deviceVerified` carries
`membership{entries}` (genesis to that entry). Atem verifies the whole chain,
that the signer of its `add_host` is the verified Astation (`member.auth_key`
equals the pinned `astation_sign_pub`) and that the entry names its own key,
trust generation and machine, and pins it (R9.3) before reporting success. Atem
refuses a log whose genesis is in its `frozen_genesis` list (R9.4). The ceremony
also hands over the host's new encryption key, so that the same confirmation
signs its `host_enc_key` right after the `add_host`: `verifyKeys` carries
`account_id`, `verifyReveal` requires `host_enc_key` in the shape of R9.14's
`host_enc_key` answer, and rule 4 of R9.6 lets one confirmation cover both
entries. Atem reads `account_id` strictly, records the new key's `enc_kid`
before the reveal, keeps the key with the pin, and takes entries ending at its
`add_host` or at the revealed key's `host_enc_key` right after it (host-work-v1
§11.5, "The host encryption key in the ceremony").

### R9.3 What Atem stores; carrying suffixes

**`pairing/membership.json`** (0600; temp, fsync, rename, directory
fsync; under `pairing/trust_gen.lock`):

```json
{"v":1,"account_id":"…","genesis_hash":"…","recovery_key":{"alg":"ed25519","pub":"…"},
 "host":{"host_id":"host-a","host_trust_gen":1},
 "retired_recovery_keys":["<b64u>"],
 "head":{"seq":6,"hash":"…"},"entries":[{"body":{…},"sig":"…","kit_sig?":"…"}],
 "recovery":[{"entry_hash":"…","seq":7,"state":"pending","first_seen_wall":1793177601000,
              "boot_id":"…","mono_at_first_seen_ns":0,"mono_waited_ms":0,"decided_at_wall?":0,"reason?":"…"}],
 "evidence":{"count":0,"recent":[]},"frozen?":{"at":0,"seq":6,"ours":"<hash>","theirs":{"body":{…},"sig":"…"}},
 "unknown_action?":{"seq":7,"action":"…","entries":[{"body":{…},"sig":"…"}]}}
```

`recovery_key` is the current one (R9.5); `recovery` holds one record per
`recovery_add` or `kit: "lost"` `set_recovery_key` in the log, written in
the same commit that appends the entry (its wait starts then) and on each
state change (R9.5).

`host_channel_key` (Ed25519 seed) is `pairing/host_channel_key`, 0600,
plain like `unlock_auth_key` (it only proves the host to clients, so it
works while the cred agent is locked). `atem unpair` deletes both files
(and the carriage record, intent and fault record of "Writing the
device list" below), keeps `pairing/frozen_genesis` (≤ 16 hashes), and rotates the key at the
next pairing. A pairing writes these files one after the other, holding the
lock: a running runtime that finds them changed reads them once the lock is
free, so never half a pin. The journal gains `<journal>/membership_applied`
(`{seq, hash}`: the head whose fences are durable).

**Carriage.** Atem's head is public and signed in `channel_accept`
(R9.7). The client's `hello` carries `membership{head, entries, more?}`:

| client's log vs Atem's head `(s, h)` | `entries` |
|---|---|
| has `h` at `s` | its suffix `s+1…`, at most 64 entries / 256 KiB; `more: true` when longer |
| has another entry at `s` (diverged) | a window ending at `s`: up to 64 entries ending at `min(s, own head)` |
| shorter than `s` | none; after `welcome` it fetches from the relay and verifies up to `h` (a mismatch makes it the diverged case on its next connect) |

**Applying a carriage** (one step of the broker pass, so concurrent
connections are serialized; the head may have moved since `accept`):

1. Shape: contiguous ascending `seq`, within the bounds, each body
   parses. Otherwise `membership_invalid{index}`, nothing applied.
2. For each entry `e` in order, against a scratch copy of the chain:
   - `e.seq` ≤ scratch head: same `entry_hash` as the stored entry →
     skip (the stored signature stays). Different → the conflict rule
     (R9.4) if `e.prev_hash` is the stored hash at `e.seq-1`; if it is
     not, the divergence is before the window: `membership_invalid`
     `need_before: <window start>` (the client reconnects with an earlier
     window). Processing stops after a conflict.
   - `e.seq` = scratch head + 1: verify (R9.2); valid → append to the
     scratch; invalid → stop, remember its index; **deferred** (it is
     signed by the subject of a `recovery_add` still pending on this
     host, or verifies only with the key of a `set_recovery_key` still
     pending here, R9.5) → stop without an error: the rest is carried
     again once the wait ends.
   - a gap → stop, invalid.
3. **Commit the valid prefix in one write** of `membership.json` (the
   whole bounded batch or the part before the first invalid entry, never
   entry by entry). A valid removal followed by an invalid entry is
   applied: a signature is trusted whatever else its carrier sent. The write
   follows "Writing the device list" below; a failed write **fails closed**
   there (in-memory fences, journal halt) and the carrier gets `busy` "device
   list not recorded".
4. Then the effects, in seq order, through §H: removal, `set_roles`,
   `remove_host` of this host, expiry shortening and grant fences write
   the `control_revoked` fence (raised `control_gen`) for each affected
   principal, fence **all** its attachments (view ones too, for a
   removal), revoke its lease and reject its accepted-not-executing work
   (`control revoked`). Then `membership_applied` is written. A failed
   fence write follows §H "A failed revocation write" (journal halt,
   in-memory fences).
5. Only then the reply: `account_frozen` if frozen; `membership_invalid
   {head, index}` if an entry was invalid (the connection is refused,
   after the valid prefix took effect); `membership_incomplete{head}` if
   `more` and the sender's principal isn't in the chain yet (the client
   reconnects with the next window); `recovery_pending{entry_hash,
   effective_at}` if the sender's principal is the subject of a pending
   `recovery_add` (or is added only by an entry deferred behind one);
   else admission is judged against the committed head (R9.6, R9.8). A
   deferral is not an error: the carrier is admitted, and its `welcome`
   shows the head below its own and the pending entry.

**A host held at an unknown action** (R9.2; designs/groups.md §8). A
carriage, or the host's own fetch, that reaches an entry that holds
commits the entries before it as above and nothing from it on. The host
keeps what it received from that entry on, as received, in
`membership.json`'s `unknown_action` (`{seq, action, entries}`), written
with that commit, so the hold lasts across restarts. A later carriage is
read only up to the stored head (a conflicting history is still judged,
R9.4). Only a build that knows the action ends the hold: at its start it
reads the kept entries as a carriage and goes on from there. While held,
the host:

- answers `init` as usual and refuses every `hello`, after its carriage,
  with `busy`, `this host needs an update` and `unknown_action: {seq,
  action}` (R9.11); channels open when the hold begins close with it;
- still answers the route challenge (R9.7b), at its own head, and
  fetches the device list; it makes no other Station call and announces
  no `host_features`;
- sends no push hint (R9.9), begins no custody rotation, applies no
  control record, and sends and admits no message or task (host-work-v1
  §11.6: a remote sender's task waits, `host not ready`);
- lets a turn that runs when the hold begins run on, and leaves local
  use as it is.

`atem status` says ``Device list: held at entry N (action `x`, which this
build doesn't know); update Atem`` and ``Authorization: not authorized
(the device list is held at entry N, action `x`, which this build doesn't
know: update Atem; nothing is served until then)``.

**Writing the device list**. A carriage that holds anything Atem doesn't store
already (an entry beyond its head, or a different one at a stored `seq`), from
any route or the host's own relay fetch, is processed as:

0. **Carriage record:** `pairing/membership.carriage` = `{v:1,
   runtime_epoch, base{seq,hash}, entries}`: the exact carried objects
   (within the carriage bounds, so ≤ 64 entries / 256 KiB) and the head
   they are judged against (temp, fsync, rename, directory fsync),
   written **before any of them is evaluated**. Atem evaluates only what
   is durably recorded.
1. **Intent:** `pairing/membership.intent` = `{seq, hash}` of the head
   about to be written (same way).
2. **State:** `membership.json` (same way).
3. The effects (step 4 above), then `membership_applied`.
4. Remove the intent, then the carriage record (directory fsync after
   each). A leftover intent or record whose entries are all at or below
   the stored head and equal to it is harmless.

A freeze writes `pairing/membership.freeze` (both entries) the same way
after the carriage record, then `frozen` in `membership.json`, then
removes the record. A carriage with nothing new writes nothing.

**A failed write** — of the carriage record, the intent, the temp file,
its fsync, the rename or the directory fsync, or of the freeze file —
makes the durable state uncertain, and Atem fails closed in the same
step, exactly as §H "A failed revocation write": in memory, every
principal the uncommitted prefix would remove, strip of `control` or
fence (removal, `set_roles`, `remove_host` of this host, expiry
shortening, grant fences) — **every remote principal** when Atem can't
tell which (a freeze, a batch it couldn't evaluate, or a carriage record
that couldn't be written, whose carriage is then refused unread) — has
its attachments fenced, its lease revoked (the input epoch rises, so the
worker drops its queued raw bytes at the write boundary), and its
`accepted` work not yet `executing` rejected (`control revoked`). A
freeze also takes effect in memory at once (R9.4). Membership is then
**faulted** for the run (every later carriage is refused unread), the
fault is **recorded** (below), and the journal halts (§I): every `init`
gets a clear `busy`, every later session request is `busy` "journal halted; restart Atem",
nothing queued is dispatched, no remote terminal input is written and no
new push hint is sent, until the restart. Local use goes on. Atem never
retries the write in the same run.

**Fault record**. `pairing/membership.fault` = `{v:1, runtime_epoch, file, at}`
(temp, fsync, rename, directory fsync) is written in the fail-closed step of any
observed device-list write fault: a failed write, fsync, rename or directory
fsync of the carriage record, the intent, `membership.json` or the freeze file.
A fault record in any state, even unreadable, counts. If it can't be written
either, the run is halted as above and the failure is logged; the restart then
relies on the carriage record alone. Only a manager's reconciliation removes it
(below).

**Crash recovery.** At start, before any remote admission, Atem fsyncs
`membership.json` and the `pairing/` directory (a rename that is
visible becomes durable; a failure disables remote sessions,
`welcome.host_error`), then, in order:

1. `membership.freeze` exists, in any state, even unreadable → frozen
   (R9.4).
2. `membership.carriage` exists: readable → **replayed**, judged
   against the stored chain exactly as when it arrived (steps 1–5 of
   "Applying a carriage" without a reply, R9.4's conflict rule
   included), written through steps 1–4 above, then removed. Because the
   record was durable before anything in it was evaluated, losing the
   intent, the state or the freeze write loses nothing: a conflict it
   held freezes again, a removal is applied again. Unreadable → held
   (evidence `carriage_unreadable`).
3. Then `membership_applied`: for every entry after the applied head
   Atem replays the fences (idempotent: a raised `control_gen` is never
   raised twice for one entry, the fence names the entry's `seq`) and
   writes `membership_applied`. An unreadable `membership.json` or an
   applied head ahead of the stored head disables remote sessions
   (`welcome.host_error`); nothing is reset silently.
4. **Held** when a fault record exists, or when the replay can't
   reconcile the carriage record (unreadable, or an intent left beyond
   the head after it). Otherwise the host resumes remote admission
   normally: an unclean stop with no recorded fault (a crash, power
   loss or kill) replays the carriage record and goes on.
5. Pre-restart `accepted` work follows §H Recovery (a run that halted
   never wrote a clean close, so it is `rejected`, `authorization
   history unknown`).

**Held: no remote admission until reconciled.** Local use is
unaffected. `init` is answered as usual (its signed head is what clients
compare), carriages are still applied (through the carriage record, so
removals land), and every `hello` except a reconciling one gets `busy`
"device list not reconciled" after its carriage. No push hint is sent.
`atem status`, `atem agent list` and the agent terminal's status row say
that remote access waits for a managing device. Nothing on the host's
side ends it: not time, not a restart (the fault record stays), not
the host's own relay fetch, not a carriage by a service, a view-only
member or an unknown carrier. **Reconciliation** is a `hello` that,
after its carriage is applied:

- comes from a `native` member holding `manage`, in effect at the
  committed head;
- carried no conflicting, invalid or deferred entry, and no `more`;
- reports `membership.head` equal to the committed head: the client
  compared the host-signed head of `accept` (bound in `th2`) with the
  log it verified from its pinned genesis and signed the transcript
  with `sig_c`, so both signatures cover one head;
- leaves no intent unsatisfied (an intent whose `seq` now holds another
  hash keeps the host held, evidence `intent_mismatch`; the way out is
  re-pairing).

The host then removes the fault record (directory fsync; if that
fails, it stays held for the run), leaves held (logged) and admits that
`hello` normally. A manager
whose log is behind the host's head gets `busy` "device list not
reconciled", fetches from the relay and reconnects. Astation's clients should
reconnect a manager promptly when a host reports held; services and view-only
devices wait.

Why this is safe: everything the host evaluated was durable before it
was evaluated and is replayed, so no conflict or removal it saw can be
lost by a failed or lost later write, with or without a crash; a
carriage whose record never became durable was never evaluated, so the
host learnt nothing that its carrier couldn't equally have withheld
(and every honest copy, on devices and at the relay, still exists). A
recorded fault holds the host until a managing device whose own verified
log ends at the host's head confirms it. A manager whose key was stolen
can reconcile too; that key admits it anyway, and it can't erase a
conflict the record holds. If no managing device can ever connect, the
way out is re-pairing (`atem unpair`, `atem pair`).

**Residual risks (accepted).** Without a fault the host trusts its disk at
start, so two cases are not covered: storage that drops writes it already
reported as done (a carriage record, intent or freeze that fsync acknowledged
and the disk then lost, with no fault observed), and a `pairing/` directory
restored as a whole from an older backup. Either can bring back an older head or
lose a freeze; the next carriage of the newer entries or the conflict
re-establishes them. Both are accepted.

**On an open channel** a client sends `membership{id, entries}` whenever
it learns newer entries; same algorithm; reply `membership_head{re,
head}` or the error (the channel stays unless its own principal was
fenced). Atem sends every attachment `membership_head{head,
pending_recovery}` (no `re`) when its head moves or a pending entry
starts, takes effect or is cancelled, so clients fetch. Atem also fetches the
suffix from the relay over its own link, with no more trust in it than in any
carrier: with `membership_fetch{after}` (host-work-v1 §11.4) whenever its
Station's `heads` name a device-list head beyond its own, the result applied as
a carriage; a fetch that stops at a deferred entry (R9.5) asks nothing more
while the host still defers that entry and the Station announces the same head,
and it counts as fetched up to that entry for the revocation gate (delegated
host-work I.4.3, I.5.8).

**Bounds against rejected traffic:** ≤ 65 signature checks per carriage;
one `init` a second per transport (R9.7a); `evidence` keeps a count
and the 32 most recent records (`{seq, entry_hash, signer, reason,
at}`), persisted at most once a minute and otherwise only counted in
memory and `runtime.log`. Nothing a refused carrier sends grows storage
beyond that.

Revocation is **eventual, not bounded**: a removal reaches a host when any
honest device next connects to it or the host fetches from the relay. A relay
that hides a removal from every device and the host delays it without limit; the
durable head only prevents rollback after a removal was seen. That is the
accepted residual risk.

### R9.4 Conflicts, freeze and concurrent changes

A **conflict** is a valid-shaped entry at `seq` ≤ Atem's head, chaining
from Atem's entry at `seq-1`, whose `entry_hash` differs from Atem's
entry at `seq`. Only that first divergent entry is judged, by the first
row that matches (the first three are the recovery decisions of R9.5):

| the conflicting entry | outcome |
|---|---|
| a valid `recovery_veto` of the same target as Atem's `recovery_veto` at `seq` (two devices vetoed at once) | same effect: if Atem's veto is its head, Atem **replaces** it with the carried one in one write (no effects change), so it can follow the relay's branch; otherwise **ignored**, evidence `duplicate_veto` |
| Atem's entry at `seq` is a `recovery_veto` it applied while the target was pending here, and the carried one is signed by that target's subject or verifies only with its key | **freeze**: the relay ordered the subject's entry ahead of a veto this host applied in time, so the kit or the relay is compromised |
| a `recovery_approve`/`recovery_veto` of a target already in effect here, against Atem's entry signed by that target's subject | **ignored**, evidence `late_decision` (a veto after activation has no effect) |
| invalid against `C[..seq-1]` (bad signature, signer not a manager at `seq-1`, bad action) | **ignored**, evidence `invalid` |
| valid, signer removed or stripped of `manage` anywhere in Atem's `C[seq..head]` | **ignored**, evidence `signer_removed` (a stolen key of a removed manager can't deny service) |
| valid, signer still a manager at Atem's head, or signed by the recovery key | **freeze** |

An entry at head + 1 is never a conflict. One whose well-formed `action`
the verifier doesn't know, signed by a native manager in effect,
**holds** the verifier at it ([groups.md](../groups.md) §8); at
`seq` ≤ head an unknown action is a bad action (the fourth row).

**Freeze:** `frozen` (with both entries) is made durable first (R9.3
"Writing the device list"; if that write fails, the host is frozen in
memory at once and the journal halts; at the restart a freeze file that
reached the disk in any state keeps it frozen, and otherwise the
carriage record, durable before the conflict was evaluated, is replayed
and freezes it again; the fault record also holds it, R9.3), then
every remote principal is fenced (§H, `control_revoked`; attachments
closed with session `error{code:"account_frozen"}`), every `init` is
answered `account_frozen` before any key work, membership processing
stops and push hints stop. Local use is unaffected. No entry, manager
or recovery signature lifts it. The reset is re-pairing (`atem unpair`,
`atem pair` from a trusted device); the frozen `genesis_hash` goes on
`pairing/frozen_genesis`, so the host can only be re-paired to a **new**
list. UI text (neutral): "Remote access to <host> is paused: it received
conflicting signed device-list history. Re-pair this host from a device
you trust: `atem unpair`, then `atem pair`."

**Honest concurrency is avoided, not resolved**. The relay serializes appends
per log with a compare-and-swap:

- `POST /api/remote/v1/logs/{genesis_hash}/entries {entry,
  expected:{seq, hash}}` appends iff the relay's head is `expected` (one
  transaction; unique `(genesis_hash, seq)`). An entry whose
  `entry_hash` equals the stored one at that seq answers `200` with the
  stored entry (idempotent retry); otherwise `409 {head, entries,
  more?}`: the relay's entries after `expected.seq`, or, when its hash
  at `expected.seq` differs, a window from before the divergence, at
  most 64 entries / 256 KiB, with `more: true` and the rest from `GET
  …/entries?after=<seq>`. The client fetches and verifies all of it before it
  asks for any fresh owner confirmation and never changes a body under an old
  one. The relay verifies chain and signature before storing, as a convenience
  only.

Client (manager) rules, required of every signer:

1. **Prepare durably.** Build the body on a head the client verified,
   store the exact `jcs` bytes before asking the key to sign, then store
   the signature.
2. **Publish before use.** Never send the entry to a host or a device,
   and never count it in its own log, until the relay answered `200` for
   it. A host can therefore only ever see relay-committed entries from
   honest signers. **One exception, `recovery_veto`** (R9.5): a device
   may send a veto to any host over its channel before or without the relay's
   answer, built on that host's head as its `welcome` shows it (which can be
   behind the relay while the host defers entries), and publishes it to the
   relay in parallel. If the relay answers `409`, the device rebuilds the veto
   on the relay's head only if the target is still undecided there; a host that
   applied the direct veto resolves the difference by the first three rows
   above.
3. **Lost the race (`409`).** Discard the prepared body durably (never
   carried), verify and apply the returned entries, re-check the user's
   intent on the new head (the device may already be gone), and if still
   wanted build a new body at the new `seq` with a **fresh** owner
   confirmation (R9.6: a confirmation never covers a changed body).
4. **Uncertain outcome** (timeout, crash): resend the same stored bytes;
   if the signature was lost, re-sign the same body (same `entry_hash`,
   never a conflict). Until `200` or `409` nothing else is signed.
5. One outstanding append per device.

With an honest relay two honest managers never produce siblings: the
second gets `409`. **If the CAS fails** (a faulty or hostile relay
accepts two entries at one `seq`, or shows two devices different heads),
honest siblings exist, and any host that receives both freezes: the
freeze then signals relay misbehaviour, not necessarily a stolen key.
The availability cost is accepted: a relay that can cause it can already deny
service by dropping traffic, and it gains no integrity or confidentiality power.
A device that sees two entries at one `seq` from the relay shows "conflicting
signed membership history", stops signing entries, and carries the divergent
window to hosts like any other window (so every host converges on frozen instead
of splitting). Hosts that first saw different successors each freeze when the
other branch arrives. No branch is merged and the relay never picks a root.

Fixtures: `r9-chain-*` (R9.12).

### R9.5 Recovery, the 24 h wait, kit replacement and the K backup

An enrollment by the Recovery Kit waits 24 h on each host's own clock, during
which any manager can approve or veto it; the kit is replaceable.

**Recovery entry.** Signed only by the current recovery key with
`signer: "recovery"` (the reserved name; no device id may equal it):

```json
{"type":"atem-membership-entry","v":1,"account_id":"acct-test-1","genesis_hash":"…",
 "seq":7,"prev_hash":"<Atem's head>","action":"recovery_add","signer":"recovery",
 "signed_at":1793177600000,
 "member":{"device_id":"dev-newmac","kind":"native","auth_key":{"alg":"p256","pub":"…"},
           "enc_key":{"alg":"x25519","pub":"…"},"roles":["control","manage","view"]}}
```

It uses the same `member` object as `add` (one key representation). Rules:
`member.kind` native, roles exactly `["control","manage","view"]`, a new
`device_id` (reserved from then on, even if the entry is cancelled); it chains
from the head like any entry and is carried like any suffix. The recovery signer
can't sign any other action: it never removes a device, moves a head back,
bypasses a fence or lifts a freeze; a frozen host applies nothing. Old devices
stay members until a manager removes them. A conflicting entry signed by the
recovery key freezes (R9.4).

**Kit replacement.** A manager replaces the kit with `set_recovery_key`:

```json
{"body":{"type":"atem-membership-entry","v":1,"account_id":"acct-test-1","genesis_hash":"…",
         "seq":7,"prev_hash":"…","action":"set_recovery_key","signer":"dev-phone",
         "signed_at":1793177600000,"kit":"current",
         "recovery_key":{"alg":"ed25519","pub":"<the new kit's public key>"}},
 "sig":"<the manager's auth_key>","kit_sig":"<the current recovery key>"}
```

- `kit: "current"`: `kit_sig` = Ed25519 by the **current** recovery key
  over `enc(["atem-recovery-cosign-v1", jcs(body)])`. Like `sig` it is
  outside the body and not hashed; the body names the mode, so stripping
  `kit_sig` makes the entry invalid (`kit_sig_missing`), never a
  different entry. In effect as soon as a host applies it.
- `kit: "lost"`: no `kit_sig`. The client requires a fresh owner
  confirmation (R9.6 rule 4). Pending like a `recovery_add`, with the
  same wait, approve and veto rules.
- With no manager and no kit, there is no entry to sign: re-pair each
  host (`atem unpair`, `atem pair`, a new genesis).

The new key must never have appeared in this log. Once a replacement is
in effect on a host, the replaced key goes on `retired_recovery_keys`
and never signs again there: a `recovery_add` or `kit_sig` by it is
invalid (`recovery_key_retired`), and every entry still pending that it
signed is cancelled (reason `kit_replaced`).

**Decisions.** `recovery_approve{target}` and `recovery_veto{target}`
are ordinary entries signed by a manager (fresh owner confirmation,
R9.6). `target` is the `entry_hash` of a `recovery_add` or a
`kit: "lost"` `set_recovery_key` in the chain before it, otherwise
invalid (`not_a_recovery_entry`). An approval's signer must differ from
the target's signer (`self_approval`); a veto may come from any manager,
the target's signer included. A removed manager signs nothing, so its
approval or veto is invalid (`signer_not_manager`) and changes nothing.
A decision is valid whatever its target's state; it acts only while the
target is pending on the host applying it.

**State machine** (per host, per pending-type entry `P`; every verifier
runs it on its own clock, the host's being the one that grants access):

| state | entered when | effect |
|---|---|---|
| `pending` | the commit that appends `P` to `membership.json` (the host's **first sight**) | the subject gets no access (below); entries that depend on `P` are deferred |
| `active` | the first of: a `recovery_approve` of `P` applied in chain order; the wait ends with `P` still pending | `recovery_add`: the member becomes a manager; `set_recovery_key`: the key replaces the current one |
| `cancelled` | a `recovery_veto` of `P` applied in chain order while `P` is pending; or, for an entry signed by a recovery key, that key's replacement taking effect | final: the subject never becomes a member; an entry signed by it, or by the cancelled key, is invalid |

Precedence: whichever of approve, veto or the end of the wait the host
applies first wins; decisions apply in chain order; anything after that
is a valid entry with no effect (a late veto leaves the device a
manager, and a manager removes it with `remove`). Activation and
cancellation add no entry. Neither raises a fence (nothing was granted);
each is written to `membership.json` before any effect, then announced
in `membership_head` (R9.3).

**Timing (host clock only).** The wait is 86 400 000 ms and ends when
**both** have elapsed since first sight: the monotonic time
(`CLOCK_MONOTONIC`, the same clock as §3's deadlines) and the wall time
(`first_seen_wall + 86 400 000`). No timestamp inside an entry counts:
`signed_at` is display only, so a backdated or relay-delayed entry still
waits 24 h from when this host first saw it. `mono_waited_ms` is
persisted at least once a minute and at shutdown; after a runtime
restart within one boot the monotonic clock continues from
`mono_at_first_seen_ns`; after a reboot (another `boot_id`) it continues
from `mono_waited_ms`, so time while the machine was off or the clock
was unreadable never counts. A forward wall-clock jump can't end the
wait (the monotonic side hasn't elapsed); a backward one delays it.
`effective_at` (shown in `welcome`) = `now_wall + max(86 400 000 −
mono_waited, first_seen_wall + 86 400 000 − now_wall)`; it is an
estimate on the host's clock, recomputed on every report. The 100 ms
`advance` pass checks the wait. The host's own fetch of the suffix after its
head (R9.3) runs at its Station's `heads` (every (re)connection, every 30 s, and
at once when it stores a control record; host-work-v1 §11.4), and at once, with
no `heads`, when a deferral it stopped at ends on this host (one that ends
during a refusal's backoff: when the backoff ends). A fetch never delays
activation: a relay that fails it gains nothing. A carrier's pending entries and
decisions reach the host too.

**During the wait the subject has no access** (not even `view`): a
`hello` by it, or by a device added only by an entry deferred behind it,
gets `recovery_pending{entry_hash, effective_at}`. An entry it signs is
**deferred**: the carriage stops before it without an error, the
carrier is admitted, and the entry is carried again after the wait. The
subject's client signs nothing until the chain it verified holds an
approval of `P`, or 24 h passed on its own clock since it first saw `P`
committed; the relay applies the same rule on its clock as a
convenience. Later entries, removals included, wait behind a deferred
entry, at most until the wait ends on this host; that happens only on a
host that first saw `P` well after the devices did. A `recovery_add` or `kit_sig` that verifies only with the
key of a pending `set_recovery_key` is deferred the same way.

**A host paired during the recovery** (#234 item 2; designs/account-trust.md
§3.6). A new host the subject pairs while `P` is pending there first sees `P` at
its pairing, so its own `add_host` (and `host_enc_key`) is deferred behind it.
R9.2's pairing accepts that list: every entry verified as it will apply once `P`
is in effect (`Membership::check_held`, vectors `r9-vectors-held-tail`), only a
deferral on a pending `recovery_add` allowed. The host pins it up to `P`, holds
the rest, and waits its own 24 h from the pin (time it runs; it keeps its
runtime up meanwhile); it admits no `hello` (`busy`, "this host waits for the
account's recovery", after the `hello`'s carriage applied, with `P`'s
`entry_hash` and `effective_at` as `recovery_pending` carries them; the shared
core's connection reads such a `busy` as `NextStep::HostWaitsForRecovery`, the
bindings' too, so an app shows when the host becomes usable; vectors
`r9-vectors-held-tail`'s `hello_refusals`), answers no route challenge and
begins no custody rotation. Then the held entries apply as any carriage. The
ceremony and `deviceVerified` are as in any pairing.

On such a newly paired, waiting host only, a `recovery_approve` or
`recovery_veto` of `P` by a native manager in effect at its committed head (not
`P`'s subject, nor a manager the held entries add), valid where it stands once
`P` is in effect and carried after the held entries, applies at once (its first
such decision only). It is the exception to "decisions apply in chain order"
above: in chain order it would wait behind the deferred entries until the wait
ends there, so no approval could end the new host's wait early. A veto cancels
`P` there, so the held entries never apply and the host is paired again once the
account is secure (fails closed). A host paired before that first saw `P` late
follows chain order.

**Relay suppression resistance.**

- Pending entries and their decisions are log entries carried like any
  suffix (R9.3); every carrier, and the host's own fetch, can deliver
  them.
- Every host lists what is pending in its `welcome`
  (`pending_recovery`, R9.8: `entry_hash`, `seq`, `action`, `subject` —
  the member for `recovery_add`, the requesting manager for
  `set_recovery_key` — and `effective_at` on the host's clock),
  authenticated by the channel (`sig_h` covers the transcript the record
  keys derive from). Any device that reaches any host learns of it even
  if every push and every relay fetch was dropped; clients show it
  ("Recovery of <device> pending, takes effect <time>: approve or
  cancel").
- The host shows it locally: `atem status` and the agent terminal's
  status row show that a recovery is pending (exact text is an
  implementation detail), cleared when nothing is pending.
- A veto can arrive over a channel before the relay has it (R9.4 rule 2's
  exception; the conflict rows of R9.4 settle a veto the relay ordered
  differently).
- **Residual risk:** a relay that blocks every device from every host
  for the whole 24 h, while nobody looks at a host's screen, lets a kit
  holder's enrollment take effect. That is indistinguishable from the
  genuine all-devices-lost case the wait exists for, and only a holder
  of the current kit can create the entry. A host that never reaches
  the relay and is never connected to also can't be warned; a host
  powered off waits longer, never shorter.

**Recovery Kit v2 and K** (Astation owns the kit, its UI and storage;
the formats are shared so `atem-client` can implement them once). The
kit holds one 256-bit secret `R`, the `account_id`, the account's
**`genesis_hash`**, a `kit_tag` binding the three, and the relay URL;
its text encoding is Astation's. The printed kit carries the 32-byte genesis
hash and the 16-byte tag.

```
sign_seed    = HKDF-SHA256(salt = empty, ikm = R, info = "atem-recovery-sign-v1", L = 32)  -> Ed25519 key
recovery_key = public key of sign_seed            (in genesis, or in set_recovery_key)
kit X25519   = secret SHA-512(sign_seed)[0..32] (X25519 clamps it); public = Montgomery form of recovery_key
tag_key      = HKDF-SHA256(salt = empty, ikm = R, info = "atem-recovery-kit-tag-v1", L = 32)
kit_tag      = HMAC-SHA256(tag_key, enc(["atem-recovery-kit-v2", account_id, genesis_hash(32 bytes)]))[0..16]
```

**The genesis anchor.** The log, its hosts and its backups come from the
relay; the kit is the one thing the user kept apart from it. Anyone can
seal to a kit's public key (HPKE base mode), so a relay could copy it
into a genesis of its own, with its own manager and host, and seal a
`K` of its choosing: every signature in that chain verifies and the
envelope opens with the real kit. Only the kit's `genesis_hash` tells
the two apart. What it binds to:

- **At account setup:** Astation generates `R`, derives `recovery_key`,
  builds and signs the genesis naming it, and commits it at the relay;
  the kit is made from that genesis's `entry_hash` and shown to the
  user only then.
- **At replacement** (`set_recovery_key`, either `kit` mode): the new kit
  is bound to the genesis the entry names in its `genesis_hash` (every
  entry names its log's genesis, so it is the same genesis as the
  replaced kit's). It is made when the entry is prepared and shown once
  the entry commits.
- A kit never moves to another genesis: a new list (re-pairing from
  scratch) gets a new kit, and an old kit restores nothing in it.

Hosts pin their genesis at pairing (R9.2) and devices at enrollment, so
only the restore needs this anchor.

The kit's X25519 public key is computed from `recovery_key` alone
(`u = (1 + y) / (1 − y) mod 2^255 − 19`, as libsodium's
`crypto_sign_ed25519_pk_to_curve25519`), so any device holding the
verified log can seal to the current kit and only a holder of `R` can open.

**The K backup, `atem-k-backup-v2`.** A signing seed can't restore an
independently generated `K`, so `K` is backed up, sealed to the kit, in an
envelope the relay stores per log:

```json
{"v":2,"account_id":"acct-test-1","genesis_hash":"…","blob_version":3,
 "kids":["b982533d","1f2e3d4c"],"recovery_key":{"alg":"ed25519","pub":"<b64u>"},
 "enc":"<b64u>","ct":"<b64u>"}
```

RFC 9180 base mode, the suite of R9.9 (DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, ChaCha20-Poly1305), to the kit's X25519 public key, `info
= enc(["atem-k-backup-v2", account_id, genesis_hash(32 bytes),
u64(blob_version), jcs(kids), recovery_key.pub(32 bytes)])`, empty AAD,
plaintext `jcs({"keys":[{"k":"<b64u 32>","kid":"…"},…]})`: the current
key first, then retained previous generations newest first (1–8 keys;
`kids` lists the same kids in the same order: a sequence, R9.2, never
sorted). Opening it authenticates the account,
genesis, version, kids and kit (any change fails the tag). `backup_hash =
hex(SHA-256(enc(["atem-k-backup-hash-v1", jcs(envelope)])))`.

**The version floor is in the log**. Each backup is recorded by a `k_backup`
entry, signed by the manager that sealed it:

```json
{"…":"common fields","action":"k_backup","signer":"dev-mac",
 "k_backup":{"blob_version":4,"kids":["7a3c9e10","b982533d","1f2e3d4c"],
             "recovery_key":{"alg":"ed25519","pub":"…"},"backup_hash":"<hex>"}}
```

Rules: `blob_version` greater than every earlier `k_backup` in the
chain (`blob_version_not_increasing`); `recovery_key` is the current
recovery key or that of a pending `set_recovery_key`. Hosts verify it
like any entry, keep the newest record, and never fetch or open a
backup. The relay stores envelopes keyed by `(genesis_hash,
blob_version)`, put-if-absent (the same bytes again: `200`; other bytes:
`409 {max_occupied}`, the highest version it holds for that log), and
keeps those named by the two newest `k_backup` entries of
each recovery key; an envelope no entry names is garbage after an hour.

*Signers (non-normative; the verifier takes any order).* `kids` orders
the account's keys and a Recovery Kit restores exactly the kids the
newest `k_backup` lists, so a manager never drops a listed kid by
accident: `check_change` refuses a `k_backup` whose `kids` leave out a
kid the newest committed `k_backup` lists (`k_backup_drops_kid`: a backup naming
only the old kid while the account moves to a new one would roll the key back)
or whose `kids[0]` is a kid a committed `k_backup` listed but not the newest
one's current kid (`k_backup_older_kid_first`; a new current kid is one never
listed), and one that moves the kept kids against the newest one's order, puts a
never-listed kid anywhere but first, or a re-listed kid (one an earlier
committed `k_backup` listed, a kid a rollback dropped) before a kept one
(`k_backup_out_of_order`): so a later prune never judges "trailing" on a
reordered list. A kid is dropped only once `on` for a newer kid retired it
(account-trust.md "The order of `K`"), which the list can't show: the manager
declares the kids it prunes with `check_k_backup_prune`, each a trailing kid of
the newest `k_backup` after its current one, every kid listed after it pruned
too (`k_backup_prune_not_trailing` otherwise; never the current kid). The
account's first `k_backup` takes any `kids`. The shared `BackupWriter` applies
the same rule at every seal: it re-bases the job on the newest committed
`k_backup` (the job's new current kid, if any, then every listed kid but the
declared pruned, then the kids it declares re-listed) and stops, rather than
seal, when a kid it must keep is one it holds no key for
(`k_backup_missing_key`), so a writer that loses a race to a rotation it never
received commits nothing. The guard is the signers' only: the verifier takes any
order, so a manager whose app lacks it can still sign a rollback and every host
applies it. A rolled-back account is repaired by rotating again, re-listing the
dropped kid after the kept ones: `[D, b982533d, 180bd286]` over `[b982533d]`;
`[180bd286, b982533d]` is refused.

**Committed and occupied versions**. A version is **committed** only when a
`k_backup` entry in the verified log names it (with its `backup_hash`). A
version the relay holds that no entry names is **occupied but uncommitted**: the
leftover of a writer that crashed before its CAS, lost a race, or gave up. It is
superseded by any higher version, collected by the relay after an hour, and
never fetched, opened or trusted by a restore (a restore opens only the version
the newest `k_backup` names, checked against its `backup_hash`). Versions may
skip; the log only requires them to increase.

**Writing a backup** (rotation, a changed retained set, a new kit):

1. **Allocate:** `blob_version` = 1 + the highest of: the newest
   committed version in its verified log, every version it uploaded
   itself (kept durably until committed or discarded), and the
   `max_occupied` of the last `409` it got for this log.
2. **Seal** (any manager with the `K` set; no `R` needed) and store
   durably the envelope bytes, its version and the prepared entry body
   (R9.4 rule 1).
3. **Upload** (put-if-absent). `200`: stored (or the same bytes were
   already there). `409 {max_occupied}`: other bytes hold that version.
   Discard the envelope durably; if the newest committed backup already
   covers this `K` set and the current kit, stop; else go back to 1,
   which now allocates above `max_occupied`. Each `409` therefore moves
   the next attempt strictly higher, so repeated collisions make
   progress. A `max_occupied` more than 1024 above the newest committed
   version is relay misbehaviour: stop and report it (availability only;
   a relay can always refuse to store).
4. **Publish** the `k_backup` entry with the log CAS (R9.4). Only after
   the relay commits it may any device use a new `K` (Astation's
   rotation rule, now checkable: "before first use" means "recorded in
   the log").
5. **`409` on the entry** (the log moved): verify and apply the returned
   entries, then:
   - a `k_backup` naming a version ≥ ours was committed: ours can never
     be named. Discard both durably; if the newest committed backup
     covers this `K` set and the current kit, stop; else go back to 1.
   - otherwise (an unrelated entry won the `seq`, e.g. an `add`): keep
     the uploaded envelope, whose bytes bind account, genesis, version,
     kids and kit but not the head, and rebuild only the entry on the
     new head (R9.4 rule 3), provided the kit it names is still current
     or pending; if not, discard both and go back to 1 for the current
     kit.
6. **Interrupted** (crash, timeout): resend the stored bytes in order,
   the upload (idempotent) and then the entry (CAS). A `409` on the
   resent upload means the relay collected the envelope and another
   writer took the version: step 3.

Two managers rotating at once therefore serialize on the log; the
loser's envelope is never named and is collected.

**Restore** (Astation's restore-account flow on a new device):

1. **Read the kit.** Check `kit_tag` (a mismatch: "this Recovery Kit is
   damaged or mistyped", nothing is fetched). The kit's `account_id`
   and `genesis_hash` are the anchor; derive `sign_seed`,
   `recovery_key` and the kit X25519 secret from `R`.
2. **Fetch and anchor the log.** Fetch the log stored under the kit's
   `genesis_hash`. Its entry 1 must be a genesis whose `entry_hash`
   equals the kit's `genesis_hash` and whose `account_id` equals the
   kit's (`genesis_mismatch`; a substitute genesis that reuses this
   kit's public key is refused here, whatever else verifies). Verify
   the chain from that genesis; every host key, manager and backup used
   below comes from it.
3. **Confirm the head.** Send `init` to each host the chain names, over the
   relay (`init` needs no membership); each `accept` carries a head signed by
   that host's key **as the anchored chain records it**. At least one is needed.
   A log that doesn't reach the highest such head with the same hash is refused
   (`log_behind_host`: the relay rolled it back; retry another route). A
   host-signed head is the only proof of freshness. **No host answers → the
   restore waits** (`withheld`): nothing is stored as current, nothing is signed
   or published, and the device tells the user why ("Recovery needs to reach one
   of your Atem hosts (<names>) to confirm the device list is current. Turn one
   on or join its network; recovery then continues by itself."). It retries; it
   never falls back to an unconfirmed head.
4. Refuse unless the derived `recovery_key` is the current one in that
   log (`kit_not_current`: "this Recovery Kit was replaced").
5. Take the newest `k_backup` naming this kit; fetch that version's
   envelope; refuse unless its `backup_hash` matches
   (`backup_hash_mismatch`: an older authentic backup, or an
   uncommitted one, is caught here) and it opens with `info` for the
   kit's account and genesis (`backup_invalid`). This authenticates the
   account and genesis through the backup **before** anything is
   appended. Any failure is "this kit doesn't match the account, or the
   backup is damaged" and never creates a new `K` or a new trust root.
6. Store the `K` set durably, then sign and publish the `recovery_add`
   on the confirmed head (prepared durably, R9.4 rules 1–4, so an
   interrupted restore retries the same entry), and show that it takes
   effect after the wait unless another device approves it. On a `409`
   the device verifies the returned entries (they extend the confirmed
   head), repeats steps 4–5 on the new head, and rebuilds the entry
   there.

**No recovery on a stale head.** A `recovery_add` is only built on a head that
reaches every host-signed head the device obtained, so recovery never
intentionally forces a freeze or a re-pair. A host the device couldn't reach
that holds a newer head than the relay showed can only exist if the relay hid
entries from the device; that host then freezes on the `recovery_add` like any
relay CAS failure (R9.4), which is the relay's doing, not the recovery's.

**A new kit.** After its `set_recovery_key` commits, the replacing
device seals the retained keys to the new kit at the next version and
records it with `k_backup` (steps above). `kit: "current"`: the old
kit's envelopes then fall out of the newest two and are deleted.
`kit: "lost"`: both kits keep their newest envelope until the
replacement takes effect (Astation decides by the chain: an approval,
or 24 h on its clock with no veto) or is vetoed. After a `kit: "lost"`
replacement Astation also rotates `K` (`../e2e-encryption.md`
rotation), because whoever holds the lost kit could already have opened
every envelope sealed to it; deleting them stops only later downloads.
Atem never sees `K` from a backup, `R`, the kit's secret or an
envelope.

Vectors: `r9-vectors-recovery` (kit 1's derivations and X25519 form;
its `kit` binding (`account_id`, `genesis_hash`, `kit_tag`) and
`kit_2.kit`; `k_backup_bad_ct` (named by `KB8_badct`, fails to open);
`substitute_chain`, the refused substitute genesis with its
backup sealed to kit 1; `k_backup` (version 3) and `k_backup_rotated` (version 4, after a
rotation to `K-gen-3`) sealed to kit 1; `kit_2` and its
`k_backup_resealed`; each with `info`, `ikmE` and `backup_hash`), the
entries in `r9-vectors-membership-log` (`R7`, `R7_backdated`, `A8`,
`V8`, `A8_ipad`, `V8_ipad`, `N8`, `K7_current` with its `kit_sig`,
`K7_current_no_kit_sig`, `R8_oldkit`, `R8_newkit`, `K7_lost`, `V8_k`,
`A8_k_self`, `R8_oldkit_after_lost`, `KB7`, `KB8`, `KB8_stale`, `KB8_badct`, and the
substitute chain `SUB1`–`SUB3`) and the kits in `r9-vectors-keys`
(`recovery`, `recovery-2`, `K-gen-3`, `host-evil`, `K-evil`).

### R9.6 Principals, scope, expiry, keys

| kind | proof | principal | permissions |
|---|---|---|---|
| `native` | member of kind `native` at Atem's head; `sig_c` by its `auth_key` | `member:<device_id>` | `view`; `control` if in its roles (`manage` gives the host nothing but `host_enc_key_get`, R9.14, served only by a host that lists `host.senders` or `host.native_mail`; and, to a manager in effect whose `auth_key` is P-256, an unlock custodian at the host's committed head, `unlock_get` and `unlock_answer`, R9.15, and, the same custodian, `key_get` and `key_put`, R9.16, and the four requests of `host.creds`, R9.17; and `commands_set`, R9.19, to a member with `control` too) |
| `service` | member of kind `service`, not expired, host in `scope.hosts`; `sig_c` by its `auth_key` | `service:<device_id>` | `view`; `control` if `scope.ops` has any of `prompt`, `interrupt`, `stop`, `terminal`, `approval`, `rule_revoke`; each op checked separately |
| `browser` | grant (below) whose issuer is a native member with `control` at Atem's head; `sig_c` by the grant's `browser_key` | `browser:<grant_id>` (issuer recorded) | `view`; `control` if the grant's `ops` have a control op; never more than the issuer |
| `host` | newest `add_host` of `host_id`; `sig_h` | — (never a client). Delegated host work: `host:<host_id>`, a sender in envelopes only | — |

**The `host:<host_id>` principal**. It names a host as the signer of an
envelope, never as a client: it isn't an `atem-ch1` principal kind and no
admission reads it. `host_id` is the `atem_device_id` of the host's `add_host`,
with the device list's id grammar (1–128 bytes of `[A-Za-z0-9._:-]`); anything
else after `host:`, another case or spacing is no host principal. Its key is the
`host_key` of the host's newest `add_host` (Ed25519, the `host_channel_key`),
and its principal key is the lowercase hex SHA-256 of that key's raw bytes, the
shape of `r9_svc` (`atem_client::host_principal`).

**A native's sealed objects** (designs/offline-tasks.md §1; host-work-v1
§11.5, "Native envelopes"). A native member holding `control` may also send a
host a task, or a stop of one, while the host is offline: an
`atem-native-envelope` signed by its `auth_key` (the key this list pins, never
one the object carries; R9.1's label `atem-native-envelope-v1`) and sealed to
the host's `host_enc_key`, put into the host's native mailbox at the Station and
admitted when the host reads it, as `member:<device_id>`, under `work_enqueue`'s
checks at admission plus `control` held from the head it signed at to the host's
committed head (`native_standing`). It is no channel principal: the host reads
it from the mailbox, never over an `atem-ch1` channel. Its signing is rule 3's
routine class below. The host sends the sender back sealed `task_status` push
hints: at the task's admission, and when it is Paused with its turn over,
Completed or Cancelled (R9.9, `host.task_hints`).

Each principal has its own §H `control_gen`; `attachment_gen` and
`controller_session` stay per attachment.

**Ops** (service `scope.ops`, grant `ops`; sets, R9.2): `view` (registry,
chat open/history, terminal subscribe, `receipt_query`; always
required), `prompt` (prompt submits, with or without §F acquire, and
chat-v1's `cancel`, §J; a command, `/` or `!`, needs five ops,
[../agent-chat-api.md](../agent-chat-api.md) §3.7), `interrupt`, `stop`,
`terminal` (terminal input/resize), `approval`
(§G answers), `rule_revoke`. chat-v1's `send_anyway` (§J) and the five requests of
`host.commands` (R9.19) are under none of them: only a native member with
`control` may, and `file_get` (§6 "Files") only one with `view`. Lease ops (`acquire`/`renew`/`release`)
need one of `prompt`, `interrupt`, `stop`, `terminal`. A request outside
the ops is `forbidden`. A `deny` with `message` also needs `prompt` (§G, "`message`
needs `prompt`"); without it the request is `invalid_request`.

**Service scope** (designs/groups.md §7): `{"hosts":[host_id] (1–16),
"groups"?:[group id] (1–64), "sessions"?:["ses-…"] (1–64), "ops":[…]}`;
an absent list doesn't restrict. `groups` holds group `id`s (UUID v4,
lowercase), a sorted set; the verifier checks their form only, and an id
that names no live group reaches no session. A session is in scope when
its host is listed, it belongs to a listed group (when `groups` is
present; which group a session belongs to is groups.md §4, judged by
the host against its committed list at each use) and its id is listed
(when `sessions` is present). A service whose scope has `groups`
launches only a session that belongs to one of them. Nothing in a scope
depends on the account key or on the host being unlocked. Out-of-scope
sessions are `unknown_session` in registry, chat, terminal and receipts
alike, and their changes spend no registry `seq` (§4). Services never
sign entries, never issue grants, never hold `manage`; approvals only
with `approval` in `ops`.

**Browser grant** (signed by the issuer's `auth_key`):

```json
{"type":"atem-browser-grant","v":1,"grant_id":"<uuid>","account_id":"…","genesis_hash":"…",
 "issuer":"dev-phone","browser_key":{"alg":"p256","pub":"…"},
 "target":{"host_id":"host-a","host_trust_gen":1,"session_id?":"ses-…"},
 "ops":["view"],"issued_at":1793264400000,"expires_at":1793268000000}
```

`grant_hash = SHA-256(enc(["atem-browser-grant-hash-v1", jcs(body)]))`.
Rules: `expires_at − issued_at` ≤ 3 600 000; ops default `["view"]`;
non-transitive (a browser never issues); the browser key is a
non-extractable WebCrypto P-256 key. Fenced, connected or not, when the issuer is removed
or loses `control`, at expiry, or by `revoke_grant{grant_id}` (a session
op from the issuer or any member with `control`; Atem journals revoked
ids until their expiry, ≤ 256). Vectors: `r9-vectors-browser-grant`.

**Time rules for authority** (the only ones; native members never
expire, they are removed): service `expires_at` and grant `expires_at`
are checked against Atem's wall clock at admission (`now <
expires_at`), with a grant's `issued_at` ≤ `now + 300 000`; while
attached, a timer fences the principal at expiry (wall and monotonic,
whichever first, as §3's authorization deadline). `welcome.
authorization_ms_left` = min(expiry − now, the channel's remaining
lifetime). A browser principal with no attachment, lease or unfinished
request may be dropped from the journal (only browser principals are
dropped; every other principal keeps §H's `control_gen`); one that attaches again with a
still-valid grant starts at `control_gen` 1, since nothing refers to the
old value and revocation, issuer fencing and expiry are checked at
admission.

**Keys and owner confirmation — requirements on clients** (Atem can't
observe them; the shared core exposes signing as an effect):

1. A native `auth_key` is non-exportable (Secure Enclave, Android
   Keystore/StrongBox, WebCrypto non-extractable); no software copy of a
   manager key exists. Astation's is its ceremony P-256 identity (the
   key it verifies with, `astation_sign_pub`); Astation supplies the
   fresh / 5-minute owner-auth adapter and clears reuse on lock and background.
2. A manager's key requires owner authentication (biometrics, with the
   OS passcode/password fallback where the platform offers one). The app
   asks for it, not the key itself: the routine purposes of the bindings'
   `SigningPurpose` that need no confirmation, and the exception in rule 3,
   sign without a prompt.
3. Routine channel signing (`sig_c`) may reuse one owner confirmation for
   at most 5 minutes, cleared when the device locks or the app goes to
   the background. A native's sealed object for a host's native mailbox
   (`atem-native-envelope`, the bindings' `SigningPurpose::NativeMail`) is
   in this class too: sending a task through the mailbox is the same act
   as over a channel (designs/offline-tasks.md §1.3); in the foreground only,
   and a resend is the same bytes, never signed again.
   One exception, for the automatic unlock (designs/credentials.md, "Unlock"):
   for an unlock that waits, a custodian's app may sign the handshake with no
   confirmation, where it may sign the automatic grant itself
   (`UnlockGrantRoutine`): an unlocked phone with Astation in the foreground,
   or a Mac, in the background and with its screen locked too, once someone
   has signed in to it since it started. On that channel the app sends only
   `unlock_get` and `unlock_answer`, and closes it when the unlock has ended.
   It never counts as a confirmation: for anything else the app opens another
   channel under this rule, and a grant that isn't the automatic one still
   needs the person's fresh confirmation. The host can't tell such a channel
   from another, so the app alone keeps this limit.
4. Entry signing (`add`, `remove`, `set_roles`, `add_host`,
   `remove_host`, enrollment approval, `recovery_approve`,
   `recovery_veto`, `set_recovery_key` of either kind, `group_set`,
   `group_remove` and `host_enc_key`), a native manager's control
   records (host-work-v1 §11.1: `revoke` and `interrupt_running` of a
   service) and recovery need
   a **fresh**
   confirmation bound to the exact body shown (account, head and `seq`,
   applicant keys, roles, scope, expiry; for a group entry, the
   group's name, address, hosts and `messaging`, or the group it
   removes; for a `host_enc_key`, the host, its generation, the key's
   `enc_kid` and `retire_previous`; for a control record, the service,
   its action and `interrupt_running`);
   a confirmation never covers a
   changed body (R9.4 rule 3) and is never given in the background or a
   notification extension. One fresh confirmation may cover one batch,
   shown together, at consecutive `seq`s: in a verification ceremony, the
   `add_host` and the host's `host_enc_key` (host-work-v1 §11.5, "The
   host encryption key in the ceremony"); for a group, the
   `host_enc_key` entries the listed hosts lack, then the `group_set`
   (designs/groups.md §2). Before it signs a group entry (with each
   `host_enc_key` of its batch), or a service's `add` or `set_roles`
   whose scope holds `launch`, `message` or `notify`, an app runs the
   device check (groups.md §9; R9.2, "The device check's helper").
5. Services hold a software key in their own secret store; their
   enrollment shows what they may do and that output posted to a third
   party (Discord) is disclosed to it.
6. A command of the owner's, a `!` command of the chat too, and turning commands
   on at a host (R9.19), needs a fresh confirmation for each statement, bound to
   the exact text shown, never the 5 minutes of rule 3 and never in the
   background.

### R9.7 Channel `atem-ch1`

One suite, no negotiation, no rekeying, no resumption, no 0-RTT. Every
connection is a full handshake and a new attachment (no lease is
carried, §3). Transport messages are JSON text frames, each carried in the
channel envelope of R9.7a on Atem's one outbound link:

| # | dir | message |
|---|---|---|
| 1 | C→H | `{"ch":"atem-ch1","op":"init","e":"<b64u e_c>","n":"<b64u n_c>","genesis_hash":"<hex>","host_id":"…","host_trust_gen":1}` |
| 2 | H→C | `{"ch":"atem-ch1","op":"accept","e":"<b64u e_h>","n":"<b64u n_h>","head":{"seq":6,"hash":"<hex>"},"sig":"<b64u sig_h>"}` |
| 3 | C→H | `{"ch":"atem-ch1","op":"finish","ct":"<b64u>"}` (the `hello`) |
| 4… | both | `{"ch":"atem-ch1","op":"rec","ct":"<b64u>"}` |
| — | either, before 4 | `{"ch":"atem-ch1","op":"error","code":"…"}`, then close |

`e_*` are fresh X25519 public keys, `n_*` 32 random bytes, per
connection. **Everything the keys depend on is cleartext** and bound
into the transcript before any key is derived: the host's head is public in
`accept` and covered by `sig_h`; no key depends on encrypted data. The head
reveals nothing the relay doesn't store.

Step by step (`H` = SHA-256, `‖` never used: every input is `enc`):

1. Client: refuses unless `host_id` has an `add_host` in its verified log
   with exactly `host_trust_gen` and it is the newest for that host.
2. Host, on `init`: `genesis_hash`, `host_id`, `host_trust_gen` must be
   its own (else `stale_target`); frozen → `account_frozen`; then
   ```
   th2 = H(enc(["atem-ch1-th2", e_c, n_c, genesis_hash, host_id,
                u64(host_trust_gen), e_h, n_h, u64(head.seq), head.hash]))
   sig_h = Sign_ed25519(host_channel_key, enc(["atem-ch1-host-sig-v1", th2]))
   ```
3. Client, on `accept`: recomputes `th2` from what it sent and received,
   verifies `sig_h` with the host key from step 1 (`handshake_failed`
   otherwise: a rewritten head, nonce or key fails here). If it holds an
   entry at `head.seq` with another hash it has a divergence and builds
   its window (R9.3); a head beyond its own is not an error.
4. Both: `ss = X25519(e_own, e_peer)`; **an all-zero `ss` is refused**
   (`handshake_failed`) before any HKDF.
   ```
   hs    = HKDF-Extract(salt = th2, ikm = ss)
   k_fin = HKDF-Expand(hs, enc(["atem-ch1 finish c2h", th2]), 32)
   ```
5. Client:
   ```
   th3   = H(enc(["atem-ch1-th3", th2, sig_h, jcs(principal), grant_hash or empty]))
   sig_c = Sign(auth_key or browser_key, enc(["atem-ch1-client-sig-v1", th3]))
   finish.ct = ChaCha20-Poly1305(k_fin, nonce = 12 zero bytes,
                                 aad = enc(["atem-ch1-finish", th2]), hello bytes)
   ```
   `principal` is `{"kind":"native"|"service","device_id":…}` or
   `{"kind":"browser","grant_id":…}`; `grant_hash` (R9.6) only for a
   browser. The `hello` (R9.8) carries `principal`, `sig_c`, the
   carriage and the grant.
6. Host: opens `finish` (failure → `handshake_failed`); applies the
   carriage (R9.3) **before** judging the sender; resolves the principal
   against the committed head (R9.6; `unauthorized` if not a current
   member/valid grant); verifies `sig_c` (`handshake_failed`).
7. Both:
   ```
   th4   = H(enc(["atem-ch1-th4", th3, sig_c, H(hello bytes)]))
   k_c2h = HKDF-Expand(hs, enc(["atem-ch1 ap c2h", th4]), 32)
   k_h2c = HKDF-Expand(hs, enc(["atem-ch1 ap h2c", th4]), 32)
   channel_id = hex(th4[0..16])
   ```
   `e_*` secrets, `ss`, `hs` and `k_fin` are wiped. The host's first
   record is `welcome` or a session `error` (then close): it confirms
   the host derived `th4`.

**Records.** One session-family message (session, terminal, agentChat)
per record, plaintext ≤ 1 MiB. `ct = ChaCha20-Poly1305(k_dir, nonce = 4
zero bytes ‖ u64 counter, aad = enc(["atem-ch1-rec", dir]), plain)` with
`dir` `"c2h"` or `"h2c"`, counters from 0 per direction. The transport
is ordered, so the receiver demands exactly its next counter: a gap, a
replay, a failed tag or a record in the wrong direction closes the
channel without a reply and wipes its keys.

**Limits** (a new channel is required before any is reached; the side
that reaches one first sends nothing more and closes; the client
reconnects, a new attachment): 2^32 records or 2^36 plaintext bytes per
direction; lifetime 24 h for native principals, on the monotonic clock
only (a key-rotation bound: native members never expire, so a suspend
doesn't end it, removal from the device list does at once; it still
counts in `welcome.authorization_ms_left`), the expiry for
service/browser (wall and monotonic, "Time rules for authority");
`accept` within 10 s of `init`, `finish` within 10 s of `accept`, else
closed. The host keeps no state for an `init` beyond its
ephemeral key and answers at most one `init` a second per transport.

**Errors.** Before `finish` opens they are clear, then close:
`handshake_failed` (malformed, bad `sig_h` at the client, zero `ss`, a
failed `finish` tag, timeout), `stale_target` (another account, host or
trust generation), `account_frozen`, `busy` (rate). Once `finish` opens,
the host can derive `th4` whatever `sig_c` is worth, so every refusal is
its first record, a session `error` under `k_h2c`, then close:
`handshake_failed` (bad `sig_c`), `unauthorized`, `membership_invalid`,
`membership_incomplete`, `recovery_pending`, `unsupported_version`,
`account_frozen`, `busy`. Only the sender of `finish` can read it; what
it reveals (the head, whether a device id is a member) is in the relay's
copy of the log anyway. A clear (pre-`finish`) error is unauthenticated:
clients treat it as advisory, a reason to retry or show a diagnostic,
never as authority to repin a host, change a log or persist a freeze; only a
host-signed `accept` head or an encrypted first record carries host authority.

**Replay.** A replayed `init` gets a fresh `accept`; a replayed `finish`
fails its tag (fresh `e_h`, `n_h` give another `k_fin`); a replayed or
reordered record fails its counter. Relay visibility: routing ids,
`genesis_hash`, the host's head, ephemerals, nonces, sizes and timing;
never the client's identity, messages, approvals or chat.

Vectors: `r9-vectors-channel-handshake` (every intermediate value, the
first records, and the negative cases: tampered head, tampered finish,
replayed finish, replayed record, direction confusion, zero shared
secret).

### R9.7a Channel envelope (routing on Atem's link)

Atem is outbound-only: it opens no listening port. Every r9 client (the Mac's
own Astation included) reaches it over Atem's one existing outbound link: the
relay room (`role=atem`). The router (the relay) wraps each client's `atem-ch1`
frames (R9.7) in an envelope that names a routing handle, so several clients
share the link. Fixtures: `r9-envelope-*`.

| event | dir | message |
|---|---|---|
| `open` | router → Atem | `{"type":"channel","event":"open","channel":"<h>","transport":"relay"\|"direct"}` |
| `frame` | both | `{"type":"channel","event":"frame","channel":"<h>","frame":{<one atem-ch1 frame, R9.7>}}` |
| `close` | both | `{"type":"channel","event":"close","channel":"<h>","reason"?:"<code>"}` |

**Fields.** Exactly these fields per event (I-JSON, `parse_strict`, no
other field: `open` carries no client address, device identity, roles
or other metadata; routing hints never grant membership, host identity
or authorization). `channel` (the handle): 1–64 characters of
`[A-Za-z0-9_-]`, assigned by the router. `transport` is the router's
label (the relay's is `relay`; a host also reads `direct`);
Atem logs it and never trusts it. `reason`: 1–32 characters of `[a-z_]`. `frame`
is the `atem-ch1` frame object itself (not a string). Non-compact JSON is
accepted; every bound below applies to the bytes as received.

**Scope of a handle.** A handle is valid only within one generation of
Atem's link (one authenticated WebSocket connection; an unchanged
re-authentication over it keeps the generation, lifecycle 6): Atem keys
channels by (link generation, handle). The router never reuses a handle
while that link lives; a stale handle, or a delayed callback of an
earlier link, never binds to a channel of a new link. The router keeps a link's
handles across a re-authentication of that link and across a routed link's
upgrade (R9.7b) on the same socket: it never resets its handle table there,
never reuses a live handle and never sends `open` again for one. Atem ignores a
duplicate `open` of a live handle (lifecycle 2), so a new client's `init` on a
reused handle would reach a kept channel's `atem-ch1` state and fail both
channels (no security impact: `atem-ch1` authenticates both ends). The handle is
a routing id only, distinct from the cryptographic `channel_id =
hex(th4[0..16])` (R9.7); neither stands in for the other, and authentication is
entirely `atem-ch1` (R9.7) and the principal checks (R9.6).

**Lifecycle.**

1. `open` comes before the channel's first `frame`; each direction is
   delivered in order per channel (a gap or reorder fails the `atem-ch1`
   counter and closes that channel only).
2. A duplicate `open` of a live handle is ignored: it never replaces the
   live handshake, keys or attachment.
3. A `frame` for a handle Atem doesn't hold (never opened, closed, or of
   an earlier link) is answered with one `close{reason:"unknown_channel"}`
   for that handle per link generation (Atem remembers at most 1024 such
   handles per link and sends at most 16 such closes a second; beyond
   either it drops the frame and counts it in runtime.log). No reply ever
   answers a `close`: a `close` from either side ends the channel at once,
   a repeated or unknown `close` is ignored, so no close loops.
4. Atem's `close` ends a client's channel (after its last record, e.g. a
   refusal or a fence); the router's `close` reports that the client
   went away. Either one fences that channel's attachment (§3: no lease
   is carried) and releases only that channel: every other channel and
   attachment on the link stays.
5. Any failure of one channel (malformed envelope or frame, a failed
   tag, replay or reorder, an exceeded bound, a handshake timeout)
   closes that channel only.
6. **Link loss closes every channel** on it and fences their
   attachments. When Atem ends every channel while its socket stays up
   (its device list was pinned again or removed, or a re-authentication
   comes with a changed host identity, below), it first sends
   `close{closed}` for each live handle. A reconnect is a new link
   generation: clients open new channels, run full handshakes and catch
   up authoritatively (`sessions` snapshot, history pages,
   `receipt_query`); no lease is restored and no prompt is replayed.
   **A re-authentication keeps the channels** (why: #120 7669966860). A
   channel's authority is its own (`atem-ch1`, R9.7, and the device list's
   principal checks, R9.6), never Astation's authentication of the link. When
   Astation authenticates an authenticated link again over its open socket
   (`auth_required`, e.g. a manager re-checking the host), or authenticates a
   routed link (R9.7b), and that succeeds for the same pinned Astation (the same
   `astation_id`), with the pairing (binding, host trust generation) and the
   host's identity (account, device, trust generation, genesis,
   `host_channel_key`) unchanged, every channel on the link stays: its handle,
   `atem-ch1` state, attachment, lease, queued and in-flight work, approvals and
   subscriptions. So does the link generation its handles are scoped to, and
   clients see nothing (no `close`, no fence). Meanwhile its envelopes are
   served as before, demultiplexed first (item 7). An authenticated link's channels end
   only:
   - when its re-authentication fails (denied, expired, no answer within
     15 s, or a challenge from another `astation_id`): the socket closes,
     link loss;
   - when the pairing changed meanwhile: a new pairing or an unpair drops
     the link (Atem's 5 s pairing check and its `reload` take the link in
     its window as the live one), the socket closing, link loss; an
     unpair also removes the device list, which ends the channels as
     above (each live handle's `close{closed}`) as soon as the removal is
     read, whether or not Astation answered;
   - when the identity the link names as Astation accepts it isn't the
     one the host runs under (another account, device or trust
     generation, e.g. a rerun's rebind the link adopted): each live
     handle's `close{closed}`, then the fences, the socket kept. Genesis
     and `host_channel_key` change only at a re-pin (a re-verify), which
     ends the channels as above when the pin is read, in the window or
     not; with the control feeds on, host-work-v1 §11.4's identity
     reconnect then drops that socket once the re-authentication ended.

   A routed link whose authentication by Astation fails, for any reason
   (a challenge from another `astation_id` included), stays routed with
   its channels (R9.7b). What else keys on the link generation
   (Astation's operations, the Station calls of host-work-v1 §11.4 and
   §11.5, the route proof and `host_features`) takes the
   re-authentication as a new generation.
7. Dispatch order on Atem: an incoming message whose `type` is
   `channel` is demultiplexed before any other handling of the link's
   messages. Neither the link itself nor routing possession bypasses r9
   admission.

**Bounds** (each exceeded bound closes the channel, or refuses a new
one, with a `close` naming the reason; records are never silently
dropped and queues never grow without bound):

| bound | value | exceeded |
|---|---|---|
| record plaintext (R9.7) | 1 048 576 bytes | the sender refuses it locally; a peer past it fails the channel |
| inner frame (compact) | a `ct` of at most 1 398 123 base64url characters (1 MiB + the 16-byte tag): the largest legal `rec` is 1 398 159 bytes, the largest `finish` 1 398 162 | `close{reason:"too_large"}` |
| envelope as received | 2 097 152 bytes (2 MiB); the largest legal record with a 64-character handle is 1 398 279 bytes compact | `close{reason:"too_large"}` when its first 4 KiB name its top-level `type` `channel` and `channel` (before `frame`; the message is never parsed), else dropped and logged |
| open channels per link | 64 | the new channel: `close{reason:"busy"}` |
| handshakes in progress per link (opened, not yet welcomed) | 16 | the new channel: `close{reason:"busy"}` |
| bytes queued from Atem per channel (not yet taken by the link) | 4 MiB | that channel: `close{reason:"busy"}` |
| `close`s Atem queues outside any channel (refused `open`s, `unknown_channel`, and envelopes refused unread: `busy` when the broker's inbox is full, `too_large` over the envelope bound) | 1024 queued, 16 a second together, on one clock | dropped and counted in runtime.log |
| `init`s per link (R9.7 "per transport") | 1 a second | clear `busy` error frame, then `close{reason:"busy"}` |

**Overload.** When the link takes nothing (its writer is backed up), Atem
keeps only what the bounds above allow: each channel's queue (4 MiB, then
that channel is closed `busy`) and the closes queued outside a channel
(1024; more are dropped and counted, never queued). When the link takes
again, the queued closes go first, then the channels in turn, one
message per channel per round, each round starting with the channel the
link last refused, so one busy channel can't hold the others back and
none is skipped. Restarting the channels on a live socket (6 above)
keeps the closes already queued and queues a `close{closed}` per live
handle behind them. Each such close holds its channel's slot until the
link takes it: while open channels plus these pending closes number 64, a
new `open` is refused `busy` (a close outside a channel, under its bounds
above), so however many restarts come, at most 64 of them are pending and
at most 1024 + 64 closes are queued in all; none of them is dropped while
the link generation lasts. A new link generation on the same socket hands
the old generation's queued closes to the socket before anything of the
new one; what the socket doesn't take then is dropped and counted (a
handle is scoped to its generation, so a late close could end a new
channel).

**The router enforces the envelope bound.** The router never forwards to Atem an
envelope over 2 MiB: a client frame that would make one is refused at the router
and that client's channel closed there (`too_large`). Atem's link reader takes
at most 4 MiB per WebSocket message (the 2 MiB bound plus a margin); a larger
message ends Atem's **whole link**, every channel on it (each device
reconnects), so a router that forwarded one would cut off every device, not just
the sender. Between 2 and 4 MiB Atem applies the bound itself (the row above).

**The router's reasons.** The router's own `close` names `too_large` (a
client frame over the envelope bound, refused at the router) or
`service_suspended` (the built-in Station closes every channel routed to a
host whose account's service it suspended, to both ends, before it closes
the host's link: the delegated host-work design III.5); any other valid reason
reads as a plain router close. Either way only that channel's attachment is
fenced (lifecycle 4), and a reason of the router's own gets a runtime.log line
naming it (rate-limited per link). Vectors: `r9-envelope-vectors`'s
`close_service_suspended`.

Atem's `close` reasons: `closed` (Atem ended it: after a refusal or a
fence), `unknown_channel`, `busy`, `too_large`, `malformed`,
`handshake_failed` (a clear handshake error frame was sent first),
`expired` (the channel's lifetime ended, R9.7 "Limits"). A service's or
browser grant's expiry (which also fences the principal) and the records
and bytes limits are lifetime ends: `expired`; a removal, a demotion, a
revoked grant, a frozen list and a failed record are `closed`. So are a service a control record revoked
(after `unauthorized`, `revoked`), a service a control record holds (after
`busy`, `paused`; reversible: its `hello` is admitted again after a `release`; a
service held and revoked in one page or pass, in either order, gets only the
revoke's close, after `unauthorized`, `revoked`), and every service's channel
when the host's control state becomes unchecked (after `busy`, `revocations not
yet checked`): each a fence preceded by its error frame.

**Clients and bindings.** A client implementation holds one
`ClientConnection` (the shared core's per-channel state) per virtual
channel; closing it closes only its channel, never the shared link or
another client's channel (`atem-client-bindings.md`).

### R9.7b Host route proof

An enrolled r9 host restores its own relay route with no Astation online
(after a host or relay restart, a lost ephemeral directory, an expired
room): the relay creates or holds a room for a host without its owner
only once the host proved, against the signed device list, that it may
hold the route. A query-string `atem_id`, the room code, an account login
or an old pairing never creates that authority, and nothing falls back to
them. Messages travel on the host's existing outbound link inside the
relay envelope (`{"type":"relay",…}`); Atem opens no port.

**Two carriers.** A host's relay link reaches the room one of two ways:

- **(A) Owner-present room.** While the paired Astation (the Mac, the room's
  owner) is in the room, the host joins it and authenticates to that Astation
  (`auth_required` → the saved session's proof, or pairing), with no route proof
  required. Pairing, initial device verification (no pinned list yet),
  reconciliation of a held host by a managing device (R9.3, its channel carried
  on the Astation-authenticated link), and everything else while the Mac is
  online use (A). The relay must not isolate or refuse a host on (A) for lack of
  a proof; Astation's authentication is the authority there.
- **(B) Proved host route.** Only to create or hold the room without its
  owner (the Mac offline), and to route r9 channel traffic independently
  of Astation's authentication: the challenge, proof and verdict below.
  Candidate isolation until verification, the durable binding and
  fencing (relay obligations) apply to (B) only.

A held, frozen or faulted host, and a host without a pinned list,
answers no challenge, so it only ever has carrier (A). A host held at an
action its build doesn't know (R9.4; designs/groups.md §8) is none of
these: it answers the challenge as usual, at its own committed head, as
any host behind the Station's head does, so every device can open a
channel and read its refusal (R9.11, `busy` with `unknown_action`). On
the proved route it announces no `host_features` and makes no Station
call but the device list's fetch (host-work-v1 §11.4).

**Wire.**

1. Challenge (relay → host), on every new host connection, before
   anything is routed over (B), and, after a temporary admission failure,
   again on the same connection with a fresh nonce (below, "A fresh
   challenge on the same connection"):
   `{"type":"relay","op":"host_challenge","v":1,"nonce":"<b64u, 32 random bytes>","room":"<room code>"}`
2. Proof (host → relay), at most once per challenge, only by a host with
   a pinned device list:
   `{"type":"relay","op":"host_route","v":1,"proof":{"body":{…},"sig":"<b64u>"}}`
3. Verdict (relay → host), once the relay checked the proof:
   `{"type":"relay","op":"host_route_ok","v":1,"host_id":"…","head":{"seq":n,"hash":"…"}}`
   (the verified `host_id` and the proof's `head`) after it verified it and
   bound the route, or
   `{"type":"relay","op":"host_route_refused","v":1,"code":"…"}` (one of
   the verifier's codes below), after which the relay closes the
   connection; or, for a proof that verified, the Station's own refusal
   `{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended","text":"…"}`
   (below, "Service suspended"), after which it closes the connection
   too.

The body is a signed object of type `atem-host-route` (R9.1), exactly
these fields:

```
{"type":"atem-host-route","v":1,"account_id","genesis_hash","host_id",
 "atem_id","room","nonce","head":{"seq","hash"}}
```

`sig` is Ed25519 by the host's `host_channel_key` over
`enc(["atem-host-route-v1", jcs(body)])`. `account_id`, `genesis_hash`
and `host_id` are the pinned list's (`genesis_hash` lowercase hex),
`head` the host's head when it signs, `atem_id` the one in the link's
URL, `room` and `nonce` the challenge's (`nonce` b64u of 32 bytes).
`account_id`, `host_id`, `atem_id` and `room` are 1 to 256 bytes; both
messages at most 16 KiB; the body's `jcs` at most 4096 bytes (R9.1).

**Verification** (shared, `atem_client::host_route::verify_host_route(log,
proof_json, expected_nonce, expected_room, expected_atem_id) →
HostRoute{host_id, head}`, or `verify_host_route_message` on the whole
message; Rust only, the relay links `atem-client`). In this order, the
first failure is the refusal code:

| check | code |
|---|---|
| strict I-JSON, exact fields (message, `proof`, body), no duplicate keys, encodings and bounds above | `malformed` |
| the verifier's log isn't frozen (R9.4) | `frozen` |
| `account_id` and `genesis_hash` are the log's | `wrong_account` |
| `host_id` is a current host (`add_host`, not removed) **at the verifier's current head** | `unknown_host` |
| `sig` verifies with that host's **newest** `host_channel_key` at the verifier's current head | `bad_signature` |
| `head.seq` ≤ the verifier's head (a newer head: the relay's log is behind; fetch it, then challenge again) | `stale_log` |
| `head` is the verifier's head or an entry of its chain (same `seq`, another hash: a fork) | `fork` |
| `nonce` equals the challenge's | `nonce_mismatch` |
| `room` equals the relay's | `room_mismatch` |
| `atem_id` equals the relay's | `atem_id_mismatch` |

Membership and the key are always taken at the verifier's current head,
never at the proof's `head`: a proof naming an ancestor head is accepted
only while the host is still a current host with the same key. A host
removed after that head is `unknown_host`; a host whose key was replaced
(a later `add_host` of the same `host_id`) is `bad_signature` for a
proof signed with the old key.

**A removed host can read its removal** (designs/groups.md §10; the
Station's obligation). When a proof refused `unknown_host` carries a
signature that verifies under a host key the list held for that
`host_id`, the Station still answers `membership_fetch` (host-work-v1
§11.4) on that link for 60 seconds, up to and including the entry that
removed that host and nothing newer, and answers nothing else, before it
closes the link. The host verifies the entries as any carriage. Atem's
host asks on the refused link from its own head, page by page, waiting at
most 10 s for each answer, then drops the link, applies what came, and
retries as below.

**Relay obligations** (Astation; `r9-host-routing-lifecycle.md`):

- The challenge must be reachable even when the ephemeral room is
  absent (after a sweep, a restart with a fresh directory): an enrolled
  host's connection is accepted and challenged, never answered 404.
- (B) only: keep the candidate socket isolated from proved-route
  traffic until its proof verifies against the relay's current durable
  log: nothing is routed to or from it over (B) before, and it never
  replaces the incumbent (B) route before verification. This never
  isolates a host on carrier (A): the room's owner present, its
  `auth_required` and the host's authentication flow.
- Keep a durable binding `(genesis_hash, host_id) → room/atem_id`.
  Persist it, and fence the replaced connection across replicas, before
  the new route is exposed; a newly verified proof replaces and fences
  the older connection before any routed effect.
- When the log removes or replaces the host, drop the binding and close
  the connection. A bound live route survives presence sweeps; empty
  pairing rooms keep their bounded lifetime.
- Fresh connections and channels after every recovery; nothing is
  replayed (ciphertext, leases, uncertain submissions).
- Without a valid proof an r9 host gets no route of its own (B): no room
  created or held for it without its owner, and no r9 traffic routed to
  it except over (A) while the owner is present and authenticated it.
  There is no other fallback.
- `type:"relay"` messages (`host_challenge`, `host_route`, the verdicts,
  push) are relay-originated or relay-consumed only: never forwarded
  between room members (a peer's `host_challenge` reaching the host, or
  the host's `host_route` reaching a peer, would make the host a signing
  oracle for another connection's nonce).
- The verdict may be sent before or after the relay exposes the host to
  the room's owner (Astation's `auth_required`); the host handles both
  orders (below).

**Ordering.** A valid `host_route_ok` counts whichever order it arrives
in relative to Astation's `auth_required` and its auth replies on the
same link. Verdict first: the link is routed, and a later
`auth_required` authenticates it as below. `auth_required` first: the
host answers it as on any link and records a valid verdict that arrives
while it waits for Astation's reply (never consumed and ignored); once
the verdict is recorded the link is routed and Astation's reply finishes
that authentication as on a link routed first: a grant makes it an
authenticated Astation link, a denial, an expiry or no reply within the
bound leaves it routed (the held-link rule below: advice surfaced, no
reconnect until the next `auth_required`, backoff unchanged). If
Astation's reply fails before the verdict arrived and this link's proof
went out, the host waits for the verdict up to 10 s more and is routed
on an `ok`. The verdict rules are unchanged: only after this link's
proof, only the first one.

**Host features** (host-work-v1 §11.5, "The mailbox calls", rule 6). After a
verdict its route counts for the link's latest proof (`host_route_ok`, in either
order relative to `auth_required`), the host sends once, on that same socket,
`{"type":"relay","op":"host_features","v":1,"features":["host.senders",
"host.native_mail"]}` (`host.native_mail`: designs/offline-tasks.md §2.4, §3.1),
on a relay link and a routed relay link. It is strict (exactly `type`, `op`, `v`
and `features`; at most 8 distinct names of 1 to 64 bytes of `[a-z0-9._-]`; at
most 1,024 bytes; unknown names ignored), unsigned and grants nothing: the
verified proof is what authenticated the connection. A new proof, a refusal
(`service_suspended` included), a suspension or a disconnect retires the
announcement, and the host announces again after the next verdict that counts;
it never sends one on a socket whose host identity changed. The Station's
`mailbox` in `heads` follows the announcement of `host.senders`, and its
`native_mailbox` the announcement of `host.native_mail`, not the `welcome`;
mailbox calls are still authorized against the current route and device list on
their own claim, including at reply delivery. Every paired host sends it, both
features in one message.

**The held link.** The verdict sustains the r9 carrier only. On
`host_route_ok` (strictly parsed; its `host_id` this host's and its `head`
the host's applied head or an ancestor; sent after this link's own proof)
a host with a pinned list whose link no Astation authenticated keeps the
link **routed**: no 10 s wait for `auth_required`, no 30 s retry loop. A
routed link carries channel envelopes (R9.7a; every channel admitted by
`atem-ch1` and R9.6/R9.8 as always, identity never inferred from the
route) and push relay messages (`push_hint`, `push_seen`, `push_ack`,
R9.9), nothing else: no Astation operation (pair, cred unlock)
runs on it, no encryption message is applied, no mark task is taken or reported.
A routed link also carries the Station calls of host-work-v1 §11.4
(`control_sync`, `control_sync_result`, `heads`, `control_ack`,
`membership_fetch`, `membership_fetch_result`, and the refusals
`control_sync_refused`, `membership_fetch_refused`, `control_ack_refused`) and,
with `host.senders`, the mailbox calls of host-work-v1 §11.5 (delegated
host-work design II.4.3), because unattended hosts are where delegated and
host-sender work runs. The Station takes the calling host from the route the
host proved (its verified root, host and connection binding), never from a field
of a call (host-work-v1 §11.4, "Which host is calling"). Astation's
`auth_required` on the same link is answered with the connect path's semantics
(the pairing's saved session, pinned to the pairing's Astation = the room; a
granted session is saved; the connect path's session advice and its 300 s
completion bound); the r9 carrier runs on meanwhile. Once accepted, the link is
an authenticated Astation link (a new link generation for Astation's traffic and
the Station calls; the channels opened while it was routed stay, R9.7a lifecycle
6, unless the host identity it names isn't the one the host runs under, which
ends them with `close{closed}`; the router keeps their handles, R9.7a "Scope of
a handle"). If Astation denies or expires the session, or doesn't finish in
time, the link **stays routed** (an Astation-only reason never drops the r9
carrier): the session advice ("expired or was refused …") goes to runtime.log,
the notices and any waiting Astation operation, and nothing is retried until
Astation sends another `auth_required`. A routed link that drops within 10 s of
its verdict or of a failed Astation authentication reconnects after the usual 30
s, never at once (no connect/prove/close loop). A verdict counts only for this
link's latest proof, once: a `host_route_ok` or `host_route_refused` that is
malformed, unsolicited (no proof sent on this link, e.g. a late one on a retried
link, or any on a host without a list), a second one for the same proof, an `ok`
for another host or for a head the host doesn't hold is ignored with a log line
and holds or drops nothing. A verdict for the link's latest proof counts however
late it comes ("A fresh challenge on the same connection" below). A valid
`host_route_refused`, a closed socket, or neither Astation's `auth_required` nor
a valid `host_route_ok` within 10 s: dropped and retried (a `service_suspended`
refusal, or the Station's `service_suspended` notice while the link is
authenticated, fails the connect with its text, retried after the usual 30 s:
"Service suspended" below). A new link (a new route) fences the old one's
channels as any link loss does. `atem status` shows `Authorization: r9 routed
(no Astation)` and `Relay: routed via relay (<relay host> as <atem_id>; no
Astation)`; runtime.log gets one line per verdict (`host_route ok at head N`,
`host_route refused: <code>`; one that repeats the previous proof's on the
connection isn't written again).

**Service suspended** (the delegated host-work design III.5): the built-in
Station refuses relay service to the hosts of an account disabled at
Agora.Build, or with no Agora.Build owner at this Station. Three forms, each
from the shared core (`atem_client::host_route::RelayReply::Suspended`,
`atem_client::station_notice::ServiceSuspended`):

- **B-1, the route refusal**:
  `{"type":"relay","op":"host_route_refused","v":1,"code":"service_suspended","text":"…"}`.
  A Station refusal, never a verifier code (`verify_host_route` never
  returns it; the ten codes stay the verifier's and carry no `text`). The
  Station sends it **only for a proof that verified** (every check above
  passed), when its service-owner lookup or the account's service-ownership
  record says it doesn't serve that route's account; a proof that fails
  verification gets its verifier code, so no unverified connection learns
  an account's service state (least disclosure, D26). `text` is required
  with `service_suspended` and absent with every verifier code: 1–256 bytes
  of UTF-8, nonblank (not every character White_Space, Unicode 18.0.0's: the
  framing module's generated table; whitespace around a visible character stays,
  as sent), with no character of General Category Cc, Cf, Zl or Zp
  (`host_route::service_text_ok`, which every reader and builder of both forms
  checks), so no terminal escape, bidi control, line break or text of nothing
  but White_Space reaches `atem status` (a text of invisible characters that
  aren't White_Space, such as U+3164 or U+2800, still reads, within Astation's
  rule; `atem status` puts `service suspended: ` before any text that doesn't
  begin with it, so its line is never empty). The Station's two fixed texts are
  "service suspended: account disabled at Agora.Build" and "service suspended:
  no Agora.Build owner at this Station". Then the relay closes the connection. A
  reply or notice the shared reader refuses (a blank text among them) is no
  suspension, as any unreadable Station message: a refused verdict is ignored
  with a runtime.log line (the connect then fails as the relay closes it, with
  no text recorded), a refused notice is dropped and counted, and nothing of
  trust or state changes. Vectors: `r9-vectors-host-route`'s blank cases in
  `relay_replies` and `service_suspended`.
- **B-2, the open-link notice**:
  `{"type":"relay","op":"service_suspended","v":1,"text":"…"}`, exactly
  these fields, the same `text`, at most 1 KiB as received.
  Relay-originated only, never forwarded between room members. On a relay
  or routed host link the Station sends it after closing that host's
  channels (B-3), then closes the host's socket.
- **B-3, the channels**: `{"type":"channel","event":"close","channel":"<h>","reason":"service_suspended"}`
  from the router to both ends of every channel routed to the host, before
  the host's link closes (R9.7a, "The router's reasons").

What the host does:

| event | the host |
|---|---|
| B-1 on a relay link (its own proof's verdict, once, as above) | the connect fails: no route, no Astation authentication on that socket (an authentication waiting for Astation's reply ends there); the text recorded; the next attempt 30 s after it, the normal connect loop's pace after a suspension, never at once; one runtime.log line per text an hour (`relay: service suspended: <text>; retrying`), at most 4 such lines an hour in all |
| B-2 on a relay or routed link | the text recorded with its socket; with the control feeds on, every live Station call on that socket retired (the control sync, the device-list fetch, the mailbox's syncs and dones, the puts; the acknowledgments sent on any connection of that socket go again on the next link), the origin's gate closed at once, nothing more asked on that socket and nothing read on it reopening the gate; if the Station hasn't closed the socket within 10 s the host drops it; the next attempt 30 s later, the normal connect loop's pace after a suspension (even when the link had been up for more than 10 s), never at once |
| B-3 | as any router close: only that channel's attachment fenced, a runtime.log line naming the reason |

It is a service outage, never a revocation: no fence, revoke, unpair,
re-pair, reset or identity change, nor a route-proof reconnect; every
piece of r9 state stays (the pairing and trust generation,
`host_channel_key` and the host encryption key, the device list and its
carriage, freeze and fault files, the session journal, the control parts,
cursors and reset marks, the mailbox cursor and owed dones, outbox rows,
owed acknowledgments and push hints). Remote senders' tasks: unstarted ones
wait (`host not ready`), running turns go on, expiries run.

**The hand-over** (with the control feeds on). The notice is handed to the
host's Station link by its socket, whatever the link's generation (a
suspension is the socket's): one read in the same tick as the link is
installed or Astation authenticates it again still applies before
anything of that socket is read or acknowledged. A notice whose socket
closes before any Station link took it (Astation authenticating the link
again at that moment) still makes what was acknowledged on that socket go
again on the next link. On a relay or routed link, Station messages read
in the same pass before the notice are dropped with it (fail closed:
their records are read again from the unmoved cursor after the restore).

**`atem status`** shows `Relay: not connected (service suspended:
<text>; retrying)`, and on a link still up the text inside its
parentheses. The text is shown as sent when it begins `service
suspended:` (III.5's texts do), otherwise with `service suspended: `
before it. With the control feeds on it also shows `Control feeds:
revocations not yet checked (<origin>: service suspended: <text>;
retrying)`, as the gate's reason only while no Station link is up or for
the link the suspension came on (never another socket's reason).
`Authorization` keeps its rules. The text clears:
- at the next `host_route_ok` or Astation authentication on a relay link;
- also once the Station serves the host again: its
  feed gate open.

When service returns, the next attempt (within 30 s of the last refusal)
gets a challenge, proves its route and is routed or authenticated, reads
`heads`, and the gate opens only after the full sync (the feeds from their
cursors, the device list to the head, the mailbox): nothing replays.

**The host (Atem).** The runtime's relay identity link
(`/ws?role=atem&code=<room>&atem_id=<atem_id>`) answers the challenge in
its reader as it arrives, before and independent of Astation's
authentication, signed at the device list's current head for the link's
own room and `atem_id`. It answers only with a pinned list that can
serve: not held, frozen or faulted, the session journal not halted, the
host key loaded; a challenge that arrives while the broker is still
opening its list waits for it (at most 5 s). One proof is outstanding
at a time: the link's first challenge is answered only before the link is
routed or authenticated by Astation, and a later one only as a fresh
challenge (below); any other is ignored and logged, as is a malformed
one, one naming another room than the link's, or any challenge on a host
without a list, with one bounded runtime.log line and never its content.
The challenge is authority for nothing else and is never passed on. A
relay that sends no challenge changes nothing.

- **A fresh challenge on the same connection**. After a temporary admission
  failure the Station sends a fresh `host_challenge`, with a fresh nonce, on the
  same connection 65 s after the failed attempt, retires its retries after a
  proof, a suspension, a definitive rejection or a disconnect, and never sends
  an earlier attempt's verdict once it issued the next challenge. While the link
  isn't routed, Astation's authentication of it included (the owner-present
  carrier stays up; nothing reconnects), the host answers a fresh challenge once
  its latest proof has a verdict, or has had none for 35 s, and at least 30 s
  have passed since that verdict or that 35 s mark. A proof with no verdict 35 s
  after it went counts as unanswered, and the host logs it once (`host_route
  proof unanswered for 35 s; a fresh challenge is answered from 30 s after
  that`), at that mark, from the link's reader (nothing need come on the link).
  The mark only enables a fresh challenge: on the relay a verdict counts for the
  link's latest proof whenever it comes, 35 s after it or later (the Station's
  socket reader serializes admission and challenge emission), so a late
  `host_route_ok` before any fresh proof (a slow admission that succeeded) still
  counts for that proof, on a link Astation authenticated or while Astation
  still authenticates it (a link with neither Astation nor a verdict within 10 s
  is dropped and retried before, as above), and after a fresh proof a verdict
  answers the fresh one. Every interval is on the monotonic clock, from when the
  link's reader answered the challenge (the reader answers it itself, after the
  at most 5 s wait for the device list at startup), or read the verdict, so the
  Station's challenge 65 s after the proof is answered; one earlier is ignored
  with a line saying why, never queued. So at most one proof every 30 s, never
  two outstanding. A verdict counts once, only for the link's latest proof (a
  duplicate for the same proof is ignored; a verdict names no proof, so the
  first after a fresh proof went is that proof's). The fresh proof's
  `host_route_ok` routes the link as a first proof's does (the link proved its
  route, the Station's association for its calls; on a link Astation
  authenticated, the link stays Astation's), with no reconnect;
  `host_route_refused` is handled as a first proof's. A routed link answers no
  challenge. The fresh proofs are of the same kind (relay), for the same room
  and `atem_id`, and speak for the route identity of the link's first proof (its
  account, genesis, host and `host_channel_key`): a challenge under another one
  (a re-verify's `host_channel_key`) isn't answered and retires the link's
  route, and so is one on a socket the host's identity rules retired
  (host-work-v1 §11.4, "An identity change": the bridge's `retire_route`, which
  retires the relay link's reader's route). A route that retires itself so has
  the host reconnect that link once, as §11.4's identity change does (after any
  running Astation operation, and only while it is still the current socket), so
  the new connection proves its route under the new identity. A relay link's
  route takes no trust generation of its own (a proof names none, and its reader
  holds no capture): a trust generation moving alone with the same key is caught
  only through the bridge's rules, with the control feeds on. A held or unpinned
  host answers nothing. The lines stay within the link's bounds (8 per proof,
  its first and each fresh one, and 32 per socket); a fresh proof's answer and
  outcome lines that repeat the previous proof's on the connection aren't
  written again, nor a challenge's `not answered` or early line that the latest
  proof's or the previous proof's lines already hold (each carried to the next
  proof), so lost verdicts at the Station's pace, or challenges while the device
  list can't serve, spend no lines.

A held, frozen or faulted host answers no challenge, so it proves no
route and only has carrier (A): reconciling a held host (R9.3, a
managing device's `hello` in a channel) runs over its relay link once
the Mac in the room authenticated it, which the relay never blocks for
lack of a proof. The same holds for pairing and the first device
verification (no pinned list yet).

**After enrollment or reconciliation the host reconnects once to prove
its route.** The link that carried the pairing, first verification or
reconciliation answered no challenge (the list was unpinned or held when
it connected), and a link answers its first challenge only before Astation
authenticated it (a fresh one only after a proof of its own). So
when the host becomes able to answer (its list pinned, or a held list
reconciled) and its current relay link sent no proof and got no
`host_route_ok` (the link `atem pair` itself opened and installed counts:
it never answers a challenge), the runtime drops that link once and
reconnects at once:
the new link gets the relay's challenge, proves its route and is routed
over (B), and the Mac, if still in the room, authenticates it as usual
(the ordering rules above). This waits until no Astation operation runs
(`atem pair` and `atem cred unlock` are never cut
off), no connect or re-authentication is under way, no r9 channel is
mid-admission (at most 30 s, then
it reconnects anyway, logged), and the link's channel envelopes went out
(at most 5 s; e.g. the welcome of the managing device whose channel
reconciled the list, whose channel then closes with the link and is
reopened on the new one). When it fires, the host must still be able to
answer a challenge; if the list was held, frozen or faulted meanwhile,
or its key is gone, the reconnect is dropped (logged once). runtime.log:
`relay link reconnecting to prove its route`. At most one reconnect per pin or reconciliation, and
no loop: a new link that still gets no challenge stays as it is.

Vectors: `r9-vectors-host-route` (proofs at the head, at an ancestor, on
a verifier ahead, after a key rotation; refused: extra fields in the
body, message and proof, a short nonce, `head.seq` 0, duplicate keys,
another account, another genesis, an unknown host, another host's key, a
tampered field, `stale_log`, `fork`, each mismatch, a removed host and a
replaced key, also for a proof at an ancestor head; `relay_replies`:
`host_route_ok`, `host_route_refused` with a verifier code and with
`service_suspended` and its text, and malformed ones: no text, an empty
or 257-byte text, a C0, ESC, C1, U+202E, U+200B, U+2028 or U+2029 in it,
a text on a verifier code, an unknown field, a duplicate key;
`service_suspended`: the open link's notice, valid at the 1 KiB bound and
refused with the shared core's code past it and for each bad text, field
and key; `removed`: the same proofs checked as a removed host's,
`designs/groups.md` §10). The relay replies, the notices and the
removed-host cases are checked by `scripts/check-r9-vectors.py` with
readers of its own.

### R9.8 r9 hello, welcome and new session ops

| op | dir | fields |
|---|---|---|
| `hello` | C→H (the `finish` plaintext) | `revision: 9` (required), `proof{principal, sig}` (`sig` = `sig_c`, b64u), `membership{head{seq,hash}, entries, more?}`, `grant?` (signed grant, browser only); no `resume` |
| `welcome` | H→C (first record) | §3's fields, `revision: 9`, `features` (§A), `principal` (string), `client_kind` (`native`/`service`/`browser`), `permissions`, `scope?` (service/browser: `{ops, sessions?, groups?}`), `head{seq,hash}` (after the carriage), `pending_recovery` (always present, possibly empty: `[{entry_hash, seq, action, subject, effective_at}]`, R9.5), `channel_id`, `authorization_ms_left`, `verifier?` (`{version, actions}`, the host verifier's inventory, read strictly, absent rather than `null`; R9.2 "How a verifier reports itself"), `display_name?` (what a person calls the host, any script: a string in its canonical form by the shared core's rule, `atem_client::identity::DisplayName` (NFC, White_Space trimmed, 1–64 scalar values, no Cc, Cf (but ZWJ and ZWNJ between two visible characters and the tag characters of a flag tag sequence), Zl, Zp or Co character, not blank-like only), read strictly, absent rather than `null`, a malformed one refusing the welcome; Atem's runtime sends it to native members only; designs/atem-identity.md, vectors `session/identity-v1.json` and `r9-vectors-delegated-wire`'s `welcome`; no feature name: the rule and its Unicode data change only with both sides together, or behind a feature name, since a reader refuses the whole welcome for a name its own rule refuses; an app shows it beside the `atem_id`, never in its place, in a bidi isolate, and reads a name from any other path by the same rule: designs/atem-identity.md "Showing a name"), `cred?` (the host's lock state, to native members only, read strictly, absent rather than `null`, a malformed one refusing the welcome; R9.17) |
| `membership` | C→H | `entries` (R9.3) → `membership_head{re, head}` |
| `membership_head` | H→C | `head`, `pending_recovery` (event when Atem's head moves or a pending entry changes state; reply with `re`) |
| `revoke_grant` | C→H | `grant_id` → `grant_revoked{re}` (issuer or a member with `control`) |
| `approval_seen` | C→H | `binding` (read form: target + `attachment_gen`), `approval_id` → `seen{re}` (R9.9) |
| `host_enc_key_get` | C→H | `id` → `host_enc_key{re}` (feature `host.senders`, listed only with hosting on; native members holding `manage`, checked by the host on every request; R9.14) |
| `host_enc_key` | H→C | `re`, `host_id`, `host_trust_gen`, `enc_key{alg:"x25519",pub}`, `enc_sig`: the host's encryption key and its binding, what a manager drafts the `host_enc_key` entry from (R9.14) |
| `unlock_get` | C→H | `id`, `unlock_id` → `unlock_pending{re}` (feature `host.unlock`; an unlock custodian at the host's committed head; R9.15) |
| `unlock_pending` | H→C | `re`, `unlock_id`, `request` (the `atem-unlock-request-v1` statement's bytes, 1 byte to 1 KiB), `signature` (its 64-byte unlock-auth signature), each standard base64, `ask` (who asks for the unlock, and the machine proof) (R9.15) |
| `unlock_answer` | C→H | `id`, `unlock_id`, and exactly one of `grant` (the link's `unlockGrant` shape) and `denied{code, reason, revoked?, held?}` → `unlock_result{re}` (feature `host.unlock`; an unlock custodian; R9.15) |
| `unlock_result` | H→C | `re`, `unlock_id`, `outcome`: `accepted`, `recorded`, `refused` or `ended` (R9.15) |
| `key_get` | C→H | `id` → `key_info{re}` (feature `host.keys`; a custodian at the host's committed head; R9.16) |
| `key_info` | H→C | `re`, `device_id`, `device_pub` (32 bytes, standard base64), `head{seq, hash}`, `current_kid`, `locked`, `held`, `lacking`, `state` (`{kid, mode}` or `null`), `need` (`grant`, `state`, `on` or `null`), `pending` (0 to 8), `migration` (`{kid, state_hash, remaining, key_proof}` or `null`) (R9.16) |
| `key_put` | C→H | `id`, `state?` (an `atem-account-state-v2` wire), `grants` (0 to 8 `atem-grant-v2` wires), at least one item → `key_put_result{re}` (feature `host.keys`; a custodian; R9.16) |
| `key_put_result` | H→C | `re`, `state?`, `grants`: one `{outcome, code?, detail?}` per item, the grants in the request's order, `outcome` `applied`, `duplicate`, `pending` or `refused` (R9.16) |
| `cred_requests`, `cred_answer`, `host_lock`, `unlock_begin` | C→H | designs/credentials.md "Requests" and "Unlock" → `cred_requests_result{re}`, `cred_answer_result{re}`, `host_lock_result{re}`, `unlock_pending{re}` (feature `host.creds`; a custodian at the host's committed head; R9.17) |
| `cred_changed` | H→C | `id`, `cred`: the host's lock state changed (an event, to each attached native member; R9.17) |
| `load` | H→C | `id`, `cpu`, `cpu_long`, `memory`, `disks`: what is used of the host's machine (an event, about once a minute, to each attached native member that may view; R9.18) |
| `commands_set`, `command_open`, `command_run`, `command_stop`, `command_read` | C→H | the owner's commands in a session's folder, and the switch that allows them → `commands{re}`, `command_runs{re}`, `command{re}`, `command{re}`, `command_text{re}` (feature `host.commands`; a native member with `control`, and `manage` too for `commands_set`; R9.19) |
| `commands`, `command` | H→C | also events: the switch, and a run of the session this connection has open (to each attached native member with `control`; R9.19) |
| `workspace_list` | C→H | `id`, `host`, `root?`, `repo?` (filters, `root` exact and `repo` by its key, both together when both are named) → `host_work_result{re}`, `result` `{kind: "workspaces", roots, repos: [{repo, refs}], workspaces: [{id, root, path, kind, repo, state, ref?, branch?, sessions, last_used, dirty, unpushed, reason?}], more}`: the host's bounds and the workspaces it knows that the caller may use, at most 256 (the most recently used), sorted by `id`, `more` only with a full list (feature `host.workspaces`, listed with hosting on; the `launch` op, and a profile the caller may launch; a scoped caller sees only its groups; `busy` "reading the workspaces' repos" while the host reads its directories; host-work-v1 §3 "Workspaces") |
| `workspace_browse` | C→H | `id`, `host`, `root`, `path` (`""`: the root) → `host_work_result{re}`, `result` `{kind: "browse", root, path, entries: [{name, git, repo?, workspace_id?, in_use}], more}`: one directory's subdirectories under a root, at most 256, the first by name, no cursor (feature `host.workspaces`; the `launch` op, and a profile the caller may launch; a path outside the roots or no directory `forbidden`; `busy` "reading the directory" while the host reads it; host-work-v1 §3 "Workspaces") |
| `workspace_delete` | C→H | `id`, `host`, `request_id`, `workspace_id`, `discard?` (`true` or absent) → `host_work_result{re}`, `result` `{kind: "workspace_deleted", request_id, workspace_id}` (feature `host.workspaces`; the `view` op; host-work-v1 §3 "Workspaces") |

- A `hello` without `revision: 9` gets `error{code:"unsupported_version",
  revision: 9}` and nothing else.
- Inside an admitted channel a session `hello` is no request: it is
  refused `invalid_request` and nothing else happens (no new attachment,
  the channel and its attachment as they were). A client that wants a fresh
  attachment opens a new channel.
- `features`: §A's: the nine first ones, `session.model`,
  `session.last_message`, `chat.queue` and `chat.task_turns`, plus
  `membership.carry`, `push.sealed`, `approval.seen`, `grant.revoke`,
  `recovery.wait` and `host.commands`; with hosting on, host-work-v1's features too
  (host-work-v1 §11).
- An r9 session op of a feature the host doesn't advertise is refused
  `unsupported_version` with no effect (as §A refuses an op of a feature it
  doesn't list): `host_enc_key_get` and `host_enc_key_new` on a host that lists
  neither `host.senders` nor `host.native_mail` (detail `host.senders is not
  advertised`), and `unlock_get` and `unlock_answer` on one that doesn't list
  `host.unlock` (detail `host.unlock is not advertised`; R9.15), and `key_get`
  and `key_put` on one that doesn't list `host.keys` (detail `host.keys is not
  advertised`; R9.16), and the four requests of R9.17 on one that doesn't list
  `host.creds` (detail `host.creds is not advertised`), and the five of R9.19 on
  one that doesn't list `host.commands` (detail `host.commands is not
  advertised`). The host-work ops of a
  feature it doesn't list are host-work-v1's (`busy`, detail naming the feature,
  host-work-v1 §11.2; `busy` also while hosting is off, §1).
- One principal may have several attachments (a phone and its widget);
  each is fenced separately by `attachment_gen`, together by the
  principal's `control_gen`.

### R9.9 Push hints, seen, and the relay's schedule

Atem never sends tool or summary in clear. For each approval Atem sends the relay,
over its link, `{"type":"relay","op":"push_hint","hints":[…]}`: one
**open** envelope per recipient — every native member with `control` at
Atem's head (each has an `enc_key`) — and later one **resolved** hint.

Open envelope (signed by `host_channel_key`):

```json
{"body":{"type":"atem-push-hint","v":1,"state":"open","account_id":"…","genesis_hash":"…",
         "host_id":"host-a","host_trust_gen":1,"approval_id":"<uuid>","session_id":"ses-…",
         "process_gen":"<uuid>","created_at":1793264405000,"expires_at":1793265005000,
         "recipient":{"device_id":"dev-phone","enc_kid":"<16 hex>"},"sealed_hash":"<hex>"},
 "sig":"…","enc":"<b64u>","ct":"<b64u>"}
```

- Sealed part: RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256),
  HKDF-SHA256, ChaCha20-Poly1305 (the suite of `grant.rs`), empty AAD,
  to the recipient's `enc_key`, `info = enc(["atem-push-seal-v1",
  account_id, genesis_hash, host_id, u64(host_trust_gen), approval_id,
  session_id, process_gen, u64(created_at), u64(expires_at), device_id,
  enc_kid])`, plaintext `jcs({"summary":…, "tool":…})` (redacted, §1
  bounds). `sealed_hash = SHA-256(enc([enc, ct]))`; `enc_kid =
  hex(SHA-256(enc(["atem-enc-kid-v1", enc_pub]))[0..8])`. One envelope
  per device (≈ 0.8–1.5 KiB) fits APNs/FCM with the `aps` wrapper.
- Resolved hint: the same identity fields without `recipient`/
  `sealed_hash`, `state: "resolved"`, `reason` (the `approval_closed`
  reason) and `resolved_at`; it must match the open's identity and
  dominates it: once a resolved is accepted, an open for that approval
  is ignored, whatever order they arrive in.
- `created_at` is the approval's creation on Atem's clock and
  `expires_at` = `created_at` + the approval's wait (§6a), at most the
  900 000 ms a hint may last; both immutable: retries and reconnects resend the
  same signed bytes. An approval that waits longer lives on without push: one
  closed after `expires_at + 300 000` gets no resolved hint, so a notification
  may linger, and a tap on it gets `stale_target`.
- **Identity** of a hint or seen: `(account_id, genesis_hash, host_id,
  host_trust_gen, session_id, process_gen, approval_id)`, plus `state`
  and `recipient.device_id` for a hint and `device_id` for a seen. Every
  match, deduplication and suppression below uses the whole identity; an object
  from another trust generation, session or process never matches.

**`unlock_requested` hint** (unlock custody, e2e-encryption.md "Unlock
custody (#234)", "Unlock requests: the carrier"; `atem_client::push`,
exported by the bindings as `verify_unlock_hint`, `UnlockHint` and
`PushHintBook::offer_unlock`; the ops it leads to: R9.15). A locked host
asks every unlock custodian at its committed head (a native member in
effect holding `manage` with a P-256 `auth_key`) to answer one unlock
request. A second body of the same `type` and label, told apart by a `kind`
field that no approval hint has, with a `state`:
```json
{"body":{"type":"atem-push-hint","v":1,"kind":"unlock_requested","state":"open",
         "account_id":"…","genesis_hash":"…","host_id":"host-a","host_trust_gen":1,
         "unlock_id":"<uuid v4>","created_at":1793264007000,"expires_at":1793264307000,
         "recipient":{"device_id":"dev-phone","enc_kid":"<16 hex>"},"sealed_hash":"<hex>"},
 "sig":"…","enc":"<b64u>","ct":"<b64u>"}
```

- Sealed part: the same suite, `enc_kid` and `sealed_hash` rules, empty
  AAD, to the custodian's `enc_key`, `info = enc(["atem-push-seal-v1",
  account_id, genesis_hash, host_id, u64(host_trust_gen),
  "unlock_requested", unlock_id, u64(created_at), u64(expires_at),
  device_id, enc_kid])` (11 fields, where an approval hint's has 12, and its
  kind among them, so no kind's sealed part opens as another's), plaintext
  exactly `jcs({"request_hash": "<64 lowercase hex>"})`: the SHA-256 of the
  `atem-unlock-request-v1` statement `unlock_get` returns (R9.15), which the
  custodian checks before anything else.
- Resolved hint: the unlock's identity and window, `state: "resolved"`,
  `reason` (`granted`, `denied` or `expired`) and `resolved_at`, no
  recipient and no sealed part. It dominates the unlock's opens, as an
  approval's does, and closes every custodian's prompt. A retry is a new
  unlock with its own `unlock_id` and hints; when the run ends, by a grant
  or the owner's denial on either, the host signs a resolved hint for each
  of its unlocks not yet resolved; an unlock that expired on its own was resolved
  `expired` then (`HostUnlock::close`).
- The window: `expires_at` after `created_at` by at most 300 000 ms (an
  unlock lasts 300 s; else `invalid_times`, for opens and resolved hints
  alike). The host's first hints of an unlock carry exactly 300 000. A hint
  signed later, for a custodian promoted while the unlock is open, carries
  its own `created_at` and the unlock's `expires_at`, so the relay's skew
  bound at first receipt takes it and its schedule runs from when it was signed.
  The host signs each custodian one hint per unlock, never two
  (`HostUnlock::open_hints`).
- Identity: `(account_id, genesis_hash, host_id, host_trust_gen,
  unlock_id)`, plus `state` and, for an open hint, `recipient.device_id`.
  A `push_ack` entry is `{"kind":"unlock_requested", "account_id",
  "genesis_hash", "host_id", "host_trust_gen", "unlock_id", "state",
  "device_id"}`, `device_id` on opens only (eight fields, or seven; the Station
  sends the core's `Identity::to_ack` verbatim). An acknowledged resolved hint
  ends its unlock's resends.
- Verification is an open hint's, in the same order and with the same
  clock rules: exact fields (an unknown field, another `kind` or `state`,
  an approval's ids, the request's hash in the clear, a
  `reason` no unlock ends with, an `unlock_id` that isn't a lowercase UUID
  v4: `malformed`), signature by the host's newest key, binding, the
  window, skew (a client's for every hint, the relay's 120 000 ms for an
  open only), staleness; duplicates as for opens; then the sealed part (an
  open without the one `sealed_hash` names, or a resolved hint carrying
  one: `bad_sealed`). The approval verifier refuses it
  `malformed`, and its verifier refuses an approval's.
- Delivery and schedule are an open hint's: resent until acknowledged, its
  unlock's resolved hint is acknowledged, or `expires_at + 300 000`; each
  custodian's stages from its hint's signed `created_at`, guarded by its
  `expires_at`; notifications collapse on the `unlock_id` (collapse id /
  FCM tag); the resolved hint cancels what is left and replaces what went
  (`RelayLedger`). While a desktop custodian is active the Station may hold a
  phone's push up to 60 s, the mobile stage's own 60 s. No seen.
- **The host** (`r9/push/episodes.rs`, one form for every hint sent to the
  custodians): an unlock's first hints are signed only while Atem's link carries
  relay messages, within 120 s of the request's `created_at` (later, the relay
  would refuse them `skew`: that unlock gets none, and `atem cred unlock` says
  so); a custodian promoted while it is open is hinted at the next pass, one
  demoted or removed never sent its hint again; kept apart from the approvals
  (at most 16 unlocks tracked, a published one never forgotten for room), with
  the same suppression (a frozen, held or faulted list, a halted journal: no
  hint, and what was queued is dropped) and message bounds; no guard on Atem's
  side.

**`task_status` hint** (designs/offline-tasks.md §4.4, feature
`host.task_hints`; `atem_client::push`, exported by the bindings through
`verify_push_hint`, `PushHint::task()` and `HintContent::TaskStatus`). A native
task's sender device learns, while it is offline, that its task was taken, and
that it waits for a decision or ended. A third body of the same `type` and
label, told apart by `kind`, with neither `state` nor an approval's or an
unlock's ids:

```json
{"body":{"type":"atem-push-hint","v":1,"kind":"task_status","account_id":"…","genesis_hash":"…",
         "host_id":"host-a","host_trust_gen":1,"hint_id":"<uuid v4>",
         "created_at":1793263990000,"expires_at":1793264890000,
         "recipient":{"device_id":"dev-phone","enc_kid":"<16 hex>"},"sealed_hash":"<hex>"},
 "sig":"…","enc":"<b64u>","ct":"<b64u>"}
```

- `hint_id` is the task's own UUID v4, drawn by the host at the task's
  admission and kept on its record (its `work` row's `hint_id`), never
  the task id: the task id stays sealed. Every hint of one task names it.
- Sealed part: the same suite, `enc_kid` and `sealed_hash` rules, empty
  AAD, to the sender device's `enc_key`, `info = enc(["atem-push-seal-v1",
  account_id, genesis_hash, host_id, u64(host_trust_gen), "task_status",
  hint_id, u64(created_at), u64(expires_at), device_id, enc_kid])` (an
  unlock's 11 fields with this kind and the `hint_id`, so no kind's sealed
  part opens as another's), plaintext exactly `jcs({"detail":…,
  "state":…, "task_id":…})`:
  - the task, a lowercase UUID v4 (a native's task);
  - `state`: its status when the host signed the hint
    ([../messages-and-tasks.md](../messages-and-tasks.md) §5);
  - `detail`: that status's reason, empty when it has none. The reader takes
    at most 256 bytes with no control (Cc) or format (Cf) character.
- **Who and when**:
  - One hint to the task's sender device only (`member:<device_id>`), at
    the task's admission (a channel's `work_enqueue`, a task or a rollback
    task from its native mailbox, a closed record) and at each change into
    Paused with its turn over, Completed or Cancelled. Every native's task,
    channel-sent ones too.
  - Only while the sender is a recipient at the host's head: a native
    member holding `control` (the approvals' rule). A sender
    demoted or removed gets none, and its unacknowledged hints are not
    sent again (it reads nothing of the task either).
  - The admission's hint tells the task's status when the host signs it,
    once its record is committed: Delivered, or later if the
    task moved on in the same pass; a task that ended before then (a closed
    record) gets one hint, Cancelled.
  - The window is exactly 900 000 ms.
- **Identity**: `(account_id, genesis_hash, host_id, host_trust_gen,
  hint_id, created_at)` plus `recipient.device_id`: a task's hints differ
  by their `created_at`, which the host makes strictly increasing per task
  while it tracks the task's hints (1 ms after the previous hint's when its
  clock reads no later; a task forgotten for room once its hints were all
  acknowledged keeps its last `created_at` as a floor until that window
  passes); otherwise, after a suppression, a re-pin, the task's window
  over or a broker restart, `created_at` is the host's wall clock. A
  `push_ack` entry is `{"kind":"task_status", "account_id",
  "genesis_hash", "host_id", "host_trust_gen", "hint_id", "created_at",
  "device_id"}` (exactly those eight).
- **A later hint dominates.** Of one task to one device, a hint with a
  later `created_at` dominates an earlier one whatever order they arrive
  in: a verifier's book that holds the later ignores the earlier
  (`ignored_after_resolved`; the relay acknowledges it), and the relay
  sends nothing more of the earlier one's stages once it accepts the
  later (`RelayLedger`). Residual: where `created_at` is the host's wall
  clock (above) and that clock was set back, a later hint may read as
  earlier than its admission's and be ignored; `work_query` stays the authority.
- Verification is an unlock's open hint's, in the same order with the same
  clock rules: exact fields (an unknown field, a `state`, another kind's
  ids, a `hint_id` that isn't a lowercase UUID v4: `malformed`),
  signature by the host's newest key, binding, the window (`expires_at >
  created_at`, at most 900 000 after it: `invalid_times`), skew (the
  relay's 120 000 ms as for an open), staleness; duplicates as for opens;
  then the sealed part (`bad_sealed`). The approval and unlock
  verifiers refuse it `malformed`, and its verifier theirs.
- Delivery and schedule are an unlock's open hint's: resent with the same bytes every
  10 s and at each reconnect until acknowledged or `expires_at + 300 000`;
  a task's later hint ends its earlier one's resends (a resend queued for
  the link taken back); no resolved hint, no seen, no guard on Atem's
  side; the stages from the hint's signed `created_at`; notifications
  collapse on the `hint_id` (collapse id / FCM tag), so one task's replace
  each other and two tasks' never do.
- **The host** (`r9/push.rs`'s `HostPush::task_status`,
  `delegated/task_hints.rs`, `delegated/hints.rs`; host-work-v1 §11.5, "The task
  hint"): signed and first sent only while its welcome lists `host.task_hints`
  (hosting on), and never while push is suppressed; resent whatever the welcome
  lists then. A task admitted or changed while it isn't listed, while push is
  suppressed or before a broker restart never gets that hint later. While Atem's
  link is down nothing is signed: each task's latest fact waits and is signed
  when the link returns, its `created_at` then, so an outage longer than the
  relay's 120 000 ms skew bound never makes the relay refuse it. Kept apart from
  the approvals and unlocks. The bounds:
  - at most 64 tasks tracked; room is made from the oldest task whose
    hints are all acknowledged (its last `created_at` kept as a floor
    until its window passes; at most 4,096 floors, the one whose window
    ends first dropped), never from one with a published hint still to
    finish; each forgotten `expires_at + 300 000` after its latest hint;
  - a new task's fact finding no room waits, as every fact does while the
    link is down: at most 1,024 tasks' latest facts (a newer fact of a
    waiting task replaces its own in place), in the order each task first
    waited; at the link's return and at each pass a tracked task's fact
    is signed at once and the waiting new tasks' in that order while
    there is room (a task acknowledged, or its window over). Past 1,024
    the oldest waiting is dropped: that task gets no hint for it (a
    counted runtime.log line; `work_query` still reads it);
  - only a recipient's fact waits: one whose device is no native member
    holding `control` at the head is dropped, when it comes and whenever
    the head moves.

  The same suppression and message bounds.

**`astation_message` hint** (designs/messages-and-tasks.md §4.3, which
fixes its recipients and its sealed part; `R9Host::astation_message`). A
message a session sends to the people in Astation is hinted to every native
member holding `manage` at the committed head, once, when it is recorded.
It is built, signed, verified and carried as the `task_status` hint above
is, on the same feature and within the same bounds, each recipient's hint
tracked as one task is there; a fact waits only for a device that still
holds `manage`. No later hint follows for the same message.

**`key_needed` hint** (K rotation v2, e2e-encryption.md "K rotation v2
(#234)", "The `key_needed` push hint"; `atem_client::push`, exported by the
bindings as `verify_key_hint`, `KeyHint` and `PushHintBook::offer_key`; the ops
it leads to, and what `[R-n]` marks: R9.16). A host that lacks something to seal
under its current kid asks every custodian at its committed head (a native
member in effect holding `manage` with a P-256 `auth_key`) to answer over its
channel. A fourth body of the same `type` and label, told apart by `kind`, with
a `state`:

```json
{"body":{"type":"atem-push-hint","v":1,"kind":"key_needed","state":"open",
         "account_id":"…","genesis_hash":"…","host_id":"host-a","host_trust_gen":2,
         "need_id":"<uuid v4>","created_at":1793264007000,"expires_at":1793264907000,
         "recipient":{"device_id":"dev-mac","enc_kid":"<16 hex>"},"sealed_hash":"<hex>"},
 "sig":"…","enc":"<b64u>","ct":"<b64u>"}
```

- Sealed part: the same suite, `enc_kid` and `sealed_hash` rules, empty
  AAD, to the custodian's `enc_key`, `info = enc(["atem-push-seal-v1",
  account_id, genesis_hash, host_id, u64(host_trust_gen), "key_needed",
  need_id, u64(created_at), u64(expires_at), device_id, enc_kid])` (an
  unlock's 11 fields with this kind and the `need_id`), plaintext exactly
  `jcs({"kid": "<8 lowercase hex>", "need": "grant" | "state" | "on"})`
  (`KeyPlain`).
- The need [R-13]: `grant` (the current kid's `K` isn't held), `state` (`K`
  held, no `atem-account-state-v2` counts), `on` (`enabling` counts and the
  host's migration report for it is ready, `key_info.migration`). None while the
  cred agent is locked (the unlock comes first), on a frozen or held list, or
  before the account's first `k_backup`.
- Resolved hint: the need's identity and window, `state: "resolved"`,
  `reason` (`applied`: what it asked for arrived; `ended`: the kid or need
  changed, the host was removed, the list froze) and `resolved_at`, no
  recipient and no sealed part. It dominates the episode's opens, as an
  unlock's does.
- Episodes and the window [R-14]: an episode is one `need_id`, its `expires_at`
  after its `created_at` by at most 900 000 ms (else `invalid_times`); the
  host's episodes carry exactly that. While the need lasts, the host starts a
  new episode as the previous window ends, back to back, so a manager coming
  online always finds a live hint; a window ending is not resolved, only a need
  that ends is, once. A custodian promoted while an episode is open gets its own
  hint, signed then, with the episode's `expires_at`
  (`HostKeyNeed::open_hints`).
- Identity: `(account_id, genesis_hash, host_id, host_trust_gen,
  need_id)`, plus `state` and, for an open hint, `recipient.device_id`. A
  `push_ack` entry is `{"kind":"key_needed", "account_id",
  "genesis_hash", "host_id", "host_trust_gen", "need_id", "state",
  "device_id"}`, `device_id` on opens only (eight fields, or seven: an unlock's).
- Verification is an unlock hint's, in the same order and with the same
  clock rules: exact fields (an unknown field, another `kind` or `state`,
  another kind's ids, the kid or need in the clear, a `reason` no need
  ends with, a `need_id` that isn't a lowercase UUID v4: `malformed`),
  signature by the host's newest key, binding, the window, skew (a
  client's for every hint, the relay's 120 000 ms for an open only),
  staleness; duplicates as for opens; then the sealed part (`bad_sealed`).
  The approval, unlock and task verifiers refuse it `malformed`,
  and its verifier refuses theirs.
- Delivery is an unlock hint's: resent every 10 s and at each reconnect
  until acknowledged, the episode's resolved hint is acknowledged, or
  `expires_at + 300 000`; the relay forgets an episode once its hints are
  stale. No seen.
- **Silent**: the Mac answers it at once in the background, a phone while
  Astation is in the foreground, with no notification and no provider push, so
  the relay schedules no push of any kind for it (no desktop, mobile or
  `replace` push, no timer: the reference `RelayLedger`) and there is no
  collapse id; it reaches a custodian's connected client as any relay message
  does.
- **The host** signs an episode's first hints only while
  Atem's link carries relay messages, within 120 s of its `created_at`;
  the suppression and message bounds of the unlocks.

**`cred_requested` hint** (designs/credentials.md "Requests";
`atem_client::push`, exported by the bindings as `verify_cred_request_hint`,
`CredRequestHint` and `PushHintBook::offer_cred_request`; the host's side:
R9.17). A host asks every custodian at its committed head for access to a
credential an agent or a person named. Another body of the same `type` and
label, told apart by `kind`, with a `state`: the `unlock_requested` hint in
everything (its fields, its seal, its identity, its acks, its verification, a
resolved hint that dominates its opens, delivery, schedule and collapse) but
this:

- its id is the access request's `request_id`, in the body, in the seal's
  `info` (`"cred_requested", request_id`) and in the `push_ack` entry
  (`"kind":"cred_requested"`);
- the sealed plaintext is the whole request, `jcs` of credentials.md's
  object; a custodian refuses at open one whose `request_id` isn't the
  hint's (`malformed`);
- the window is at most 900 000 ms, and the host's hints carry exactly that
  from when each was signed, the resolved hint too (its `created_at` is its
  `resolved_at`): a request lasts 24 hours, its hints 15 minutes. When a hint
  ends the request stays open on the host (`cred_requests`), and that
  custodian gets no second open hint for it;
- the resolved hint's `reason` is `approved`, `denied` or `ended`.

**Verification** (relay and clients; `now` is the verifier's clock):
signature by the newest `add_host` key of `host_id` in its verified log;
account/genesis/host binding; `expires_at > created_at`; `expires_at −
created_at` ≤ 900 000; clients refuse `created_at` > `now + 300 000`
(`skew`); a hint whose `expires_at + 300 000` ≤ `now` is stale (not
shown). Duplicates: identical bytes are idempotent; the same identity
with other bytes is refused and logged (the first stays). A hint never
makes an approval actionable or expired: the client fetches the host's
state over the channel, and shows "may have expired" only from the
host's answer.

**Delivery to the relay is reliable.** The relay acknowledges each hint and each
seen once it is durably stored
(`{"type":"relay","op":"push_ack","acks":[identity…]}`), in every case:
accepted, idempotent, pending, ignored or refused. Atem keeps every
unacknowledged hint and seen of a live approval in memory and resends the same
bytes every 10 s and at each link reconnect until acknowledged, the approval
closes and its resolved hint is acknowledged, or the approval's `expires_at +
300 000` passes. A broker restart ends the resends. Claude's approvals wait on
over it (§6a): the new broker signs new open hints for them, with the
`created_at` they were asked at, and the relay takes one only where it holds
none of that identity and within its skew bound. The relay's own guard (below)
bounds what it still sends of the others.

Every relay message on Atem's link, in either direction, is at most
262 144 bytes (256 KiB) as sent: Atem splits the hints due together over
several `push_hint` messages (one hint, about 0.8–1.5 KiB, always fits),
and the relay splits its acknowledgments over several `push_ack`
messages (about 340 bytes an identity). Atem drops a larger relay
message unread (counted in its log); what it would have acknowledged is
resent and acknowledged again. Mailbox calls (put, stored, sync, done;
host-work-v1 §11.5, "The mailbox calls", rule 9) carry one object each and may
be up to 524,288 bytes (512 KiB) as sent, so a host sender's plaintext keeps its
240 KiB bound (host-work-v1 §11.5); the drop-unread rule exempts them up to that
bound, and drops a larger one unread as any other. Every other relay message,
the Station calls of host-work-v1 §11.4 included, keeps the 256 KiB bound.

What Atem keeps for delivery is bounded, and a bound never cuts a
lifecycle the relay may already hold: once an approval's open hints were
handed to the link, Atem keeps them while the approval is pending, and
its resolved hint until the relay acknowledges it (or `expires_at +
300 000` passes). So, within one runtime and while push isn't
suppressed, every published approval gets its cancellation. The
exceptions, where Atem drops every unacknowledged hint and seen,
published lifecycles included, and sends no resolved hint for them:
push is suppressed (the device list is held, frozen, faulted or failed
to open, §R9.3, or the journal halted, §I); the device list is pinned
again or removed (a re-pin or an unpair: the hints belong to the old
identity); a broker restart (above). In each case the relay's own guard (below) bounds what
it still sends: an open hint whose cancellation never comes can still
escalate to a push until the guard (`expires_at − margin`). To
make room Atem only forgets an approval with nothing left to send, then
one whose opens were never published. When every tracked approval holds
a published lifecycle, a **new** approval gets no push hint at all (Atem
logs it, without content); it is still an approval like any other:
`approval_request` to attached clients with `control`, answerable over
the channel. Atem's bound is at least 64 approvals.

**Clients:** a notification extension that can't use the device's
`enc_key` while the screen is locked shows a generic "Atem on <host>
needs approval" and the app reconnects; there is no separate push key
(the data key keeps its unlocked-device protection); never plaintext from
elsewhere, never a biometric prompt in the extension.

**Seen.** A client sends `approval_seen` only when the card is rendered
in a focused foreground window and the user was active in the last 60 s
(not for a background delivery, an unopened notification or an
unattended window). Atem checks the attachment has `control`, the
approval is pending for that exact session and process, and it is the
first seen of that device for it (later ones are answered `seen` and
never re-signed; the first one's bytes are what Atem resends until
acknowledged), then signs and sends `{"type":"relay","op":"push_seen","seen":
{body, sig}}`:

```json
{"type":"atem-seen","v":1,"account_id":"…","genesis_hash":"…","host_id":"host-a","host_trust_gen":1,
 "approval_id":"<uuid>","session_id":"ses-…","process_gen":"<uuid>","created_at":1793264405000,
 "device_id":"dev-phone","seen_at":1793264425000}
```

Atem signs a seen only for a device that is a recipient of the
approval's open hints (a native member with `control` at its head). A
service with `approval` (or a browser grant) may send `approval_seen`
under the same checks and is answered `seen`, but nothing is signed or
sent: it is never a hint recipient, so its seen could only wait as
pending at the relay, taking room from real devices' seens (the 256 per
account below). The relay never gets a `push_seen` naming a service or
grant.

Host-signed, so seen needs no manager biometric: the host authenticated
the device over `atem-ch1` at its current head. The relay checks the
signature, then:

- an open with the same identity naming `device_id` as a recipient,
  no resolved yet, and `seen_at` ∈ [`created_at` − 300 000,
  `created_at` + 900 000 + 300 000] → **applied** (suppresses the later
  stages for that approval);
- no matching open yet (seen before open, or the open was lost) →
  **pending**: stored durably (it survives relay restarts and replica
  failover), at most 256 per account (the oldest dropped first), until
  `created_at` + 1 200 000 on the relay's clock; an open that arrives
  later with the same identity applies it at once;
- a resolved already accepted for that identity → **ignored**: a seen
  never reopens, extends or resends anything.

It deduplicates per full identity across replicas (atomic
set-if-absent). Seen never answers, acquires or renews a lease, closes,
or reopens anything.

**Schedule (relay-owned).** Every stage is due at a time derived from the **signed
`created_at`**, never from when a replica received the hint, so delayed
ingress, retries, restarts and failover can't move a deadline. All on
the relay's clock (`now`), with `margin` = 15 000 ms:

- **Skew bound, at first receipt** (separate from delivery): an open
  whose `created_at` differs from `now` by more than 120 000 is refused
  (`skew`), logged, and acknowledged; it is never clamped. The host's
  resolved hint is still accepted (it only cancels; the bound applies to
  opens) and the approval stays answerable over the channel.
- **Immediate stage**, due at `created_at` (in practice at receipt, which
  is later): in-app cards to connected clients; a desktop OS push if no
  desktop Astation is connected; mobile only if the device opted in to
  immediate pushes.
- **Mobile stage**, due at `created_at + 60 000`: a mobile push if no
  resolved and no seen; an optional desktop reminder.
- **Guard:** a provider send happens only at a `now` with `now <
  expires_at − margin`, whatever the clocks. A stage already due when
  the open is accepted (a late receipt) is sent at once if it is still
  before the guard; a stage due at or after the guard is never sent.
- A resolved hint (any answer or closure) cancels every remaining send
  and replaces delivered notifications (collapse id / tag =
  `approval_id`).
- The guard and the margin only stop provider sends: they never label
  the approval expired, shorten the card, or disable a valid answer
  (the card's expiry is the host's).

Vectors: `r9-vectors-push-hint` (two recipients with their HPKE inputs,
resolved, seen, a seen from another `process_gen`, two hints whose
mobile stage lands exactly on the guard (`open_g75`) and 1 ms before it
(`open_g75001`), and the refused cases: skew, `expires_at` ≤
`created_at`, too long, conflicting duplicate); and the `unlock_requested`
hints: an unlock and its retry to both custodians, a hint signed later
for a promoted custodian, both resolved hints, their HPKE inputs and ack
entries, 33 refused or taken cases with each verifier's code at its clock
(the skew bounds both ways and staleness 1 ms before its bound among
them), the relay's verdicts over sequences, each kind's verifier refusing
the others (`unlock_cross_kind`), ack entries that don't read
(`unlock_requested_invalid_acks`), and R9.15's ops (`unlock_ops`,
`unlock_errors`, `unlock_same_answers`); `custody/custody-v1.json`'s
`unlock_hints` too; and the `task_status` hints: one task's hints to its
sender when it was taken and when it ended, and another's, a closed
record's at the detail's bound, with their HPKE inputs and ack entries
(`task_status`, `task_status_details`, `task_status_acks`), 29 cases each
verifier refuses or takes at its clock after the hints its `book` lists
(a later hint dominating among them: `task_status_invalid`), 10 hints whose
sealed facts a sender refuses at open (`task_status_invalid_facts`), the
relay's verdicts over sequences, each kind's verifier refusing the others
and ack entries that don't read; run by
`crates/atem-client/tests/task_hint.rs`, the bindings'
`tests/task_hints.rs` and conformance suites, and the Python checker; and
the `key_needed` hints (K rotation v2): one need's opens to two
custodians and another's to one (need `grant`, then `on`), both resolved
hints (`applied`, `ended`), their HPKE inputs and ack entries
(`key_needed`, `key_needed_details`, `key_needed_acks`), 31 cases each
verifier refuses or takes at its clock after the hints its `book` lists
(`key_needed_invalid`), the relay's verdicts over sequences
(`key_needed_sequences`), each kind's verifier refusing the others
(`key_cross_kind`) and ack entries that don't read
(`key_needed_invalid_acks`); run by `crates/atem-client/tests/key_carrier.rs`
(which writes them, `write_key_push_vectors`, ignored), the bindings'
`tests/account_key.rs` and conformance suites, and the Python checker.
R9.16's ops and the statements are `keys/keys-v1.json`'s. And the
`cred_requested` hints: one request's opens to two custodians and another's
to one, both resolved hints (`approved`, `ended`), their HPKE inputs and ack
entries (`cred_requested`, `cred_requested_details`, `cred_requested_acks`),
31 refused or taken cases (`cred_requested_invalid`), the relay's verdicts
over sequences, each kind's verifier refusing the others
(`cred_cross_kind`) and ack entries that don't read; run by
`crates/atem-client/tests/cred_request_hint.rs` (which writes them,
`write_cred_push_vectors`, ignored), the bindings' `tests/cred_requests.rs`
and conformance suites, and the Python checker.

### R9.10 Several devices at once

Each device is its own principal with its own attachments; r8 decides
everything between them: one lease per session (§5), Send acquire and
confirmed takeover (§F), local input wins, approvals to every attachment
with `control` and first answer wins without the lease (§G), receipts
per request. The Mac is just `member:dev-mac`. With the Mac off, a
phone reaches the host through the relay channel on its own: the host's
key, head and fences don't depend on the Mac or the cred agent. Fixtures:
`r9-multi-device-*`.

### R9.11 Errors (r9 additions)

| code | family | when |
|---|---|---|
| `handshake_failed` | channel (clear, advisory) / session (encrypted first record) | clear before `finish` opens: malformed handshake message, zero shared secret, failed `finish` tag, timeout (a bad `sig_h` is detected by the client, which sends nothing more); encrypted after it opens: a bad `sig_c` (R9.7) |
| `stale_target` | channel (clear) | `init` names another genesis, host id or trust generation |
| `account_frozen` | channel (clear, advisory) and session | the host is frozen (R9.4); also closes every attachment when it freezes. A client never persists a freeze from the clear form |
| `recovery_pending` | session | the principal is the subject of a `recovery_add` pending on this host, or is added only behind one; carries `entry_hash`, `effective_at` (R9.5) |
| `membership_invalid` | session | a carried entry failed (R9.3); carries `head` (after the valid prefix), `index`, `detail` (e.g. `signer_not_manager`, `recovery_key_retired`, `kit_sig_missing`, `self_approval`, `not_a_recovery_entry`, `blob_version_not_increasing`, `array_not_canonical`; a group entry's and a `host_enc_key`'s: the details of R9.2 "Signers"), and `need_before` when the window starts after a divergence |
| `membership_incomplete` | session | `more` and the principal isn't in the chain yet; carries `head`; reconnect with the next window |
| `unauthorized` | session | not a current member, removed, expired, grant revoked or issuer fenced (detail says which; the principal is authenticated); a service a control record revoked on this host (`revoked`: its attachments when it is fenced, and its later `hello`s; host-work-v1 §11.1) |
| `forbidden` | session | also: an op outside a service's or grant's `ops` |
| `unknown_session` | all | also: a session outside a service's or grant's scope |
| `busy` | channel/session | also: `init` rate; a device list that exists but can't be opened (clear, at `init`); a failed device-list write ("device list not recorded"), then the journal halt; a held host (a recorded device-list fault, or a carriage record the start can't reconcile): every `hello` but a manager's reconciliation ("device list not reconciled", R9.3); a host held at an entry whose action its build doesn't know (R9.4; designs/groups.md §8): every `hello`, after its carriage, and every channel open when the hold begins ("this host needs an update", with `unknown_action: {seq, action}`, the entry's; the shared core reads a `busy` carrying `unknown_action` as the next step `HostNeedsUpdate`, whatever else it carries); every service's `hello` the device list would admit while that state is damaged, doesn't load, was never read (a new store's, a first pairing's or a re-verify's, until its first complete read of the host's own Station's feed), is another identity's (hosting paused across a re-verify or a re-pair: until hosting makes this identity's store and it reads in full; a service revoked under the old identity included), or can't be checked because the host's receipt database faulted (until `atem runtime restart`), and its attachments when that state begins ("revocations not yet checked"; it comes after the device-list decision, so a removed or expired service gets its final `unauthorized`; host-work-v1 §11.1); a service a control record holds on this host (a `hold` not released since), its `hello`s and its attachments when the hold is applied, and any request of such an attachment that reaches the host before its close ("paused"; reversible: a `release` admits its next `hello`; host-work-v1 §11.1) |
| `unsupported_version` | session | also: `hello` without `revision: 9` |
| `request_id_reused` | session | also: a `request_id` recorded under another submitter when either is the `host-work` principal (R9.14 item 7) |
| relay `push_hint` refusals | relay | `skew`, `invalid_times`, `duplicate`, `bad_signature`, `stale` |
| relay `host_route` refusals | relay | `malformed`, `frozen`, `wrong_account`, `unknown_host`, `bad_signature`, `stale_log`, `fork`, `nonce_mismatch`, `room_mismatch`, `atem_id_mismatch` (R9.7b; the verifier's codes, sent to the host in `host_route_refused` with no `text`); and the Station's own `service_suspended` with its required `text`, only for a proof that verified (R9.7b "Service suspended") |
| relay `service_suspended` | relay | the Station's notice on an open host link, `{"type":"relay","op":"service_suspended","v":1,"text"}` (R9.7b "Service suspended"); channels routed to the host close with the router's reason `service_suspended` (R9.7a) |

**The order of a service's `hello` refusals**: the device list's own first (a
removed, expired or out-of-scope service gets its final `unauthorized`), then a
control record's revoke (`unauthorized`, `revoked`: final, it wins over a hold),
then the unchecked control state (`busy`, `revocations not yet checked`: whether
a record revoked or holds the service isn't known then, so it keeps its own
detail), then a hold (`busy`, `paused`). Natives and browser grants get none of
the last three. Like the device list's own, these three go before `sig_c` is
verified (R9.7 step 6), and only once the channel's account and the principal
are resolved: the `init` named this host's pinned list (another account's list,
a different genesis, is `stale_target` at `init`, clear, and no `hello` is
read), and the principal is a service that list admits at its committed head,
after the carriage. The control state they come from is the current identity's.
So they never answer for a principal of another account: there is no
cross-account revocation oracle.

### R9.12 Fixtures

`fixtures/r9-*.json`, `requires: "r9"`; format in `fixtures/schema.md`
"r9 fixtures". Vectors (`kind: "vectors"`, every value computed with
the crate's own dependencies and cross-checked independently):
`r9-vectors-keys`, `r9-vectors-encoding`, `r9-vectors-membership-log`,
`r9-vectors-recovery`, `r9-vectors-channel-handshake`,
`r9-vectors-browser-grant`, `r9-vectors-push-hint`, `r9-vectors-pairing`,
`r9-vectors-host-route` (with the Station's `service_suspended`: its
route refusal among `relay_replies`, and the open link's notice,
`service_suspended`; R9.7b), `r9-vectors-delegated-wire` (R9.14's
shapes, `host_enc_key_get`, `host_enc_key` and receipts with and without
provenance; and the r9 welcome's `verifier`, R9.2 and R9.8, with this release's own inventory), `r9-vectors-host-work-control`
(control records, host-work-v1 §11.1: service records for each action,
native managers' records, a record signed by a
manager removed before the host received it, every verification reason
and parse code, records reusing another record's id, and `ControlState`
sequences with their per-effect results), `r9-vectors-host-envelope`
(host-work-v1 §11.5: envelopes and results between hosts on device lists
the file carries after log L, each `built` one reproduced by the shared
core's builders, and checks naming every verdict and reason of the
receiver's checks and of the sending host's result check: a re-signed and
a redirected copy, stale, newer and unheld generations, a tampered
`sealed_hash`, `signed_at_head` before the sender's generation or naming a
wrong hash, removed and unknown senders, and two hosts that no live
group with `messaging` on holds at the receiver's head (groups.md §6:
the sender or the receiver out of the group, `sender_left_the_group`;
`messaging` off or the group removed, `messaging_off`; a removed host's envelope
refused even when signed beyond the receiver's head, its result waiting;
an envelope of a host out of the group waiting when signed beyond that
head, and opening once the list holds the `group_set` that put the host
back), a copy whose sealed
part its `sealed_hash` doesn't name (refused unauthenticated), mail to a
key the receiver hasn't applied yet (waiting when signed beyond its head),
expiry and every time
check, mismatched plaintext ids, attachments, a plaintext with `null`, a
retired previous key, a result from a host the row didn't go to, a dropped
reply, results of a removed host and of a host no such group holds kept
as data, and an object at
each plaintext bound) and `r9-vectors-required-verifier` (R9.2 "The device
check's helper", groups.md §9: unsigned entry bodies only, nothing signed,
each with
the requirement `required_version` gives it or its refusal's `reason`: every
action and every scope op, the strict reader's refusals, the 16 KiB input
and 4,096-byte body bounds, and refused shapes of the group entries and
of `host_enc_key`;
its runners are `crates/atem-client/tests/required_verifier.rs`, the FFI's,
the binding conformance suites and `scripts/check-r9-vectors.py`, which
derives each requirement and refusal) and `r9-vectors-held-tail` (R9.5, "A
host paired during the recovery": a pairing's list held behind a pending
`recovery_add`, its carriages, and `hello_refusals`, a refused `hello`'s
session error with the next step a client takes, the unknown-action
`busy` of a held host among them, R9.11) and
`r9-vectors-verifier-report` (R9.2 "A member's signed verifier report": the
minter's challenges read or refused; native P-256 and Ed25519 reports at the
head and at an ancestor, a service's, an inventory naming a later action, a
native whose roles changed; every malformed shape, signed where the body allows;
every refusal in its order, substitution by another member and another slot, the
subject of a recovery still waiting and a high-S signature included; the
builder's bodies and refusals; and the immutable request's finishes; its runners
are `crates/atem-client/tests/verifier_report.rs`, the FFI's, the binding
conformance suites and `scripts/check-r9-vectors.py`, which derives every
verdict) and `r9-vectors-signer-report` (host-work-v1 §11.1 "The signer report",
a native manager's signed report of its control-record signing journal and its
process roster on the same core, version 2; its runners are
`crates/atem-client/tests/signer_report.rs`, the FFI's, the binding conformance
suites and `scripts/check-r9-vectors.py`) and `r9-vectors-station-binding`
(delegated host-work III.5 (b), a native manager's Station binding proof:
Astation's three posted examples verbatim, verify-only; the challenges read or
refused; P-256 and Ed25519 managers' proofs of each action at the head and at an
ancestor; every grammar form and per-action rule, signed where the body allows;
every refusal in the verifier's order, a demoted manager, high S and relabelled
bodies included, and each field against the stored challenge; the builder's
refusals in its order; the immutable request's finishes; its runners are
`crates/atem-client/tests/station_binding.rs`, the FFI's, the binding
conformance suites and `scripts/check-r9-vectors.py`, which derives every
verdict). The membership log carries, beside log L and its other entries:
groups (groups.md §2: `P7_add_host_b`, `P8_set`, the replacing `P9_replace`,
`P10_remove`; an address free again after its group's removal,
`P11_address_free`; `messaging` off and a second group, `P9_messaging_off`,
`P9_second`; a group with no hosts, `P9_no_hosts`; a host removed and added
again, `P9_remove_host_b`, `P10_readd_host_b`, `P11_set_again`; a group
emptied by `remove_host` and still removable, `P10_remove_host_a`,
`P11_remove_emptied`; a re-verified host, `P9_reverify_a`; refused:
`P11_remove_again` and `P7_remove_unknown` `not_a_group`, `P11_set_removed`
`group_removed`, `P7_not_a_host` (never added) and `P10_set_removed_host`
(added, then removed) `not_a_host`, `P9_address_taken` `address_taken`; the
order of the details, `P9_bad_before_signer`, `P11_signer_before_removed`,
`P11_removed_before_not_a_host`, `P9_not_a_host_before_address`; the bound of 64
live groups on the chain `F7` to `F70`, `F71_too_many` `too_many_groups`,
`F71_address_before_too_many`, `F71_replace_at_64`, `F71_remove_at_64`,
`F72_set_after_remove`; every field's rule, the `P8_*` cases `bad_group`,
`P8_hosts_unsorted` and `P8_hosts_duplicate` `array_not_canonical` (the
signed-object parse refuses them before the action is read), `P8_unknown_field`
and `P9_remove_with_group` `unknown_field`, `P8_hosts_64_unknown` `not_a_host`
(64 hosts are within the bound, so the chain judges them), `P8_bounds` and
`P8_name_nbsp` valid, `P9_remove_bad_id` `bad_group`; the signer,
`P9_set_by_service` `signer_not_manager`, `P9_set_by_recovery`
`recovery_signer_action`, `P9_set_by_phone` valid), a host's machine proof on
its `add_host` (groups.md §1: the `H7_machine_*` cases, each kind valid and
each malformed shape refused), a service scope's group ids (groups.md §7:
`SV7_groups`, `SV7_sessions`, `SV7_groups_64` valid; unsorted or repeated
ids `array_not_canonical`; an empty list, 65 ids, a keyed hash, an uppercase id
and an address `bad_scope`), the hold (groups.md §8: `U7_hold`,
`U7_hold_by_phone` and `U9_hold` hold with `unknown_action`; every entry that
doesn't, with the verdict R9.2's reader gives it: an action that isn't well
formed, another account or genesis, a `seq` or `prev_hash` that doesn't link to
the head, no `signed_at`, a service, a removed member, the recovery key, a
member not in effect or without `manage`, a bad signature, a body over the cap)
and host encryption keys (`EK7_set`, `EK8_rotate` without and
`EK9_rotate_retire` with `retire_previous`, `EK7_retire_first`, `EK8_reverify_a`
voiding them, `EK9_set_gen_2`; `EK8_remove_host_a` voiding them by a removal,
`EK9_readd_a` carrying none over and `EK10_set_after_readd` setting the voided
key again as a new one; refused: `EK8_same_key` (the current key),
`EK9_previous_again` (the previous key), `EK10_retired_again` (a retired key)
and `EK10_dropped_again` (a key no longer kept) `enc_key_reused`, each with the
`enc_sig` its first entry carried, `EK8_bad_enc_sig` `bad_enc_sig`,
`EK8_retire_false` `malformed`, `EK9_stale_gen` `host_trust_gen_not_current`,
`EK7_not_a_host` (never added) and `EK9_removed_host` (removed) `not_a_host`,
`EK7_gen_zero` (`host_trust_gen` 0), `EK7_short_enc_sig` and `EK7_long_enc_sig`
(an `enc_sig` of 63 and 65 bytes) `malformed`, `EK7_ed25519_enc_key`
`wrong_alg`). Its `addresses` give the address an app makes from each named
group (`Membership::group_address`). With them come the test keys they add
to `r9-vectors-keys`. The independent check is `scripts/check-r9-vectors.py`
(Python, the `cryptography` package only; `python3 -I
scripts/check-r9-vectors.py designs/protocol/fixtures`): it recomputes and
verifies every cryptographic value of `r9-vectors-keys` and
`r9-vectors-membership-log` (canonical JSON, `enc`, entry hashes, key
derivations and `enc_kid`s, every Ed25519 and low-S P-256 signature by the key
its chain names, `kit_sig` and each `enc_sig` whose binding fields parse) and
the arrays' canonical forms, and derives the device list's verdicts with a
verifier of version 3 written there from R9.2 to R9.5 and groups.md, which its
checkers of the control records and of the envelopes read their lists with too
(every entry of `r9-vectors-membership-log`: valid with the state the list
derives after it, deferred on a pending record, held with its unknown action, or
refused with its reason; its `addresses`; each requirement and refusal of
`r9-vectors-required-verifier`; and `r9-vectors-held-tail`'s stops, held tails,
carriages and each `hello` refusal's next step), and of
`r9-vectors-host-work-control` (each body's `jcs` and signing input, every
signature by the key its chain names for the signer, the `r9Svc` beside each
service record's `principal_key`, the record digests a sequence's state keeps
(each the body of a record of that principal with that `record_id`) and each
step's position against the file's stations), every Station report id of the
acknowledgment fixtures `r9-control-ack-*` (host-work-v1 §11.4) and their
`expect_counts` and reports (every report each step makes, in order, a final's
`not_before` included, what the Station sends at each `expect_report`, and each
`expect_start`), derived from the steps, and of `r9-vectors-host-envelope` (its
entries' chain, hashes and signatures, each object's `jcs`, signing input,
signature, seal `info`, `sealed_hash`, the open with the recipient key, the seal
again from the ephemeral to the same bytes, the plaintext's bounds and the
object's size on the wire, with RFC 9180 written there from the `cryptography`
package's X25519, HKDF and ChaCha20-Poly1305), and of `r9-vectors-station-calls`
(each message of the Station calls and their refusals as strict I-JSON whose
compact form in RFC 8785 key order is its text, its fields, and what it names in
the control vectors and log L), and of `r9-vectors-mailbox-calls` (each mailbox
call and answer the same way, each object's signature, `object_hash` and size,
and every scenario run against a model of the Station's mailbox written there
from host-work-v1 §11.5, "The mailbox calls": each outcome, answer and state),
and exits non-zero on a mismatch. Beside the device list's, it derives the
verdicts of `r9-vectors-host-envelope`, which it recomputes from the bytes, the
device list and the receiver (host-work-v1 §11.5's checks, written there from
the text), and of `r9-vectors-station-calls`, whose every text, valid or
refused, it reads with a reader written there from host-work-v1 §11.4 (the size
bound before any parse, the strict parse, the fields and grammars, the wire
rules) and whose refusal codes it derives: every other `expect` and each
refusal's `reason` are checked by the Rust runner
(`crates/atem-client/tests/vectors.rs`) and the binding conformance suites,
which run the host-envelope and Station-calls checks too. Of
`r9-vectors-host-work-control` it also derives each record's parse (read, or
refused with its code) and its `verify_control` verdict on each of its chains,
and the bound from the steps alone (the evicted ids, the floor, the final order
and every possible replay) and checks that each step's `why` is a code of its
result's kind, present exactly when due; the exact code among codes of one kind
is pinned by the Rust runner and the suites. It also derives each release's O1
verdict from the steps' signed times (the hold time kept per principal), reads
the acknowledgments' typed reasons (O5), and derives each case of its
`snapshots` (the snapshot checker, host-work-v1 §11.1) from the records'
verdicts on its chain: the answer and the stops in force. Scenarios (`kind:
"scenario"`): chain (`valid-suffix`, `rollback`, `removed-signer-conflict`,
`current-manager-conflict`, `unknown-carrier`, `honest-concurrent-appends`,
`relay-cas-failure`, `signature-retry`, `invalid-tail`,
`crash-between-commit-and-fences`, `removal-on-an-open-channel`, and the write
faults: `membership-write-fault-fences-in-memory-and-halts`,
`uncertain-rename-is-reconciled-at-restart`,
`uncertain-rename-lost-is-replayed-then-held`,
`freeze-write-fault-stays-frozen-in-memory`, and the lost first marker with no
re-carriage: `lost-carriage-record-restart-stays-held`,
`lost-intent-restart-replays-and-stays-held`,
`lost-freeze-restart-replays-the-freeze`, and
`crash-after-a-recorded-fault-stays-held`), recovery (accepted, refused,
`pending-then-in-effect-after-24h`, `wait-uses-the-host-clock-not-signed-at`,
`approve-takes-effect-at-once`, `veto-cancels`, `late-veto-has-no-effect`,
`decision-by-a-removed-manager-is-refused`, `kit-replaced-with-the-current-kit`,
`kit-replaced-without-the-kit-then-vetoed`,
`kit-replaced-without-the-kit-then-in-effect`,
`pending-summary-in-every-welcome`, `k-backup-version-only-increases`,
`restore-refuses-a-rolled-back-backup`, `restore-refuses-a-substitute-chain`,
`stale-head-withholds-the-recovery`, and the backup writer:
`k-backup-crash-before-cas`, `k-backup-envelope-409-allocates-above-occupied`,
`k-backup-unrelated-cas-loss-keeps-the-envelope`,
`k-backup-repeated-collisions-make-progress`), handshake (success, wrong head,
tampered transcript, replay), hello revision, service scope and expiry, browser
grant, push hints (sign and verify,
`schedule-from-created-at-after-a-late-receipt`,
`delayed-ingress-at-the-skew-bound`,
`created-at-outside-the-skew-bound-is-refused`, `stage-guard-exact-boundary`,
`schedule-survives-relay-failover`), seen (`approval-seen`,
`seen-before-open-is-kept-until-the-open-arrives`,
`seen-from-another-process-generation-suppresses-nothing`,
`seen-after-resolution-reopens-nothing`,
`seen-lost-delivery-is-retried-until-acked`), and the multi-device set (Mac and
phone online, Mac off, takeover, approval while another holds the lease), and
the channel envelope (R9.7a): `r9-envelope-vectors` (its
`close_service_suspended`, the router's reason, too),
`r9-envelope-several-channels`, `r9-envelope-unknown-and-duplicate`,
`r9-envelope-link-loss`, `r9-envelope-bounds`, and the Station's acknowledgments
(host-work-v1 §11.4; `side: "relay"`, run against atem-client's reference
ledger): `r9-control-ack-resign`, `r9-control-ack-per-effect`,
`r9-control-ack-deadline`, `r9-control-ack-durable`,
`r9-control-ack-portal-refusals`, `r9-control-ack-reasons` (typed reasons,
host-work-v1 §11.4 wire rule 10), (a replacement feed after a Station's
rollback, a current manager's original stop carried unchanged, a fresh ledger's
counts) `r9-control-ack-replacement-feed` and (a revocation's start unknown at
intake and lowered later by a learned original time)
`r9-control-ack-late-start`.

### R9.14 Delegated host work

Atem runs every task itself, under a host-local principal, while its sender
is offline. Host-work's side (the task lifecycle, its statuses and
reasons, the clocks) is [atem-host-work-v1.md](atem-host-work-v1.md) §11.6;
"design I.x" and "design II.x" name the sections of the delegated host-work
design there. Every paired host runs it, and no setting turns it on or off
(host-work-v1 §11): it lists `host.interrupt_rollback`,
`host.native_mail`, `host.task_hints` and `host.senders` with hosting on.
Item 8's two key ops are answered by a host that lists `host.senders` or
`host.native_mail`. The shared core has the wire: the principal's name,
the receipt fields and their reader, and the ops and their answers.

**Offline phone tasks** (designs/offline-tasks.md; host-work-v1 §11.5,
"Native envelopes" to "The task hint"). A native member's task put into the
host's native mailbox while the host was offline is a task like a
channel-sent one (`Admission::for_native`, with its mailbox provenance):
items 1 to 7 run it the same way, under the same `host-work` principal, and
its stops by mail take their channel ops' paths (`work_cancel`,
`work_interrupt` with or without `rollback`). Item 3's start check gains
natives' gate's part, the native mailbox read to its head (host-work-v1
§11.5, "Natives' gate"). The task's `task_status` push hints to its sender
(R9.9) come with `host.task_hints`.

1. **The `host-work` principal.** Its name is `host-work`
   (`atem_client::session::wire::HOST_WORK_PRINCIPAL`), a bare word like
   `local` (agent collaboration §6), so no principal a channel admits
   (`member:`, `service:`, `browser:`) or a host sender (`host:`) can be it.
   - **Host-local.** It is never welcomed over a link, is in no device
     list and is never a channel client. It uses one internal attachment,
     made through the session host's connect and welcome path as `local`'s
     is (agent collaboration §9), with `view` and `control`. That attachment
     gets a new `attachment_gen` and `controller_session` at every runtime
     start, like any attachment. Nothing addressed to it leaves the host:
     its receipts and lease replies go to host-work.
   - **It never loses `control`.** Its §H `control_gen` stays 1, and no
     fence reaches it: not a device-list commit, freeze or fault (R9.3,
     R9.4), and not §H's revocation. A frozen, faulted or held device list
     or a halted journal stops its tasks through the start check
     (item 3) instead. The exemption from fences doesn't exempt it from
     that check.
   - **Leases.** Each prompt it submits acquires the lease with the prompt
     (`acquire: true`, §F), and only while nobody holds it (host-work-v1
     §11.6, condition 6). A prompt it submits without `acquire: true`, or
     with `takeover`, is `invalid_request`, and nothing is recorded. It
     keeps the lease while any request of its on that session is open
     (`accepted` or `executing`), not only for one turn: the runtime renews
     it on its own pass every 5 s (a 15 s lease, §5), and releases it at the
     first pass after the last one settled. For another agent's message, a
     reply or a result it does so once the agent has taken the prompt: no
     task runs, and a chat message joins that turn. If the runtime stops,
     the lease lapses after 15 s like any other. After a restart a turn still running
     and rebound (item 6) holds no lease: leases aren't persisted and
     host-work doesn't acquire again, so a native may acquire it without a
     takeover. A native member may take the lease over under §5 and §F's
     rules. A chat message needs no takeover: with `deliver: "queue"` it is
     taken without the lease (§F step 6), then given or kept as §J says.
     Except for item 5, the host-work principal never takes over a
     lease. Clients see it as any controller (`controller{
     controller_session, lease_epoch}`, `lease_held`); the receipts of
     item 2 say which task holds it, and until one does an app shows a
     generic controller label.
   - **Approvals.** The runtime answers no approval through this
     attachment. A task's turn's approval cards go to the attachments with
     `control` (§G; design I.4.2).

2. **Provenance on receipts.** A `receipt`, and each receipt in
   `receipts`, gains two fields, present only on a receipt of the
   `host-work` principal's request:

   | Field | Value |
   |---|---|
   | `task_id` | the item this attempt runs (host-work-v1 §11.6): a task's id, or a message's, the same on each of its agents; a UUID v4 |
   | `sender` | the principal that sent the item: `member:<device_id>`, `service:<device_id>`, `browser:<grant_id>` or `host:<host_id>`, the id 1–128 bytes of `[A-Za-z0-9._:-]`. An item of the host's own (its agents, its terminal) is from `host:<its own host_id>` |

   - **Both or neither, and only on a `prompt` receipt**, the one kind the
     host-work principal submits. They are omitted otherwise, never `null`.
     `sender` is never `local` or `host-work` itself. A reader refuses a
     receipt that breaks these rules, as it refuses any malformed receipt.
   - **Admission metadata, like §H's principal.** They are recorded with
     `accepted`, never change after it, and are in neither the payload
     digest nor the immutable request (§6).
   - **Who sees them:** whoever gets such a receipt: the internal attachment,
     and any attachment with `view` of the target that names its `request_id` in
     `receipt_query` (§6; a scoped principal only in scope, R9.6). The
     `request_id` is the attempt's id, which no host-work answer names
     (host-work-v1 §11.6).
   - The shared core's `Receipt` reader doesn't deny unknown fields. Every
     other receipt is written without the two
     (`crates/atem-client/tests/receipt_provenance.rs`).

3. **The start check, inside `accepted` → `executing`.** A request of
   the `host-work` principal becomes `executing` only after host-work's
   start check, in the same serialized step that makes it `executing`
   (§6; the `executing` record is still durable before the first side
   effect). The check (design I.4.3: conditions 2, 2a, 3, 4 and 5,
   against the committed device list, `runtime.toml` and the control
   state; host-work-v1 §11.6) answers yes or no:
   - **yes:** the step goes on as §6 says;
   - **no:** the request is `rejected`, `detail: "withdrawn by the
     host"`, before any side effect (§6 allows `accepted` → `rejected`
     then), and the task takes the state the event gives it.

   `executing` is therefore the linearization point for every event: a
   revoke, a hold, a narrowing, a route change, a frozen, faulted or held
   device list. The requests of every other principal keep §H's dispatch
   check only, which the `host-work` principal passes trivially (item 1).

   With no check installed, every request of the `host-work` principal is
   withdrawn (`withdrawn by the host`, fail closed). A refusal whose
   `rejected` write fails halts the journal (§I), and the request goes on the
   refusal list best effort, so the restart resolves it `withdrawn by the
   host` (item 6; `withdrawn at recovery` if that listing failed too).

4. **Host-internal withdrawal.** Host-work may ask the session host to
   withdraw its own request: after a revoke, a hold, a narrowing, a route
   change, or an interrupt intent (design I.5.6, I.5.7). The session host
   serializes the withdrawal with item 3's step:
   - **still `accepted`:** the request is `rejected`, `detail: "withdrawn
     by the host"`, persisted before the withdrawal reports success. This
     proves no side effect;
   - **not in the journal yet:** its immutable values (§6) go on the
     refusal list (§I.2, replaced atomically) with the detail `withdrawn
     by the host`. A late submit of it then gets that `rejected` receipt
     instead of running, and a restart resolves it with the same detail
     (§I.3 gives `acceptance not confirmed` only to the refusals of a failed
     admission write);
   - **already `executing`:** the withdrawal fails, and the task is
     running.

   A write the withdrawal needs that fails halts the journal (§I), and
   nothing becomes `executing` until the restart, whose recovery (item 6)
   settles the request. Withdrawal is never offered to a client: it
   applies only to the `host-work` principal's own requests, and is seen
   only as the receipt's `rejected` state.

   The refusal list's own rules (§I.2):
   - **One entry per `request_id`.** The first entry stays, whoever
     submitted it. A withdrawal of an id already listed writes nothing and
     reports it listed.
   - **An id recorded under another submitter.** Nothing is written or
     changed (that request isn't host-work's). Host-work's own submit of
     that id is `request_id_reused` (item 7), so its attempt never runs.
   - **The bound.** The list never grows past what a restart reads back
     (its JSON within 8 MiB). A withdrawal whose entry wouldn't fit writes
     nothing, and the journal doesn't halt: a submit of that id in this run
     is `busy`, `detail: "refusal list full"`, never admitted, and after a
     restart the id is absent (never admitted; host-work never sends that
     attempt id again). Past 4096 such ids in one run, the next one halts
     the journal instead (§I), so memory stays bounded too.
   - **A failed rejection write** of an `accepted` request halts the
     journal and lists the request best effort, so the restart resolves it
     `withdrawn by the host`.
   - **Another submitter's late submit** of a listed id is
     `request_id_reused` (item 7).
   - **In the run**, a listed id reads as the restart will record it: its
     receipt, by `receipt_query` too (a viewer of its target), is
     `rejected`, `withdrawn by the host`, with its provenance.

5. **Interrupt with host authority** (design I.5.7). An interrupt intent
   comes from a `revoke` with `interrupt_running`, a later
   `interrupt_running` record, or whatever else ends a task whose turn may
   run: its cancel, its expiry, a device-list entry (host-work-v1 §11.6,
   "Stops"). When its attempt is
   `executing`, the runtime interrupts the task's turn the way local input
   does (§5, "Local input wins"). In one step of the pass:
   1. it checks that the session's current turn is the attempt's (the turn
      its prompt receipt started); if not, the interrupt is dropped and
      nothing is written;
   2. it bumps the input epoch and revokes any lease another controller
      holds (`lease_changed{reason:"revoked"}`; that controller's queued
      bytes are dropped at the write boundary);
   3. it writes the interrupt.

   - **The order.** The turn check comes first, so a controller of
     another task's turn loses nothing.
   - **No receipt.** It is no submission: like local input, it has no
     receipt of its own. The attempt's prompt receipt completes with the turn's
     outcome (`interrupted`, §6).
   - **Pending until done.** An intent stays pending until the turn was
     interrupted or ended, or the attempt was withdrawn.
     - The interrupt is **delivered once per turn** in a runtime's run.
       Delivered means the worker reported it written (`ok`).
     - **When nothing was written, it is written again on the next
       pass,** while the intent is pending. The worker's report says
       so in three ways:
       - **`consumed`.** On Codex an approval hook was waiting, and the
         Esc only handed the approval to Codex's own dialog. A remote
         interrupt reports this as "the approval was handed to the
         terminal; interrupt again to stop the turn".
       - **Consumed again, in the worker's consume window.** After such
         a release the worker also consumes input until the released
         hooks have exited. That window lasts at most 500 ms
         (`CONSUME_INPUT`), so a few passes' writes are consumed without
         releasing anything.
       - **`dropped` or `no_effect`:** a stale input epoch, or a write
         refused before it was queued.
     - **The repeats end.** A consumed write either releases one of the
       finitely many waiting hooks or falls in that window, which is
       bounded. So a turn stays in Codex's dialog past its task's expiry by
       at most that window (about 500 ms) and a pass.
     - **An error after queueing** may have reached the terminal. It
       counts as delivered, so no blind second Esc follows. If the
       turn is still the session's current turn 10 s later (§6's bound
       for an interrupt), the interrupt is written again.
     - On later passes while the intent is pending, only the lease
       revocation repeats: a lease a native takes over during the turn
       is revoked again on the next pass, so a takeover can't defeat the
       owner's choice.
     - After a restart a pending intent is carried out again, delivering
       once more if that turn is still the session's current turn; a
       turn that has already ended makes it do nothing. The host knows that turn
       is still current only when the prompt's turn was journaled (item 6's
       `turn_started`) and the adopted worker's chat shows it running: then the
       attempt stays `executing`, rebound to it, and the interrupt is delivered
       once more. Until that chat arrives (at most 60 s, item 6) the turn check
       refuses, no turn state yet, and the intent stays pending. In every other
       case the start's reconciliation settles the attempt (item 6: `completed`
       when its turn ended with a known outcome, else `outcome_unknown`) and no
       Esc is written: a turn that may still run is not proven current, and the
       host never writes a blind Esc. The task is then Paused, `needs a
       decision`, whatever its intent was for; only with its agent's process
       gone is it Cancelled for that.

   - The chat's half of step 1's turn check is the Esc rule: chat-v1 shows the
     session `working` or `waiting`, and its current turn is the one the
     attempt's prompt began; without chat, or in any other state, the interrupt
     is dropped and nothing is written. The repeated revocation is a call of its
     own, which writes nothing. While an attempt's write waits for the worker's
     answer, the interrupt runs only that revocation, so one attempt never has
     two writes in flight. Each write's outcome is reported once: `ok` (written,
     delivered), `consumed`, `dropped` or `no_effect` (nothing written: written
     again on the next pass), or `error_after_queue` (counts as delivered).
   - `work_interrupt` (host-work-v1 §11.2) uses this interrupt once, with no
     intent. Every interrupt written to an attempt's turn is recorded, whichever
     wrote it, so a turn gets one Esc in a run from requests and intents
     together.

6. **§H recovery.** The `host-work` principal's requests are never
   confirmed. Before anything is dispatched, each recovered `accepted`
   request of that principal is resolved, persisted, in this order:
   1. on the refusal list → `rejected`, with the detail its entry
      records: `acceptance not confirmed` for a failed admission write
      (§I.3), `withdrawn by the host` for a withdrawal (item 4);
   2. every other one → `rejected`, `detail: "withdrawn at recovery"`,
      whether or not the previous run ended with a clean close (§H's
      steps 2 and 3 don't apply to it).

   This proves no side effect, and the task waits for a
   new attempt once the revocation gate opens (design I.6.2, I.6.3). Its
   `executing` requests are reconciled as §6 says (worker adoption, else
   `outcome_unknown`, `agent exited`), as below. The refusal list comes first,
   as §I.7 rules for every principal.

   **The reconciliation:**
   - **The turn a prompt started is journaled** (`turn_started`): ids
     only, the turn and the user message, written durably at the chat's
     acceptance (after the paste, while `executing`), for the `host-work`
     principal's prompts only. No other request has one.
   - **An `executing` prompt of the `host-work` principal** is decided at
     the start from the adopted worker's chat:
     - its agent process gone (no live worker of the prompt's
       `process_gen`) → `outcome_unknown`, `agent exited`;
     - the chat not arrived yet → it stays `executing` and waits, at most
       60 s after the start's recovery (as §H's confirmation window), then
       `outcome_unknown`, `outcome could not be established`;
     - no turn state (no chat-v1) → `outcome_unknown`, `outcome could not
       be established`;
     - its turn ended → `completed` with that turn's outcome and ids, or
       `outcome_unknown`, `outcome could not be established`, when the
       outcome isn't known;
     - its turn still current → it stays `executing`, rebound to that
       turn: the interrupt (item 5) and the turn's end find it again;
     - another turn current, or none → `outcome_unknown`, `outcome could
       not be established`;
     - no turn journaled (a crash before `turn_started` was durable) →
       `outcome_unknown`, `outcome could not be established`, at once.

     Every other principal's `executing` requests keep §6
     (`outcome_unknown`, `outcome could not be established`).
   - **Corrupt journals.** A record a journal can read but whose rules it
     breaks (a provenance on anything but a `host-work` prompt, a turn
     result on anything but a `completed` prompt, a turn started anywhere
     but on an `executing` `host-work` prompt, or twice) ends that
     session's log there, as an invalid transition does, and doesn't disable
     remote sessions.

7. **`request_id_reused` across submitters.** A `submit` whose
   `request_id` is recorded under another submitter, where the recorded
   submitter or the new one is the `host-work` principal, is
   `request_id_reused`, even when every immutable value is equal. (§6
   would otherwise return the recorded receipt.) Host-work then treats its
   attempt as never admitted and takes a fresh id (design I.6.4). Between any other principals §6 and §H are
   unchanged: a duplicate needs only `view`. Attempt ids are fresh UUID v4s
   from a CSPRNG, so a collision means a client reused an id it learned.
   The rule applies in both directions: the reverse keeps a client's submit from
   returning a host-work attempt's receipt.

8. **The session ops of `host.senders`.** `host_enc_key_get` and
   `host_enc_key_new` are refused `unsupported_version` (detail
   `host.senders is not advertised`) by a host that lists neither
   `host.senders` nor `host.native_mail`, which brings the host
   encryption key too (designs/offline-tasks.md §3.1). The refusal comes
   after the channel's authority check (a service or a browser gets
   `forbidden`) and before anything is read or recorded (R9.8). The
   client core refuses to send either to such a host (`host feature not
   available`; `session::r9::host_enc_key_allowed`).
   - **`host_enc_key_get`** (design II.4.1): a native manager gets the
     host's encryption key, to draft the `host_enc_key` entry (R9.2, "The
     host encryption key"):

     ```json
     {"type":"session","data":{"v":1,"op":"host_enc_key_get","id":"<UUID v4>"}}
     {"type":"session","data":{"v":1,"op":"host_enc_key","id":"<UUID v4>","re":"<the request's id>",
       "host_id":"host-a","host_trust_gen":2,
       "enc_key":{"alg":"x25519","pub":"<b64u, 32 bytes>"},"enc_sig":"<b64u, 64 bytes>"}}
     ```

     Both have exactly these fields, strict like every r9 session op
     (`atem_client::session::r9::{host_enc_key_get, HostEncKeyGet,
     HostEncKey}`).
     - **The answer.** `host_id` is the host's `atem_device_id` (its id in
       the device list), and `host_trust_gen` its current trust
       generation (the welcome's). `enc_key` is the public half of
       `pairing/host_enc_key`. `enc_sig` is the host vouching for it:
       pure Ed25519 by its current `host_channel_key` (its newest
       `add_host`'s `host_key`) over `enc(["atem-host-enc-key-v1",
       account_id, genesis_hash, host_id, u64(host_trust_gen),
       enc_pub])`. These are the entry's own forms, so the manager copies
       them into the entry (`HostEncKey::action`). It names `host_id` and
       `host_trust_gen` so it can be bound to the channel (below).
     - **Who may ask.** Native members holding `manage` at the host's
       head. The host checks `manage` each time it handles a request
       (roles change under a live channel); a native without it gets
       `forbidden`. The channel refuses services and browsers `forbidden` before
       decoding: only a manager signs the entry the answer is for.
     - **Read-only.** The host makes and rotates nothing for the
       request. It answers with the key it holds, whether or not the
       device list already has it. A host with no key (the file missing
       and not made, or unreadable) answers `busy`, detail `host
       encryption key unavailable`. A held device list answers `busy`,
       detail `device list not reconciled`.
     - **The record first.** Before the answer goes, the key's id is
       durable in the host's record of the keys it made: a record that
       lacks it (lost, say) gets it first, one that lists it is synced, and
       a write or sync that fails is `busy`, detail `host encryption key
       unavailable`, nothing handed out.
     - **The client** takes an answer only for a request it sent on that
       channel, from the channel's host (`atem_device_id`) at its trust
       generation. Anything else is a malformed host message (`unbound
       host enc key`), and the channel closes. `Attached::
       send_host_enc_key_get` sends the request, and the generic `send`
       checks a hand-built one the same way: the feature, the host's own
       reading, a fresh id, at most 64 waiting. The answer arrives as a
       `session` family event.
     - **No trust in the carrier; verify before signing.** The binding
       verifies on its own.
       - **Before it asks the owner for the fresh confirmation,** the
         manager checks the answer against its own log. It verifies
         `enc_sig` with `verify_host_enc_sig` (in every binding), using
         the `host_key` of the host's newest `add_host`, and that
         `host_trust_gen` is that `add_host`'s. It runs `check_change`,
         which reports `enc_key_reused`.
       - **Neither the client core** (`on_frame`) **nor `check_change`
         verifies `enc_sig`.** A tampered answer that skipped this check
         would cost the owner a confirmation for an entry every verifier
         refuses (`not_a_host`, `host_trust_gen_not_current`,
         `bad_enc_sig`).
       - A relay or a channel can't offer a key the host didn't vouch for
         in this generation.
     - **`host_enc_key_new`**: how a manager asks a host for a *new* key, for a
       routine rotation (II.4.1), after `enc_key_reused`, and after a suspected
       compromise (`retire_previous`).

       ```json
       {"type":"session","data":{"v":1,"op":"host_enc_key_new","id":"<UUID v4>","request_id":"<UUID v4>"}}
       {"type":"session","data":{"v":1,"op":"host_enc_key","id":"<UUID v4>","re":"<the request's id>",
         "request_id":"<the request's request_id>","state":"pending",
         "host_id":"host-a","host_trust_gen":2,
         "enc_key":{"alg":"x25519","pub":"<b64u, 32 bytes>"},"enc_sig":"<b64u, 64 bytes>"}}
       ```

       Both have exactly these fields, strict (`atem_client::session::r9::
       {host_enc_key_new, HostEncKeyNew, HostEncKey}`: the answer is
       `host_enc_key`'s with `request_id` and `state` both or neither,
       `state` only `pending`; a get's answer has neither).
       - **Who may ask**, as for `host_enc_key_get`: native members
         holding `manage` at the host's head, checked on every request and
         retry; the channel refuses services and browsers before decoding
         (`Need::Manage`).
       - **A retry under the same `request_id` gets the same key**, before
         or after an entry set it (the host records the last 64 requests it
         answered, written with the key before the answer; a request past
         them is a new one, which can get a different key). `state: "pending"`
         names a key handed out for a rotation, on a retry after an entry set it
         too, so a retry after the promotion can still read `pending`; whether
         the list holds it by now is for the manager's own log to say (no other
         wire value).
       - **One key no entry has set, per trust generation.** A new request
         gets the host's current key while no entry has set it, such as
         the key a verification ceremony kept when its entries ended at the
         `add_host` (`host_enc_key_get` returns it with the ceremony's
         `enc_sig`, a stale answer then names the key the host will promote, no
         second pending key is made, and mail for it is accepted only after the
         signed entry), else the pending key, else a fresh one made pending;
         every answer echoes its own request's `id` (`re`) and `request_id`. The
         key is kept with no expiry until an entry sets it or its generation
         goes; never replaced or minted in the background. While the list has
         committed the entry setting the pending key and the host hasn't
         followed it yet, a new request is `busy`, `host encryption key
         unavailable`.
       - **Before the answer**: a fresh key's `enc_kid` is neither in the
         host's record nor among the keys the committed list set for it
         since its `add_host`; the request (and a fresh key's id) is
         appended to the record and synced; then a fresh key is written
         pending into the key file, one atomic replace (a key already held
         is synced). Any write that fails is `busy`, `host encryption key
         unavailable`, nothing handed out.
       - **The client** (`Attached::send_host_enc_key_new(request_id, …)`,
         the bindings' `ClientConnection::send_host_enc_key_new`; the
         generic `send` checks a hand-built one the same way) takes an
         answer only for the request it echoes (both ids), from the
         channel's host at its trust generation, never a get's answer for
         it nor the other way round (`unbound host enc key`). Before asking
         the owner, the manager verifies `enc_sig` and runs `check_change`
         and `check_change_advisories` (`previous_key_window`: the host's
         previous key isn't retired and was replaced by an entry signed
         less than 24 h earlier, so this rotation cuts its window short; an
         advisory with an explicit confirmation, never a refusal; in every
         binding as `change_advisories`, which returns `check_change`'s
         refusal with it).
       - **What the host does with the entry** (the key file following the
         committed list entry by entry, the stamp, the 24 h window on the
         delegated clock, its elapsed ceiling (24 h of the boot-time counter
         on the stamp's boot, a reboot ending it) and what ends it early,
         retirement and the record of retired keys, the receiver's view
         following the committed list only, mail in flight and results back
         under `retire_previous`): host-work-v1 §11.5, "The routine rotation of
         a host's key".

**Errors and details (additions).** Receipt details: `withdrawn by the
host` (items 3, 4), `withdrawn at recovery` (item 6); `outcome_unknown`
with `agent exited` or `outcome could not be established` for a
reconciled `host-work` prompt (item 6). `request_id_reused` (item 7).
`busy`, detail `refusal list full`, which only a submitter of an id
withdrawn while the refusal list was full hears (item 4). `busy`, details `host encryption key unavailable` and `device
list not reconciled` (item 8). `unsupported_version`, detail `host.senders
is not advertised` (item 8, on a host that doesn't list it; for the key
ops, one that lists neither it nor `host.native_mail`).

**Tests and fixtures.**
- **The shapes:** `fixtures/r9-vectors-delegated-wire.json`, valid and
  refused, for `host_enc_key_get`, `host_enc_key` (its binding verified
  against log L), `host_enc_key_new` and its pending answer (its binding
  verified too), the exchanges of two managers and a retry getting one
  pending key, each answer echoing its own request, and receipts with and
  without provenance. The shared
  core's runner and the independent checker read it, and the binding
  packages ship it.
- **The shared core's own tests:** `receipt_provenance.rs` (every
  scenario fixture's receipt unchanged), `session::r9`'s
  `host_enc_key_get` unit tests, and `client_e2e.rs`'s `host_enc_key_get`
  module (an answer drafts an entry the drafting guard accepts; unbound
  answers, the bound of 64 and an id pending in another request map are
  refused).
- **The host's refusal** (no `host.senders` listed, and a native without
  `manage` while it is): `src/session_protocol/r9/tests.rs`
  (`host_enc_key_get`). **The host's answer**:
  `src/session_protocol/r9/host_enc_tests.rs` (the key made in the
  verification ceremony and kept with the pin, made at a start, kept,
  replaced at a new generation, removed by `atem unpair` and replaced by a
  new pin; after a ceremony whose entries end at the `add_host`, the same
  key handed out; its record, written and synced first, rebuilt
  when lost; and over channels: a manager's answer, its `enc_sig`
  verified and its drafted entry accepted, `manage` per request, the
  others `forbidden`, `busy` without a key or when the record's write or
  sync fails, the refusal of a host that lists neither
  feature), and
  `tests/delegated_binary.rs`
  (`host_senders_hand_a_manager_the_host_encryption_key`: the real
  runtime makes the key at start, a manager gets it, a restart keeps
  it).
- **`host_enc_key_new` and the rotation:** the shared core's
  `session::r9` unit tests, `client_e2e.rs`'s `host_enc_key_new` module
  (each answer echoing its own request, two managers and a retry one
  key, unbound answers refused) and `membership_host_enc_key.rs`
  (`previous_key_window`); the host's `host_enc_tests.rs` (`op`: a manager
  and a retry and a second manager one pending key, others `forbidden`,
  `busy` on a failed write, the refusal of a host that lists neither
  feature) and
  `host_enc_rotation_tests.rs` (each crash point: after the record and
  before `pending`, after `pending` and before the answer, after the
  list's commit and before the promotion with and without its stamp,
  mid-retirement; the window on `D`, the clock below the application, an
  early second rotation, `retire_previous`, a voided generation, no
  retired key coming back); the bridge's `host_key_tests.rs` (sleep and a
  clock set back on the delegated clock, mail in flight opened or
  refused through the mailbox); and `tests/host_senders_binary.rs` (two
  real hosts: a routine rotation opens mail in flight to the old key, a
  `retire_previous` one refuses it and the sender never re-seals it, new
  mail uses the new key).
- **Scenario fixtures for items 1 to 7:** `fixtures/r9-delegated-*.json`
  (`provenance`, `start-check-withdraws`, `withdrawal-refusal-list`,
  `host-interrupt`, `recovery-withdrawn`,
  `request-id-across-submitters`; `fixtures/schema.md` defines their
  steps). Two host runners run them: Atem's in-process r9 host runner
  (`membership::fixtures_tests`) and its real-runtime runner with the
  drive hook (`ATEM_TEST_HOST_WORK_DRIVE`). No client-side runner runs
  them: their host-work steps are host-internal, and what a client
  observes is in their `expect` steps. Atem's unit tests pin what the
  fixtures can't show (the turn check coming first, the 60 s bound).

### R9.15 Unlock custody's carrier (`host.unlock`)

A locked host asks every unlock custodian at its committed head to release
its storage key (e2e-encryption.md "Unlock custody (#234)", "Unlock
requests: the carrier"). Each custodian learns of the unlock from its
`unlock_requested` hint (R9.9), opens a channel to the host, fetches the
request and answers it. The wire follows `host_enc_key_get`: each request
has a fresh `id`, each answer carries `re` (and an `id` of its own, as
every session message), and a refusal is §7's `error{re, code, detail?}`.
There is no `request_id`: the `unlock_id` is the idempotency key. The
shared core has it all (`atem_client::session::unlock`,
`connect::Attached::send_unlock_get` and `send_unlock_answer`,
`principal::Need::Unlock`), and the bindings export it
(`ClientConnection::send_unlock_get` with the hint's `UnlockPlain`,
`send_unlock_answer`, the messages' builders and readers;
atem-client-bindings.md "Unlock custody (#234)").

- **The feature** is `host.unlock`, listed in every welcome on a host with a
  pinned list. A host that doesn't list it refuses both ops
  `unsupported_version` (detail `host.unlock is not advertised`), and the client
  core sends neither to it ("host feature not available").
- **`unlock_get{id, unlock_id}` → `unlock_pending{re, unlock_id, request,
  signature, ask}`**: the `atem-unlock-request-v1` statement's exact bytes
  (1 byte to 1 KiB) and its 64-byte unlock-auth signature, each standard
  base64 with canonical padding, and `ask`, `{by, session_id?,
  machine?}`: who asks for the unlock (`auto`, `person` or `session`), for
  which session, and the machine proof (designs/credentials.md "Unlock").
  `ask` is required and isn't signed. `unlock_begin` (R9.17) is
  answered with the same message. The request's SHA-256 must be the hint's
  sealed `request_hash`: the client core checks it
  (`Attached::send_unlock_get` takes what the custodian opened from its
  hint, and an `unlock_pending` whose request isn't that one is a
  malformed host message, never handed to the app; a hand-built
  `unlock_get` through `Attached::send` is refused). The request must also
  read and name the channel's host (`device_id` the welcome's
  `atem_device_id`), or the message is malformed: a host can't show a
  custodian another host's request. The custodian then runs its checks of
  the request (e2e-encryption.md, "A custodian's checks of an unlock
  request").
- **`unlock_answer{id, unlock_id, grant | denied}` → `unlock_result{re,
  unlock_id, outcome}`**, exactly one of `grant` and `denied`:
  - `grant` is the link's `unlockGrant` shape, `{"grant": {"statement",
    "signature"}, "encapped_key", "ciphertext"}`, each standard base64 of
    at most 1 KiB;
  - `denied` is `{code, reason, revoked?, held?}`: `code` one of
    `not_a_custodian`, `bad_request`, `no_custody`,
    `storage_kid_not_current`, `time`, `copy_too_old`, `owner_denied`
    (a code the core doesn't know is refused, so it never ends an
    unlock); `reason` 1 to 256 bytes of UTF-8, not blank, with no control,
    format, line or paragraph separator character, the service-text rule
    of R9.7b (`service_text_ok`; counted in bytes so Rust, Swift and Kotlin
    agree); `revoked` a boolean; `held` exactly `{storage_kid, epoch}`;
  - `outcome` is `accepted` (the answer ended the unlock: a grant whose
    key opened the host's file, or the owner's denial), `recorded` (an
    automatic refusal; the unlock stays open), `refused` (a grant that
    didn't verify or open; the unlock stays open) or `ended` (the unlock
    had ended: another custodian's grant, the owner's denial elsewhere,
    expiry).
- **What ends an unlock**: only a grant, the owner's denial
  (`owner_denied`) or expiry (`custody::unlock::UnlockRun`; a retry, a new
  unlock, ends with its first: R9.9's resolved hints).
- **A resend**: a byte-identical resend of an answer gets the outcome its first
  copy got, so a lost `unlock_result` doesn't read as `ended`. What
  "byte-identical" means is R39 below: the digest `SHA-256(jcs({"unlock_id",
  "grant" | "denied"}))`, everything but the message's `id`
  (`UnlockAnswer::digest`). The host keeps each custodian's distinct answers to
  an unlock with their first outcomes (`AnswerMemo`: final judgements only,
  never a transient failure; at most 8 per custodian and unlock, the oldest that
  didn't end the unlock dropped first; another custodian's identical answer is
  its own), for as long as R31 says it keeps the unlock known.
- **Who may call them** (`Need::Unlock`): a native member, the channel's
  check before any field is read (`forbidden` for a service or a browser);
  then, the host's check when it handles the request, a custodian at its
  committed head: in effect, holding `manage`, with a P-256 `auth_key`
  (`session::unlock::may_unlock`; nobody on a frozen list, where the host
  fences remote channels anyway). Everyone else gets `forbidden`.
- **Refusals**: `forbidden`, `stale_target` (an `unlock_id` the host
  doesn't know, or, for `unlock_get`, one that ended), `invalid_request`
  (the readers), `unsupported_version`.

The details (R31 and R39 are the labels `session/unlock.rs` and
e2e-encryption.md use):
- R31, the host's order, as for `host_enc_key_get`: the channel's check,
  `unsupported_version`, `invalid_request`, `forbidden` for a native that
  isn't a custodian; then for `unlock_answer` a resend's first outcome,
  `stale_target` for an unknown `unlock_id`, and the answer judged
  (`ended` for one of the host's unlocks no longer open); for `unlock_get`
  `stale_target` for an unknown or ended `unlock_id`, else its
  `unlock_pending`. **How long an unlock stays known**: the host keeps every
  unlock it asked about known, with its memo, until at least its `expires_at` +
  300 s (a hint's own staleness bound), whatever ended it first. So a
  custodian's resend of the grant that ended the unlock gets `accepted` again,
  another custodian's late answer `ended`, and only after that time
  `stale_target`. The memo keeps final judgements only: a `refused` that came of
  a transient host failure (the cred agent unavailable, a file busy) is never
  recorded, so its resend is judged afresh (the shared core's `AnswerMemo`:
  `asked`, `knows`, `record` of a `Final` judgement, `prune`). Whether an unlock
  outlives a runtime restart is the host's (the memo is in memory): on Atem's,
  it doesn't ("The host" below).
- The owner's denial, which ends the unlock, is `accepted`, as a grant
  that ends it is.
- The wire's reader takes a `grant`'s shape only; its statement, signature
  and seal are the host's acceptance (`refused`), never `invalid_request`.
- `revoked` and `held` are read beside any code and kept as sent (a resend
  repeats its bytes); the host's run counts `revoked` only beside
  `owner_denied` and `held` only beside `storage_kid_not_current`.
- `request` is at most 1 KiB, the bound a custodian's request reader
  applies before it decodes.
- R39, "byte-identical": two answers are the same when everything but the
  message's `id` is the same JSON content, whatever its key order, white
  space or string escapes (`\u0041` for `A`, `\/` for `/`), so an app that
  re-serializes its answer (Swift's dictionaries keep no key order) still
  gets the first outcome. Nothing different can parse equal: the reader is
  strict (no duplicate keys, integers only, canonical base64, exact
  fields) and lossless (`revoked` and `held` kept as sent), so the same
  digest means the same fields the host judges.

**The host** (`runtime/custody/{unlock,carrier}.rs`,
`custody/unlock_pass.rs`, `r9/mod.rs`'s `unlock_op`):
- The welcome lists `host.unlock` while the runtime's custody runs (on a
  host with a pinned list), hosting on or off. `R9Host` refuses in
  R31's order, the custodian checked with the key it was admitted with, and
  hands each op to the runtime, which holds the unlock (more than 64 ops
  waiting: `busy`, a host failure).
- One record per unlock (`Unlocks`), which its Astation-link path and this
  r9 path share: the core's `UnlockRun`, its `ask`, each request's exact
  statement and signature (what `unlock_pending` hands out), the memo, and
  what the command and the bridge haven't seen yet. At most one is open for
  the whole host and one for each session; a grant for the whole host ends
  the sessions' as granted, and a lock ends them all, but for the copy of a
  lock by command (`designs/credentials.md`, "Lock by hand").
  The first grant that verifies and opens the host's file wins, on either
  path (the cred agent unlocks once; a grant judged after finds it
  `already_unlocked`: `ended`).
- **The agent's acceptance is the run's end**: the record counts the run's
  grants with the agent, on both paths. While any is out no other end is final:
  no request expires, the owner's denial (on either path) waits as the run's
  pending end, its `unlock_result` held with it, and so does the command's going
  away; fetches and new grants are answered as for an ended unlock. A grant the
  agent accepts ends the run `Granted` (`accepted`, named by its signer), even
  when its own request's time passed meanwhile, resolving every unlock of the
  run (a retry's too); a held denial then gets `ended`. When every grant out was
  refused, the end that waited applies (the denial `accepted`). The hold lasts
  while any grant of the run is with the agent or queued for it: up to 16
  judgements one after another, each bounded by the agent client's 30 s wait for
  a reply. One refused only for a lock by hand is judged twice, with up to 10 s
  between for the Station's newest lock statement (credentials.md, "Lock by
  hand, and the off switch"); it isn't judged again once another end of the run
  waits. A grant whose judgement can't finish still releases the hold: the
  command's going away releases its link grant, and a judgement that fails (a
  panic included) answers `refused`, recorded nowhere. During the hold a request
  whose time has passed takes no new grant and is no longer handed out: only the
  grants already out are judged.
- A grant is judged by the cred agent off the runtime's pass (steps 1 to
  5 and the sealed file), one at a time on one thread, the rest waiting in
  order (at most 16; more is `busy`); its `unlock_result` waits for that
  answer. The same answer from the same custodian while its first copy
  waits, is judged or is held waits for that copy's outcome (at most 8
  copies; more is `busy`), never a second judgement. A fault of the host's
  own (the agent unavailable, a file it couldn't read) is answered
  `refused` and recorded nowhere.
- Each request expires 300 s after its `created_at` on the host clock;
  the unlock ends `expired` with the last. The command waits until the
  unlock ends, with no Astation link at all, and when the paired Astation
  isn't a custodian.
- **A runtime restart ends the unlock**: the record is in memory, as an
  approval's push state is; the unlock runs inside the runtime and ends with it,
  and the cred agent's `E` of it is dropped by the next such unlock's begin. A
  custodian's answer to the lost unlock then gets `stale_target`.

Vectors: `r9-vectors-push-hint`'s `unlock_ops` (every op's messages, read or
refused), `unlock_errors` and `unlock_same_answers` (R39's cases among them;
R9.9). Tests: the
core's `tests/unlock_ops.rs` and `client_e2e.rs`'s `unlock_ops` module,
against a stand-in host that serves the ops in the order above; the host's
`r9/unlock_tests.rs`, `runtime/custody/{unlock,carrier}_tests.rs`, and
`tests/custody_unlock_binary.rs` end to end.

### R9.16 K delivery (`host.keys`)

K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"). A host that lacks
its current kid's `K`, a counting `atem-account-state-v2` or `on` after its
migration hints every custodian (`key_needed`, R9.9); a custodian online
opens a channel to the host (which authenticates the host by its
`host_channel_key`), asks what it holds and needs, and puts what it signs.
In the shared core (`atem_client::session::keys`,
`connect::Attached::send_key_get` and `send_key_put`), the bindings
(`ClientConnection::send_key_get` and `send_key_put`, `key_info_read`,
`key_put_result_read`; errors `AtemError.Keys{code, detail}`) and on the
host. **[R-n]** is the label the code and e2e-encryption.md give a detail.

- **The feature** is `host.keys`, listed in every welcome on a host with a
  pinned list, hosting on or off (as `host.unlock`). The core sends neither
  op to a host whose welcome doesn't list it ("host feature not
  available"); a host refuses them on a channel whose welcome didn't list
  it `unsupported_version` (detail `host.keys is not advertised`).
- **Who may call** (`principal::Need::Keys`, then `session::keys::may_keys`):
  a native member (the channel's check, before any field is read), then a
  custodian at the host's committed head (a native member in effect
  holding `manage` with a P-256 `auth_key`), nobody on a frozen list:
  exactly `may_unlock`.
- **The order** (as `host_enc_key_get` and R9.15's): the channel's check,
  `unsupported_version`, `invalid_request` (the readers below),
  `forbidden` (not a custodian), `busy` (detail `the cred agent is
  unavailable`: the cred agent unavailable or the list unreadable; `too
  many key calls`: more than 16 waiting), then the answer. Every request
  has a fresh `id`; every answer carries `re` and an `id` of its own; a
  refusal is §7's `error{re, code, detail?}`.
- **`key_get{id}` → `key_info`** **[R-10]**:

```json
{"type":"session","data":{"v":1,"op":"key_info","id":"<uuid v4>","re":"<uuid v4>",
 "device_id":"Genie-dc1649f-956631ec","device_pub":"<b64, 32 bytes>",
 "head":{"seq":41,"hash":"<64 hex>"},"current_kid":"7a3c9e10","locked":false,
 "held":["b982533d"],"lacking":"7a3c9e10","state":{"kid":"7a3c9e10","mode":"enabling"},
 "need":"grant","pending":1,"migration":null}}
```

  `device_id` and `device_pub` are what a grant must name (the list
  carries no `device_pub`); `head` the committed head the host judges at;
  `current_kid` `kids[0]` of the newest `k_backup` there, or `null` (no
  key yet); `locked` the cred agent is locked; `held` the listed kids
  whose `K` the host holds, in the `k_backup`'s order, at most 8; `lacking`
  the current kid when its `K` isn't held; `state` the counting state;
  `need` `grant`, `state`, `on` or `null` (R9.9's hint); `pending` 0 to 8;
  `migration` `null` or the host's report for the counting `enabling`
  state (`{kid, state_hash, remaining, key_proof}`, e2e-encryption.md "The
  migration report": `key_proof` is over `atem-migration-complete-v2`'s
  input, whose last two fields are `MIGRATION_STORES` = 7, the stores
  covered as bits, memory 1, skills 2, vault 4, and `remaining`, the rows
  the pass left). `remaining` is an integer from 0 to 2^53−1: the memory
  rows, skill versions and vaults of repos the host can't name, which the
  pass leaves as they are (never rewritten or dropped; a host that used
  those repos or has them in a group finishes them). The proof binds it;
  a custodian takes it as given, and the Station refuses `on`
  (`migration_incomplete`) while a field under an older kid remains.
  Exactly these fields, and consistent (the host's builder and the client's
  reader alike): with no current kid nothing held, lacking, counting, needed or
  reported; locked: nothing held or lacking and no need; `lacking` only the
  current kid, and without it the current kid held; `state` only for the current
  kid; `migration` only beside an `enabling` state of its kid; `need: "grant"`
  only with `lacking`, `state` only with the kid held and no state, `on` only
  with the kid held and a report that left nothing (`remaining` 0: while rows
  are left the Station refuses `on`, so none is asked). The client also refuses
  a `key_info` naming another device than its welcome's `atem_device_id`.
- **`key_put{id, state?, grants}` → `key_put_result`**: `state` an
  `atem-account-state-v2` wire (`{statement, signature}`), `grants` 0 to 8
  `atem-grant-v2` wires (`{grant: {statement, signature}, encapped_key,
  ciphertext}`; a `k_backup` lists at most 8 kids), at least one item in
  all. The reader takes only shapes (exact keys, standard base64, each at
  most 1 KiB decoded); statements, signatures and seals are the
  judgement's (`refused`), never `invalid_request` (as R9.15).

```json
{"type":"session","data":{"v":1,"op":"key_put_result","id":"<uuid v4>","re":"<uuid v4>",
 "state":{"outcome":"applied"},
 "grants":[{"outcome":"pending","code":"kid_not_listed","detail":"the kid isn't in the host's newest k_backup yet: kept, judged again as the list moves"}]}}
```

  One result per item, the grants in the request's order, `state` present
  exactly when the request had one. `outcome` `applied`, `duplicate`,
  `pending` or `refused`; `code` present exactly for `pending`
  (`signer_unknown`, `kid_not_listed`, `locked`) and `refused`
  (`malformed`, `signer_not_manager`, `signer_not_p256`, `bad_signature`,
  `mismatch`, `not_current_kid`, `open_failed`, `key_conflict`), in
  e2e-encryption.md "The host's judgement of one item"'s order; `detail` 1
  to 256 bytes of service text (`host_route::service_text_ok`), optional
  (a refusal's reason when it is service text; a pending item's fixed text
  saying why it waits, `KeyCode::pending_reason`). `code` and `detail` are
  absent, never `null`, where they don't apply. The state is judged before the
  grants **[R-11]**. **No memo** **[R-12]**: unlike `unlock_answer`, every
  outcome is a function of the host's book, so a resend after a lost result is
  judged again and gets `duplicate` for what applied. A client reads `key_info`
  again rather than expecting it in the result.
- **A manager's side** (`account_key::key_state_request`,
  `key_grant_request`, `KeyStatementRequest::finish`,
  `sign_key_statement`; the bindings' `SigningPurpose::KeyState` and
  `KeyGrant`, both routine with no confirmation): the builders refuse before
  asking for a signature what the host would refuse at the signer's own head (a
  frozen list, the signer's class, a kid other than the current one for a state
  or unlisted for a grant, a host not current or of another account), seal `K`
  to the `device_pub` `key_info` gave with a fresh ephemeral, and normalize the
  signature to low S under the signer's key. Before it signs `on`, a custodian
  holding `K` checks the host's `key_info.migration` against the `enabling` it
  expects (`verify_migration_report(K, account, device_id, kid, state_hash,
  report)`).

Vectors: `keys/keys-v1.json` (written by `scripts/gen-key-vectors.py`,
Python `cryptography` only): a chain with three `k_backup`s, P-256 and
Ed25519 managers, a removal, a demotion, a `recovery_add` pending then
vetoed, a host added and removed, and a frozen sibling; signed states and sealed grants (the
builders' RFC 6979 signatures and seals reproduced byte for byte); each
item judged at every head and on the frozen list; books of offers, list
moves, unlocks and statuses; `key_ops`: the four messages read and
refused, the answers and the errors; the migration reports and their
checks. Tests: the core's `tests/account_key.rs` and `tests/key_carrier.rs`
(with R9.9's `key_needed` hints), `client_e2e.rs`'s `key_ops` module
against a stand-in host that serves the ops in the order above, the
bindings' `tests/account_key.rs` and their Swift, Kotlin and JS
conformance suites, and `scripts/check-r9-vectors.py`, which reads the
four messages with readers of its own and checks every statement's
signature, every grant's seal and every migration report's proof (the
judgements and books are the generator's own model of e2e-encryption.md's
text, which the core's runners match outcome for outcome).

### R9.17 A host's credentials (`host.creds`)

[credentials.md](../credentials.md) is the contract: "Requests"
(`cred_requests`, `cred_answer`), "Unlock" (`unlock_begin`, `host_lock`) and
"Lock states" (`cred`, `cred_changed`). A host with a pinned list lists
`host.creds` in every welcome, and serves its four requests to an unlock
custodian at its committed head, as R9.15 serves `unlock_get`: the channel's
check (`Need::Unlock`), `unsupported_version`, `invalid_request`, `forbidden`
(`may_unlock`), then `stale_target` (`unlock_begin` on a host that is
`unlocked`). The client core sends none of them to a host that doesn't list the
feature, and takes only the answer to what it asked. `unlock_begin`'s
`unlock_pending` echoes its `id` in `re`, and its request must read and name the
channel's host, as `unlock_get`'s must (R9.15). The host's lock state is no
request's answer: it is the welcome's `cred`, sent to native members only, and `cred_changed{id, cred}` to each attached one when it
changes. A `cred` is at most 16 KiB of `jcs`. In the shared core
(`atem_client::session::creds`, `connect::Attached::send_cred_requests`,
`send_cred_answer`, `send_host_lock`, `send_unlock_begin`, `Event::CredChanged`)
and the bindings (atem-client-bindings.md "Credential requests, lock states and
automatic unlock").

**The host** (`runtime/lock_state.rs`, `runtime/lock_pass.rs`, `r9/mod.rs`'s
`creds_op`):
- One holder keeps the state and is the only one that changes it. It looks at
  the cred agent every second, and at once after a statement, a lock by
  command, a removal or a Station's refusal, so a change that begins in the
  agent (a grant) is told within about a second.
- A `host_lock` is answered once the statement was judged at the committed
  list and, with `locked` set, the keys are locked; the attached natives read
  `cred_changed` no later. An older or equal counter gets the newest applied.
  One the shared core refuses is `invalid_request` with its reason. One that
  can't be written to disk locks all the same and is `busy`, so the app sends
  it again.
- `cred.lock` and `host_lock_result.counter` carry at most 2^53-1.
- An access request (`runtime/cred_requests.rs`, `cred_requests_pass.rs`) is
  kept in the runtime's store while it is open, so it outlives a restart of
  Atem's runtime, with the custodians whose hint the relay acknowledged: none
  of them gets a second one. The oldest 64 are hinted and listed. The log has
  a request's id, and neither what it names nor why. One that ended
  while the runtime was stopped gets no resolved hint, and a kept one that
  doesn't read is dropped.
- Requests and denials go with the pairing: once the device list says the host
  was removed, or none is pinned. While the store can't be read, no command in
  a session is told where it looks from (exit 1), as what the owner denied it
  isn't known.
- `atem cred request` asks for the credential its word means there, as `atem
  cred get` reads it: always a reference, never a service alone (one with
  several credentials and no default is exit 1 with the choices). An App ID is
  asked for as its connection's reference when this host can read which has
  it, in any scope it has the key of. When it can't, it is asked for as the App
  ID, and only then can a session ask for one credential under two names, and
  again after the other was denied.
- A `cred_answer` is `recorded` once the store holds the denial and Atem's
  line for the session, queued as a task's answer is and dropped after 24
  hours undelivered. While the store or the session's queue can't take them
  the answer is `busy` and nothing is recorded, so the app sends it again. The
  read after an approval is made once, and its failure is only logged: the
  agent's next command reads again.
- A denial is kept as long as its session, and refuses a lookup of that
  reference by any word that means it there. When the word itself was denied,
  nothing is read and no unlock is asked for. A request from a terminal has no session: nobody is told its
  answer, and it can be made again.

Vectors: `credentials/cred-requests-v1.json` (written by
`scripts/gen-cred-request-vectors.py`): the access requests, every message
read and refused, the `ask`s, the machine proofs, the automatic unlock's
cases and the lock states. Tests: the core's `tests/session_creds.rs`,
`tests/cred_requests.rs` and `client_e2e.rs`'s `creds_ops` module, against a
stand-in host that serves the requests in the order above; the bindings'
`tests/cred_requests.rs` and their conformance suites.

### R9.18 The machine's numbers (`load`)

A host tells its owner's apps what is used of its machine, the numbers its own
status row shows:

```json
{"type":"session","data":{"v":1,"op":"load","id":"…","cpu":12,"cpu_long":false,"memory":43,"disks":{"ses-…":84}}}
```

| field | value |
|---|---|
| `cpu`, `memory` | what is used, a whole percentage from 0 to 100; `null` when it isn't known |
| `cpu_long` | `true` once the CPU has been above 90 for five minutes without a break; `false` while `cpu` is `null` |
| `disks` | by session id, what is used of the disk with that session's folder, from 0 to 100. Only sessions the attachment sees, as in `sessions`. One whose disk isn't known is left out: the disk doesn't answer, or the session started after the numbers were read |

- Each attached native member that may view gets it: once after its first
  `sessions`, with the newest numbers if there are any, then each time the host
  read them again, about once a minute. Each `load` replaces the one before.
- Services and browser grants get none: it is about the whole machine.
- It answers no request and no request asks for it. It is never stored or
  logged, and no push hint carries it.
- The reader is strict: exactly these fields, each by its rule. The shared core
  refuses any other `load` as a malformed message, and the channel closes.
- An app shows memory and a disk above 90 in red, and the CPU while `cpu_long`.

On the host (`src/health.rs`) one thread of the runtime's reads the CPU and the
memory and asks each session folder's disk, once a minute; the first two
readings are a second apart, since CPU use is what two readings differ by. Each
folder is asked once, in a short thread of its own, and a reading takes the
answers that came within a second. A disk that never answers is left out and
isn't asked again until its last question has returned, so it holds up neither
the runtime nor the other numbers. `src/runtime/load_bridge.rs` sends each
reading.

In the shared core `atem_client::session::load`; a connection hands a `load` up
as a `session` `Family` event, which the bindings' `load_read` reads
(atem-client-bindings.md "The machine's numbers").

Vectors: `session/load-v1.json`: messages that read, and refused ones with the
field that breaks its rule. Tests: the core's `tests/session_load.rs` and
`client_e2e.rs`'s `a_hosts_load_is_handed_up`, the FFI's `tests/load.rs`, the
Swift, Kotlin and JS conformance suites, and `scripts/check-r9-vectors.py`; the
host's `src/runtime/load_bridge_tests.rs`, `src/health.rs` and
`tests/r9_services_binary.rs`.

### R9.19 Commands of the owner (`host.commands`)

The owner runs a shell command in a session's folder from an app. The host runs
it, not the agent, and the agent sees nothing of it. A manager turns this on
for each host, and it is off until then. Each command is signed by the device
it comes from, after a fresh confirmation. The switch and the rights are read
at the committed head at every request. A command that the agent runs, a chat
message that starts with `!`, has the same switch and the same statement ("`!`
in the chat" below).

**Who may.** A native member with `control`. `commands_set` needs `manage` too.
A device without `control` gets none of the events, and `forbidden` (`needs
control`) for each request. A service and a browser grant get none of them
either, and `forbidden` without a detail. No lease is needed: a command may run
while another device holds the chat, and while the agent works or waits at a
question.

**The feature** `host.commands` is in the welcome of every host that serves
these messages, on or off. A host that doesn't list it refuses the five
requests `unsupported_version` (detail `host.commands is not advertised`), and
the client core sends it none ("host feature not available"). The `commands`
event alone tells whether the switch is on. While there is none on this
connection, or it says `on: false`, an app shows no place for commands. It shows
the switch only to a manager, and only once the event came.

**The statement.**

```text
atem-command-v1 = enc(["atem-command-v1", account, signer, host_id, channel_id,
                       u64(age_ms), kind, session_id, process_gen, run_id, text])
```

| field | value |
|---|---|
| `account` | the account's id, 1 byte or more of UTF-8 |
| `signer` | the `device_id` of this channel's device |
| `host_id` | the host's `host_id` |
| `channel_id` | the welcome's, 32 lowercase hex characters. It is new with every connection, so a statement works on no other one, nor after a restart of the host |
| `age_ms` | how many milliseconds after this connection's welcome the app built the statement, by the app's own clock. At most 2^53 − 1 |
| `kind` | `on`: turn the switch on; `run`: run `text`; `chat`: `text` is a `!` command of the chat. A statement of one kind never counts as another |
| `session_id`, `process_gen` | the session as the app shows it. Empty with `on` |
| `run_id` | a new UUID v4 of the app's, with `on` too. With `chat` it is the submit's `request_id` |
| `text` | exactly what runs, 1 byte to 16 KiB of UTF-8, with `chat` the whole prompt with its `!`. Empty with `on` |

What the owner reads is what runs: `echo done X# ; echo RAN`, with a character
for X that nobody sees, would read as a comment and run the rest. The core
refuses such a text when an app builds the statement, and again on the host. The
first of these that applies is its problem:

| problem | the text |
|---|---|
| `empty` | has no byte |
| `too_long` | is over 16 KiB of UTF-8 |
| `control_character` | has a control character (general category Cc) but line feed and tab |
| `hidden_character` | has a character that shows as nothing or changes how the others are read: any format character (Cf, so every direction mark, U+200B, U+FEFF and the tags), U+2028, U+2029, any other default-ignorable character, U+2800, or a variation selector, with the exceptions below. Also one whose glyph is empty (U+1D159, U+13441, U+13442, U+16FE4, U+FFFC and the noncharacters), and a combining mark (M) with nothing to stand on: at the start or on an ASCII character that is no letter or digit, but for a pause mark of the Quran (U+06D6 to U+06DC) between two spaces; and U+1039, U+17D2, U+2D7F and U+1107F, which only join two letters, on any ASCII character |
| `other_space` | has a space separator (Zs) other than U+0020. An app can offer to put ordinary ones in their place |
| `blank_after_backslash` | has spaces or tabs between an odd number of backslashes and a line feed: the owner reads the line as joined to the next, and the shell doesn't join them |

Three of the hidden ones belong to what people write, and are taken where a
`display_name` may have them ([atem-identity.md](../atem-identity.md)): U+200C
and U+200D between two visible characters (Persian, family emoji), a variation
selector right after a visible one (`❤️`), and tags inside a flag. In a command
the characters on both sides of a U+200C or U+200D aren't ASCII, and neither is
the one before a variation selector; what follows a variation selector may be.
Letters that look like others and private-use characters are taken: they show.

A statement is at most 32 KiB. It is its own signing input, signed with the
signer's `auth_key`, which must be P-256 (64 bytes, low S). The purpose is
`Command`, with a fresh confirmation every time.

**Its age.** The host counts the time since the same welcome. It refuses a
statement that comes more than 5 minutes after its `age_ms`, so one that was
confirmed and then held back on the way can't run hours later. It also refuses
one whose `age_ms` is more than 30 seconds ahead of its own count. No clock has
to be right for this, but both must go on while the machine sleeps and must not
jump when the time is set: `ContinuousClock` and `elapsedRealtime` in the apps,
on the host its one clock that counts sleep (`src/runtime/host_clock/os.rs`,
host-work-v1 §11.6 "Clocks").

**Where the owner reads it.** The system's window for a fingerprint or a face
shows only a few lines. So the app shows the whole text on a page of its own,
scrollable, with the host and the session, and signs exactly that text. The page
writes the command from left to right in every language, wraps long lines, and
says how many lines there are when they don't all fit. A real line end looks
different from a wrapped line (a number at each real line, say): else a comment
that fills the width would seem to go on in the next line, which runs. Where the
command is typed, smart quotes, smart dashes and autocorrect are off, since a
curly quote is no quote to the shell. The system's window names the host and the
session and shows the start of the command, with "…" when it is longer. Nobody
counts on that window for the whole text. For `on` both name the host.

**The host's check**, the first that fails deciding. The shared core's verifier
does the first four:

1. the reader's rules;
2. the device list isn't frozen and the signer is this channel's device, with
   `control` at the committed head, then for `on` with `manage` too;
3. the signature over the statement's exact bytes, by a P-256 key;
4. the account, the host and the channel;
5. for `run`: a statement that has passed the first four on this connection
   before is used up. It gets its run as it is now, or `stale_target` when it has
   none (a later step refused it, or the run is no longer in the list);
6. its age; and this device has sent no `command_open` on a newer connection,
   also when that one has closed since;
7. for `run`: the switch is on;
8. for `run`: the session is there, and its process is the statement's;
9. the `run_id` is new on this connection, and no run the host still has uses
   it;
10. for `run`: no command runs in the session.

The host remembers every `run_id` of a connection, those of `on` and of refused
statements too, for as long as the connection lives, and runs none of them twice.
Steps 5 to 10 and the start of the run are one step, or two devices could start
two runs in one session.

**The messages.**

Each has a fresh `id` (UUID v4). An answer carries `re`, an event doesn't. The
readers are strict: exactly these fields, each by its rule. `statement` and
`signature` are standard base64 with canonical padding.

| op | dir | fields |
|---|---|---|
| `commands` | H→C | `re?`, `on`: the switch. An event after the first `sessions` and at each change, and the answer to `commands_set` |
| `commands_set` | C→H | `on`; with `on: true` also `statement` (of kind `on`) and `signature` → `commands{re}`. Turning it off needs no statement |
| `command_open` | C→H | `session_id` → `command_runs{re}`. From then on this connection gets the `command` events of that session. The next `command_open` replaces it; `session_id: null` ends it, answered with `session_id: null` and no runs |
| `command_runs` | H→C | `re`, `session_id`, `runs`: the session's last runs, the oldest first, at most 20 |
| `command_run` | C→H | `statement` (of kind `run`), `signature` → `command{re}`, whose run has the statement's `run_id` and `text` and this device's id. The session, the run's id and the text are in the statement and nowhere else |
| `command_stop` | C→H | `session_id`, `run_id` → `command{re}`. Any device that may run commands may stop any run |
| `command` | H→C | `re?`, `session_id`, `run`: a run as it is now. The answer to `command_run` and `command_stop`; an event when a run starts, has new output (joined to at most four a second) and ends |
| `command_read` | C→H | `session_id`, `run_id`, `from` → `command_text{re}` |
| `command_text` | H→C | `re`, `run_id`, `from`, `text`, `next`: a part of the output, at most 64 KiB |

**A run:**

```json
{"run_id":"…","device_id":"…","text":"cargo test","started_at":1798000000000,
 "ended_at":null,"elapsed_ms":41000,"state":"running","exit_code":null,"size":51234}
```

| field | value |
|---|---|
| `device_id` | the device it came from |
| `state` | `running`; `exited`, it ended by itself; `stopped`; `timed_out`, after 30 minutes in which the machine was awake; `failed`, it couldn't be started |
| `exit_code` | 0 to 255 with `exited`, else `null` |
| `elapsed_ms` | how long it has run, or took, by the same clock of the host as a statement's age. An app counts on from it, since its own clock and the host's may differ |
| `started_at`, `ended_at` | the host's clock, only for the time of day. `ended_at` is `null` exactly while the run runs |
| `size` | how many bytes of output there were so far |

**The output is fetched, not pushed.** An event only says that `size` grew, and
the app reads what it shows.

- `from`, `next` and `size` count bytes of UTF-8 in the whole output. A text is
  always cut between two characters, also at both edges of a part left out.
  `next` is `from` and the text's bytes. The app asks with `next` until it
  equals `size`, or until a `text` is empty: then there is no more before the
  run's next event.
- The host keeps the first 128 KiB and the last 128 KiB of a run. When the
  answer's `from` is higher than the one asked for, the bytes between were left
  out, and the app says so in that place.
- The text has no colour codes and no control characters but line feed and tab.
  Both streams are in one, in the order they came. The value of a credential is
  replaced as in any output Atem relays.

**No doubt whether it ran.** The same statement twice on one connection starts
nothing, also when the first was refused (`busy`, say). After a lost connection
the app sends `command_open` again and takes the list as the truth: its run is in
it, or it never started and never will. For the host may still hold the old
connection, with a statement on its way: a device's `command_open` on a newer
connection ends statements on all its earlier ones (`stale_target`). Only when
the host restarted meanwhile (another `runtime_gen`) the app can't know, and says
so.

**What is refused.**

| code | detail | when |
|---|---|---|
| `forbidden` | `needs control`, `needs manage` | the device lacks the right |
| `forbidden` | | a service or a browser grant asked |
| `forbidden` | `commands are off on this host` | the switch is off; for every request but `commands_set` |
| `forbidden` | `the signature doesn't fit` | the signature, the signer, the account, the host or the channel isn't right, the signer's key isn't P-256, or the list is frozen |
| `busy` | `a command runs already` | one at a time in a session |
| `busy` | `the switch can't be stored` | the host couldn't write its switch. One turned off is off all the same, until the host's runtime ends |
| `busy` | | 64 requests wait already. Only `command_open` and `command_read` get this: what stops a command and every verified statement always have a place |
| `stale_target` | `confirmed too long ago` | the statement came more than 5 minutes after its `age_ms` |
| `stale_target` | `its time doesn't fit` | its `age_ms` is more than 30 seconds ahead of the host's count |
| `stale_target` | | the session's process is another one; there is no such run, or no longer; the statement was refused before; or the device has sent `command_open` on a newer connection |
| `request_id_reused` | | the `run_id` was used for another statement, on this connection or of a run the host still has, or this `on` came before, also when it was refused then (one that is too old or on an earlier connection gets `stale_target`) |
| `unknown_session`, `session_closed` | | as for a prompt |
| `invalid_request` | the reader's reason, or the field | the message or the statement breaks a rule, or `from` is above `size` |

**`!` in the chat.** A prompt whose first character that isn't blank is `!` is a
shell command that the agent runs, as if typed at its terminal, and whose output
the agent reads. Blank is what shows nothing: white space, any format character
(Cf), any other default-ignorable character (variation selectors among them) and
U+2800. An app asks the shared core (`is_chat_command`), so that it shows the
look of a command exactly where the host sees one. A `!` command has no message
of its own: it is a §6 `submit` of kind `prompt`, with the statement in the
payload, beside `text`:

```json
{"kind":"prompt","payload":{"text":"!cargo test",
 "command":{"statement":"…","signature":"…"}}}
```

`statement` (of kind `chat`) and `signature` are standard base64. The payload
digest covers both. The decoder takes `command` only as these two strings and
only in a prompt (`unsupported_version` otherwise).

What differs from a run:

- **Who may.** A native member with `control`, which signs every one. A service or
  a browser grant with all five of `prompt`, `interrupt`, `stop`, `launch` and
  `approval` has nobody to ask, and sends the prompt alone; with a `command` it
  is refused (`the signature doesn't fit`). Neither while the switch is off.
  Messages of other agents, tasks and host work never start one.
- **Who sees it.** Whoever sees the chat sees the command and its output there, as
  in the terminal, also a service with `view` alone. (What a run of the CMD tab
  printed goes only to own devices with `control`.)
- **The text** follows the rules above, and three more: it starts with `!`,
  something that isn't blank follows, and it is one line. The app leaves out the
  spaces, tabs and line feeds around it before it shows and signs it. The host
  changes nothing: a text with a blank before its `!` is refused, never given to
  the agent as an ordinary message, since an agent may run such a one by itself.
- **The host's check** has the first four steps above, and its reader takes a
  statement of kind `chat` only. Then the statement's `run_id` is the submit's
  `request_id`, its session and process are those of the binding, and its `text`
  is the prompt byte for byte; else `the signature doesn't fit`. Its age, and the
  older connection that stays ended, count as for a run (step 6).
- **An id works once.** It is used up by every submit whose statement has passed
  the first four steps, whatever the answer was: `lease_held`, `stale_lease` and
  `busy` too, and also when a refusal of the table below (the switch is off,
  `files`, `deliver`) is the one that is told. Not by one for a session that the
  host doesn't know (`unknown_session`). One that was accepted gets its receipt
  again (§6).
- **The lease** is needed as for any prompt: the one held, `acquire`, or
  `takeover` with `expected_controller` (§F).
- **Its receipt** (§6) is `completed` once the agent took the command, and says
  nothing of its end. `rejected`: it never ran, and never will. `outcome_unknown`:
  it may have. The words are in [../agent-chat-api.md](../agent-chat-api.md) §3.8.
- **It never waits**, on no side: a confirmed command must not run an hour later.
  So it has no `deliver`, and the app asks for the confirmation only while the
  agent is `ready`.
- **Only in this form.** chat-v1's text `submit` has no `command`, so a device's
  `!` in it is refused for its missing confirmation. A device sends every `!`
  command as the session-v1 `submit` above, also in an app that sends its other
  messages through chat-v1.

A refusal comes before anything is typed, as an error; there is no receipt, and
no lease moves. The first that applies is told: those of this table in its order,
then the statement's, then the lease's, then the ones about the agent. The client
core sends none that it can tell is refused: a device's that breaks a line of the
table but the first or whose statement doesn't say it, and one of a service or a
browser grant that lacks a permission or carries a `command`. It says so with the
same words.

| code | detail | when |
|---|---|---|
| `forbidden` | `commands are off on this host` | the switch is off |
| `forbidden` | `a ! command needs all five permissions` | a service or a browser grant lacks one |
| `invalid_request` | `a ! command needs its confirmation` | a native member sent no `command` |
| `invalid_request` | the text's problem, as for a run | |
| `invalid_request` | `a ! command starts with the !` | something stands before it, if only a blank; or a `command` came with another text |
| `invalid_request` | `a ! command is empty` | nothing but blanks after the `!` |
| `invalid_request` | `a command is one line` | it has a line feed |
| `invalid_request` | `a ! command takes no files` | `files` beside it |
| `invalid_request` | `a ! command never waits` | `deliver` beside it |

The statement's are those of "What is refused" (`the signature doesn't fit`, its
age, the reader's reason, `the statement's kind isn't chat`). A device without
`control` gets `forbidden` without a detail, as for any prompt. The ones about
the agent are `busy`, as for a `/` command; a working agent refuses it too. With
the chat gone (its hooks are off, say) nothing about the agent is known: the
command is accepted, takes the lease, and is then `rejected`. To try again takes
a new `request_id`, a new statement and a new confirmation.

**After a lost connection** the app sends `command_open` on the new one first,
and then `receipt_query` for a `!` command that got no answer. From the
`command_open` on, the host runs nothing that still arrives over the older
connection. It sees to that before it reads the next message of any connection,
also when it refuses the `command_open`; one that it can't read, or of a device
without `control`, does nothing. So an app may send both right after each other,
and "no receipt" then means that the command never ran and never will. Only then
the app may ask the person again. In another order the command could be held
up on the old connection and run beside its repetition.

**On the host.**

- The user's login shell runs `text` with `-lc`, in the session's folder, with
  the environment of an ordinary terminal and nothing of the agent's session in
  it. It has no input and no terminal.
- Its shell leads a session (`setsid`) of its own. Stop, and the 30 minutes, send
  every process of that session TERM and three seconds later KILL. A program that
  starts a session of its own goes on. A run is over when its shell ended and its
  output is closed.
- Closing the agent's session stops its command. A restart of Atem's runtime ends
  it, unless it is the command that asked for the restart, which goes on. Losing
  the connection doesn't. What a runtime that was killed left, the next one ends
  before it takes a command.
- Turning the switch off stops what runs. A device that loses `control` loses
  its channel (R9.8) and can start nothing more; what it started goes on, and
  another device can stop it.
- A device list that freezes closes the channels. What runs goes on until it
  ends or the 30 minutes are over.
- The switch is state of the host, in no file the owner edits. A new pairing
  turns it off. `atem config show` shows it, and `atem config set commands off`
  turns it off; nothing on the host turns it on.
- Runs are in memory only. The log has a run's id, the device and how it ended,
  never the command or its output.

In the shared core: `atem_client::commands` (the statement, its reader, the
app's request and the host's `verify_command`, `Command::check_age` and
`check_rights`; for the chat `is_chat_command`, `check_chat_text` and
`verify_chat_command`),
`atem_client::session::commands` (the messages, and `read_chat_command`),
`principal::Need::Command`, and the connection's requests and sends
(`connect::Attached`, for the chat `chat_command_request` and
`submit_chat_command`). A connection hands the host's four messages up as
`session` `Family` events, which the bindings' `command_message_read` reads
(atem-client-bindings.md "Commands of the owner").

Vectors: `session/commands-v1.json` (written by
`scripts/gen-command-vectors.py`), over the credentials vectors' device list:
statements read, signed and verified; the ones the reader refuses, the builder
refuses and the host refuses; which texts are `!` commands, and their statements
against their submits;
texts with their problem, or none; ages; and every message read, or refused with
the field that breaks its rule. The submits of `!` commands, with the first rule
each breaks: `session/submit-v1.json`. Tests: the core's
`tests/commands.rs`, `tests/session_submit.rs` and `client_e2e.rs`'s
`commands_ops`, the FFI's
`tests/commands.rs` and `tests/no_lock_during_signing.rs`, the Swift, Kotlin and
JS conformance suites, and `scripts/check-r9-vectors.py`.
