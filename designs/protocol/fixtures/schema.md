# Fixture format (atem-session v1, r7.3)

One scenario per `*.json` file; `digest-vectors.json` holds the canonical-digest
known-answer vectors (`vectors`: payload → canonical string → sha256;
`must_reject`: raw JSON (`payload_json`) or bytes (`payload_hex`) a parser must
refuse before canonicalising).

Scenario: `{name, side?, setup, steps, note?}`. `side` is `host` (default: run
against a host implementation with fake clients) or `client` (run a client
implementation; the fixture plays the host with `deliver_to_client`).

`setup`:

- `host`: `{account_id, atem_device_id, host_trust_gen, runtime_gen, runtime_epoch}` — the host's own context.
- `sessions[]`: `{session_id, process_gen, chat?}`.
- `clients[]`: `{name, attachment_gen, permissions, client_kind, holds_lease_epoch?}` — the client's authenticated identity, permissions and connection mode, set by the harness (never derived from message fields).

Host scenarios start with every client already welcomed: the harness connects
and welcomes each client before step 0 (see "r8 fixture rules and r9
transport" for how each runner does it); `reconnect` does the same on the new
attachment. With
`holds_lease_epoch: n` the harness then sends a real `acquire` for the
scenario's only session and requires a `lease` at epoch `n`. None of these
setup messages is visible to the steps.

`steps[]`, in order, on a deterministic monotonic clock starting at 0 ms:

| step | meaning |
|---|---|
| `{"send": client, "json": msg}` | client sends `msg` to the host (send time = current clock) |
| `{"expect": client, "type"?: t, "match": {path: value}, "capture"?: {name: path}}` | takes that client's next message of envelope type `t` (when given) and op `match.op` (when given); messages of other types/ops stay queued for later `expect`s. The taken message must match every path (dotted paths into `data`, array indexes as numbers, `#` for an array's length: `receipts.#`; a path that doesn't exist never matches, not even `null`), else the step fails. With neither `type` nor `op` it takes the very next message. `capture` stores values for later steps, referenced in any string as `${name}` |
| `{"expect_all": {…}}` | `expect` with that `match` for every client |
| `{"expect_none": client, "for_ms": n}` | nothing of any type is queued for that client after the clock advances n |
| `{"advance_ms": n, "timers"?: bool}` | advance the clock; timers may fire. With `"timers": false` only the clock moves: the host gets no tick and sees the new time only with the next message, write check or event (expiry must still hold: `now >= deadline`) |
| `{"hold": {"to": client, "op": op}}` / `{"deliver": "held"}` | delay the next matching host→client message, deliver it later (reordering) |
| `{"deliver_to_client": client, "json": msg}` | client-side fixtures: the host's message arrives now |
| `{"disconnect": client}`, `{"resume": client, "attachment_gen": uuid}` | transport events |
| `{"local_input": session_id, "bytes": base64}` | local terminal input on the host |
| `{"crash_worker": session_id}`, `{"restart_runtime": {"runtime_gen": uuid, "runtime_epoch": n}}` | failures |
| `{"fail_next_fsync": true}`, `{"change_trust_gen": n}` | durability and trust events |
| `{"fail_next_pty_enqueue": true}` | the next dispatch fails before any byte reaches the PTY |
| `{"fail_next_pty_write_after_partial": true}` | the next dispatch's writer fails after possibly writing some bytes |
| `{"reconnect": client, "attachment_gen": uuid}` | a new attachment for the same client (no resume) |
| `{"close_session": session_id}` | the runtime closes the session (it no longer accepts work; the process may still run) |
| `{"turn_complete": session_id, "turn_id": t}` | the provider reports that the session's executing prompt's turn `t` ended |
| `{"hold_pty_writes": true}` / `{"flush_pty_writes": true}` | remote terminal writes queue at the PTY writer / the writer writes them now, each re-checked at the write boundary at the current clock (dropped ones count as `pty_writes_dropped`) |
| `{"open_approval": session_id, "tool": t, "summary": s, "always_rules"?: [{rule_id, label, scope}]}` | the agent asks a permission prompt the runtime offers remotely (r7 §6a); the host opens an approval for the session's current process whoever holds the lease, or nobody (r7 §6a; at most 16 pending), and sends `approval_request` to every attachment with `control` subscribed by `list` (view-only ones get nothing). Capture its id from the `approval_request` |
| `{"close_approval": approval_id, "reason": r}` | the runtime saw the prompt end without the remote answer (`answered_terminal`, `interrupted`, `timed_out`, `process_ended`) |
| `{"approval_applied": approval_id, "ok": bool}` | the agent's report on a handed-over decision: applied (`completed`) or not known to be (`outcome_unknown`) |
| `{"approval_rules": session_id, "rules": [{rule_id, label, scope}]}` | the runtime reports the session's active Atem session rules (r7.2); a revoke the host dispatches is answered at once by the harness: the rule is dropped (the receipt completes) and the rules left are reported |
| `{"assert": {…}}` | host counters: `dispatch_attempts` (every dispatch the host started, including ones refused before any effect), `dispatches` (dispatches that reached the PTY/agent: attempts minus those that failed with no effect), `pty_bytes_written` (a number or `"unknown"`), `pty_writes` (terminal input written, split as `pty_writes_local`/`pty_writes_remote`; dispatches are counted separately), `pty_writes_dropped` (remote chunks refused at the write boundary), `resizes`, `stops`, `lease_holder`, `receipts_visible: {client: n}`; approvals: `approval_decisions` (every decision handed to the agent, in order: `[{approval_id, decision, rule_id?, message?}]`; an approval hand-off also counts as a dispatch), `approvals_pending` (on the only session), `approvals_released` (approvals the host closed itself, answered "no decision"), `rule_revokes` (rule ids the runtime was asked to revoke, in order; a revoke also counts as a dispatch) |
| `{"assert_client": {…}}` | client state: `controls`, `deadline_ms`, `registry` (ids), `registry_state`, `runtime_epoch`, `seq`, `sent_list`, `input_enabled`, `approvals` (pending approval ids) |

A host scenario fails if, after its last step, any client still has a queued
(unexpected) message or a held message was never delivered: every message the
host sends must be expected.

**Descriptor updates for `session.last_message`.** The scenarios predate `session.last_message` (session-v1 §4). A host that lists it sends an attachment a `session_changed` whenever that attachment's own `last_message` of a session changes, and no scenario expects those. A host runner keeps, for each client's current attachment, each session's descriptor as last delivered (from the latest `sessions` and every `session_changed` after it) and the `seq` of the last registry message delivered. It treats a `session_changed` as never sent when, and only when, all of these hold:

1. its descriptor equals the kept one for that session in every field but `last_message`;
2. its `last_message` differs from the kept one's (present against absent counts as a difference);
3. its `seq` is exactly one above the previous registry message's on that attachment, before any lowering.

Such an update still becomes the kept descriptor. Every later `sessions` and `session_changed` on that attachment has its `seq` lowered by the number of updates so dropped, so the scenario's `seq`s read as written. A new attachment (`reconnect`, `resume`, a new r9 channel) starts with nothing kept and nothing dropped. Nothing else is dropped:

- a `session_changed` identical to the kept descriptor, `last_message` included, stays queued and must be expected (an unchanged resend is a host defect this rule must not hide);
- so must one that changes any other field (`match` names only the paths it checks, so its `last_message` isn't compared);
- a registry message out of sequence fails the scenario, as before.

Client-side scenarios are unaffected: the fixture plays the host and sends no `last_message`. `last_message` itself is checked by `session/descriptors-v1.json` and the hosts' own tests, not by these scenarios.

Negative scenarios assert the error and the absence of side effects
(writes, resizes, stops, dispatch, disclosure, resurrection).

Wire messages in fixtures are complete: every documented required field is present (e.g. full session descriptors). Decoders must parse them with the real wire types.

Expiry is `now >= deadline` everywhere.

The approval fixtures (`approval-*.json`) run in the core harness; the
real-runtime runner lists them as not run until the runtime opens approvals
from the agents' permission hooks.
`approval-rule-revoke-*` needs session rules, which only a Codex session's
`allow_always` creates: the real-runtime runner (whose agent is Claude)
lists it as not run.

## r8 fixture rules and r9 transport

`r8-*.json` scenarios carry `"requires": "r8"` and exercise r8 in
`../atem-session-v1.md` (appendix "r8"). Both runners
(`src/session_protocol/fixtures.rs`, `tests/runtime_fixtures_binary.rs`)
gate each one on the host work it needs (`R8_FIXTURE_NEEDS` in
`src/session_protocol/revision.rs`); every r8 feature and the §H/§I work
are implemented, so the core runner runs all of them but the four admission
scenarios below (the host's outer admission and the client's, both retired).
The real-runtime
runner reports the ones it can't express as NOT RUN with the reason (more
than one client, journal faults, `chat_evict`, `worker_gap`, …); see
`../README.md` for where they run.

- The in-process core harness creates fixture attachments through
  `SessionHost::welcome_r9` for the modeled principal. The real-runtime
  runner pins a device list and establishes a native `atem-ch1` channel
  with revision 9 `hello`/`welcome`. In the core harness `reconnect` and
  `resume` create a fresh attachment for the same principal; the
  real-runtime runner's `reconnect` opens a fresh channel, and it doesn't
  run `resume` (no fixture uses it). The r8 session, chat and terminal
  fixtures exercise the operations carried inside that channel. Both host
  runners report
  `r8-hello-without-revision-8-is-refused-before-any-attachment` and
  `second-hello-replaces-the-attachment` as NOT RUN (retired outer
  admission). A client with `clients[].welcome: false` is connected and
  never welcomed (only the first of those uses it). The fixture files
  remain historical. A core-harness attachment exercises the host state
  machine; the real-runtime runner supplies the encrypted-handshake
  evidence.
- The client side's r8 revision admission (atem-client's
  `AdmissionClient`) is retired too: an r9 client reads the channel's
  welcome. The core runner reports
  `r8-client-refuses-a-host-without-revision-8` and
  `r8-client-enables-only-advertised-features` as NOT RUN (they exercised
  only that admission); the other client scenarios run against the
  registry, lease and chat machines, where a client `hello` starts a new
  attachment and a `welcome` is that attachment's.
- Each client `name` models one authenticated principal (§H). In the
  core harness, `reconnect`, `resume` and `set_permissions` preserve that
  principal across changes of `attachment_gen`.
  On a live host the channel's authenticated identity supplies the principal.
  After `restart_runtime`, `crash_runtime` or
  `crash_after_accepted` the host's start is the current clock (§H's 60 s
  confirmation window).
- In an r8 scenario `restart_runtime` is an orderly stop and start: the
  host writes its clean-close record (§H) when its journal is healthy,
  and none when the journal is halted. `crash_runtime` and
  `crash_after_accepted` never write one. The clean-close write is not a
  journal append counted by `fail_next_fsync`/`fail_fsync_of`.

| step (r8) | meaning |
|---|---|
| `{"chat_history": session_id, "messages": [message]}` | the session's retained chat history before any step reads it (complete chat-v1 message bodies, oldest first) |
| `{"chat_message": session_id, "message": message}` | the agent produced a message, new or a whole replacement of one with the same `messageId` |
| `{"chat_evict": session_id, "count": n}` | retention evicted the oldest `n` messages (`oldest_retained` moves, `truncated` becomes true) |
| `{"chat_turn": session_id, "turn_id": t, "request_id"?: r, "origin": o, "assistant_messages": n, "text_bytes": b, "escape"?: "control"}` | one turn arrives live: a user message `<t>-u` (origin `o`, `requestId` `r` when given) and `n` assistant messages `<t>-a-0001`…, each one text part of `b` bytes; `escape: "control"` fills the text with U+0001 (6 bytes once JSON-escaped), else `x` |
| `{"worker_gap": session_id, "dropped": [id], "recoverable": [id], "delivered_after": [message]}` | the worker's backlog dropped `dropped`, then delivered `delivered_after` with `gap > 0`; the host's reload of the worker's history finds only `recoverable` (the rest is gone from the worker too) |
| `{"open_approval": …, "turn_id": t}` | as before; `turn_id` is the card's `turnId` |
| `{"expect_live": client, "message_ids": [id], "sequence_from": n}` | takes that many chat `message`s (no `history`), with those ids in order and consecutive sequences from `n` |
| `{"recover": client, "request": msg, "message_ids": [id], "min_pages": n, "max_count": c, "max_content_bytes": b, "max_wire_bytes": w, "end": {path: value}}` | sends `request` (a chat `history` or `open`), takes its page (`opened` first for an `open`; `message{history:true}`s then `history_end`), and while `page.end` is false sends `history{next}` with the same binding and conversation (page id `<page_id>-2`, `<page_id>-3`, …; `open-2`, `open-3`, … after an `open`, which has no `page_id`) and takes the next page. Every page: consecutive sequences, ≤ `c` messages, ≤ `b` content bytes, ≤ `w` serialized bytes (the sum of its envelopes), and no `end: true` before the last. Newest-first selections are reassembled oldest first. The messages taken equal `message_ids` exactly (no gap, no duplicate); the last `history_end` matches `end`; at least `n` pages |
| `{"client_try": client, "json": msg, "refused": text}` | client side: the client is asked to send `msg` and must refuse locally with that reason (nothing is sent); retired with the client's r8 admission (only its NOT RUN scenario uses it) |
| `{"client_open_chat": client, "conversation": id, "session_id": s}` | client side: the client opens a chat (its `open` is consumed by the fixture) |
| `{"drop": {"to": client, "op": op}}` | the next matching host→client message is lost in transit: never delivered and not expected (repeat the step to lose several) |
| `{"set_permissions": client, "permissions": [p], "attachment_gen": uuid}` | the client's principal re-authenticates with these permissions on a new attachment, whether or not its old one is still live (after `disconnect` too). Losing `control` follows §H: the fence is written, live attachments are fenced, a lease held by any of its attachments is revoked (`lease_changed{revoked}` to the other viewers) and its `accepted` work not yet executing, from any of its attachments, is rejected (`control revoked`); then the harness welcomes the new attachment. The permissions stay with the principal: later `reconnect`s use them |
| `{"fail_next_fsync": true, "undo_fails"?: true}` | r8 (§I; for a revocation's writes §H, "A failed revocation write"): the next journal append fails and the journal halts until `restart_runtime` (every session request but `hello` is `busy`); its rollback succeeds (nothing of it is on disk) unless `undo_fails`, which leaves the record on disk (the worst case). The refusal list write succeeds |
| `{"fail_fsync_of": n}` | as `fail_next_fsync` for the `n`-th next journal append (1 = the next one); the earlier ones succeed |
| `{"crash_after_accepted": {"runtime_gen": uuid, "runtime_epoch": n}}` | the next `accepted` record becomes durable, then the runtime crashes before acting on it (no lease change, no reply, no other message) and restarts with these values, as `crash_runtime` |
| `{"crash_runtime": {"runtime_gen": uuid, "runtime_epoch": n}}` | the runtime is killed (no clean close) and restarts with these values; workers survive and are adopted; every link drops and clients `reconnect` |
| `{"replace_process": session_id, "process_gen": uuid}` | the agent process is replaced (restart/resume) with a new `process_gen` (`SessionHost::replace_process`) |

Send and approval scenarios (`r8-send-*`, `r8-approval-*`, and the other
§F fixtures listed below): the setup `welcome` must advertise
`chat.send_acquire` and `approval.lease_free`. A `local_input` whose bytes
end without CR/LF leaves unsent terminal input, so every prompt dispatched
afterwards is refused by the adapter's draft check (`rejected`, detail `the
terminal has unsent input; finish or clear it there`). A `receipts` reply
lists receipts in the order of `request_ids` (unrecorded ids are omitted).

New `assert` keys (r8): `journal_halted` (the journal refuses
appends until a restart, §I), `attachments` (live attachments on the host),
`chat_opens` / `chat_closes` (`opened` / `close` the host sent, all
conversations), `chat_conversations` (open conversations).

New `assert_client` keys (r8): `admitted` (the welcome passed the
revision check), `revision`, `features_enabled` (advertised features the
client knows and enabled), `lookup_enabled`, `coverage_enabled`,
`chat_enabled` (these six retired with the client's r8 admission: only its
NOT RUN scenarios use them), `chat_loaded` (a `history_end` arrived), `chat_truncated`,
`chat_messages` (ids in timeline order), `chat_reopens` (opens the client
sent after the first), `sent` (messages sent since the last check).

The `pushes` assertions in historical approval fixtures describe the core
model's approval and resolution effects. The real-runtime runner reports
those assertions individually as `NOT EXPRESSIBLE` and checks the other
steps in each runnable scenario. For delivery of sealed approval hints
on a live host, see the R9.9 push fixtures.

The r8 scenarios:

| fixture | side | checks |
|---|---|---|
| `r8-hello-without-revision-8-is-refused-before-any-attachment` | host | r7/missing/other revision refused `unsupported_version` before any attachment or session work (NOT RUN: retired outer admission) |
| `r8-client-refuses-a-host-without-revision-8` | client | r8 client against an older host: no attachment, no feature (NOT RUN: retired client admission) |
| `r8-client-enables-only-advertised-features` | client | a missing required feature is never used (NOT RUN: retired client admission) |
| `r8-open-with-before-is-refused` | host | `open.before` refused explicitly, never read as a newest-page open |
| `r8-history-page-and-live-events-share-one-ordered-stream` | host | page snapshot and enqueue are one step in the sequenced stream |
| `r8-long-turn-is-recovered-in-bounded-pages` | host | > 50 messages / > 256 KiB / escaping overhead, bounded pages, `next` |
| `r8-truncated-history-reopens-once-then-stays-live` | host | truncation is persistent information, no reset |
| `r8-client-shows-truncation-and-resyncs-only-on-a-sequence-gap` | client | no reopen loop; resync on a real sequence gap |
| `r8-backlog-hole-is-reported-not-reopened` | host | worker backlog gap: reload, then a persistent hole (changes #75's error + close) |
| `r8-receipt-result-bounds-reply-message-ids` | host | `reply_message_ids` ≤ 32 + `more`, rest by `history{request_id}` |
| `r8-history-selectors-are-exclusive-and-validated` | host | exactly one selector; formats and lengths |
| `r8-stale-or-foreign-next-token-is-stale-target` | host | `next` bound to its context; evicted turn `unavailable`, partly evicted `partial` |
| `r8-send-acquires-an-unowned-session` | host | §F: unowned → acquire + accept in one operation; `lease` on the reply, `granted` to viewers; chat-v1 Send under the own lease |
| `r8-send-under-the-own-lease-checks-the-epoch` | host | ordinary submit checks `lease_epoch`; acquiring Send by the holder: same epoch, deadline not extended |
| `r8-send-refused-while-another-holds-then-takeover` | host | `lease_held{controller}`, nothing runs; confirmed `takeover` with the same `request_id` takes over atomically |
| `r8-two-simultaneous-sends-acquire-once` | host | first admitted acquires; second `lease_held`, nothing recorded |
| `r8-ownership-is-checked-at-admission-not-as-displayed` | host | ownership changed after display: refused; holder gone before the takeover: plain grant |
| `r8-local-input-wins-over-a-send` | host | local input revokes the Send's lease; queued prompt refused by the draft check |
| `r8-stale-takeover-confirmation-is-refused` | host | `expected_controller` no longer the holder → `lease_held`, no takeover |
| `r8-duplicate-send-never-reacquires-or-replays` | host | duplicates (any flags) return the receipt; no acquire, takeover or rerun; delayed receipt |
| `r8-disconnect-right-after-acceptance` | host | replies lost, work runs, lease expires; receipt query then duplicate on a new attachment |
| `r8-failed-persistence-changes-no-lease` | host | §I: failed admission write: `busy`, no grant, nothing runs, journal halted (same-id retry `busy`); after the restart the id is `rejected` "acceptance not confirmed" and not re-admitted; a new id is admitted |
| `r8-double-write-failure-takeover-never-runs` | host | §I: confirmed takeover while c1 holds; write and rollback fail: `busy`, c1 keeps the lease; after the restart `rejected`, never executed, same id returns it |
| `r8-crash-after-durable-acceptance-grants-no-lease` | host | §I.4: durable accepted, crash before the grant: no lease; `rejected` "authorization history unknown" at the restart, never dispatched; duplicate returns the receipt |
| `r8-expired-lease-is-checked-at-admission` | host | expiry at admission without a timer; old epoch stale |
| `r8-revoked-control-refuses-the-send-and-its-queued-prompt` | host | lost `control`: lease revoked, queued prompt rejected, Send `forbidden` |
| `r8-revoked-control-fences-work-across-reconnect-and-restart` | host | §H: same-permission reconnect keeps queued work; view-only re-authentication after disconnect rejects work of the gone attachment; regaining control or a restart doesn't revive it |
| `r8-control-fence-holds-when-a-rejection-write-fails` | host | §H: fence durable, rejection write fails: halted, nothing dispatched; no clean close, so recovery rejects the work (`authorization history unknown`) |
| `r8-failed-fence-write-rejects-queued-work-at-once` | host | §H: the fence write fails: lease revoked and the principal's queued work rejected in memory at once, halted, nothing dispatched after; restart: `authorization history unknown` |
| `r8-failed-fence-write-then-control-restored-never-runs` | host | §H (r4 trace): the fence write fails (rollback succeeds, then in a second cycle rollback fails), restart, control restored before confirmation: the queued request is `rejected` "authorization history unknown" and never dispatched |
| `r8-crash-rejects-queued-work-whose-history-is-unknown` | host | §H rule 2: crash with queued work, principal back with control at once: `rejected` "authorization history unknown"; same id returns it, a new id is admitted |
| `r8-clean-close-runs-queued-work-once-its-principal-is-confirmed` | host | §H rule 3: after a clean close queued work waits for its principal (not another one) and runs once, no lease |
| `r8-recovered-work-needs-its-principal-confirmed` | host | §H rule 3: after a clean close recovered work waits for its principal; not confirmed by 60 s → `control not confirmed` |
| `r8-delayed-send-reply-does-not-regrant-lost-control` | host | §F: the admitting receipt delayed past local input or a takeover grants nothing; its epoch is `stale_lease` |
| `r8-client-delayed-send-reply-never-restores-control` | client | §F reply rule: a late `lease` after local input, takeover, attachment replacement or local expiry is not applied; a timely one is |
| `r8-process-replaced-before-dispatch` | host | queued Send rejected on replacement; old `process_gen` `stale_target`; new one acquires |
| `r8-send-acquire-wire-rules` | host | field rules → `invalid_request`; `interrupt`/`stop`/`approval_rule_revoke` can't acquire |
| `r8-approval-answer-by-a-non-holder-leaves-the-lease` | host | §G: non-holder answers (no epoch, a foreign epoch), lease unchanged; view-only `forbidden` |
| `r8-approval-answer-keeps-the-holders-deadline` | host | §G at t = 6000/9000: holder and non-holder answers keep the deadline (repeat acquire: `ms_left` 6000), queued input written, expiry at 15000; answer with no holder grants nothing |
| `r8-approval-answer-with-acquire-is-refused` | host | `acquire` (payload or submit) → `unsupported_version`, no effect |
| `r8-approval-answers-crossing-first-wins` | host | holder and non-holder cross: first admitted wins, second `stale_target` |
| `r8-approval-answer-to-a-closed-request-is-stale-target` | host | terminal-answered, timed-out and already-answered requests → `stale_target` |
| `r8-approval-opens-without-a-lease-holder` | host | §G (replaces r7 `approval-opens-without-a-lease-holder`): opened and pushed with nobody holding the lease; answered without it, nothing granted, push resolved |
| `r8-approval-stays-pending-when-the-lease-ends` | host | §G (replaces the r7 fixture of that name): expiry closes nothing; an answer with the expired epoch is admitted (the epoch is ignored), nothing granted |
| `r8-approval-late-answer-after-push-resolved-is-stale-target` | host | §G: after the terminal answers the approval, a late answer without the lease gets `stale_target` and records no receipt. The core fixture also checks the historical `push_resolved{answered_terminal}` effect. |
| `r8-approval-survives-takeover` | host | §G (replaces r7 `approval-survives-takeover`): a takeover keeps the approval pending; the old holder's stale-epoch answer is admitted and wins, the new holder's is `stale_target`, the lease stays the new holder's |
| `r8-approval-card-carries-the-close-reason` | host | `approval.card_reason`: a pending card has no `reason`; the final card carries the `approval_closed` reason: remote answer (`allowed`, `answered_remote`), the agent's own dialog (`answered_terminal`), an interrupt (`closed`, `interrupted`) |

Astation's API-level merge fixture (a delayed HTTP page against newer SSE
versions) is Astation's; the host side of it is
`r8-history-page-and-live-events-share-one-ordered-stream`.

## r9 fixtures

`r9-*.json` files carry `"requires": "r9"` and exercise appendix "r9" of
`../atem-session-v1.md`, implemented by Atem. They run in
`crates/atem-client`'s tests (vectors, client and relay sides) and in
Atem's `tests/r9_runner` (host side, against the real runtime; see `../README.md`). The r8
runners report every one as NOT RUN ("requires r9 …",
`revision::R9_NOT_RUN`) and only check that it parses, is named after its
file and has a known `kind`. The steps below are the contract for the r9
harnesses.

`kind: "vectors"` — known-answer values computed with this crate's own
dependencies (`p256`, `ed25519-dalek`, `x25519-dalek`, `hkdf`,
`chacha20poly1305`, `hpke`) and the repo's `enc`/`jcs`, and cross-checked
with an independent implementation (Python `cryptography`:
`python3 -I scripts/check-r9-vectors.py designs/protocol/fixtures`, which
recomputes and verifies the cryptographic values of `r9-vectors-keys`,
`r9-vectors-membership-log`, `r9-vectors-host-work-control`,
`r9-vectors-push-hint`, `r9-vectors-delegated-wire`,
`r9-vectors-host-envelope`, `r9-vectors-native-envelope`,
`r9-vectors-station-calls`, `r9-vectors-mailbox-calls`,
`r9-vectors-verifier-report`,
`r9-vectors-signer-report` and `r9-vectors-station-binding` today, one
checker per file, and exits non-zero on a mismatch; it derives no verdict
but the verifier reports', the signer reports' and the Station binding
proofs' (every challenge's reading, every report's code in the agreed
order or a proof's in Atem's proposed order, or its verified fields, the signer reports' exported records
with a control-record reader of its own and their set hashes, the
builder's bodies and refusals, the immutable request's finishes, and
Astation's posted binding examples: their digests and both signatures), the
host-envelope checks', the native-envelope checks' (every verdict, claim,
standing and recipient, from the bytes and the replayed device list), the
Station calls' (every text's verdict and refusal code), which it recomputes
from the bytes, the device list and the control vectors, the mailbox calls'
(every text's refusal code, and every scenario event's outcome, answer and
state, from a model of the Station's mailbox written there from
host-work-v1 §11.5), and the control vectors' bound (the evicted ids, the
floor, the final order and every possible replay, from the steps alone,
and O1: each hold's time and every release that reaches the signed-time
rule);
the other files' `expect` and refusal reasons are checked by
`crates/atem-client/tests/vectors.rs` and the binding conformance suites).
(Amended for step 4, **agreed with Astation (2026-11-13, #120 comment 6848326392)**: the Station calls' checker, the
control vectors' bound derivation, their parts checks, and that each
`why` is a code of its kind present exactly when due; the exact code is
pinned by the Rust runner and the suites. **For Astation's sign-off**,
amended for step 4: the O1 derivation and its coverage, each effect's
`why` (O5), the Station calls' typed reasons and `why_codes`.)
Test keys:
secret = SHA-256(enc(["atem-r9-test-key", label])) (`r9-vectors-keys`).
Hex fields end in `_hex`; wire objects use base64url without padding.
Every implementation must reproduce every value; `valid: false` entries
and `negative`/`invalid` cases must be refused for the stated reason.

| file | contents |
|---|---|
| `r9-vectors-keys` | every test key (P-256, Ed25519, X25519 secrets and publics), the Recovery Kit `R` and `kit_tag`, and the substitute chain's `host-evil` and `K-evil`; for the planned device-list actions, `host-b`, host keys of later trust generations (`host-a-gen-2`, `host-a-gen-3`, `host-b-gen-2`: generation 1 is under the host's own name) and host encryption keys (`host-a-enc-1`…`3`, `host-b-enc-1`, and `host-b-enc-2` for the host-envelope vectors' rotation of host-b; an `enc` part, X25519); for the verifier reports, `dev-desk`, a native member with an Ed25519 `auth_key`; for the control vectors, `svc-other`, a second service's Ed25519 `auth_key`; each note naming its label |
| `r9-vectors-encoding` | `enc`, `u64`, `jcs`, a P-256 low-S signature and its refused high-S twin, an Ed25519 signature |
| `r9-vectors-membership-log` | log L = E1–E6 (genesis, add_host, three members, a service, a removal) with signing inputs, signatures and `entry_hash`; alternatives used by the scenarios: `C6_ipad`, `C6_mac`, `S6_phone`, `E7`, `E7_retry`, `X8_badsig`, `X7_ipad`, `X5_svc91d`, `R7`, `R7_wrong_key`, `R7_roles`, `R7_remove`, `R6_conflict`; recovery decisions and kits (R9.5): `R7_backdated`, `A8`, `V8`, `A8_ipad`, `V8_ipad`, `N8`, `K7_current` (with `kit_sig`), `K7_current_no_kit_sig`, `R8_oldkit`, `R8_newkit`, `K7_lost`, `V8_k`, `A8_k_self`, `R8_oldkit_after_lost`, `KB7`, `KB8`, `KB8_stale`, `KB8_badct` (names an envelope that fails to open); the substitute chain `SUB1`–`SUB3` (another genesis reusing kit 1's public key, refused by a restore); the planned actions of session-v1 R9.2 "Host senders and projects", signed by dev-mac (but `HS7_revoke_by_service`, by svc-discord, and `P9_set_by_recovery`, by the recovery key), each naming its `chain` (the labels after L it follows): projects `P7_add_host_b`, `P8_set`, `P9_narrow` (replaces it), `P10_remove`, `P9_remove_host_b`, `P10_readd_host_b`, `P11_set_again` (a host removed and added again, the same project state set again), `P10_remove_host_a`, `P11_remove_emptied` (a project emptied by `remove_host` is still removable), `P9_reverify_a`, `P8_revoke_a`, `P9_set_revoked` (a revoked host listed), `P11_set_after_remove` (a name set again after its `project_remove`), `P10_second_project` (two projects over the same hosts: their ops a union), refused `P11_remove_again`, `P9_bad_project`, `P9_bad_name`, `P9_one_host`, `P9_unknown_op`, `P7_not_a_host` (host-b never added), `P10_set_removed_host` (host-b added, then removed), `P9_unknown_field` (`unknown_field`), `P9_hosts_unsorted`, `P9_hosts_duplicate` (`array_not_canonical`: the signed-object parse refuses them before the action is read, so their `entry` is signed over its `jcs` as written), `P9_empty_ops`, `P9_65_hosts`, `P9_remove_bad_name` (`bad_project`), `P9_64_hosts` (`not_a_host`: 64 hosts, none added), `P9_set_by_recovery` (`recovery_signer_action`); host encryption keys `EK7_set`, `EK8_rotate`, `EK9_rotate_retire`, `EK7_retire_first`, `EK8_reverify_a`, `EK9_set_gen_2`, `EK8_remove_host_a` (a removal voids the keys), `EK9_readd_a` (a re-add carries none over), `EK10_set_after_readd` (the voided key set again: a new key), refused `EK8_same_key`, `EK9_previous_again`, `EK10_retired_again`, `EK10_dropped_again` (`enc_key_reused`: the current, previous, a retired and a dropped key set again, each with the `enc_sig` its first entry carried), `EK8_bad_enc_sig`, `EK8_retire_false`, `EK9_stale_gen`, `EK7_not_a_host` (never added), `EK9_removed_host` (removed), `EK7_gen_zero`, `EK7_short_enc_sig`, `EK7_long_enc_sig` (`malformed`), `EK7_ed25519_enc_key` (`wrong_alg`) (`enc_sig_input_hex`, the host's `enc_sig` signing input, on each whose binding fields parse: a generation of at least 1, an X25519 key and a 64-byte `enc_sig`; the last four have none); host senders `HS7_revoke`, `HS8_readmit`, `HS8_reverify_a`, `HS9_remove_host_a`, `HS10_readd_host_a`, `HS11_readmit`, `HS12_revoke_interrupt`, `HS7_remove_host_a`, `HS8_revoke_removed`, `HS9_readmit_removed` (a removed, revoked host readmitted), `HS8_enc_key_revoked` (a revoked host given a key), refused `HS8_revoke_again`, `HS7_readmit_authorized`, `HS7_readmit_unknown`, `HS7_revoke_unknown`, `HS7_revoke_no_interrupt` (`malformed`), `HS8_readmit_interrupt` (`unknown_field`), `HS7_revoke_by_service` (`signer_not_manager`, signed by svc-discord). A valid one carries `expect`, what a verifier derives after it for `host-a` and `host-b` (absent = none): `hosts` (current hosts → `host_trust_gen`), `projects` (in effect, by name: `hosts` as signed, `members` in effect, `ops`), `host_senders` (`state` `authorized`/`revoked`, `seq` its generation, `membership_epoch` when the host is current) and `host_enc_keys` (`current` and `previous`: `enc_kid`, `pub`, `seq`, `host_trust_gen`; the previous key's `retired` and `replaced_at_seq`); a refused one `valid: false` and `reason`, the `membership_invalid` detail |
| `r9-vectors-host-work-control` | control records (delegated host-work I.5.3 to I.5.5, II.3.1; `../atem-host-work-v1.md` §11.1; a host's control feeds and `host.senders`, its release opt-in), on log L of `r9-vectors-membership-log` followed by a `chain` of its labels and of the file's own `entries` (`SO7_add_svc_other`: dev-mac's `service_add` of a second service, `svc-other`, on L, its key `svc-other` of `r9-vectors-keys`; each `{label, note, on, entry}`): `stations` (station-dev's feed `A`, the same Station's feed after a reset `A2`, another Station's `B`), `services` (svc-discord's `auth_key`, its `r9_svc` and the `seq` that enrolled it), and `records`, each with `signed_with` (the test key that signed it), the wire `record`, `jcs`, `signing_input_hex`, for a record about svc-discord or svc-other the `r9_svc` of that service's key (svc-other's as `SO7_add_svc_other` enrolls it) beside its `principal_key` (equal, but in `V3_key_mismatch`), and either `checks` (`verify_control`'s verdict on each chain: `valid` with the verified `signer` and, for the principal's own key, `key_seq`; `pending` or `refused` with its `reason`) or `parse_error` (the code the record's parse refuses it with). Records: svc-discord's own key for each action (`S1_cover`…`S8_revoke_unknown_by`, an `about.by` no host knows; `S4_revoke` also after svc-discord's removal, `E7`), another Station's and a reset's covers, holds and releases (`B1_cover_stale`…`B5_release`, `A2_cover`…`A2_release`), native managers' records (`M1_revoke`, `M2_interrupt`, `M3_revoke_by_removed_manager` refused `removed_manager` and its re-signed copy `M4_revoke_resigned`, `M5_revoke_by_pending_member` pending until `R7`/`A8` make dev-newmac a manager, `M6_hold_by_manager`), a host principal's `interrupt_running` (`H1_interrupt_7` on `HS7_revoke`, `H2_interrupt_7_again` for the same revoke, `H3_interrupt_12` for a revoke that carried `interrupt_running: true`, `H4_interrupt_not_a_revoke`, `H5_interrupt_unknown_host`, `H6_host_key_signed`), verification refusals and pendings (`V1_wrong_account`…`V5_principal_unknown`, `V6_conflicting_id`: another body under `S1_cover`'s `record_id`), parse refusals (`P1_host_release` `not_for_host_principal`, `P2`…`P7`), then a reset's cover that isn't newer (`A2_cover_not_newer`), holds and releases out of feed order (`S9_hold`, `S10_release`, `S11_release`), an `issued_at` tie (`T1_cover_tie_lower_id`, `T2_cover_tie`, `T3_cover_tie_higher_id`), another principal's `record_id` (`X1_cover_under_h1_id`, under `H1_interrupt_7`'s) and the same principal's under another body (`X2_hold_under_s3_id`, `X3_release_under_s2_id`, `X4_revoke_under_s1_id`), records issued after the evicted floor (`F1_hold`, `F2_hold`, `F3_release`), and releases by the time they were signed (`W1_release_withheld`…`W8_b_release_newer`: before `S9_hold`, at and one millisecond after `S2_hold`'s time, before `B4_hold` and `X2_hold_under_s3_id`, after every hold). `sequences`: `ControlState::apply` on one host, step by step (`record`, `chain`, `pos` `{origin, feed_id, feed_seq}` or none over a channel, `host_applied_seq`; each step applies to the state the step before left), each with `expect` (`result`, `effects` `[{effect, result, why?}]` (`why`, O5, **for Astation's sign-off**, amended for step 4: the step's `why` on each effect `pending` or `refused`, absent on one in force), `actions` `[{type, principal, …}]`, `evidence`, and `why`, `Applied::why`'s code, present exactly when the record is pending or refused or kept as evidence) and `standing` (`ControlState::standing` of the record's principal after the step: `held`, `interrupted`, and `revoked`, `coverage` `{origin, feed_id}` when there are), and the `state` (`ControlState::to_json`, `v` 2: one part per principal under `principals`, each part naming its device list, `account_id` and `genesis_hash`, its `records` the `[record_id, digest, issued_at]` triples that counted, oldest first, at most 256, its `evicted_floor` once one was evicted, `hold_issued_at` (a service's: the newest `issued_at` of every hold verified while it wasn't revoked, present whenever `held`), and `order` one feed per Station origin) after the last step. A sequence with `initial` starts from that state instead of a new one, `fill` naming the record whose body, under another `record_id`, each record id of svc-discord no record of the file has stands for (signed by svc-discord's key, counted at no position): `Q19_evicted_records_replayed_are_refused` and `Q20_evicted_revoke_still_duplicate` start with svc-discord's 256 ids full (the bound, agreed with Astation (2026-11-13, #120 comment 6848326392), stops never blocked by it: the next id evicts the oldest, never the revocation's record nor the coverage's cover, and raises the evicted floor; a cover or release of a principal not revoked, under an id not counted and issued no later than the floor, is refused as a possible replay and kept as evidence; a hold, revoke or interrupt never is, so in Q19 an evicted hold replayed holds again); `Q25_hold_time_kept_across_restart_and_eviction` starts held and full too. `Q21`…`Q27` pin O1 (a release lifts a hold only when issued strictly after every hold verified for the principal, else `refused` with `why` `not_after_hold`, no evidence, taking no position in the feed's order). (Amended for step 4, **agreed with Astation (2026-11-13, #120 comment 6848326392)**: each step's `standing` and `why`, the v2 `state`, `initial`/`fill`, Q19 and Q20, and the records `F1_hold`, `F2_hold`, `F3_release` are new. **For Astation's sign-off**, amended for step 4: O1 adds `hold_issued_at`, the `W*` records, `Q21`…`Q27`, and changes `Q10` and `Q11`, whose covering feed's release issued before the hold is now refused and a newer one lifts it.) (**New with Astation #114, items 2 and 6, agreed 2026-11-22**: a replacement feed after a Station's rollback. Records `M7_revoke_interrupt` (a current manager's revoke with `interrupt_running`, naming the old feed `A`), `M8_revoke_resigned_a2` (M3's stop signed again for `A2`), `M9_revoke_other_station`, `A2_cover_at_floor`, `S12_revoke_signed_anew_for_the_old_feed` and `A2_revoke_at_mark` (the Station's own revoke signed anew, naming the old feed, and at the snapshot cases' mark), `S13_revoke_under_s4_id` (another body under S4's `record_id`), `V7_revoke_bad_signature` and `V8_revoke_wrong_account` (retained records that don't verify: `invalid_retained`), `M10_interrupt_by_removed_manager` and `M11_interrupt_resigned_a2` (a removed manager's `interrupt_running` and its copy signed again for `A2`); sequences `Q28`…`Q31` (a current manager's original stop carried unchanged into `A2`: each effect a `duplicate` on a host that read `A`, applied on one that didn't), `Q32` (a removed manager's original refused in `A2`, its copy signed again applied), `Q33` (a snapshot cover at a host's evicted floor refused as a possible replay, from Q19's `initial`). `snapshots`: `check_snapshot_consistency`'s cases (host-work-v1 §11.1, "The snapshot checker"), each `{label, note, chain, origin, candidate_feed_id, retained: [label], snapshot: [label], marks: {principal: ms}, covered: [principal], provisioned: [principal], expect, in_force}`: `retained` the restored Station's records in its feed's order, `snapshot` in publication order, on L + `chain`; `covered` the services the Station currently covers at the cut (the caller's input; the `D` cases are Atem's reading of when that ends, **agreed with Astation, Astation #114 comments 7208700195 and 7209301522**: a service the snapshot revokes or the device list removed is outside it, with its retained stops and no cover, hold or release); `provisioned` the services the Station provisioned at its origin and hasn't handed over (the caller's input, requested by Astation, #114 comment 7208700195; empty in every case but the `P` cases, today's verdicts unchanged; a revoke under another key of the principal, `M12_revoke_another_key`, is refused `key_mismatch` before coverage is judged; two enrolled principals on `SO7_add_svc_other`, with svc-other's own `SO1_cover`, `SO2_revoke` and `SO3_cover_a2`: `P12_two_principals_one_revoked` and `P13_two_principals_the_other_revoked` (each `coverage_dropped` for the one not revoked), `P14_two_principals_both_revoked` and `P15_one_covered_the_other_revoked` (consistent); `P4_unenrolled_principal` a provisioned principal the list doesn't hold, `coverage_dropped`: neither covered nor removed, fail closed, Atem's reading, for Astation's agreement); `expect` `{"consistent": true}` or the first inconsistency `{"consistent": false, index, code, principal, record_id?, reason?, effect?, revoke_seq?}` (first `invalid_retained`, a retained record that doesn't verify at the head but a removed manager's stop, `index` its position in `retained`; then record by record: `invalid_record`, `wrong_origin`, `not_signed_anew`, `not_candidate_feed`, `cover_not_first`, `uncovered_cover`, `not_above_mark`; then, `index` the snapshot's length, `cover_not_first` for a covered principal with no cover, `coverage_dropped` for a provisioned principal neither covered, nor revoked by a `revoke` of it the snapshot carries, nor removed at the head (no `record_id`; its place Atem's choice), and each effect of each retained `revoke` or `interrupt_running` the snapshot alone doesn't keep (a due interrupt in force; one not yet due, its principal revoked by nothing, an `interrupt_running` of that principal in the snapshot), `stop_lost` when that stop is valid at the head and `stop_not_resigned` when a removed manager signed it, with `effect` and, for a host principal, `revoke_seq`). A retained `revoke` or `interrupt_running` carried unchanged (its wire record, body and sig, a retained one's) needs neither the candidate feed nor the mark, whoever signed it (a current manager's agreed with Astation, #114 item 2; the service's own key's Atem's reading of §11.1 "Resets", for Astation's confirmation), and a cover, hold or release is always signed anew. `in_force` the stops (each principal's `revoked` and `interrupted`, only those with one) after the retained records (at no position), after the snapshot alone on a fresh state (at its positions in the candidate feed) and after both, at the list's head, a record left pending applied once more after the rest. Consistency with what is retained, never the completeness of a history or a clock.) |
| `r9-vectors-host-route` | the host route proof (R9.7b): the relay's challenge, H7 entries on log L (`H7_remove_host`, `H7_rekey_host_a`, `H7_add_host_b`), valid proofs (`message`, `jcs`, `signing_input_hex`, the `chain` the verifier holds after L, the expected `host_id` and `head`) and refused ones with their `code` (`invalid`; `invalid_text` for raw messages); `proxy`: the proxy kind (a Station's challenge through Astation's `:8080`; agreed with Astation 2026-11-16, #174 comment 6919776085: type `atem-host-route-proxy`, label `atem-host-route-proxy-v1`), each valid case of the relay kind as a proxy proof (`valid`), and the refusals across the kinds (`cross`: `verifier` `relay` or `proxy`, its `code`); `relay_replies`: the relay's verdicts (`valid`: `message` and its `expect`, `host_id` and `head`, a verifier `code`, or `code` `service_suspended` with its `text`; `invalid`: raw `text` refused as malformed), the Station's `service_suspended` refusal of a proof that verified among them (the delegated host-work design III.5; its required `text` of 1 to 256 bytes with no Cc, Cf, Zl or Zp; Atem's proposal, #120 7207832274, agreed with Astation, #120 7212501350 and 7213560895, and nonblank: the blank cases, nothing but White_Space, refused in both forms, one visible character among it read); `service_suspended`: the Station's notice on an open host link (`valid`: `message`, or raw `text` at the 1 KiB bound, with `expect.text`; `invalid`: raw `text` and the shared core's error `code`: `malformed`, `not_strict_json` or `too_large`); `host_features`: a host's announcement to its Station after a verified route proof (#120 7428460136; `{type relay, op host_features, v 1, features}`, at most 1 KiB, at most 8 distinct names of 1 to 64 bytes of `[a-z0-9._-]`, unknown names read and ignored: `valid`: `message`, or raw `text` at the 1 KiB bound, with `expect.features` (the listed names the reader knows) and `lists_senders`; `invalid`: raw `text`, `reason` and the shared core's error `code`) |
| `r9-vectors-recovery` | `R` → signing seed, recovery key (= E1's) and its X25519 form; the `R7` entry; `atem-k-backup-v2` envelopes sealed to kit 1 (`k_backup`, version 3; `k_backup_rotated`, version 4) with `info`, `ikmE`, `backup_hash`; `kit_2` (the replacement kit) and the envelope re-sealed to it; each kit's genesis binding (`kit`, `kit_2.kit`: `account_id`, `genesis_hash`, `kit_tag`); `substitute_chain` (its envelope sealed to kit 1, opening with kit 1, refused `genesis_mismatch`) |
| `r9-vectors-channel-handshake` | a full `atem-ch1` handshake (every input, `th2`, `sig_h`, `ss`, `hs`, `k_finish`, `th3`, `sig_c`, the `finish` ciphertext, `th4`, `channel_id`, both record keys, three records) and the negative cases |
| `r9-vectors-browser-grant` | a signed QR grant, its hash, the browser's `th3`/`sig_c`, and two invalid grants |
| `r9-vectors-pairing` | `verifyCommit` with `host_trust_gen` (§R9.2): valid and invalid messages as exact bytes, the `add_host` generation checks, and when a verification attempt is void |
| `r9-envelope-vectors` | the channel envelope (R9.7a): the three event shapes (with the router's `close_service_suspended`), valid and invalid handles and reasons (`service_suspended` among the valid), envelopes Atem refuses, and every bound (the largest legal record and its exact serialized sizes) |
| `r9-vectors-push-hint` | two sealed, signed open hints (HPKE inputs including `ikmE`), a resolved hint, a host-signed seen, a seen from another `process_gen`, two hints at the 15 s guard (`open_g75`, `open_g75001`), and four refused hints; planned (`host.alerts`), `outcome_unknown` hints (`outcome_unknown`: one alert for two recipients and one at the bounds, a host sender's task; `outcome_unknown_details`, `outcome_unknown_acks`), the refused ones (`outcome_unknown_invalid`, each with its `code`) and `outcome_unknown_invalid_facts`: hints both verifiers take whose sealed facts aren't a delegated sender's UUID v4 task (a local selector's UUID v5 task, a browser grant's) or whose reason is blank (a delegated task's reason of a space, a no-break space and an ideographic space, no control or format character, so only the blank rule refuses it; **for Astation**, amended for step 4: the deferred blank-reason case, Astation's review of #156), refused `malformed` at open |
| `r9-vectors-host-envelope` | envelopes and results between hosts (host-work-v1 §11.5; host senders, a release opt-in). `entries`: device-list entries on log L signed by dev-mac (`M7`–`M10`: host-b, both hosts' `host_enc_key`, host-evil as a third host: list B, head 10; then one change each on B: host-a re-verified, revoked and readmitted, removed, rotating its key with and without `retire_previous`; host-b re-verified, revoked, removed, rotating its key to `host-b-enc-2`), each with its `chain` after L and `entry_hash`. `objects`: each `{label, note, kind, object, jcs, signing_input_hex}` with `signed_with` (the `r9-vectors-keys` host key whose signature `sig` is), `built` (the builder makes it byte for byte), `sealed` (`to`, the key sealed to; `info_hex`, `sealed_hash`, `ikm_label` and `ikmE_hex` = SHA-256(enc(["atem-r9-test-ikm", ikm_label])); `plaintext`, or `plaintext_bytes` and `plaintext_sha256` over 4 KiB), `sealed_from` (the object whose sealed part it carries) or `edited_from` (the object it is, changed after signing). `checks`: `{label, note, object, call, chain, receiver{host_id, host_trust_gen, keys, generated (amended for step 4, **agreed with Astation (2026-11-13, #120 comment 6848326392)**)}, now, outbox?, expect}`: `keys` are the keys the receiver accepts and `generated` every key it made at its generation (r9-vectors-keys names); `call` is `open_envelope` or `accept_result` (with the sending host's `outbox` row), `expect` the verdict (`open`/`accepted` with `sender`, `not_delivered` with `sender` and `reason`, `pending` with the claimed `host_id` and `host_trust_gen`, `refused` with `reason` and `evidence`, `refused_authenticated` with `object_id`, `reason` and `sender{host_id, host_trust_gen}` (amended for step 4, **agreed with Astation (2026-11-13, #120 comment 6848326392)**)); every reason of the receiver's checks has one |
| `r9-vectors-native-envelope` | a native member's sealed object for a host's native mailbox (designs/offline-tasks.md §1, agreed with Astation, #120 7689760742; host-work-v1 §11.5 "Native envelopes"; `atem_client::host_mail::native`). `entries`: on log L, signed by dev-mac (`N10_recovery_newmac` by the genesis recovery key): B = L + `N7_add_host_b`, `N8_enc_b` (host-b's key host-b-enc-1), `N9_add_desk` (dev-desk, an Ed25519 native with control; head 9), then one change each on B (dev-phone demoted and promoted again, removed; dev-newmac's `recovery_add` pending, approved, vetoed; host-b's key rotated with and without `retire_previous`; host-b verified again, with and without a generation-2 key; host-b removed). `objects`: `{label, note, kind (native or envelope), object, jcs, signing_input_hex}` with `signed_with` (`<name>/auth` or `<name>/host_key`), `built`, `sealed` (`to`, `info_hex` of the ten-field native info, `sealed_hash`, `ikm_label`, `ikmE_hex`, `plaintext` (the bytes sealed: a built task's with its `pad`, the fewest spaces that put its object over 4,096 bytes, a pad holding anything but spaces refused `plaintext_malformed`; a stop never padded; the review of rows 1 and 2, **Atem's proposal, for Astation's agreement**) or its length and SHA-256), `sealed_from` or `edited_from`. `checks`: `{label, note, object, call (open_native_envelope, or open_envelope for a host's reader), chain, receiver{host_id, host_trust_gen, keys, generated}, now, expect}`, `expect` open (`sender` `member:<id>`; the plaintext read is the object's, a task's `pad` dropped), pending (`device_id`), refused (`reason`, `evidence`) or refused_authenticated (`object_id`, `reason`, `device_id`, and `closed` `{task_id, workflow_id, expires_at}`, the task's ids read and the body's `expires_at`, when step 6 refused a strictly read task for what it says without contradicting its body: never for `plaintext_mismatch`, never the task itself); a check or a standing with `wait_ended` reads its list once its pending recoveries' 24 h waits ended; every reason of the checks has one. `claims`: `{label, note, first, then, expect}` (duplicate, id_reused, distinct, no_claim). `standings`: `native_standing` (`{chain, device_id, signed_seq, expect}`, holds or the reason). `recipients`: `native_recipient` (`{chain, host_id, expect}`). The `interrupt` kind (in place of the design's `delete`) and its optional `rollback` are the owner's decisions of 2026-12-15, **for Astation's agreement**. Runners: `crates/atem-client/tests/native_envelope.rs` and `scripts/check-r9-vectors.py` |
| `r9-vectors-station-calls` | the six Station calls and the three refusals of host-work-v1 §11.4 (design I.5.8), byte for byte as the shared core's builders write them (a host makes them with its control feeds on: opted in, or in host-work-v1 §11's controls-only mode). `calls`: each valid message `{name, op, direction, note, fields, wire, judged?, hand_assembled?}`: `wire` is the exact text (compact, keys in RFC 8785 order, no whitespace), `direction` is who reads it (`to_station`: a host's call; `to_host`: a Station's message; the other side's reader refuses it as `wrong_message`), `fields` what it decodes to (an absent optional field absent; a page record as the value sent) and, for a page, `judged`: the control parser's verdict on each record (`parses` with its `record_id`, or not with its parse `error`; a record the parser refuses leaves the page, the feed's position and the records after it standing, and the page's text is a builder's page with that value put in its slot, as a Station serves only what it stored: its case says `hand_assembled: true`, and a Station builder given its `fields` refuses it with the parse code of the first record the parser refuses). **A `null` or a string page record, kept as evidence with the page standing, is Atem's reading of "any JSON type" (§11.4), agreed with Astation (2026-11-13, #120 comment 6848326392).** **Correlation** (**amended in place on Astation's request, #164 comment 6858189009**): every `control_sync` carries `request_id` (a lowercase UUID v4, each call its own) and every `control_sync_result` the same `request_id` and its call's `after`, echoed; a page's records are strictly after its `after`. The goldens are `control_sync` with and without `feed_id`, with it from 0 (`control_sync_with_feed_id_from_0`: the host's first read of the announced feed or its rescan, asked by Astation with its sign-off of the correlation, #156 comment 6885246159) and at the largest position; `control_sync_result` answering each of them (the call without `feed_id` on the account's current feed, empty; records of the control vectors after the call's `after`; a feed whose `head` is below the call's `after`, empty) and the next page, with an unknown-field record, a string, a `null` and a gap; `heads` for two Stations, none and 64 feeds; `control_ack` with no result, record results, revoke results, an entry result, an entry pending behind `applied_seq`, both result forms and 64 results; `membership_fetch` and its result (log L's E3 to E6, and none); and `control_sync_refused`, `membership_fetch_refused` and `control_ack_refused`. Two `control_ack` goldens carry typed reasons (O5, **for Astation's sign-off**, amended for step 4: new): `control_ack_with_reasons` (partial effects: each effect `pending` or `refused` says why, a code of the vocabulary, beside effects in force that say nothing) and `control_ack_with_unrecognized_reasons` (codes of a later version, one at 64 bytes: read as unrecognized, the results unchanged, written back as they came). `invalid`: texts a reader refuses `{name, op, reader, code, wire}` with the code (`too_large`, `not_strict`, `wrong_message`, `unknown_field`, `malformed`): unknown fields, `null`, duplicate keys, fractions, unsafe integers, a lone surrogate and nesting past the depth bound (inside a record too), origins and ids out of their grammar, positions out of order, effects out of a record's set, results of both forms or neither, an entry applied behind `applied_seq`, 65 records, results, feeds or entries, an unknown refusal code, another side's message, and each refused form of an effect's typed reason (`control_ack_why_*`: `null`, not a text, empty, over 64 bytes, upper case, outside `[a-z0-9_]`, beside `applied`, beside `duplicate`, a duplicate `why` key, and `control_ack_effect_unknown_field`; O5, **for Astation's sign-off**, amended for step 4: new), and each refused form of correlation (a call's or a result's `request_id` missing, `null`, upper case or not a v4 UUID; a result's `after` missing or `null`; a record at or below `after`; a `head` below `after` with records: all `malformed`); `why_codes` the shared vocabulary of reasons, in the core's order (O5, the same); `wire_fill` (`prefix`, `count` times `fill`, `suffix`, `bytes`) stands for a text of that size. `at_the_bound`: valid texts of exactly `max_message_bytes` bytes, `{name, op, direction, note, wire_fill, accepts}` (`accepts`: the head, the number of records or entries and, for a page, `records_parse`, whether each record parses), one for each call that can carry a large page: a page of one record that is a string, and a fetch result of one entry of log L with its signature padded; each has its refused pair in `invalid` (`control_sync_result_over_262144_bytes`, `membership_fetch_result_over_262144_bytes`: the same prefix and suffix and one byte more fill) and a text of 300,000 bytes (`*_300000_bytes`), all `too_large`: the bound is the same for both, there is no 512 KiB exemption for `membership_fetch_result` (only stage 3's mailbox calls get it). `matching` (correlation): `{name, note, calls, result, verdicts}`, a `control_sync_result` text read against one or more `control_sync` texts by the shared helper (`ControlSyncResult::answers`, the bindings' `relay_control_sync_answers`), `verdicts` parallel to `calls`: `answers` (the same `request_id`, origin, feed when the call named one, and `after`), else the first that differs (`request_id`, `origin`, `feed_id`, `after`); the cases are a match, discovery answered on the current feed, a named feed read from 0 answered on that feed and only on it (`after: 0` is discovery only for a call that names no feed), a feed gone back, a mismatch on each field (`another_feed`: a result on another feed than the call named), a discovery call answered from 0 only, two calls at the same cursor that differ only by their ids, and a retired call's late reply; the link generation, account and genesis are the caller's to compare. `max_message_bytes` is R9.9's bound |
| `r9-vectors-mailbox-calls` | the mailbox calls of host-work-v1 §11.5 ("The mailbox calls", agreed with Astation 2026-11-16) and scenarios against the shared core's reference mailbox (`host_mail::reference::ReferenceMailbox`; runner `crates/atem-client/tests/mailbox_calls.rs`). `objects`: the mailbox objects the calls carry (`{label, note, object, object_hash, bytes}`; `bytes` is the object's compact JSON, what a page carries; the quotas count an object's bytes as received in its put), signed by host-a, host-b and host-evil with their `r9-vectors-keys` host keys. `object_hash`: known answers over `object_text` (a copy serialized again is the same object). `calls`: every valid message `{name, op, direction, note, fields, wire}` (as `r9-vectors-station-calls`' `calls`): both put kinds, `mailbox_stored`, the four put refusals, `mailbox_sync`, pages with an object, read to the head and the reset form, `mailbox_done`, its result and the two `forbidden` refusals. `invalid`: texts a reader refuses `{name, op, reader, code, wire}`, one fault each; `bounds`: `wire_fill` texts at and over 512 KiB, and puts whose object, as received, is at and over `max_served_object_bytes` (524,013: what a page carries at every position), one of them over it only by spaces inside the object (`accepts` or a `code`). `heads`: the calling host's mailbox head (rule 6) read with it (`reader: mailbox`) or strictly (`reader: strict`): `accepts.mailbox` (absent: none announced) or a `code`, at and over the 256 KiB bound `heads` keeps. `scenarios`: `{name, note, quotas, hosts, events}` against a fresh reference mailbox of the device list in `link`, seeded with `seed_hex` (its `mailbox_id` derivation is in the file's note; a Station minting random ids compares them up to a one-to-one renaming); events `call` (`call` text or `call_fill` recipe at `at` on `caller`'s link), `heads` (`heads_base` with `host_senders`), `reset` (`new_mailbox` or `head_back`), `hosts` (the Station's copy of the list moved) and `tick`, each call or heads with `expect` (its outcome) and `answer` (the exact text; none when dropped), and every event with `state` after it (dropped calls; each mailbox's id, head and stored objects). Natives' mailboxes (designs/offline-tasks.md §2, agreed with Astation, #120 7689760742, items 1 and 4): `native_objects` (atem-native-envelope objects signed by device keys: stops of at most 4 KiB, tasks as the builder seals them, padded over 4 KiB, and `stop_4096` and `stop_4097` at the line), `native_quotas` and `native_reserve` (1/16 of each limit's objects and that many x 4 KiB of its bytes, for objects of at most 4 KiB), `native_mailbox_id_label`, scenarios with `natives`, `native_quotas` and the events `native_put` (a phone's put over its HTTPS carrier) and `natives`, `heads` events with `native_mail`, `reset` events with `kind: native`, states with `native_mailboxes`; `heads` cases read by `native_mail` and `both`; `put_checks` (`native_put_check` on the Station's copy of the device list, L + r9-vectors-native-envelope's entries; `expired` also for a `created_at` more than 60 s ahead) |
| `r9-vectors-delegated-wire` | session-v1 R9.14 (listed by a host that opted in, `[host_senders] enabled = true`): `host_enc_key_get`, its `host_enc_key` answer (the valid one's `enc_key`/`enc_sig` is `r9-vectors-membership-log`'s first `host_enc_key` pair; `host_enc_key_binding` gives the `enc_sig` input) and receipts with and without provenance (`task_id`, `sender`), each case `valid` or refused as a whole, as a `message` or as exact `raw` text; `host_senders_status` and its `host_senders_status_result` (host-work-v1 §11.5 "Host sender status"; every r9 welcome lists `host.senders.status`): the request read as strict JSON of at most 512 bytes as received (at the bound and one byte over as `raw`), the answer's three states, in the same form; and, not planned (Atem's proposal, for Astation's agreement; R9.2 "How a verifier reports itself", R9.8: every r9 welcome carries it), `verifier`, this release's own verifier inventory `{version, actions}`, and `welcome` cases with and without the welcome's optional `verifier`, in the same form |
| `r9-vectors-required-verifier` | the signing gate's requirement of an entry (session-v1 R9.2 "How the signing gate uses it"; the helper's API **agreed with Astation on 2026-11-22, #120 comment 7082465179, item 3**). Unsigned entry bodies only: nothing is signed, and no chain, membership authority or participant is authenticated. `cases`: `{label, body_json, requirement}` or `{label, body_json, reject: true, reason}`, with an optional `note`. `body_json` is the exact text passed to `membership::required_version` (bindings `membership_required_version`). `requirement` is `null` (an entry every release from v0.8.0 to v0.8.5 accepts) or `{action, minimum_version}`. `reason` is the `Invalid` code of the refusal (bindings: `Membership{code: membership_invalid, detail: reason}`). A label starting with a capital letter is that entry of `r9-vectors-membership-log` (its `jcs`); the others are E5 changed as the label or `note` says. The cases cover every action and every scope op, the strict reader's refusals, the 16 KiB input and 4,096-byte body bounds, and a refused shape of each of the five delegated actions. Runner: `crates/atem-client/tests/required_verifier.rs` (with the generator, `write_required_verifier_vectors`), the FFI's `tests/required_verifier.rs` and the Swift, Kotlin and WASM suites. `scripts/check-r9-vectors.py` doesn't check it: it holds no cryptographic value |
| `r9-vectors-verifier-report` | a member's signed verifier report (session-v1 R9.2 "How a verifier reports itself"; **agreed for implementation on Astation #101, comment 7082464613**): `atem_client::member_report`. The body `{type: atem-verifier-report, v: 1, account_id, genesis_hash, head{seq, hash}, signer, slot, process, challenge{origin, connection, nonce, issued_at, expires_at}, verifier{version, actions}}`, signed over `enc(["atem-verifier-report-v1", jcs(body)])` by a current native member's `auth_key` (`member:<id>`) or a current, unexpired service's own key (`service:<id>`). `entries`: the entries after log L, each with `on`, the labels it extends (`VR7_add_desk` adds `dev-desk`, a native with an Ed25519 key; `VR8_add_host_b` a later head; `VR7_set_roles_phone` sets dev-phone's roles to `[view]`; all three signed by dev-mac; `VR7_recovery_add_newmac` is `r9-vectors-membership-log`'s R7, byte for byte: dev-newmac the subject of a `recovery_add` still waiting). `challenges`: the minter's stored challenge `{signer, slot, origin, connection, nonce, issued_at, expires_at}` as texts, read (`fields`) or refused (`code: malformed`): exact fields, no duplicate key (escaped too), no `null`, the signer a member or a service, slot 1–128 bytes of `[A-Za-z0-9._:-]`, the origin exact as `normalize_relay` writes it, connection 1 to 2^53 − 1, a 32-byte nonce, `0 < expires_at − issued_at ≤ 30000`, at most 4,096 bytes (that bound **agreed with Astation, Astation #101 comment 7089434853**). `valid` and `invalid`: `{label, note, chain, freeze?, challenge, now_ms, report}` (`report` the exact text) verified against L + `chain` (then the carriage `freeze`, which freezes the list) at `now_ms` with the stored `challenge`: `expect` (the `VerifiedReport`: signer, kind `native`/`service`, slot, process, connection, head, `at_head`, inventory, expires_at; with `jcs`, `signing_input_hex` and `signed_with`) or `code`, the first failure of `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `signer_expired`, `bad_signature`, `stale_log`, `fork`, `signer_mismatch`, `slot_mismatch`, `challenge_mismatch`, `expired` (bindings: `Report{code}`). The malformed cases are signed where the body allows, so the defect is the only one: duplicate keys (plain, escaped), an unknown field at each level, a missing one beside the body, in the body and in its challenge, `null`, `kit_sig`, non-canonical origins (case, trailing slash, default port, path, userinfo, plain http), nonce, slot, process, lease, connection and inventory out of their grammar, a body over 4,096 bytes with every field in its grammar, an object over 16 KiB. The refused cases: a frozen list, another account or genesis, an unknown, removed or `recovery` member, a host, a grant, a member of the other kind, the subject of a `recovery_add` still waiting, an expired service, another member's key, a high-S P-256 signature (`high_s_signature`: the valid report with `s` replaced by `n − s`), a field changed after signing, the body signed under the route, proxy route, `sig_c`, control and entry labels, `stale_log`, `fork`, a valid report by another member and for another slot (`signer_mismatch`, `slot_mismatch`: substitution), each challenge field changed, and expiry at and after `expires_at`. A report's `process` is the fixed `vectors-process!`. `builder`: `verifier_report_body(list, challenge, signer, slot, station, now_ms)`: `body_but_process` (a builder's process is its loaded core's) or `code` (`origin_mismatch` for a challenge minted for another Station than the configured one, normalized: **agreed with Astation, Astation #101 comment 7089434853**). A native whose roles changed still reports, valid and in the builder; a frozen list refuses (a client's log has no held state: **agreed with Astation, Astation #101 comment 7089434853**). `request`: the immutable request (`VerifierReportRequest`): a builder case, `sign_request` (`purpose: verifier_report`, `fresh_confirmation: false`, the label), and `finishes`: a signature by `signed_with` over the held body (`over: held`) or over a request for the same challenge with another slot (`over: {slot}`), taken (the report is `{"body":<held body>,"sig":<sig, low S>}` byte for byte) or refused with `code`. Runner: `crates/atem-client/tests/verifier_report.rs` (with the generator, `write_verifier_report_vectors`), the FFI's `tests/verifier_report.rs`, the Swift, Kotlin and WASM suites, and `scripts/check-r9-vectors.py`, which derives every verdict from these rules |
| `r9-vectors-signer-report` | a native manager's signed report of its control-record signing journal (host-work-v1 §11.1 "The signer report"; Astation #114 item 4, **agreed with Astation, #114 comment 7089435073**; version 2, its process roster, **agreed with Astation, #114 comment 7208700195**, every v1 case moved to v2): `atem_client::member_report::signer`, on the verifier report's core. The body `{type: atem-signer-report, v: 2, account_id, genesis_hash, head{seq, hash}, signer, slot, process, challenge{origin, connection, nonce, issued_at, expires_at}, recovery{generation, plan_id, candidate_feed_id, source_hash, evidence_hash}, journal{id, since, revision, records, records_hash, drafts, drafts_hash, processes, processes_hash}}`, signed over `enc(["atem-signer-report-v2", jcs(body)])` by a current native member's `auth_key` (`member:<id>`) that held `manage` at some `seq`; `processes_hash = SHA-256(enc(["atem-signer-report-processes-v1", p1…pn]))` over the journal's attached process generations (16 raw bytes each, sorted by bytes), the reporter's own among them; v1 is `malformed`. `entries`: after log L, signed by dev-mac (`SR7_add_desk`: dev-desk, the Ed25519 native, without `manage`; `SR8_desk_manages`; `SR7_set_roles_phone`: dev-phone demoted), R7 byte for byte (`SR7_recovery_add_newmac`: dev-newmac, added by the Recovery Kit with `manage`, still waiting) and A8 byte for byte (`SR8_recovery_approve_newmac`: the recovery takes effect, dev-newmac a current manager), each with `on`, the labels it extends. `records`: the control records the cases use (`{label, note, body, jcs, digest_hex, record, signed_with}`: a service's stops at this origin and at another, a host sender's interrupt, a draft, a body in `signing`, one signed after the report, another member's, dev-desk's, dev-newmac's). `challenges`: `{label, text, fields}` read or `{label, text, code}` refused (`SignerReportChallenge::parse`, the eight fields within 4,096 bytes). `valid` and `invalid`: `{label, note, chain, freeze?, challenge, now_ms, report, exported, exported_processes, expect | code}`: `verify_signer_report(list, report, challenge, exported, exported_processes, now_ms)`, `expect` the `VerifiedSignerReport` (`records` the verified records as given, `processes` the verified roster sorted by bytes, base64url); valid ones also carry `jcs`, `signing_input_hex` and `signed_with`; `processes_mismatch` sits after `records_mismatch`, before `expired`. `builder`: `{label, note, chain, freeze?, challenge, signer, slot, station, journal{id, since, revision, records, drafts, processes}, own_process, now_ms, body_but_process | code}` (`signer_report_body`; `records` and `drafts` the bodies' texts; `processes` the roster's ids but the reporter's own, which the runner adds, after them, when `own_process`; `body_but_process` the body but its `process` and its `journal.processes_hash`, both the loaded core's own, the hash checked by each runner over the roster and its own process). `request`: builder cases with `key`, `sign_request{purpose: signer_report, fresh_confirmation: true, label}` and `finishes` (`{label, signed_with, over: held | {slot}, code?}`). `plan_predicate` (built for Astation's ask, #114 comment 7093796254): `{label, note, chain, freeze?, now_ms, member, origin, body, in_plan, reason? | code}`: `signer_report_plan_record(list, body, member, origin)`, `in_plan` true, or false with `reason` (`another_account`, `another_genesis`, `another_signer`, `another_origin`, in the order checked; the reasons and the order are Atem's reading, **agreed with Astation, Astation #114 comment 7209301522**), or `code` `malformed` (this member's cover, hold or release; a body that isn't a control record's; a member or origin outside its grammar); the builder takes exactly the bodies in the plan. Every report's process is the bytes `vectors-process!`; the rosters' other ids are `earlier-process!` and `a-later-process!`. The note marks five points as Atem's readings, **agreed with Astation, #114 comment 7093796254** (a `member:`-only challenge signer, the builder's `now_ms`, a service's plan records `revoke` and `interrupt_running` only, one body both a record and a draft, `since` compared with nothing). Runners: `crates/atem-client/tests/signer_report.rs`, the FFI's, the binding suites and `scripts/check-r9-vectors.py` |
| `r9-vectors-station-binding` | a native manager's Station binding proof (delegated host-work III.5 (b) "Creating it"; its bytes Atem's answer on #120 comment 7207827118; owner decision 2026-11-27: a voluntary unbind needs the same proof; agreed by Auth/Portal, owner-approved, Portal #41 comment 7212286584): `atem_client::station_binding`. The body is the Station's challenge, exactly: `{type: atem-station-binding, v: 1, action (bind, transfer, unbind), origin, issuer, subject, auth_time (seconds), account_id, genesis_hash, head{seq, hash}, signer (member:<id>), expected_binding ({state: never_bound} or {state: bound \| unbound \| released, binding_id, version, owner}), nonce, issued_at, expires_at}`, signed over `enc(["atem-station-binding-v1", jcs(body)])` by a current native member holding `manage`; a `service:`, `host:` or `browser:` signer is `malformed` (the reports: `unknown_signer`). `external`: Astation's three public examples (#120 comment 7205033056), verbatim (`{source, cases, public_keys}`, each case `{challenge, ed25519_sig, p256_sig, signing_input_sha256}`), verify-only: no device list holds `acct-example`. `entries`: after log L (`SB7_add_desk`: dev-desk, an Ed25519 manager; `SB8_add_host_b` a later head; `SB7_set_roles_phone`: dev-phone demoted to `[control, view]`; signed by dev-mac; `SB7_recovery_add_newmac`, R7 byte for byte). `challenges`: `{label, text, fields}` read or `{label, text, code}` refused (`StationBindingChallenge::parse`, within 4,096 bytes). `valid` and `invalid`: `{label, note, chain, freeze?, challenge, now_ms, proof, expect \| code}` (`verify_station_binding`; `expect` the `VerifiedStationBinding`, with `jcs`, `signing_input_hex` and `signed_with`), every code in the order `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `not_a_manager`, `bad_signature`, `stale_log`, `fork`, `challenge_mismatch`, `expired`. `builder`: `{label, note, chain, freeze?, challenge, signer, station, expected{issuer, subject, auth_time}, now_ms, body_json \| code}` (`station_binding_request`), every code in the order `malformed`, `frozen`, `wrong_account`, `origin_mismatch`, `signer_mismatch`, `unknown_signer`, `not_a_manager`, `stale_log`, `fork`, `binding_mismatch`, `expired`. `request`: builder cases with `key`, `sign_request{purpose: station_binding, fresh_confirmation: true, label}` and `finishes` (`{label, signed_with, over: held \| {nonce}, code?}`). The note marks Atem's proposals as **agreed with Astation** (Atem #210 comment 7209922243; #120 comments 7209926358 and 7208696433): `owner` in the `unbound` and `released` states; a transfer's `subject` checked against the app's own login, never filled from the challenge; both refusal orders; a non-`member:` signer `malformed`. Runners: `crates/atem-client/tests/station_binding.rs`, the FFI's, the binding suites and `scripts/check-r9-vectors.py` |
| `r9-vectors-resigned-copy` | a current native manager's re-signed copy of a stop a removed or demoted manager signed (host-work-v1 §11.1 "A current manager's copy of a former manager's stop", condition (c); **agreed with Astation, Astation #114 comments 7208700195 and 7209301522**): `atem_client::control::check_resigned_copy(list, original_json, copy_json, candidate_feed_id)` (bindings `check_resigned_copy`, JS `checkResignedCopy`). `codes`: the refusal codes in the order checked (`malformed`, `not_a_stop`, `original_invalid`, `copy_invalid`, `same_record_id`, `intent_mismatch`, `feed_mismatch`). `entries`: after log L (`RC7_hs7_revoke`: r9-vectors-membership-log's `HS7_revoke` byte for byte; `RC7_demote_phone` and `RC8_demote_phone`: dev-phone demoted to `[control, view]` on E6 and on `RC7_hs7_revoke`, signed by dev-mac; `RC7_add_desk`: dev-desk, a native with `[control, view]`, added on L by dev-mac), each with `on`. `records`: `{label, note, signed_with, record, jcs, signing_input_hex, checks}` (`checks` `verify_control`'s verdict on each of the file's chains, as the control vectors write it) or `parse_error` (a copy whose `record_id` isn't a UUID v4): originals `O*` (dev-ipad's, the manager E6 removed, and dev-phone's before its demotion; a cover and a hold), `X*` (an original but one field), `B*` (originals that don't verify or aren't a manager's: forged, by an unknown member, by dev-desk who never held `manage` (`B4_viewer`), by the service's own key (`B5_service_key`), by a host's key), and copies `C*` (dev-mac's, the current manager's; and copies by dev-phone demoted, by the service's own key, a cover, by dev-newmac not yet in the list). `cases`: `{label, note, chain, freeze?, now_ms, original?, copy?, original_json, copy_json, candidate_feed_id, expect \| code, detail?}` (`freeze` a label of `r9-vectors-membership-log`'s `others` carried after the chain, which freezes the list: `frozen_list`, `malformed` `list frozen`): `expect` the `ResignedCopy` `{original_record_id, copy_record_id, signer, principal, action, feed?}` (`feed` `original` or `candidate`, absent for a host principal's record), or the first refusal: `malformed` (`original`, `copy`, `candidate_feed_id`), `not_a_stop`, `original_invalid` (`service_key_signed`, `host_key_signed`, `unknown_signer`, `not_a_manager`, `bad_signature`), `copy_invalid` (the copy's verdict, or `signed_by_principal`), `same_record_id`, then field by field in the body's order `intent_mismatch` (`detail` the field: each of `account_id`, `genesis_hash`, `origin`, `principal`, `principal_key`, `action`, `interrupt_running`, `revoke_seq`, `about.integration_id`, `about.by` once) or `feed_mismatch` at `feed_id`'s place. `checker_passes`: `{label, note, chain, now_ms, original, copy, candidate_feed_id, code, detail, snapshot{origin, candidate_feed_id, retained, snapshot, marks, covered, provisioned, expect}}`: a snapshot `check_snapshot_consistency` finds consistent (`expect`) whose stop the copy check refuses with `code` and `detail`: the checker is effect-only, the copy rule the adapter's publication rule. The field order, the details, the frozen list's refusal, `signed_by_principal` and the original's signer (a native that held `manage` at some `seq`) are Atem's readings. Runners: `crates/atem-client/tests/resigned_copy.rs` (with the generator, `write_resigned_copy_vectors`), the FFI's `tests/resigned_copy.rs`, the Swift, Kotlin and WASM suites (each also runs every record's `checks` through `verify_control_record`), and `scripts/check-r9-vectors.py`, which derives every answer from the bytes (each record's `verify_control` verdict from the replayed list, its `checks` only a cross-check) |

`kind: "scenario"` — `{name, requires, kind, side, log, note, setup,
steps}`. `log` names the vectors file whose entry labels the scenario
uses; `${hash:<label>}` is that entry's `entry_hash`, and
`${vector:<file>:<path>}` a value of a vectors file (dotted path, array
indexes as numbers). `side` is `host`, `client` (the fixture plays the
host, or for a restore or a backup writer the relay) or `relay` (the fixture plays devices and hosts against a relay
implementation; the relay's own HTTP shapes are Astation's).

`setup`: `host` (r8's host context plus `host_id`, `wall_clock_ms`,
optional `cred_agent: "locked"`, `astation_desktop_connected`, `link:
"relay"`: the link reaches Astation as the relay identity room, not the
local endpoint), or
`hosts` (several, each with a `name`); `pinned` (entry labels, genesis
first: the host's durable chain at the start); `sessions` (r8's, plus
`project`, the recorded launch project hash); `clients`
(`{name, principal, key, grant?}`: `key` names the client's keys in
`r9-vectors-keys`, `grant` a grant in a vectors file); `connected`
(clients connected and welcomed before step 0 through a full handshake
carrying nothing), `holds_lease` (`{client: epoch}`: connected, then a
real `acquire`); `relay_head`, `relay_now`, `desktop_connected` for the
relay side; `client_log` (labels: the log the client side's devices
verified) and `relay_occupied` (envelope versions the relay already
holds for the log) for a backup writer. No other client is connected at the start. Setup messages
are invisible to the steps, as in r8.

Steps: every r8 step (`send`, `expect`, `expect_none`, `advance_ms`,
`local_input`, `open_approval`, `close_approval`, `approval_applied`,
`turn_complete`, `restart_runtime`, `crash_runtime`, `reconnect`,
`assert`, …) with r8's meaning inside the channel, where
`${binding:<client>:<session>}` / `${lease_binding:<client>:<session>}`
stand for the client's current read / lease binding. New:

| step | meaning |
|---|---|
| `{"connect": c, "carry": [label], "client_head"?: label, "window"?: bool, "more"?: bool, "hello"?: {…}, "grant"?: …, "host"?: name, "transport"?: "relay"}` | a full `atem-ch1` handshake with c's key, then `hello` carrying those entries (`window`: the diverged form of R9.3); `client_head` is the head c reports; `hello` overrides hello fields |
| `{"send_membership": c, "entries": [label]}` | a `membership` op on c's open channel |
| `{"handshake": c, "vector": file, "tamper"?: {path: value}}` / `{"client_handshake": c, …, "client_log"?: [label], "accept_head"?: label, "init"?: {…}}` | drive the handshake from a vectors file (host side / client side), optionally changing one message field before it is sent |
| `{"expect_record": c, "dir": d, "counter": n, "vector_record": i}`, `{"send_record": c, "vector_record": i, "as_counter"?: n, "ct_from"?: dir}` | records byte for byte against the vectors |
| `{"expect_channel_error": c, "code": k, "at": "init"\|"finish"}`, `{"expect_client_refusal": c, "code": k, "sent_after_accept": n}`, `{"expect_closed": c, "reply": false}` | handshake errors (`at: "init"`: clear; `at: "finish"`: clear for a failed tag, else the host's first record, a session `error`); the client stops; a channel closed without a reply |
| `{"plain_frame": c, "json": msg}` / `{"expect_plain": c, "match": {…}}` | a session message outside any channel and the host's answer |
| `{"replay": {…}}` | resend an earlier handshake message into a new channel |
| `{"fail_next_membership_write": true}`, `{"crash_after_membership_commit": {runtime_gen, runtime_epoch}}` | the next `membership.json` write fails / the runtime dies right after it is durable, before the fences |
| `{"hold_dispatch": true}` | accepted work stays queued (not yet executing) until the end of the scenario |
| `{"set_wall_clock": ms}` | the host's wall clock jumps (expiry timers fire) |
| `{"unpair": true}`, `{"pair": {"log": [label]}, "result": "refused", "detail": d}` | `atem unpair`; a pairing that pins that log |
| `{"relay_append": {by, entry, expected, retry?}, "status": n, "reply"?: {…}}` | relay side: a device's CAS append |
| `{"relay_receive": hint, "tamper"?: {…}}` / `{"relay_result": r}` | relay side: a hint arrives; its verdict (`accepted`, `idempotent`, `duplicate`, `skew`, `invalid_times`, `bad_signature`, `ignored_after_resolved`) |
| `{"expect_push": {device, kind, at_ms?, collapse_id?}}`, `{"expect_no_push": {"for_ms": n}}`, `{"client_open": {…}, "plain": {…}}` | relay side: a provider push (`desktop_os`, `mobile`, `replace`), none, a recipient opening its sealed part |
| `{"expect_relay": {path: value}}` / `{"expect_relay_none": true}` | host side: the next relay message Atem sends (`push_hint`, `push_seen`) / none |
| `{"host_connect": {…}}` | relay side: a device then connects to a host pinned as given; client side (restore): the fixture's host answers an `init` with `accept_head` |
| `{"expect_local_status": {"recovery_pending": bool}}` | host side: `atem status` and the agent terminal's status row show (or no longer show) that a recovery is pending; the text is the implementation's |
| `{"fail_next_membership_write": {"at": "intent"\|"temp_write"\|"temp_fsync"\|"rename"\|"directory_fsync", "file"?: "carriage"\|"freeze"\|"host_policy"\|"host_policy_pending"}}` | the next device-list write fails at that step (`true` = `temp_write`); by default `membership.json`, `file: "carriage"` the carriage record (the first write of a carriage, R9.3), `file: "freeze"` the freeze file, `file: "host_policy"`/`"host_policy_pending"` the host policy's file / its pending file (R9.8a) |
| `{"assert": {"host_policy": {"relay_only": b, "revision": n, "pending": b}}}` | the stored host policy (R9.8a) as the files say (`pending`: `host_policy.pending` exists) |
| `restart_runtime` with `"disk": "as_written"\|"rename_kept"\|"rename_lost"\|"write_lost"` | what survived of the failed write: everything written, the rename kept (never directory-fsynced), the rename lost, or nothing of it. `restart_runtime` is an orderly stop (it writes §H's clean close unless the run halted); `crash_runtime` (which also takes `disk`) and `crash_after_membership_commit` don't. Held at start depends only on a fault record or an unreconcilable carriage record (R9.3), never on how the run stopped |
| `{"restore": …, "result": "withheld", "detail": "no_host_reachable"}` | client side: no host answered `init`; the restore waits (R9.5 step 3) |
| `{"client_backup": {by, kids, kit}}` | client side: device `by` starts writing a K backup of that sequence sealed to that kit, on its verified log |
| `{"expect_backup_put": {by, blob_version, bytes?, same_bytes_as?}, "name"?: n}` / `{"expect_backup_put_none": {by}}` | its next envelope upload (put-if-absent), optionally byte-exact or equal to an earlier upload; `name` labels its bytes / no further upload |
| `{"expect_log_append": {by, action, blob_version, seq, expected, backup_hash_of?, entry?}, "name"?: n}` | its next CAS append (`expected` the head label, `entry` a vector label the body must equal); `name` labels the committed entry |
| `{"relay_reply": {by, status, max_occupied?, head?, entries?}}` | the relay's answer to `by`'s last request; `@<name>` refers to a named upload or entry |
| `{"client_crash": c}` / `{"client_restart": c}` | the device dies / restarts from its durable state |
| `{"relay_receive_seen": seen}`, `{"expect_relay_ack": {op, acks}}`, `{"relay_restart": true}`, `{"relay_failover": {from, to}}` | relay side: a seen arrives (verdicts `applied`, `pending`, `ignored_after_resolved`); the relay's `push_ack`; the relay restarts from its durable store; another replica takes over |
| `{"relay_lost": true}`, `{"relay_ack": {op, acks}}` | host side: the last relay message Atem sent was lost; the relay acknowledges |
| `{"restore": {kit, relay_log, relay_blob, host_heads}, "tamper"?: {…}, "result": "restored"\|"refused", "detail"?, "freshness"?, "kids"?, "published": false\|{…}}` | client side: a Recovery Kit restore against that relay log and envelope with those host-signed heads; `published` is the `recovery_add` it then signs (none when refused) |
| `{"client_data": {"kid": k}, "result": r}` | client side: the restored device meets data sealed under `kid` |

Channel envelope steps (R9.7a; `r9-envelope-*`, host side). Every
`connect` that names a `channel` runs inside the envelope on Atem's
link: the router's `open` with that handle and `transport`, then each
`atem-ch1` frame wrapped in a `frame` event; every expectation on a
client's records unwraps them. Without `link_up` no link exists.

| step | meaning |
|---|---|
| `{"link_up": true}` / `{"link_down": true}` | Atem's link authenticates on a new socket (a new link generation; an unchanged re-authentication over the same socket isn't one and keeps the channels, session-v1 R9.7a lifecycle 6 as amended) / drops (every channel on it closes) |
| `{"connect": c, "channel": h, "transport": "relay"\|"direct", …, "expect_init_refused"?: code}` | the router opens `h` for client c, then a full handshake inside it; `expect_init_refused`: Atem answers the `init` with that clear error frame |
| `{"envelope_in": {…}}` / `{"envelope_in_bytes": {"channel": h, "bytes": n}}` | the router sends this envelope as is / a `frame` envelope for `h` whose serialized size is exactly `n` bytes (the harness pads the frame's `ct`) |
| `{"close_channel": h, "reason"?: r}` | the router closes `h` (the client went away) |
| `{"expect_envelope": {"match": {…}}}` / `{"expect_no_envelope": {"channel"?: h, "for_ms": n}}` | the next envelope Atem sends outside any client's records (a `close`) / none (for that handle) |
| `{"expect_channel_open": c}` | c's channel is still open and its attachment live |
| `{"send_record": c, "tamper": "tag"}` | c sends its next record with one bit of the tag flipped |
| `{"send_frame": c, "frame_of_plaintext_bytes": n, "expect_envelope_bytes"?: m, "unchecked"?: true}` | c sends a record of `n` plaintext bytes (any valid session message padded to size); `expect_envelope_bytes`: its compact envelope is exactly `m` bytes; `unchecked`: sent past the sender's own bound |
| `{"stall_link": true}` / `{"unstall_link": true}` | Atem's link stops taking messages / takes them again (queued output builds up) |
| `{"fill_queue": c, "bytes": n}` | c's requests make Atem queue at least `n` bytes for c's channel while the link is stalled |

New `assert` keys: `channels` (channels open on the link),
`attachments` (as r8).

Station acknowledgment steps (`r9-control-ack-*`, `side: "relay"`;
delegated host-work design I.5.8 and test 48, host-work-v1 §11.4; an
ack's effects may carry typed reasons, wire rule 10, O5, **for
Astation's sign-off**, amended for step 4: `r9-control-ack-reasons`
carries them on refused and pending results, beside the same ack without
them; they count nothing and the re-sign alerts stay). The
fixture plays the hosts and the Portal against a Station's
acknowledgment ledger (the reference is `atem_client::control::AckLedger`,
exported to the bindings as `AckLedgerHandle`), with the Station's
persistence: each transition's next state and its report intents are
committed together before any POST, the Station adopts the next state only
after the commit, and a restart reloads the committed state. Setup:
`station` (`{origin, account_id, genesis_hash}`: the ledger's Station and
device list), `records` (the vectors file the records' labels name:
`r9-vectors-host-work-control`), `integrations` (`integration_id` →
principal), `links` (each link's verified association by name: `{account_id,
genesis_hash, host_id, host_trust_gen, connection_id}`),
`station_now_ms` (the Station's clock at the start) and, in a fixture with
a `403` or a resume, `report_client_id` (the Station's report client ID at
Auth). Every ledger call is made at the Station's clock.

| step | meaning |
|---|---|
| `{"control_record": label, "revoked_at_ms"?: n, "covered_hosts": [host], "made": [report_id], "commit"?: false}` | the Station stores the record `label` in its feed and records it (`revoked_at_ms`: when the Portal revoked the integration, an authenticated original time, for the Station's own first revoke; the ledger keeps `min(revoked_at_ms, the record's issued_at + 1 hour)` as the deadline's start; absent, no authenticated original time (`None`): the start is the record's `issued_at`; **changed** with `r9-control-ack-late-start`: an absent `revoked_at_ms` meant the clock before, and a runner that still takes the clock gets another deadline on that fixture); `made`: the report ids the transition made, in order; `commit: false`: the Station dies before the commit, and the transition is lost |
| `{"learn_revoked_at": principal, "revoked_at_ms": n, "made": [report_id], "commit"?: false, "refused"?: code}` | the Station learns an authenticated original time of `principal`'s revocation after it recorded its own revoke (`learn_revoked_at`): the start only lowers (after the final too, where it makes no report and changes none); `refused`: the ledger refuses it with that code (`unknown_revocation`, `malformed`) and nothing changes |
| `{"control_ack": message, "link": name, "made": [report_id], "commit"?: false, "refused"?: code}` | a host's `control_ack` (the complete wire message, read with the strict reader) arrives on the link `name`; `refused`: the ledger refuses it whole with that code (`not_the_link`, `other_account`, `other_station`, `not_the_record`, `incomplete_link`, `malformed`) and nothing changes |
| `{"tick": true, "made": [report_id], "commit"?: false}` | the Station's timer, at its clock |
| `{"advance_ms": n}` | the Station's clock moves |
| `{"restart": true}` | the Station restarts: it reloads its last committed state |
| `{"replica": step}` | two replicas load the same committed state and process `step` (a record, an ack, a learn or a tick): the same next state and intents, byte for byte; the first commits, the second's compare-and-swap fails and it processes `step` again on the new state, making nothing |
| `{"either_order": [step, step], "made": [report_id]}` | two Stations load the committed state; one processes the two input steps (each with no `made`) in their order, the other in the reverse: the same next state, byte for byte, and the same report ids made by the two together, `made`, in either order; the first order commits |
| `{"branch": [step]}` | another history: a Station loads the committed state and goes on through these steps alone (its own clock, from the current one); nothing of it (state, clock, report client ID, the Portal's records) reaches this history |
| `{"expect_start": {principal: n}}` | each revocation's start, exactly as the state keeps it (`revocations`' `revoked_at_ms`), by principal |
| `{"expect_report": [intent]}` | what the Station sends now, in order (`pending_reports`), exactly: each `{"not_before": [report_id], "report": {…}, "report_id": "…"}`, the report `{"kind": "revocation_applied", "integration_id", "host", "record_id"}` or `{"kind": "revoked", "integration_id", "outcome", "pending_hosts"}` |
| `{"confirm": report_id}` | the Station POSTs that report (it must be sendable now) and the Portal answers `200` (for a repeat, its recorded `200`): `confirm`, committed |
| `{"report_failure": {"report_id", "status": n \| "no_answer", "code"?, "reached"?: true, "answer", "alerts"?: [alert]}}` | the Station POSTs that report and the Portal's answer is `status` (`no_answer`: a network error or a timeout; `reached`: the Portal recorded it before the answer was lost; `code`: the Portal's error code, for the reader). `answer` is its class (`ReportAnswer`: `retry`, `refuse`, `stop_reporting`): `retry` changes nothing, `refuse` is `refuse(report_id)` and `stop_reporting` is `stop_reporting(client_id)` under the Station's current report client ID, committed, and `alerts` are the operator alerts that transition raised (`{"kind": "report_refused", "report_id"}`, `{"kind": "reporting_stopped", "client_id"}`; none when absent) |
| `{"resume_reporting": client_id, "alerts": [alert]}` | the Station restarts as the report client `client_id` (its current one from then on) and calls `resume_reporting(client_id)`, committed: the same ID as the stop's keeps every report, another ID drops the reports pending at that moment and nothing else (`{"kind": "reports_dropped", "client_id": <the stopped ID>, "dropped": [report_id]}`; every revocation reports on) |
| `{"expect_resign_alerts": [label]}` | the records still alerted for re-signing (`resign_alerts`), by label |
| `{"expect_counts": [count]}` | the ledger's counts, exactly as its state writes them (`to_json`'s `done`): each effect in force on a host, `{"effect", "host", "principal", "record_id", "revoke_seq"?}` (the record whose result first said so; `revoke_seq`, a host principal's interrupt), sorted by principal, effect (`revocation` first), `revoke_seq` and host |
| `{"expect_refused": [report_id]}`, `{"expect_dropped": [report_id]}`, `{"expect_stopped": client_id \| false}` | the reports refused for good, sorted; the reports a resume under another report client ID dropped, sorted; the report client ID reporting is stopped under, or `false` |
| `{"expect_portal": [report_id]}` | the report ids the Portal recorded, sorted, each with one body (a runner without a Portal model skips it) |

An unknown step or key fails the run. The report ids are known answers:
`scripts/check-r9-vectors.py` recomputes every one in these files from its
definition (host-work-v1 §11.4, "Reports") and its report's integration
and host, derives each `expect_counts` from the steps alone (the
records tracked and the acks taken), every report each step makes, in
order (a `revocation_applied` at a covered host's first count once the own
revoke is recorded, or at the own revoke for the hosts counted before it;
a final after its deadline or at its last covered host, its `not_before`
the reports of the hosts counted then; none from a learn or a tick), what
the Station sends at each `expect_report` (and that each report it
confirms or fails is sendable), and each `expect_start`,
`expect_refused`, `expect_dropped` and `expect_stopped` (a revocation's
start from its own revoke's `revoked_at_ms` or `issued_at`, lowered by
every learn; the deadline 24 hours after it).
`r9-control-ack-late-start` (**Atem's proposal, #120 comment 7234876179,
agreed with Astation, #120 7237859171**): an own revoke recorded with no
authenticated original time and the original time learned later, which
only lowers the start (after the final too, where no report changes and
none is sent twice). `r9-control-ack-replacement-feed`
(Astation #114, items 2 and 6, agreed 2026-11-22): a Station's
replacement feed carries a current manager's original stop unchanged
(`M7_revoke_interrupt`, naming the old feed), a fresh ledger (no carried
settlement) counts it per host from acks naming the new feed, and its
re-sign alert ends once both covered hosts have each effect in force. They run in `crates/atem-client/tests/r9_fixtures.rs` and in the
Swift, Kotlin and WASM conformance suites (through `AckLedgerHandle`).

Delegated host work (`r9-delegated-*`, `side: "host"`; session-v1 R9.14,
behind `host.delegated`, which no host advertises). Two host runners run
them: the in-process one (`membership::fixtures_tests`), through the fake
runtime, and the real runtime's (`tests/r9_runner`), through the runtime's
debug-only drive hook (`ATEM_TEST_HOST_WORK_DRIVE`, with
`ATEM_TEST_HOST_FEATURES=host.delegated`; `src/runtime/test_hooks.rs`). No
client-side runner (atem-client, the bindings, Astation's) runs them: the
`host_work_*` and `adopted_chat` steps play host-internal parts, and what a
client observes is in the fixtures' `expect` steps.

The harness's rules. Host-work's internal attachment is made at each
runtime start, after the start's recovery, with a start check that says
`go`. Every prompt pasted on a session is its agent's turn `turn-<n>` (`n`
counts the prompts that process took), taken at once, so the chat's
acceptance journals a host-work prompt's turn; the turn ends at
`turn_complete`. Host-work's lease is released at the pass after its turn
ended, as the runtime's renewal pass does; its renewals aren't played, so a
host-work turn stays under the 15 s lease (no `advance_ms` while one runs).
A step's `result` is a subset match: each key it names must equal what
host-work heard, and other keys aren't checked.

| step | meaning |
|---|---|
| `{"host_work_submit": session_id, "request_id": r, "task_id": t, "sender": s, "text": x, "result": {…}}` | host-work submits attempt `r` of task `t` (sent by `s`): a session-v1 `submit` of the prompt `x` on its internal attachment, acquiring the lease (`acquire: true`), with the attempt's provenance. What host-work heard: the refusal, `{"code", "detail"?}` (for example `lease_held`, `request_id_reused`), or the receipt after the step, `{"state", "detail"?}` |
| `{"host_work_verdict": "go"\|"withdraw"}` | host-work's start check (R9.14 item 3) answers that from now on (a runtime start resets it to `go`) |
| `{"host_work_withdraw": session_id, "request_id": r, "task_id": t, "sender": s, "text": x, "result": w}` | host-work withdraws attempt `r` (R9.14 item 4; its immutable values from those fields). `w`: `rejected` (it was `accepted`, now `rejected` `withdrawn by the host`, or was `rejected` already); `listed` (not in the journal: on the refusal list); `reused` (the id is recorded under another submitter: nothing changed); `list_full` (not in the journal, and the refusal list is full: nothing written); `started` (it is `executing` or past it); `halted` (a write it needed failed: the journal halted, §I) |
| `{"host_work_interrupt": session_id, "request_id": r, "revoke_only"?: true, "result": i}` | the interrupt with host authority of `r`'s turn (R9.14 item 5; the turn check's chat half read from the session's chat), or its revoke-only call. `i`: `written` (the turn check passed, another controller's lease, if any, was revoked, and the key was written and delivered, as item 5 defines it); `revoked` (the revoke-only call: the turn check passed and another controller's lease, if any, was revoked; nothing written); `not_current_turn` (the session's chat shows no turn of `r` running: its prompt not taken yet, the turn ended, no turn state, or another turn); `not_executing` (`r` isn't `executing`: queued, settled, or never admitted); `halted` (the journal halted, §I) |
| `{"adopted_chat": session_id, "current_turn": t\|null, "last_completed": t\|null, "outcome"?: "done"\|"interrupted", "chat"?: false}` | after a restart, the adopted worker's chat arrives showing those turns (`outcome`: how `last_completed` ended, absent when not known; `chat: false`: no turn state). A host-work prompt `executing` at the restart stays `executing` until then (at most 60 s) and is then decided as R9.14 item 6's table says. The two runners differ here: the in-process runner feeds the chat state; the real-runtime runner waits until the real agent's chat shows it and every reconciliation is decided, and reports `chat: false`, which the real agent can't produce on demand, NOT RUN with its reason |
| `{"turn_complete": session_id, "turn_id": t, "outcome"?: "done"\|"interrupted"}` | r8's step; in r9 scenarios `outcome: "interrupted"` ends the turn interrupted (the agent's `[Request interrupted by user]` entry). r8 fixtures have no `outcome` |

| fixture | checks |
|---|---|
| `r9-delegated-provenance` | items 1, 2: host-work's attempt is `lease_held` while a native holds the lease, and nothing runs; once free, host-work acquires it as any controller (`lease_changed{granted}`, a native's Send `lease_held`); its receipt carries `task_id` and `sender` for a native's `receipt_query`, through the turn's end; the lease is released at the turn's end |
| `r9-delegated-start-check-withdraws` | item 3: withdraw → `rejected` `withdrawn by the host` before any effect; go → it runs; a queued attempt is checked when it would start, not at admission |
| `r9-delegated-withdrawal-refusal-list` | item 4: an attempt not in the journal is `listed`, reads `rejected` `withdrawn by the host`, its late submit gets that receipt and never runs, and the restart records it so; a queued one `rejected`, an executing one `started` |
| `r9-delegated-host-interrupt` | item 5 (and 6): the turn check (that it comes first is pinned by the host's unit tests), a native's taken-over lease revoked with the Esc, again by the revoke-only call (which writes nothing); a restart while the turn runs keeps it `executing` (adopted chat), the interrupt delivered once more, the turn's real end `completed` `interrupted` |
| `r9-delegated-recovery-withdrawn` | item 6: after an orderly restart and after a crash, recovered `accepted` host-work requests `withdrawn at recovery`, a refusal-list entry with its own detail, nothing of host-work run at its re-welcome, a native's queued prompt keeping §H |
| `r9-delegated-request-id-across-submitters` | item 7: `request_id_reused` both ways between host-work and a native, even with every immutable value equal |

In r9 scenarios `advance_ms` moves the host's (or relay's) monotonic
and wall clocks together, and `set_wall_clock` the wall clock only.
`expect_push` takes `due_at` (the stage's due time on the relay's clock,
absolute) and optional `replica`; setup `immediate_mobile` lists the
devices opted in to immediate mobile pushes (default: none),
`replicas` the relay replicas. `connect` also takes `"transport":
"direct"` (:8080).

New `assert` keys: `head` (label), `membership_applied` (label),
`frozen`, `frozen_genesis`, `evidence_count`, `evidence_reason`,
`control_gen` (`{principal: n}`), `members`, `stored_sig` (label whose
signature is stored), `channel_id`, `carried_ever`, `receipts`
(`{request_id: {state, detail}}`), `host` (which host of `hosts`),
`pending` (`{label: "pending"|"active"|"cancelled"}`, R9.5),
`recovery_key` (the `r9-vectors-keys` name of the current kit),
`k_backup` (the newest `k_backup` record), `membership_halted` (the
journal halted by a device-list write fault), `membership_unclean`
(`{seq, hash}` of an intent beyond the head, or `null`),
`membership_held` (no remote admission until a manager reconciles,
R9.3), `carriage_record` (a carriage record is on disk),
`fault_record` (a device-list fault record is on disk),
`frozen_durable`.
`assert_client` (optionally `by`): `discarded` (prepared entries or
envelopes discarded), `log_head`, `log_head_seq`, `may_rotate_k`,
`may_seal_backup`, `freshness`, `refetch`, `k_stored` (a restored `K`
set stored as current), `user_notice` (`waiting_for_host`),
`k_backup_committed` (the newest committed version in its log),
`backup_done`, `backup_error` (`relay_misbehaviour`), `may_use_k`.
A restore's `tamper` may name kit fields (`kit.account_id`,
`kit.genesis_hash`): the kit is altered without recomputing its tag.

Until the r9 harness first runs them, an r9 scenario lists the
expectations its checks need; messages of r8 ops it doesn't expect
(`session_changed`, `executing` receipts, `membership_head` events to
other attachments) are tolerated at the end. Pinning r9 makes the end
strict as in r8.
