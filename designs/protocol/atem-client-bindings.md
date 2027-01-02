# atem-client bindings: the binding and effect contract

`atem-client` is the shared client core of atem-session r9: canonical encoding and
signatures, the device-list verifier, the channel `atem-ch1`, the hello and welcome,
the session-v1 client machines, push hints and seen, the Recovery Kit, K backups and
the restore. `atem-client-ffi` (`crates/atem-client-ffi`) puts a small, safe surface
over it for:

| consumer | binding | artifact |
|---|---|---|
| Astation macOS / iOS | UniFFI 0.32.2 → Swift | SwiftPM package `AtemClient` + `atem_client_ffiFFI.xcframework` (static libs: macOS arm64+x86_64, iOS arm64, iOS simulator arm64+x86_64) |
| Astation Android | UniFFI 0.32.2 → Kotlin (JNA) | `atem_client_ffi.kt` + `libatem_client_ffi.so` per ABI |
| browser, Node bots, the relay | wasm-bindgen 0.2.101 (feature `wasm`) | `atem_client_ffi.js` + `atem_client_ffi_bg.wasm` (+ `.d.ts`) |
| Rust bots | the `atem-client` crate itself | — |

Everything is sans-I/O: the app owns sockets, storage, timers, UI,
notifications and key storage. The binding takes bytes, times and key
results in and gives bytes, decisions and effects out. The protocol is the r9
appendix of [atem-session-v1.md](atem-session-v1.md); an overview is in
[README.md](README.md).

**Selected Station.**
`stationRouteOffer(requestJson:relayUrl:sessionToken:)` uses the
shared strict decoder, origin normalization and domain-separated HMAC for
[Selected Station Handoff v1](station-route-v1.md). Native must validate and
recheck the exact authenticated session, account, selected Station and
connection before signing/sending. After saving the selection, the host sends
an authenticated `accepted` acknowledgment; native verifies it against its
exact pending offer with
`stationRouteVerifyAccepted(offerJson:acceptedJson:sessionToken:)` and
rechecks the captured app context. The helpers perform no I/O and grant no
R9 authority. Conformance uses `fixtures/station-route/v1.json`.

Remote launch and messages use the existing production binding surface. Check
the admitted welcome's features, then send session-family JSON through
`ClientConnection::send_json` (Swift/Kotlin/WASM: `sendJson`; Rust core:
`Attached::send`). Results arrive as
`ClientEvent::Family { family: "session", op: "host_work_result", json }`.
The core checks the exact host, channel, attachment and request correlation
before emitting that event, a `reply_query`'s non-null reply only with the
asked task's `result_id` (`UUIDv5(NAMESPACE_OID, "result:" + task_id)`,
exported as `host_work_result_id`); a result that answers nothing fails
`on_frame` with `malformed` and closes the channel, like any unbound result
(the app reconnects and asks again with a new id). A task's id is a UUID v4
in every op. Four exports give an app the core's checks for its own use:
`host_work_request_valid(message_json)` (the reader `send_json` applies),
`host_work_result_answers(request_json, result_json)` (the strict reader
and the request correlation applied to every result, a duplicate key
refused; not the channel binding of `attachment_gen` and `channel_id`,
which only the connection has),
`host_work_interrupt_rollback_allowed(features)` (true only when the
welcome's features list both `host.work` and
`host.interrupt_rollback`: `send_json` refuses a `work_interrupt` with
`rollback` otherwise, `host feature not available`; for an app deciding
whether to offer "stop and roll back") and
`host_work_request_available(message_json, features)` (`send_json`'s whole
feature check of a request: false when the reader refuses it, else its
op's feature listed and each gated form's own, `rollback` among them);
the conformance suites run `requests-v1.json`'s `cases`, `gates`,
`answers`, `reply` results (each as the answer to its
`reply_query`) and `item` results (each as the answer to
the `work_query` of its own task) through them. Apps still inspect errors and each item's status.

The Rust core also names (a constant, not exported by the bindings) the
session feature `chat.task_turns` (`revision::CHAT_TASK_TURNS`, below).

| Feature | Operations | Contract |
|---|---|---|
| `host.launch` | `host_profiles`, `host_launch_query`; `host_launch` is gated on `host.workspaces` (below), its `workspace` being required | [Host work](atem-host-work-v1.md) |
| `host.work` | `work_enqueue` (its task's `target` one session or a group's address, its optional `mark`), `work_query`, `work_cancel`, `work_interrupt`: each answered with the task's status, an `item` (`item_result_read`; "Items" below) | [Host work](atem-host-work-v1.md), [Messages and tasks](../messages-and-tasks.md) |
| `host.reply` | `reply_query` | [Host work](atem-host-work-v1.md#reply) |
| `host.messages` | `message_publish`, `message_query` | [Messages and tasks](../messages-and-tasks.md) |
| `host.activity` | `activity_list`, and the host's `activity_changed` after it | [Messages and tasks §12](../messages-and-tasks.md#12-the-activity-list) |
| `host.schedules` | `schedule_list`, and the host's `schedule_changed` after it, `schedule_get`, `schedule_put`, `schedule_act` ("Schedules" below): a native member's that holds `control` | [Messages and tasks §16](../messages-and-tasks.md#16-schedules) |
| `host.workspaces` (listed with hosting on) | `workspace_list`, `workspace_browse`, `workspace_delete`, and `host_launch` (its required `workspace`: the core sends it only with this feature listed) | [Host work §3](atem-host-work-v1.md#workspaces-hostworkspaces) |
| `host.attachments` | `attachment_put` | [Host work](atem-host-work-v1.md#6-attachments-and-mark) |
| `host.agent_options` (listed with hosting on) | `host_agent_options`, `host_launch_report`, `host_launch_sign_in`, and `host_launch`'s optional `auth` and `model` (sent only with `host.workspaces` listed too). A `launch_report` answers both the report request and a sign-in action of the same `request_id`. A report's `refusal` is a string the core reads (`host_work_result_answers` refuses an unknown one): `settings_args` (Claude Code's arguments pass `--settings`, any mode: Atem passes it its own settings file; a profile passing one doesn't load, so it comes from the environment's `CLAUDE_CLI_ARGS`) is apart from `settings_key` (a key found in settings), and `codex_args` (Codex's `credentials` mode: its arguments, `CODEX_CLI_ARGS`, would take it past the key proxy) apart from both: match the code, never the detail's text; a Codex profile may list `credentials` (its OpenAI key through the key proxy); conformance: every `launch_report` result of `requests-v1.json` read as the core reads it | [Host work §3](atem-host-work-v1.md#sign-in-modes-and-models-hostagent_options), [agent-auth](../agent-auth.md) |
| `session.last_message` (session-v1 §4; every host lists it) | nothing to send: each descriptor's optional `last_message` (`SessionInfo.last_message`, a `LastMessageInfo{message_id, role, at, preview}`), the session's newest message with text or files as this attachment's chat history shows it (files alone preview their names; tool use only and approval cards never count). Unread state keys on `(session_id, process_gen, message_id)`. `session_descriptor_read(descriptor_json)` (WASM `sessionDescriptorRead`) reads one descriptor as the registry does: `None` when a v1 field is broken, else its `SessionInfo` | [session-v1 §4](atem-session-v1.md#4-session-registry) |
| `chat.queue` (session-v1 §J; every host lists it) | `submit_prompt(session_id, request_id, text, files, deliver, now)` (WASM `submitPrompt(sessionId, requestId, text, nowMs, deliver, files)`, the two optional ones last: `deliver` the string `"queue"` or `undefined`, `files` an array of ids or `undefined`) with `deliver` `Deliver::Queue` marks the prompt `deliver: "queue"`; refused (`Request` "host feature not available", nothing sealed) when the welcome doesn't list the feature (the rule for every mode: send `deliver: "X"` only when the welcome lists `chat.X`), and so is a hand-built submit carrying `deliver` through `send_json`. An app sends the mark only to a host listing it and a plain prompt (`None`) otherwise. Its receipt: a ready agent runs it as any prompt (`completed`, `done`/`interrupted`, with its `result`); a working one gets it written at once, `completed` with `detail` `delivered while busy` and no `result` (Astation shows **Delivered**), or `outcome_unknown` when the write's fate isn't known; one the agent can't take yet is kept, `accepted`. What the chat says of the messages that wait (`opened.waiting`, `status.waiting`, `waiting`, `waiting_gone`, `cancel_result`, `send_anyway_result`) the core hands to the app as it came (`ClientEvent::Family`), so the app reads it by key; the app builds chat-v1's `cancel` and `send_anyway` itself, with `binding_json(session, false, now)`, and sends them with `send_json` | [session-v1 §J](atem-session-v1.md#j-chat-messages-that-wait-chatqueue) |
| `chat.task_turns` (session-v1 r8 §B "Task turns"; every host lists it) | nothing to send: the chat-v1 user message of a task's prompt carries `task: {task_id, prompt}` (the task's id, the sender's own text), and the core hands chat-v1 host messages to the app as they came (`ClientEvent::Family`), so the app reads it by key. Render a message carrying it as a task bubble from `task.prompt` (the framed text when it is absent) and link it to the task by `task_id` | [session-v1 §B](atem-session-v1.md#b-history-pages-in-the-ordered-conversation-stream) |
| `session.model` (session-v1 §6; every host lists it) | `submit_model(session_id, request_id, model, now)` → `Outgoing{id, frame}` (WASM `submitModel`): a `model` submission under the held lease; a name that isn't a model name is refused before sealing. `send_json` refuses a hand-built one without the feature. The descriptor's `model` is the one Atem typed: the CLI may have turned it down, or a switch at the terminal, Codex's `-c model=…` or a settings file may have chosen another | [agent-auth §5](../agent-auth.md#5-session-v1-feature-sessionmodel) |
| `host.interrupt_rollback` (every paired host lists it) | `work_interrupt`'s optional `rollback: {task_id}` (a fresh lowercase UUID v4, never the interrupted task's): a task that started gets a rollback task of that id, from the app's principal, which runs next on its session, right after the stopped turn and ahead of the tasks queued there, a done task's too (no Esc then); one that never started gets nothing (`not running`; use `work_cancel`). The answer is what the request without `rollback` answers, and doesn't say whether the rollback task was queued: follow it with `work_query` on its id (missing after an error: send the request again). The same request again is a plain `work_interrupt` (the task's current status), nothing queued twice; another request naming the id is `request_id_reused`; a rollback task can't be rolled back (`forbidden`, `rollback task refused: a rollback task can't be rolled back`), and a task gets one rollback task (another rollback id for it: `forbidden`, `rollback task refused: the task already has a rollback task`). Any refusal of the rollback part refuses the whole request, no Esc, `detail` `rollback task refused: <why>`: send the stop alone then. These texts are contract: `host_work_rollback_refused(detail)` is true exactly for them (a refusal of the stop itself never starts with the prefix), and `host_work_rollback_refusal_texts()` gives the prefix and the host's two reasons; vectors `requests-v1.json`'s `rollback_refusals`. Sent only with both features listed (`host_work_interrupt_rollback_allowed`) | [Host work §11.2](atem-host-work-v1.md#112-work_interrupt), [task-delete](../task-delete.md) |
| `host.unlock` (unlock custody, e2e-encryption.md "Unlock custody (#234)"; a host lists it on a pinned list) | `unlock_get` → `unlock_pending`, `unlock_answer` → `unlock_result` (session-v1 R9.15), sent only to a host listing the feature, by an unlock custodian (a native manager in effect with a P-256 `auth_key`; the host refuses anyone else `forbidden`). The core's `Attached::send_unlock_get` (with what the custodian opened from its hint: an `unlock_pending` whose request isn't the hinted one is refused, so no app has to check it; a hand-built `unlock_get` through `send_json` is refused) and `send_unlock_answer` track each request until its answer; the bindings export both (`ClientConnection::send_unlock_get` with the hint's `UnlockPlain`, `send_unlock_answer`), the messages' readers and builders, and the `unlock_requested` hint's verifier and opener (§2 "Unlock custody (#234)") | [session-v1 R9.15](atem-session-v1.md#r915-unlock-custodys-carrier-hostunlock), [R9.9](atem-session-v1.md#r99-push-hints-seen-and-the-relays-schedule) |

Listed by every paired host, with hosting on: `host.senders`'s session op
`host_enc_key_get` goes through `send_json` the same way
(session-v1 R9.8, R9.14). It (and `host_enc_key_new`,
below) also goes to a host listing `host.native_mail`, which brings the
host encryption key (designs/offline-tasks.md §3.1). The core refuses it without either feature
(`session::r9::host_enc_key_allowed`), reads it
as the host does and tracks each request, and its answer arrives as
`ClientEvent::Family` with `op` `host_enc_key`. A
`host_enc_key` answer is taken only from the channel's host at its trust
generation; its `host_id`, `host_trust_gen`, `enc_key.pub` and `enc_sig` are the
arguments of `host_enc_key_action` (below), which a manager signs. A third,
`host_enc_key_new` (the routine rotation of a host's key), has its own sender,
`send_host_enc_key_new(request_id, now)` → `Outgoing{id, frame}` (WASM
`sendHostEncKeyNew`; `send_json` takes a hand-built one the same way): keep
`request_id` (a UUID v4) for a retry after a lost answer. The host answers with
its one pending key, a `host_enc_key` carrying this request's `request_id` and
`state: "pending"`, taken only for the request it echoes (its `id` as `re`, and
`request_id`). Before the owner's fresh confirmation, verify its `enc_sig`, then
run `check_change` and `change_advisories` (below, with `check_change`'s
refusal): a `previous_key_window` there needs the owner's explicit confirmation
that the rotation shortens the older key's window. A retry under the same
`request_id` gets the same key, before or after an entry set it (the host keeps
the last 64 requests; one past them is a new request); `state: "pending"` names
a key handed out for a rotation, on a retry after an entry set it too, and
whether the list holds it by now is for the manager's own log (`check_change`'s
`enc_key_reused`) to say (an evicted id can get a different key, and a retry
after promotion can still read `pending`; host-work-v1 §11.5).

Persist launch request IDs and immutable message/task identities before sending.
Recover uncertain results with their query operations; a retry uses a fresh
exchange `id` and preserves the original request or envelope. A `started` launch
does not mean chat is ready, and a `working` task isn't `completed`. The client tracks at most 64 outstanding host-work exchanges;
reconnect and query after a lost response rather than filling that bound.

A service needs the scoped `launch`, `message` or `notify` ops signed in its grant;
`agent.prompt` alone does not authorize creating a process. A native member needs
`control`.

Every production SDK artifact includes these files, each listed in its SHA-256
manifest (`atem-client-<version>-` before each name):
`host-work-requests-v1.json`, `host-work-items-v1.json` (the items,
designs/messages-and-tasks.md), `host-work-schedules-v1.json` (schedules,
§16 there), `groups-group-repos-v1.json` (the field seal
and a group's repos document, designs/groups.md §3), `rows-rows-v1.json`
(memory, skill and vault rows, designs/memory-and-vault-scopes.md),
`session-descriptors-v1.json`, `session-submit-v1.json`,
`session-files-v1.json` (files in chat, §2 "Files in chat"),
`session-approvals-v1.json` (questions and plans, §2 "Questions and plans"),
`session-load-v1.json` (the `load` messages, §2 "The machine's numbers"),
`session-commands-v1.json` (the owner's commands, over the device list of
account Credentials, §2 "Commands of the owner"),
`session-identity-v1.json` (a host's identity, designs/atem-identity.md: the
`atem_id` rule, ASCII only, and the `display_name` rule, any script, which
`atem_id_ok` and `display_name_check` export and the welcome's optional
`display_name` is read by, `WelcomeInfo.display_name`),
`host-work-prompt-framing-v1.json`, `host-work-framing-size-v1.json`,
`host-work-framing-host-result-v1.json`, `r9-vectors-host-work-control.json`,
`r9-vectors-push-hint.json`, `r9-vectors-delegated-wire.json`,
`r9-vectors-host-envelope.json`, `r9-vectors-native-envelope.json`,
`r9-vectors-station-calls.json`, `r9-vectors-required-verifier.json`,
`r9-vectors-verifier-report.json`, `r9-vectors-signer-report.json`,
`r9-vectors-station-binding.json`, `r9-vectors-resigned-copy.json`,
`credentials-v1.json` and `credentials-device-list-v1.json` (account
Credentials' formats and the device list their signer classes are judged
against, §2 "Account Credentials"), `credentials-host-lock-v1.json` (the host
lock statement, over that device list, §2 "The host lock statement"),
`credentials-cred-requests-v1.json` (access requests, the `host.creds` messages,
an unlock's `ask`, machine proofs, automatic unlock and lock states, over that
device list, §2 "Credential requests, lock states and automatic unlock"),
`custody-v1.json` (unlock custody's formats, §2 "Unlock custody (#234)") and the
eight `r9-control-ack-*.json`. They are the shared positive/negative request
vectors from `fixtures/host-work/requests-v1.json`, session descriptors and what
a client reads from each (`last_message`, `model`, `models`, `sign_in`,
`group_id`; a broken v1 field or `group_id` refuses the descriptor) from
`fixtures/session/descriptors-v1.json`, session-v1 submits with and without
`deliver` (a string; `queue` the only mode a host takes, any other value
refused; never in the payload digest; refused beside a kind other than
`prompt`), `files` (a list of strings in a prompt's payload
and its digest; 1 to 10 different UUID v4s) and `command` (a `!` command's
statement and signature, two strings in them too, with the first rule its submit
breaks) from
`fixtures/session/submit-v1.json`, files in chat (the limits, the field a
described file breaks, the name a disk name is sent under, and the messages that
decode) from `fixtures/session/files-v1.json`, approval cards with questions or a
plan and their answers, read or refused, from
`fixtures/session/approvals-v1.json`, the `load` messages that read and
those refused from `fixtures/session/load-v1.json`, the owner's command
statements and messages, read, signed, verified or refused, from
`fixtures/session/commands-v1.json`, the prompt framing's vectors from `fixtures/host-work/prompt-framing-v1.json` (tags,
escaping, rendered prompts and the size check), the preflight size cases from
`fixtures/host-work/framing-size-v1.json` (each with its complete inputs and the
expected checked length), the host-result header's prompts from
`fixtures/host-work/framing-host-result-v1.json` (another host's reply, naming
that host and no session, rendered byte for byte, with the inputs never
rendered; host-work-v1 §11.5, "The delivery"), the control records' vectors from
`fixtures/r9-vectors-host-work-control.json` (§9), the push hints' vectors from
`fixtures/r9-vectors-push-hint.json` (approvals and `task_status` hints, R9.9),
the delegated wire shapes and the r9 welcome's `verifier` from
`fixtures/r9-vectors-delegated-wire.json` (session-v1 R9.14; R9.2 and R9.8), the
envelopes' and results' vectors from `fixtures/r9-vectors-host-envelope.json`
(host-work-v1 §11.5, host role), the Station calls' byte goldens from
`fixtures/r9-vectors-station-calls.json` (host-work-v1 §11.4, §9), the device
check's requirement of each unsigned entry body from
`fixtures/r9-vectors-required-verifier.json` (session-v1 R9.2 "The device
check's helper"; "The verifier's inventory" below), a member's signed verifier
reports from `fixtures/r9-vectors-verifier-report.json` (session-v1 R9.2; "A
member's signed verifier report" below), a native manager's signer reports from
`fixtures/r9-vectors-signer-report.json` (host-work-v1 §11.1; "A manager's
signed signer report" below), a native manager's Station binding proofs, from
`fixtures/r9-vectors-station-binding.json` ("A manager's Station binding proof"
below), a current manager's re-signed copies of former managers' stops judged by
`check_resigned_copy` from `fixtures/r9-vectors-resigned-copy.json`
(host-work-v1 §11.1, condition (c); §9 "The copy check" below) and the Station's
acknowledgment fixtures `fixtures/r9-control-ack-*.json` (§9). The Rust core's
tests run all of them; the Swift, Kotlin and WASM conformance suites run the
framing vectors through the exports of [Prompt framing](#prompt-framing), the
control records', the push hints', the envelopes' and results' and the Station
calls' vectors, the acknowledgment fixtures, the session descriptors (through
`session_descriptor_read`), files in chat (through `chat_file_limits`,
`chat_file_check` and `chat_file_name`), questions and plans (through
`approval_request_read` and `question_answer_problem`), the `load` messages (through
`load_read`), the owner's commands (through `CommandRequest` and
`command_message_read`) and the hello refusals' next steps
(`r9-vectors-held-tail`'s `hello_refusals`, through `refused_next_step`), and
`scripts/check-atem-client-packages.sh` runs the framing vectors through the
packaged WASM build. They are fixture data, not a live integration test: the
host renders every prompt (`session::framing`); a client never does.

The required-verifier vectors run through the production
`membership_required_version` export in the Rust core's and the FFI's tests
and in all three conformance suites: each case's requirement, or its
refusal with the case's `reason`. `scripts/check-atem-client-packages.sh`
also runs every case of the shipped copy (byte-identical to the source
fixture and listed in the sums) through the packaged Node WASM build.

## 1. What stays in Rust, what the app does

In Rust (one implementation, the same as the Atem host): canonical JSON,
`enc`, every signature check (P-256 low S, Ed25519 strict, alg pins), the
membership chain, signer authority, carriage, the conflict rule and freeze,
recovery waits, the channel handshake and records, the welcome checks,
lease/registry/chat ordering, push-hint verification, dedup and the
schedule, K-backup format and version allocation, the restore's anchor and
freshness rules.

In the app:

- **Keys** behind `AppKeyProvider` (§3). Native members' private keys never
  enter Rust. The exceptions are values the user or the account already
  hands to the app in the clear: the Recovery Kit's `R` (typed or scanned)
  and the account keys `K` (sealed into or opened from K backups).
- **Transport**: send the frames the binding returns, pass every frame
  received. Frames are JSON text (`{"ch":"atem-ch1",…}`). Each
  `ClientConnection` is one virtual channel: the app's transport adapter carries
  its frames on that channel only, and the router wraps them in the channel
  envelope on Atem's link (atem-session-v1.md §R9.7a). The binding never sees
  the envelope or the routing handle.
- **Clock**: a monotonic time in ms for every channel call; the verifier
  clock (`HostClock{wall_ms, mono_ms, boot_id}`) for the log; wall ms for
  push hints.
- **Storage** (trusted local storage: the app's own container, not shared
  or synced storage):
  - the log's durable snapshot (`MembershipLog.stored_json()`), after every
    change and before acting on it (§2 "Durable state"). **Exclude it from
    device and cloud backups** (iOS `isExcludedFromBackup`, Android
    `allowBackup="false"` / `dataExtractionRules`; the same for the
    writers' `prepared_json()`): restoring a backup rolls the wait clocks
    and decisions back to an older state the verifier can't tell apart
    from the current one;
  - **every write in flight, before acting on it**: an `EntryPublisher`'s,
    a `KBackupWriter`'s and a `RestoreSession`'s `prepared_json()` (§R9.4
    rule 1, §R9.5 "Writing a backup" step 2). After a restart the app
    resumes from them (`EntryPublisher::resume`, `KBackupWriter::resume`,
    `RestoreSession::resume`), never starting a new write for the same
    device while one is saved (rule 4: nothing else is signed until the
    relay answered). `resume` reads the saved state strictly and checks the
    prepared body again with the verifier's schema, but the state is not
    integrity-protected: keep it where only the app can write;
  - `K` and the kit's `R` only in the platform key store.

  The host's head is authoritative for everything else.
- **Secrets returned to the app**: `RecoveryKitHandle::secret_r()`,
  `open_k_backup`'s keys and `RestoredInfo.keys` are copies the binding
  can't wipe once returned (UniFFI buffers, JS arrays). Store them in the
  key store at once and wipe the app-side buffers.
- **UI**: what the effects below say to show.

## 2. Objects and the order of calls

Names below are Rust's; Swift and Kotlin use lowerCamelCase methods and
UpperCamelCase types (`MembershipLog.verify(accountId:genesisHash:entries:now:)`,
`membershipLog.extend(entries, now)`), JS uses camelCase (§6).

### MembershipLog (§R9.2–§R9.5)

| call | effect for the app |
|---|---|
| `MembershipLog::from_stored(account_id, genesis_hash, stored_json, now)` | at start, from the committed snapshot; `account_id` and `genesis_hash` are the anchors the app holds (pairing, or the kit's), never the snapshot's own |
| `stored_json()` | the durable snapshot (canonical JSON): commit it after every change, before acting on it (below) |
| `MembershipLog::verify(account_id, genesis_hash, entries, now)` | a new log from signed entries alone (first enrollment, a fetch from the genesis): every pending wait starts at `now` |
| `entries()` | the entries (canonical JSON, in order): to carry or show |
| `extend(entries, now)` | after fetching `…/entries?after=` from the relay: keeps the valid prefix; check `stop` (`invalid` → report, `need_before` → fetch an earlier window, `deferred` → wait, `conflict:freeze` / `frozen` → show the frozen state, stop signing entries, `UnknownAction{index, seq, action}` (JS `{type: "unknown_action", index, seq, action}`) → the list is held at an entry whose action this build doesn't know: `unknown_action()` below) |
| `unknown_action()` | `UnknownActionInfo{seq, action}` (JS `unknownAction()`: `{seq, action}` or `null`) while the list is held at an entry whose action this verifier doesn't know (designs/groups.md §8), as the last `verify` or `extend` found it; `None` when neither found one, and once the head moved. While it is set: commit nothing more, sign no entry, open no channel to a host, and say `Update Astation`. `stored_json()` is the list before that entry, so a log rebuilt with `from_stored` knows of no hold until it reads the entry again. Only a build that knows the action reads on |
| `evaluate(entries, now)` | the same without keeping it |
| `head()`, `relation(head)` | how a head another party signed relates (`same`, `host_behind`, `host_ahead` → fetch and extend, `diverged`) |
| `members()`, `member(id)`, `host(id)`, `recovery_key()`, `k_backup()`, `frozen()` | display, and the keys the app needs (a member's `enc_key`, the current kit) |
| `pending_recovery(now)` | show "Recovery of <subject> pending, takes effect <effective_at>: approve or cancel" |
| `advance(now)` | ends waits that are over on this clock |
| `draft_entry(signer, signed_at, action_json)` | the next entry's body, checked with the verifier's own schema; show it, then publish (below) |
| `check_member(member_json)` | a member object for `add` / `recovery_add`, checked |
| `capacity()` | `CapacityInfo{entries, max_entries, members, max_members, hosts, max_hosts, level, entries_level, members_level, hosts_level}`: the verifier's own counts against its limits (1024 entries; 256 members, counting members in effect and pending `recovery_add`s; 64 current hosts); `level` `ok` / `nearly_full` (≥ 90 % of any) / `full`. From `nearly_full` show a warning per limit: entries, "renewals use one entry each; a full list needs re-pairing"; members, "remove expired or unused services so a place stays free for a Recovery Kit" (a full member list refuses the kit's `recovery_add` too); hosts, "remove hosts no longer used" |
| `change_advisories(action_json, now_ms)` | the same arguments as `check_change` (WASM `changeAdvisories`): `ChangeReviewInfo{refusal, advisories}` (JS `{refusal, advisories}`): `refusal` is `check_change`'s (then `advisories` is empty: the refusal stands), else `null` and `advisories`: `PreviousKeyWindow{host_id, previous_enc_kid, replaced_at_seq, replaced_signed_at}` (JS `{type: "previous_key_window", hostId, previousEncKid, replacedAtSeq, replacedSignedAt}`) for a `host_enc_key` of a host whose previous key isn't retired in the derived state and was replaced by an entry signed less than 24 h before `now_ms`: the list keeps one previous key only, so this rotation, routine or `retire_previous`, ends the window in which the host still opens mail sealed to that key and refuses mail still in flight to it. Show it (`replaced_signed_at`, the signer's clock: how long ago the rotation was) and ask for an explicit confirmation; a compromise rotation stays possible at once. Approximate (optimistic): the signers' clocks stand in for the host's application, which comes later, so a window the host opened late can still be open when it is no longer reported. Advisory: it bypasses neither `check_change`'s refusals nor the device check |
| `check_change(action_json, now_ms)` | before `draft_entry` (same `action_json`; `now_ms` the `signed_at` it would carry): `None` to go ahead, else `ChangeRefusalInfo` `LogFull` (no entry fits, a removal included), `MembersFull` (no `add`, and no `recovery_add`: a Recovery Kit can't bring the account back until a member is removed), `HostsFull` (no `add_host` of a host that isn't current), `ServiceChangeTooSoon{last_signed_at, retry_at}` (JS `service_change_too_soon`: a service `set_roles` that grants anything new, e.g. a renewal, within 24 h of that service's last grant; a narrowing doesn't restart the clock; narrowing and `remove` are never paced), `GroupsFull` (JS `groups_full`: a `group_set` of an id that isn't live while 64 groups are; the verifier would refuse it, `too_many_groups`; a live group's change still fits), `EncKeyReused` (JS `enc_key_reused`: a `host_enc_key` of a key already set for that host since its newest `add_host`, the current, previous, a retired or a dropped one; the verifier would refuse it, `enc_key_reused`: ask the host for a new key), `KBackupDropsKid{kid}` (JS `k_backup_drops_kid`: a `k_backup` whose `kids` leave out `kid`, which the newest committed `k_backup` lists: it would roll the account's keys back; to prune, `check_k_backup_prune`), `KBackupOlderKidFirst{kid}` (JS `k_backup_older_kid_first`: a `k_backup` whose current kid is a kid a committed `k_backup` listed but not the newest one's current kid), `KBackupOutOfOrder{kid}` (JS `k_backup_out_of_order`: a kept kid moved against the others the newest committed `k_backup` lists, a never-listed kid anywhere but first, or a re-listed kid, one an earlier committed `k_backup` listed, before a kept one). A `group_remove` is never refused here; neither the group actions nor a `host_enc_key` is paced, nor is a `k_backup`. Advisory for signers: hosts still accept any valid entry |
| `check_k_backup_prune(action_json, now_ms, pruned)` | `check_change` for a `k_backup` that drops kids on purpose (WASM `checkKBackupPrune`, `pruned` an array of kids): the kids in `pruned` may be left out of its `kids`. Each must be a trailing kid of the newest committed `k_backup` after its current one, every kid listed after it pruned too, else `KBackupPruneNotTrailing{kid}` (JS `k_backup_prune_not_trailing`; also any kid with another action). A manager prunes a kid only once `on` for a newer kid retired it, which the list can't show. `pruned` empty is `check_change` |
| `admit_carrier(device_id, entries, more, now)` | host role, feature `host` only (never in an app build) |
| `service_grant(device_id)` | `ServiceGrantInfo{scope, expires_at}` of an active service member (its scope in canonical order), else `None`: what a renewal or narrowing starts from. Status only: an expired service is still returned; compare `expires_at` with the time yourself |
| `service_renewal_action(device_id, expires_at, signed_at)` | the action JSON of a renewal (the current scope, a later `expires_at` ≤ 90 days after `signed_at`); `Invalid` `not_a_service` / `not_a_renewal`. Run `check_change` on it first: a renewal is paced |
| `service_narrowing_action(device_id, scope, expires_at?, signed_at)` | the action JSON of a narrowing (`expires_at` `None`: unchanged): nothing new granted and something changed, else `Invalid` `not_a_narrowing`; never paced |
| `host_membership_epoch(host_id)` | the `seq` of the host's first `add_host` after its last `remove_host` (its first if never removed); `None` for a host never added, or removed and not added again |
| `groups()` | the live groups (set and not removed), by id: `GroupInfo{id, name, address, hosts, messaging, repos_hash?}` (designs/groups.md §2), each as it stands: its newest `group_set`'s state without the hosts a `remove_host` took out since (`repos_hash` 64 lowercase hex, absent when the group has no repos). A group whose hosts were all removed stays live, with no `hosts`, until a `group_remove` |
| `group(group_id)`, `group_by_address(address)` | the live group of that id, or with that address (ASCII case ignored); `None` when there is none (JS `null`) |
| `group_removed(group_id)` | whether a `group_remove` ended that id, which is never set again |
| `host_groups(host_id)` | the live groups the host is in, by id |
| `messaging_groups(a, b)`, `may_message(a, b)` | the groups under which two hosts may send each other messages and tasks (groups.md §6): the live ones whose `messaging` is `true` and that hold both, by id; `may_message` is whether there is one. Empty (false) when `a` is `b`, or either isn't a current host |
| `group_address(name)` | an address for a new group named `name` that no live group of this list has: `group_address_from_name(name, taken)` (below) against this list |
| `host_enc_key(host_id)` | `HostEncKeysInfo{current, previous?}` of a current host for its newest `add_host` (II.4.1), else `None`: each key `HostEncKeyInfo{enc_kid, key (X25519), seq, host_trust_gen}`, the previous `PreviousHostEncKeyInfo{key, retired, replaced_at_seq}`. A re-verification (a newer `add_host`) or a removal voids both |

The log object is shared by reference: `extend`, `advance`, a publisher's
or writer's reply change it in place. `snapshot()` copies.

**Durable state.** `stored_json()` is the log's durable form,
versioned (`"v": 1`), the same the host keeps in `membership.json` (§R9.3)
without the host's own fields: the entries, one recovery record per
pending-type entry with its wait clock (`first_seen_wall`, `boot_id`,
`mono_anchor_ms`, `mono_waited_ms`) and decision (`decided_at_wall`,
`decided_at_seq`, `order`, `reason`), the evidence, a freeze and the
derived head and recovery keys. Rebuilding from `entries()` with `verify`
loses what the entries can't say: every pending wait would start again at
`now`, and a wait-ended decision's chain position (which later entries are
judged against) would be lost.

- **The cadence: change, export, commit, act.** Every call that takes a
  clock reading or changes the log is followed by `stored_json()` and a
  durable commit (atomic replace and sync in the app's container, the §1
  storage rules) **before** the app acts on the returned effects, shows
  them, or exposes what they permit (a recovered device's access, a removed
  member's loss of it). The calls: `advance(now)`, `extend`, the publisher's
  and writer's replies (`reply_stored`, `reply_conflict`, `put_reply`,
  `append_stored`, `append_conflict`, `fetched`), and a `RestoreSession`'s
  `log()` after `attempt`. While `pending_recovery` is non-empty, run
  `advance(now)` → `stored_json()` → commit → act on its effects at least
  once a minute and when the app goes to the background or stops: only
  `advance` and `extend` record the time waited (`stored_json()` and
  `pending_recovery(now)` take no reading), so this is what keeps the time
  waited across a reboot. The effects are recomputable from the committed
  state; an action taken on state that was never committed is not.
- **A failed commit halts the adapter.** Don't act on the effects, don't
  sign or publish, don't show the new state as current; keep the last
  committed snapshot as the truth and retry the commit (or reload from it)
  before going on.
- **After a crash, reload, export, resume.** `MembershipLog::from_stored(account_id,
  genesis_hash, stored_json, now)` with the last committed snapshot, then
  at once `stored_json()` and commit (the load's clock reading re-anchors
  waits on a new boot only in memory), then continue (`advance(now)`,
  `pending_recovery(now)`, fetch and `extend`). On the same boot the result
  is what the log would have been without the restart. Across a reboot it
  is conservative: time from the last committed reading to the shutdown,
  and from the boot to the load, isn't counted, so a wait can only end
  later, never earlier. Effects of a change whose commit was lost are
  produced again by repeating the fetch or `advance`.
- **Timing.** `now` at load is the run's first reading of the verifier clock
  (`HostClock`), exactly as the host takes one at start: on the same
  `boot_id` every wait continues from its first sight (its monotonic
  anchor); on another boot from the persisted `mono_waited_ms`. Both clocks
  must pass: a wall clock set back neither ends a wait early nor restarts
  it (`first_seen_wall` is kept), a wall clock jumped forward alone ends
  nothing. No `signed_at`, relay time or host challenge in the snapshot
  counts as time waited or as freshness. `HostClock` times are
  milliseconds, at most 2^53 − 1: a larger value (e.g. nanoseconds) is
  refused by every call that takes one (`Invalid{malformed}`), so
  `verify`, `extend`, `evaluate`, `advance`, `pending_recovery` and the
  writers' replies all throw on it.
- **Versions.** `from_stored` reads snapshot version 1 only and refuses a
  missing `v` (`malformed`) or any other (`unsupported_version`). A later binding
  that changes the format bumps `v` and must keep reading every earlier
  version (migrating it), so an app update never strands a committed
  snapshot; within a version the snapshot must be exactly what that
  version's `stored_json()` writes.
- **Checked, bounded, fails closed.** `from_stored` reads at most 16 MiB
  (the host's own bound on `membership.json`: a full log of 1024 entries
  with bodies ≤ 4 KiB, plus records and evidence), strict JSON, then the
  shared verifier rebuilds the state against the caller's anchors: the
  genesis is the pinned one, every entry verifies against the chain before
  it with the recorded decisions at their positions, one record per
  pending-type entry, decisions at positions the chain reached, the stored
  head, recovery key, retired keys and freeze equal the derived ones. A
  client's snapshot may hold the restore-only `host_confirmed` decision (a
  kit restore read through a past recovery on a host-signed head); the
  host's reader refuses that reason. Any failure is `AtemError::Stored`
  (§4) and nothing is restored: keep the adapter halted and recover the
  state with the user (re-verify from the relay's entries with `verify`,
  which restarts pending waits: conservative), never guess. The snapshot
  is not integrity-protected (the entries are signed, the clocks and
  decisions aren't): keep it where only the app can write, like
  `prepared_json()`, and out of backups (§1).
- **Restoring grants nothing.** The result is a verified log, like
  `verify`'s: no controller session, lease, host authority or channel; the app
  connects and is admitted as any client.
- **Writers keep their own state.** `EntryPublisher`, `KBackupWriter` and
  `RestoreSession` persist their `prepared_json()` (§1) and are
  resumed from it. `EntryPublisher` and `KBackupWriter` take the log in
  their calls: pass the restored one (`EntryPublisher::resume`, then
  `reply_stored(log, …)`; `KBackupWriter::resume`, then `put_reply(log, …)`,
  `append_stored(log, …)`, …). `RestoreSession::resume` takes no log: it
  holds none until `attempt` succeeds again on a new fetch and host
  accept; then commit its `log().stored_json()` and use that log from then
  on. Commit order: a writer's `prepared_json()` before signing or
  sending, the log's snapshot after the reply that changed it.

### ClientConnection (§R9.7, §R9.8; r8 session-v1 inside)

```text
ClientConnection::new(host_id, identity, need_before)
start(log, now)                         → init frame            send
on_accept(frame, log, provider, now)    → finish frame          send   (sig_c: purpose Channel)
  or on_accept_deferred(frame, log, now) → SignRequest           sign it (async)
     finish_with_signature(sig, now)    → finish frame          send
on_welcome(frame, log, now)             → WelcomeInfo, or AtemError::Refused{next}
list / acquire / renew / release / submit_prompt / submit_interrupt /
submit_stop / submit_approval / submit_rule_revoke / submit_model / receipt_query /
approval_seen / revoke_grant / send_membership / terminal_subscribe /
chat_open / send_host_enc_key_new /
send_file_open / send_file_put / send_file_drop / send_file_get /
send_work_resume / send_work_done / send_activity_list /
send_schedule_list / send_schedule_get / send_schedule_put / send_schedule_act /
send_cred_requests / send_cred_answer / send_host_lock / send_unlock_begin
                                        → Outgoing{id, frame}   send; replies carry re = id
send_json(message_json, now)            → frame                 send (other terminal-v1/chat-v1 messages)
on_frame(frame, now)                    → [ClientEvent]
```

Effects and timers:

- **Any `Channel` error** (and `Malformed`): close the transport (that
  connection's virtual channel only); the object is `Closed`. Make a new connection to retry.
- **`accept_deadline_ms()`**: give up waiting for `accept` then. The
  `finish` must follow `accept` within 10 s (a deferred signer must answer
  in time).
- **`AtemError::Refused{code, detail, error_json, next}`**: `Reconnect
  {need_before}` → a new `ClientConnection` with that `need_before`;
  `WaitForRecovery{entry_hash, effective_at}` → show it, retry after;
  `HostWaitsForRecovery{entry_hash, effective_at}` (JS `{type:
  "host_waits_for_recovery", entryHash, effectiveAt}`) → the host was paired
  during the account's recovery and waits for it (session-v1 R9.5): its `busy`
  names the pending recovery (`entry_hash`, lowercase hex, as `pending_recovery`
  lists it) and when the host becomes usable (`effective_at`, ms on the host's
  clock, its own 24 h; earlier once a manager approves the recovery): show it,
  retry after it (or after an approval); `HostNeedsUpdate{seq, action}` (JS
  `{type: "host_needs_update", seq, action}`) → the host is held at the
  device-list entry `seq`, whose `action` its Atem doesn't know (a `busy`
  carrying `unknown_action`, whatever else it carries; designs/groups.md §8):
  say the host needs an update, and don't retry until it was updated; any other
  `busy` is `RetryLater` (busy); `Stop` → show the error, don't loop.
  `refused_next_step(error_json)` (WASM `refusedNextStep`) gives the same
  `NextStep` for an `error_json` (`malformed` for one the connection wouldn't
  read); vectors `r9-vectors-held-tail`'s `hello_refusals`, run by
  tests/hello_refusals.rs and the conformance suites.
- **`AtemError::BadWelcome{check}`**: the host contradicted what the
  client verified; the channel is dropped. Report, don't retry blindly.
- **`WelcomeInfo`**: `authorization_ms_left` bounds the channel (the
  binding enforces it); show `pending_recovery`; `fetch_to(log)` → fetch
  up to that head and `extend` the log (never adopt it unverified).
  `verifier` is the host verifier's inventory, absent when the host sent none
  (see "The verifier's inventory" below). `cred` is the host's lock state,
  absent when the host sent none ("Credential requests, lock states and
  automatic unlock" below).
- **`ClientEvent::CredChanged{cred}`**: the host's lock state changed: it
  replaces `WelcomeInfo.cred`.
- **`ClientEvent::Family{family: "session", op: "load", json}`**: what is used of
  the host's machine ("The machine's numbers" below).
- **`ClientEvent::Outgoing{frame}`**: send it now (a chat resync `open`).
- **`ClientEvent::MembershipHead{head, pending_recovery}`**: as `fetch_to`.
- **`ClientEvent::Fenced{code, detail}`**: the attachment is over
  (`unauthorized` with `removed`, `expired`, `grant revoked`, …, or
  `account_frozen`); the channel is closed. Reconnect to learn more.
- **`ClientEvent::Lease{session_id, outcome}`**, `lease(session, now)`:
  while `controls`, call `renew` every 5 s; stop at `deadline_ms`.
- **`ClientEvent::Session{op, id, re, json}`**: receipts (`receipt`, its
  `state` `accepted`/`completed`/`rejected`/`outcome_unknown`),
  `receipts` (a query's answer), `file_state` (how far a file is, "Files in
  chat" below), `sessions`/`session_changed` (the registry,
  also through `sessions()`, whose `SessionInfo` carries the descriptor's
  optional `model`, `models`, `sign_in` and `last_message`: a value the
  core doesn't know reads as absent, never a refused descriptor; `model`
  may be one the CLI refused; `last_message` is this attachment's own,
  updated when a message is final; and its `group_id`, the group the
  session belongs to, absent when none: another form than a UUID v4 does
  refuse the descriptor), approvals ("Questions and plans" below),
  `lease_changed`, errors with `re`.
- **`ClientEvent::Error{code, re}`**: a refused request (`forbidden`,
  `unknown_session`, `lease_held`, `stale_lease`, …). Its `json` is the
  whole error: a `lease_held` names the holder in `controller`
  (`{controller_session, lease_epoch}`), which a confirmed takeover sends
  back as `expected_controller` (r8 §F); a `files_not_ready` names the files
  in `file_ids` ("Files in chat" below).
- **`approval_seen`**: only when the card was rendered in a focused
  foreground window and the user was active in the last 60 s; never from a
  background delivery or a notification.
- **`submit_prompt`** acquires the lease with the prompt (r8 §F) when none
  is held; keep `request_id` (a UUID v4) to `receipt_query` it after a
  reconnect. `files` are the ids of uploaded files, usually none ("Files in
  chat" below). A text that starts with `!` has a call of its own on a device
  ("Commands of the owner" below). `deliver` (`Deliver::Queue`, `chat.queue`) marks it
  `deliver: "queue"`: only to a host listing the feature (else refused
  before sealing). An
  admission parameter like `acquire`: a duplicate `request_id` returns the
  recorded receipt whatever it carries. A `busy` refusal records nothing:
  keep the text and the `request_id`, show the error's `detail`, and send
  again when the user does. An `accepted` receipt may come without a lease
  (`ClientEvent::Lease` with the outcome `no_lease`): a duplicate, or a
  `Deliver::Queue` taken while the host's own work holds the lease. The message
  is sent all the same.
- **`receipt_query(session, request_ids, now, process_gen)`** (WASM
  `receiptQuery(sessionId, requestIds, nowMs, processGen)`): what became of
  these requests; the answer is the `receipts` event. `process_gen`, optional,
  is the one they were sent to (`SessionInfo.process_gen`; keep it with your copy
  of a message). It is used only when the session is no longer in the list; such
  a session without it is an "unknown session" error, nothing sent. The host
  answers a sender about its own requests for 7 days after the session closed.
- **`binding_json(session, mutation, now)`**: the binding for messages the
  app builds: `mutation` false for reads (subscribe, open, history, ack) and
  chat-v1's `cancel` and `send_anyway`,
  true for terminal input/resize (none without the lease).

### Files in chat

A person can send files with a prompt (session-v1 §6 "Files"). The app uploads
each file first, then sends the prompt, which names them.
`atem_client::session::files` has the rules.

| call | effect for the app |
|---|---|
| `chat_file_limits()` | `ChatFileLimits{file_bytes, files, piece_bytes}`: 52,428,800 bytes in a file, 10 files in a prompt, 98,304 bytes in a piece |
| `chat_file_name(name)` | the name to send a file under, from its name on disk: control and invisible formatting characters left out, `/` as `_`, composed (NFC), white space trimmed at both ends, cut to 255 bytes with its extension kept, `file` when nothing is left |
| `chat_file_check(file)` | the first field of a `ChatFile{file_id, name, size, digest, media_type}` that breaks its rule, by its name on the wire; none when the file may be sent |
| `ClientConnection::send_file_open(session_id, file, now)` | `file_open`: starts the file's upload, or finds the one there is |
| `ClientConnection::send_file_put(session_id, file_id, offset, piece, now)` | `file_put`: the piece that starts at the byte `offset`, as raw bytes (the core encodes them) |
| `ClientConnection::send_file_drop(session_id, file_id, now)` | `file_drop`: removes a file no prompt named; fine when there is none |
| `ClientConnection::send_file_get(session_id, file_id, offset, now)` | `file_get`: the piece of a message's file that starts at the byte `offset` ("To open a message's file" below) |

The first three requests need `control`, no lease. The host answers each with
`file_state`: a `ClientEvent::Session` with `op` `file_state` and `re` the
request's `id`. The `data` of its `json` has `file_id`, `received` (the bytes
the host has) and `ready` (the host has the whole file and its digest matches).

To send files with a prompt:

1. Copy the file, or keep it open, so that it can't change. Hash it (SHA-256).
2. Describe it: `file_id` a new UUID v4, `name` from `chat_file_name`, `size`,
   `digest` the hash in lowercase hex, `media_type`. Run `chat_file_check`
   (`size`: the file is too large).
3. Send `send_file_open`. The answer's `received` says where to go on. An empty
   file is `ready` at once.
4. Send the pieces in order, one file at a time for the whole device. At most 4
   pieces may wait for their answer.
5. Always follow `received`, also when it is lower than an answer before.
6. When every file is `ready`, send `submit_prompt` with their ids in `files`.
   `text` may be empty then.

After a new channel, or 20 s without an answer, send `send_file_open` again with
the same `file` and go on from its `received`. A channel lasts an hour at most.
To cancel, stop, and send `send_file_drop` for each file.

A refusal arrives as `ClientEvent::Error` with `re` the request's `id`:

| `code` | what the app does |
|---|---|
| `invalid_request` | to a piece: `offset` isn't what the host has. The pieces sent after it are refused too. Send `send_file_open` again and go on from `received` |
| `digest_mismatch` | the bytes aren't the file described, and the host dropped them. Start again once from `send_file_open`; the next time, say that the file changed |
| `no_space` | the host has no room for the file. Say so |
| `request_id_reused` | the host has this `file_id` with another name, size, digest or type. Use a new `file_id` |
| `files_not_ready` | to the prompt: the files in `data.file_ids` of its `json` aren't there. Nothing was accepted. Upload those, then send the prompt with the same `request_id` |

A prompt refused `lease_held` leaves the files on the host: "Take over and send"
uploads nothing again.

To open a message's file on an own device (`view` is enough, no lease):

1. A chat message's `files` have `file_id`, `name`, `size`, `media_type` and
   `digest`, or `removed: true` when the host hasn't the file any more. One with
   neither (its record on the host is lost) is shown and can't be opened. When
   the device has a file with that `digest`, open it. A file of 0 bytes needs no
   request.
2. Send `send_file_get` from `offset` 0. The answer is a `ClientEvent::Session`
   with `op` `file_data` and `re` the request's `id`; the `data` of its `json` has
   `file_id`, `offset` and `data`, standard base64 of `piece_bytes` bytes, or of
   what is left. At most 2 requests may wait, for one file at a time in the whole
   device.
3. After a new channel, or 20 s without an answer, ask again from the bytes the
   device has. To cancel, stop asking.
4. Hash the whole file and compare it with `digest`. When it differs, drop it and
   start again once.

| `code` | what the app does |
|---|---|
| `busy` | asks again once the pieces before it came, or after a second when none is due |
| `file_gone` | drops what it has and says that the host no longer has the file, or can't read it |
| `file_changed` | the same, in the middle of a file too: the agent changed the file on the host, which has no other copy |
| `unknown_session`, `stale_target` | the session isn't on the host any more, or started again: lists again |
| `forbidden` | an integration or a browser grant asked |

The binding refuses with `Request`, before anything is sealed, a file that
breaks a rule (`invalid file`), a piece that isn't 1 to 98,304 bytes
(`invalid piece`) and a prompt whose `files` aren't 1 to 10 different UUID v4s
(`invalid files`).

JS: `chatFileLimits()` → `{fileBytes, files, pieceBytes}`, `chatFileName(name)`,
`chatFileCheck(file)` (`undefined` when the file may be sent), `sendFileOpen(sessionId,
file, nowMs)`, `sendFilePut(sessionId, fileId, offset, piece, nowMs)`,
`sendFileDrop(sessionId, fileId, nowMs)` and
`sendFileGet(sessionId, fileId, offset, nowMs)`, with `file` `{fileId, name, size,
digest, mediaType}`, `offset` a number and `piece` a `Uint8Array`.

Tests: `session/files-v1.json` in the core's `tests/session_files.rs`, the FFI's
`tests/files.rs` and one check of each conformance suite; an upload, its
prompt and the file read back in the core's `tests/client_e2e.rs` and in the
end-to-end test.

### Questions and plans

An approval's card may carry Claude Code's questions or its plan (session-v1 §6a
"Questions and plans"). `atem_client::session::questions` has the rules.

| call | effect for the app |
|---|---|
| `approval_request_read(message_json)` | an `approval_request` event's `json` as an `ApprovalRequest{approval_id, session_id, process_gen, tool, summary, created_at, always_rules, questions, plan}`. `questions`, when there are any: `ApprovalQuestion{header, question, multi_select, options}`, an option `ApprovalOption{label, description}` |
| `question_answer_problem(question, answer)` | what keeps a `QuestionAnswer{options, text}` from being sent, none when nothing does; the first that applies of `UnknownOption` (a number that isn't there, or numbers that don't rise), `Nothing`, `TextEmpty`, `TextTooLong` (over 2048 bytes), `TextCharacter` (a control character but line feed and tab) and `TooMany` (without `multi_select` more than one choice) |
| `ClientConnection::submit_approval(session_id, request_id, approval_id, decision, rule_id, message, answers, now)` | answers a card of any kind. `answers` goes with the decision `Answer`, one entry for each question in the card's order. A plan's yes is `AllowOnce`; `Deny` refuses either, its `message` a wish for the plan |

A card that breaks a rule fails `on_frame`, as any malformed host message, and
closes the channel. `submit_approval` refuses with `Request`, before anything is
sealed, an answer that doesn't fit the card, with the `detail` the host would
give. It has the card from `approval_request` to `approval_closed`; without it
the answer is sent, and the host's `stale_target` says that it came late.

JS: `approvalRequestRead(messageJson)`, `questionAnswerProblem(question, answer)`
(`"unknown_option"`, …, or `null`) and `submitApproval(sessionId, requestId,
approvalId, decision, ruleId, message, answers, nowMs)` with the decision
`"answer"`.

Tests: `session/approvals-v1.json` in the core's `tests/session_approvals.rs`, the
FFI's `tests/approvals.rs` and two checks of each conformance suite; answers sent
and refused in the core's `tests/client_e2e.rs` and in the end-to-end test.

### The machine's numbers

A host sends a native app that may view what is used of its machine
(session-v1 R9.18): once after its first `sessions`, then about once a minute. It
arrives as a `session` `Family` event with `op` `load`; there is nothing to send.

`load_read(message_json)` (JS `loadRead(messageJson)`) reads the event's `json`:
`MachineLoad{cpu, cpu_long, memory, disks}` (JS `{cpu, cpuLong, memory, disks}`),
in whole percent.

- `cpu` and `memory`: none (JS `null`) when not known.
- `cpu_long`: the CPU has been above 90 for five minutes. Colour the CPU by it,
  and memory and a disk when they are above 90; keep no clock in the app.
- `disks`: by session id, the disk with that session's folder. A session that
  isn't in it: not known.

Each `load` replaces the one before. After a lost channel the numbers are old:
show none until the next one. A malformed `load` fails `on_frame`, as any
malformed host message, and closes the channel.

Tests: `session/load-v1.json` in the core's `tests/session_load.rs`, the FFI's
`tests/load.rs` and one check of each conformance suite.

### Commands of the owner

A shell command that the host runs in a session's folder (session-v1 R9.19),
signed by this device after a fresh confirmation each time, and the switch that
allows them on a host. A host that lists `host.commands` says with a `commands`
whether they are on, after its first `sessions` and at each change. Without one,
or with `on` false, show no place for commands.

**Run one, or turn them on:**

1. While the person types, `command_text_problem(text)` says why a text can't
   run: `Empty`, `TooLong` (over 16 KiB), `ControlCharacter`, `HiddenCharacter`
   (one that nobody sees), `OtherSpace` (offer to put ordinary spaces in place
   of the others) or `BlankAfterBackslash` (a space or a tab after the backslash
   at a line's end), or none.
2. Ask the open connection for the statement: `command_run_request(log,
   session_id, text, now)`, or `commands_on_request(log, now)` for the switch.
   The core fills in the rest, a new run id too.
3. Show the person `request.statement()`: the whole text on a page of its own,
   with the host and the session (for the switch, the host). Write it from left
   to right in every language, wrap long lines, mark where a real line begins
   (a number, say), and say how many lines there are when they don't all fit.
   Smart quotes, smart dashes and autocorrect are off where it is typed.
4. `sign_command(provider, request)`. The provider is asked with purpose
   `Command`, a fresh confirmation every time. For a signer that answers later,
   sign `request.sign_request()` yourself, then `request.finish(signature)`.
5. `send_command_run(command, now)`, or `send_commands_set(signed, now)`. Keep
   the statement's `run_id`: the runs are listed by it. A statement the host
   refused is used up: build a new one, and ask the person again.

**A `!` command in the chat**, which the agent runs and reads (session-v1 R9.19
"`!` in the chat"), goes the same way with two calls of its own:

1. `is_chat_command(text)` says, while the person types and when they send,
   whether the text is one: show the look of a command by this rule and by no
   other. For such a text, and only while the agent is ready, ask for
   `chat_command_request(log, session_id, text, now)` with the whole text. The
   core leaves out the blanks around it.
2. Show `request.statement()` and sign it, as in steps 3 and 4 above.
3. `submit_chat_command(command, now)`. It takes the session, the prompt and the
   `request_id`, which is the statement's `run_id`, from what was signed, and
   sends the prompt under the held lease or with `acquire`. The answers are a
   prompt's receipts.

An app that builds the `submit` itself, to take over the lease say, sends it with
`send_json`: the payload is `{text, command: {statement, signature}}`, both in
standard base64 from `request.finish`, and the `request_id`, the session, its
process and the text are the statement's. Beside it goes what goes beside any
prompt: `acquire`, `takeover` with `expected_controller`, or the binding's
`lease_epoch`.

No call sends a device's `!` command unsigned: `submit_prompt`, `send_json` and
the core's `submit` alike refuse one (`Request`) with the host's words, before
anything is sealed:

- without a `command`: `a ! command needs its confirmation`. chat-v1's own
  `submit`, which has no place for one, is always refused so: send every `!`
  command as above;
- with a `command` that isn't of this connection, or says another `request_id`,
  session, process or text: `the signature doesn't fit`;
- with a `command` beside a text that is no `!` command, or with one that breaks
  a rule of R9.19, `files` or `deliver`: that rule's words.

A service or a browser grant sends a `!` command as any other prompt, in either
form, since nobody is there to ask, but only when its scope has all of `prompt`,
`interrupt`, `stop`, `launch` and `approval` (`a ! command needs all five
permissions` otherwise), and never with a `command` (`the signature doesn't
fit`).

A statement fits only the connection it was built on, and the host takes it for
5 minutes after it was built: build it when the person asks for the page, and a
new one when the page was open for longer. The host counts from the welcome, and
the core from the `now` of the call that attached. So `now` must come from a
clock that goes on while the device sleeps and doesn't jump when the time is
set (`ContinuousClock`, `elapsedRealtime`).

After a lost connection, send `send_command_open` again and take its list as the
truth. For a `!` command that got no answer send `receipt_query` after it, never
before it: from the `send_command_open` on, nothing that still arrives over the
older connection runs. No receipt then means that it never ran and never will,
and only then ask the person again.

| call | effect |
|---|---|
| `connection.command_run_request(log, session_id, text, now)`, `connection.commands_on_request(log, now)` | a `CommandRequest` for this channel and this connection's key. Refused (`Request`) before the person is asked: `host feature not available`, `unknown session`, `the signer's auth_key isn't P-256`, and with the host's words a text outside the rule (`text has a hidden character`), a device without the right (`needs control`, `needs manage`) and another account's or a frozen log (`the signature doesn't fit`) |
| `request.statement()`, `request.statement_bytes()` | `CommandStatement{account, signer, host_id, channel_id, age_ms, run_id, run}`, `run` `CommandRunStatement{session_id, process_gen, text, in_chat}` or none for the switch: what is signed and what runs, `in_chat` true for a `!` command of the chat; its exact bytes |
| `request.sign_request()`, `request.finish(signature)` | the `SignRequest`: purpose `Command`, `label` `atem-command-v1`, `input` the statement itself, no `body_json`; the `CredSigned{statement, signature}` to send, low S, once the signature verifies (`Invalid{bad_signature}` otherwise) |
| `sign_command(provider, request)` | both in one call. `Invalid{cancelled}` when the person declined, `Invalid{signing_failed}` when the provider failed otherwise. In JS `signCommand(store, request)` with a `SoftwareKeyStore`, for tests and tools only |
| `connection.send_commands_set(on, now)` | the switch: on with a signed statement, off with none (`nil`, `null`), which asks nobody. Answered with a `commands` |
| `connection.send_command_run(command, now)` | answered with a `command`. The same statement again starts nothing |
| `is_chat_command(text)` | whether the host takes a prompt for a `!` command: its first character that shows something is `!` |
| `connection.chat_command_request(log, session_id, text, now)` | a `CommandRequest` for a `!` command. Refused as `command_run_request`, and for `a ! command starts with the !`, `a ! command is empty` and `a command is one line` |
| `connection.submit_chat_command(command, now)` | the signed one, sent as its prompt. Refused (`Request`): `host feature not available`, `the statement's kind isn't chat`, `unknown session`, `the session's process is another one`, and `the signature doesn't fit` for a statement of another connection |
| `connection.send_command_open(session_id, now)` | the session's runs, a `command_runs`, and from then on its `command` events on this connection, in place of the session before; none ends them |
| `connection.send_command_stop(session_id, run_id, now)` | stops a run, any device's. Answered with a `command` |
| `connection.send_command_read(session_id, run_id, from, now)` | a part of the output from the byte `from`, 0 or the `next` of the answer before. Answered with a `command_text` |
| `command_message_read(message_json)` | the host's four messages, from a `session` `Family` event whose `op` is `commands`, `command`, `command_runs` or `command_text`: a `CommandMessage` |
| `command_statement_read(statement)` | the fields of a sign request's `input`, for a key provider that shows the text. Nothing is verified |

Each send is refused (`Request` `host feature not available`, nothing sealed)
to a host that doesn't list `host.commands`. The host's refusals arrive as
`ClientEvent::Error` with `re` the request's `id` (R9.19, "What is refused").
With 64 requests waiting for their answer the next is refused (`too many
host.commands requests`), but never `send_command_stop` nor turning the switch
off.

`CommandMessage` has four cases: `Commands{re, on}`, `Command{re, session_id,
run}`, `CommandRuns{re, session_id, runs}` and `CommandText{re, run_id, from,
text, next}`. `re` is the `id` of the request it answers; none: an event. A run
is `CommandRun{run_id, device_id, text, started_at, ended_at, elapsed_ms, state,
exit_code, size}`, its `state` `Running`, `Exited` (the only one with an
`exit_code`), `Stopped`, `TimedOut` or `Failed`.

- Count a running command's time on from `elapsed_ms`, never from `started_at`,
  which is the host's clock.
- To show the output, ask from `next` until `next` is the run's `size`, or a
  `text` is empty: then wait for the run's next event. An answer whose `from` is
  higher than the one asked for: say there that a part was left out.
- A malformed message fails `on_frame`, as any malformed host message, and so
  does an answer that doesn't fit what was asked: one to `send_command_run` must
  have the run id, the text and the device that were signed. Both close the
  channel.

In JS the names are camelCase (`commandTextProblem`, `isChatCommand`,
`commandRunRequest`, `chatCommandRequest`, `submitChatCommand`,
`sendCommandsSet`, `commandMessageRead`, …). A problem and a state are texts
(`"hidden_character"`, `"timed_out"`), and a message is an object with `type`:
`"commands"`, `"command"`, `"command_runs"` or `"command_text"`. An app never
makes a `CommandRequest` itself; its constructor is for tests.

Tests: `session/commands-v1.json` in the core's `tests/commands.rs`, the FFI's
`tests/commands.rs` and two checks of each conformance suite; a `!` command's
submit, `session/submit-v1.json`, in the core's `tests/session_submit.rs`. The connection's
requests and sends run in the core's `tests/client_e2e.rs` and in the FFI's
`tests/no_lock_during_signing.rs`. `python3 -I scripts/gen-command-vectors.py
--check` checks the file independently.

### EntryPublisher (§R9.4 client rules 1–5)

1. `prepare(log, body_json)`; **persist `prepared_json()`** (the body is
   stored before the key signs it).
2. `sign(provider, key_id, cosign_kit)`: one fresh owner confirmation of
   that body (`cosign_kit`: the current kit for `set_recovery_key` with
   `kit: "current"`); persist `prepared_json()` again.
3. Send `POST …/entries {"entry": <entry_json>, "expected": <expected>}`.
   On an uncertain outcome resend exactly `outstanding()`.
4. `reply_stored(log, now)` (200) or `reply_conflict(log, head, entries,
   more, now)` (409); persist `prepared_json()` (now none).

| outcome | the app |
|---|---|
| `Committed{head}` | done; the log holds it |
| `StoredPending{head, on}` | stored at the relay; joins the log when `on` takes effect here |
| `LostRace{head}` | our body is discarded; re-check the intent on the new head; a new body needs a new confirmation |
| `FetchMore{after}` | fetch after `after`, `extend`, decide again |
| `Diverged` | stop signing entries; carry the window to hosts |
| `Waiting{on}` | wait for `on` |
| `RelayInconsistent{head}` / `RelayInvalid{index, code}` | refetch later; never rebuild on the unchanged head |

After a restart: `EntryPublisher::resume(saved)`, then resend
`outstanding()`, or `sign` again (a lost signature is re-made over the same
body, the same `entry_hash`).

The publisher gives up the device's claim (§5) as soon as the relay's
answer is applied (`reply_stored` / `reply_conflict`), whatever the
outcome: the body is then committed or discarded, and the next write may
start.

### KBackupWriter (§R9.5 "Writing a backup")

`KBackupWriter::start(log, kids, pruned, relist, kit_recovery_key,
signer)` (WASM `start(log, kids, pruned, relist, alg, raw, signer)`), then
perform each `BackupStep` and feed the answer back:

- `kids`: the kids whose `K` the app holds, current first. A first kid
  the newest committed `k_backup` doesn't list is a new current kid (a
  rotation). Any later kid that backup doesn't list is **not sealed**
  unless `relist` names it.
- `pruned`: kids of the newest committed `k_backup` the job drops on
  purpose, trailing ones after its current kid that `on` for a newer kid
  retired (`[]` keeps them all). With no committed `k_backup` it must be
  `[]`.
- `relist`: kids of `kids` the newest committed `k_backup` doesn't list
  that the job lists again, after that backup's kids: a kid an earlier
  backup listed and a rollback dropped, never one an `on` retired (`[]`:
  none). Never first, never also pruned (`k_backup_bad_relist`). The
  writer can't see an `on`: the app drops a kid from `relist` once an `on`
  has retired it, in a saved or resumed job too, or a stale job would
  re-list a kid another device pruned.

**Never a rollback** (why: #234): each seal is re-based on the newest committed
`k_backup` the writer's log holds then, at the start and after every lost race
or `409`: the job's new current kid, if it brings one, then every kid that
backup lists except the pruned (a pruned kid it no longer lists is already
gone), then the `relist` kids it doesn't list, checked with
`check_k_backup_prune`. A kid to keep or to re-list that isn't one of `kids`
stops the job (`Failed{k_backup_missing_key}`, `detail` the kid: get its grant,
then back up again), never a backup without it; a guard refusal stops it with
the refusal's code (`k_backup_prune_not_trailing`, `k_backup_older_kid_first`,
`k_backup_out_of_order`, `detail` the kid; `log_full`, `detail` the core's
text); no kid at all with `k_backup_no_kids`, more than 8 with
`k_backup_too_many_kids`. The job is `Done` only when the newest committed
backup is exactly its re-based kids under the current kit, so never while a
`relist` kid is missing from it. A log that moved between `Seal` and `sealed` so
that the job re-bases on other kids asks for a new `Seal`; an entry is rebuilt
on a new head only while the job still re-bases on its envelope's kids, else it
is sealed again.

**Repairing a rolled-back account** (`[180bd286, b982533d]` rolled back to
`[b982533d]`): rotate again to a new kid `D`, re-listing the dropped one, `kids:
[D, b982533d, 180bd286]`, `relist: ["180bd286"]`, which seals `[D, b982533d,
180bd286]` (`check_change` accepts it; so is `[b982533d, 180bd286]`, a re-list
under the same current kid). Making the dropped kid current again, `[180bd286,
b982533d]`, is refused (`k_backup_older_kid_first`).

| step | the app |
|---|---|
| `Seal{blob_version, kids}` | `seal_k_backup(account, genesis, blob_version, kit_recovery_key, keys)` with the keys of `kids`, in that order (the app holds `K`), then `sealed(log, envelope_json, signed_at)` |
| `Sign{body_json}` | `sign(provider, manager_key)` (purpose `KeyBackup`, fresh confirmation of `body_json`) |
| `Put{blob_version, bytes}` | upload put-if-absent, then `put_reply(log, None)` (200) or `put_reply(log, Some(max_occupied))` (409) |
| `Append{request}` | append with the CAS, then `append_stored` / `append_conflict` |
| `Fetch{after}` | fetch, then `fetched(log, entries, more, now, signed_at)` |
| `Done{committed}` | the newest committed backup covers the job |
| `Failed{code, detail}` | stop: `k_backup_missing_key`, `k_backup_bad_relist` (`detail` the kid), `k_backup_no_kids`, `k_backup_too_many_kids`, a `check_k_backup_prune` code (`k_backup_prune_not_trailing`, `k_backup_older_kid_first`, `k_backup_out_of_order`: `detail` the kid; `log_full`: `detail` the core's text), `relay_misbehaviour`, `wrong_envelope`, `diverged`, `waiting`, … (`detail` the core's text) |

`restart()` after an uncertain outcome resends the upload, then the entry.

Durability (§R9.5 step 2, §R9.4 rules 1 and 4): **persist
`prepared_json()` after every call, before performing the returned step**.
It holds the job (its `kids`, `pruned` and `relist`; `v: 2`, an earlier
build's state is refused: below), the phase (a `Seal` with its kids), the
envelope bytes and their version, the
versions uploaded and not committed, the last `max_occupied`, the prepared
`k_backup` body (and its signature once signed) and what was discarded;
`None` once nothing is in flight (`Done`, `Failed`). After a restart,
`KBackupWriter::resume(saved)` stands at the same step: it signs the same
body again (same `entry_hash`, never a sibling); a writer saved with its
append in flight resends the same envelope first (`Put`, §R9.5 step 6),
then the same signed entry (`Append`). Don't `start` a new backup while a
saved one exists. `resume` refuses state whose parts don't belong together
(the phase and what it needs, the prepared body naming the stored
envelope's `blob_version` and `backup_hash`, the job's signer, the
account).

**A saved writer state from an earlier build** (`v: 1`, or any state
`resume` refuses). Its body's kids were never checked against the newest
committed `k_backup`, so resending it could commit exactly the rollback
the re-basing prevents. **Never resend its bytes**, neither the envelope nor the
entry. Instead:

1. Fetch the relay's log and verify it into the app's `MembershipLog` up
   to the relay's head (`extend`), so the answer below is against what
   the relay holds now.
2. `k_backup_saved_entry(saved_json, log)` (WASM `kBackupSavedEntry`)
   reads only the state's prepared entry, of any build, and resumes
   nothing:
   - `committed{seq}`: the entry is in the log. If its `kids` dropped a
     kid the `k_backup` before it listed, repair it as above.
   - `lost{seq}`: another entry holds `seq` (or the log goes on from
     another head): it never commits.
   - `unsigned`, `nothing`: it was never signed, so never sent.
   - `unanswered{seq}`: the log still ends at the head it was built on.
     After the fresh full fetch of step 1, the entry did not commit (an
     append either committed or it didn't). Fetch again right before
     redrafting, and if the log has moved, ask again. The one residual is
     an old append still in flight that lands after that fetch.
   - `behind`: the log is behind the head the entry was built on: fetch
     further, then ask again.
3. Delete the saved state in every case, then `start` a new writer: it
   re-bases on the newest committed `k_backup` and never drops a listed
   kid.

`sealed`, `sign`, `put_reply`, `append_*`, `fetched` and `restart` can
also fail with `Publish{code: outstanding}`: applying the step would give
the device a second prepared body while another publisher or writer of the
same device holds one (§5).

### RecoveryKitHandle, K backups

- `RecoveryKitHandle::generate(account_id, genesis_hash)` at account setup:
  print `secret_r()` and `kit_tag()` for the user, put `recovery_key()` in
  the genesis or a `set_recovery_key`; store nothing.
- `RecoveryKitHandle::read(r, account, genesis, tag)`: `kit_tag_mismatch`
  ("this Recovery Kit is damaged or mistyped") before anything is fetched.
- `parse_k_backup`, `open_k_backup(envelope, kit)`, `seal_k_backup(…)`.

### RestoreSession (§R9.5 "Restore"; no recovery on a stale head)

1. `RestoreSession::read(r, account, genesis, tag)`.
2. Fetch the relay's log and newest envelope; reach at least one host and
   keep its `init`/`accept` pair; `attempt(entries, envelope, [HostAcceptPair],
   now)`.
   - `no_host_reachable`: show `waiting_for_hosts()` ("Recovery needs to
     reach one of your Atem hosts (<names>) …") and retry; never fall back.
   - `log_behind_host` (`refetch()`): fetch again or by another route.
   - other codes: show, stop. Nothing is stored on any refusal.
3. Success (`RestoredInfo{head, keys}`): store `keys` in the key store,
   then `enroll(member_json, signed_at)` (the kit signs the `recovery_add`),
   **persist `prepared_json()`**, send the `AppendRequest`, then
   `append_stored(now)` → `Published{head}` (takes effect after 24 h unless
   approved or vetoed) or `append_conflict(…)` → `Rebuild` (run `attempt`
   again) / `Stopped`.
   After a restart in between: `RestoreSession::resume(r, account, genesis,
   tag, saved)`, `attempt(…)` with a new fetch, resend `outstanding()`, then
   `append_stored` / `append_conflict`; `enroll` is refused (`outstanding`)
   while that `recovery_add` is in flight. `resume` refuses a saved body
   that isn't this kit's `recovery_add` (signer `recovery`, the kit's
   account and genesis).
4. `may_rotate_k(device)` / `may_seal_backup(device)` stay false until the
   recovery took effect.

`verify_host_accept(init, accept, log)` checks one host-signed head on its
own; `host_accept_th2` gives its `th2`.

### Push hints and seen (§R9.9)

A phone receiving a hint (APNs/FCM payload):

1. `verify_push_hint(hint_json, log, wall_now, Client)` (exact fields, the
   host's newest key, binding, times, skew, staleness);
2. `book.offer(hint)` on its `PushHintBook` (`accepted` → show,
   `idempotent` → already shown, `ignored_after_resolved`, or refused
   `duplicate`/`bad_sealed`); a resolved hint replaces the notification;
3. `hint.open(provider, enc_key_id, device_id)` → `HintContent`: an approval
   hint's `Approval{tool, summary}`, or a `task_status` hint's
   `TaskStatus{task_id, status, reason}` (HPKE open by the provider; refused
   for another device or `enc_key` before anything is opened). A locked
   device shows a generic hint instead.

`verify_push_hint` takes both kinds of hint (a `task_status` hint has a
`kind`; session-v1 R9.9). `hint.state()` is `Open` or `Resolved` for an
approval's; `book.offer`, `ack_json`, `json`, `check_sealed`, `created_at`
and `expires_at` serve both.

**The `task_status` hint** (designs/offline-tasks.md §4.4, feature
`host.task_hints`; session-v1 R9.9; every paired host lists it): one entry
point, `verify_push_hint`, which tells it by its `kind` (any other `kind` is
`malformed`). `hint.state()` is `TaskStatus{device_id, enc_kid, sealed_hash}`
(the recipient is the task's sender); `hint.task()` is a `TaskHintRef` (the
account, genesis, host, trust generation and the task's `hint_id`, never its
task id, which only the sealed part names), and `approval()` fails `malformed`
for it, as `task()` does for an approval's; `open` gives `TaskStatus{task_id,
status, reason}`: the task (a UUID v4), its status when the host signed the hint
(an `ItemStatus`) and the reason beside it (an `ItemReason`, none when the
status has none; designs/messages-and-tasks.md §5, §6), read from the wire's
`state` and `detail`; facts outside those rules are refused `malformed` at open
(`task_status_invalid_facts`). One task's hints share its `hint_id` and differ
by `created_at`, and `book.offer` lets a later one dominate an earlier one of
the same task to the same device, whatever order they arrive in
(`ignored_after_resolved`: show only the later); their notifications collapse on
the `hint_id`. `ack_json` names the hint's `created_at` too (eight fields).

The relay: `verify_push_hint(…, Relay)`, its book, `push_stages(created_at,
recipient)`, `push_send_now(…)`, `push_next_due(…)`, `push_guard(expires_at)`
(all from the signed `created_at`; never the relay's receipt time),
`verify_seen`, `seen_in_window`, acks (`hint.ack_json()`, `seen_ack_json`,
`push_ack_message`, `parse_push_ack`). `sign_seen` is the host's (feature
`host`, never in an app build; an app provider should refuse a
`HostSigning` request anyway).

### Browser grants (§R9.6)

The phone issues one for a browser's public key (a QR):
`issue_browser_grant(log, provider, issuer_key_id, issuer, browser_key,
host_id, host_trust_gen, session_id, ops, issued_at, expires_at)` (purpose
`BrowserGrant`, fresh confirmation; ≤ 1 h; `ops` contain `view`; a
control op gives the browser control within them). The browser connects
with `ClientIdentity{kind: Browser, key_id, grant_json}`; any member with
control revokes it with `revoke_grant`. `parse_browser_grant` reads one.

### Service members (§R9.2, §R9.6)

What a manager drafts to enroll, renew or narrow a bot (a Station agent
module, a Discord bridge, a custom app). The builders make
`atem-client`'s own action and run the verifier's structural parse over
the drafted body, so they return only action JSON the verifier accepts
for its shape, or its own refusal (`Membership` `bad_scope`,
`service_expiry`, `wrong_alg`, …); there is no second wire form.

| call | effect for the app |
|---|---|
| `service_add_action(device_id, auth_key, scope, expires_at, signed_at)` | the `add` of a service (`auth_key` P-256 or Ed25519, the bot's own key; `expires_at` ≤ 90 days after `signed_at`): `{"action":"add","member":{…}}`, for `check_change` then `draft_entry` (purpose `Enroll`) |
| `service_set_roles_action(device_id, scope, expires_at, signed_at)` | a service `set_roles` (purpose `Roles`). Any `set_roles` fences the service's live channels at once (`unauthorized` "roles changed"); it reconnects under the new grant |
| `ServiceScopeInfo{hosts, groups?, sessions?, ops}` | lists in any order: sorted by bytes, duplicates dropped, `view` added to `ops`; `groups`/`sessions` absent don't restrict (`hosts` 1–16; `groups`, group ids, and `sessions` 1–64 when present; ops from §R9.6) |
| `service_key_fingerprint(auth_key)`, `MembershipLog::service_key_fingerprint(device_id)` | `r9_svc` (Atem #81): lowercase hex SHA-256 of the service `auth_key`'s raw public bytes as its `add` entry carries them (P-256: 65-byte SEC1 uncompressed; Ed25519: 32 bytes), nothing else hashed (no alg, no JSON); the key is checked first (`bad_key`, `weak_key`, X25519 `wrong_alg`). The log form: an active service member's, else `None` (status only). Vectors: `crates/atem-client/vectors/r9-svc-fingerprint.json` (Auth's station-token `r9Key`/`r9Svc` pairs and E5's svc-discord) |

`groups` entries are group `id`s (designs/groups.md §7: UUID v4,
lowercase; anything else, a group's address or a keyed hash included, is
`bad_scope`). The verifier checks their form only: an id that names no
live group reaches no session, and a rename changes nothing. A session
is in such a scope when it belongs to a listed group (groups.md §4),
which the host judges at each use; nothing in a scope depends on the
account key. A service `add` or `set_roles` whose scope holds `launch`,
`message` or `notify` waits for the device check
(`membership_required_version`, below).

### Repo keys

| call | effect for the app |
|---|---|
| `repo_key_of_remote(url)`, `local_folder_key(folder_name)` | a workspace's repo key, as Atem records it: the normalized `origin` remote (`github.com/agora-build/atem`, ASCII lowercase, credentials/port/outer `/`/`.git` dropped until none is left; always one `group_repos_build` takes, none for a remote with white space or an invisible character, and none for one whose key would hold `@`, `:`, `?` or `#`: nothing is stripped or guessed, so `https://github.com/org/repo.git?x=1#frag` has no key, while `https://user:TOKEN@github.com/org/repo.git` is `github.com/org/repo`; designs/groups.md §3), else `local:<folder>` (case kept). A host names a workspace's `repo` and a `[[repos]]` entry's as Git spells it (`github.com/Agora-Build/Atem`): show it, and compare its key, `repo_key_of_remote("https://" + repo)`, or the name itself when that gives none (`local:<folder>`). A launch's `create.repo` takes the key |
| `repo_key_hash_from_mac(kid, mac)` | **the recommended path**: `h1.<kid>.<hex>` of the HMAC-SHA256 the platform computed with `K` itself (no derived subkey) for the generation `kid` over `repo_key_hash_input(repo_key)`; the key stays in the key store (WebCrypto: `crypto.subtle.sign("HMAC", key, input)`). Memory sync's keyed hash of a repo key |
| `repo_key_hash(account_key, repo_key)` | the software form, only for an app that already holds `K` bytes in memory (the restore and K-backup flows, as `seal_k_backup` takes them); WASM: `software-keys` builds only |
| `is_repo_key_hash(text)` | whether `text` has that form |

### Groups and host keys (designs/groups.md §2, §6)

What a native manager drafts to put hosts in a group, and to install a
host's encryption key (the entries, rules and vectors are groups.md §2
and `atem-session-v1.md` R9.2, "Groups", "The host encryption key").
Like the service builders, each returns action JSON for `check_change`,
then `draft_entry`, already checked by the verifier's own structural
parse (a shape it refuses by itself is its refusal here, `Membership`
`bad_group`, `malformed` or `wrong_alg`; there is no second wire form).
Whether the entry is valid on the chain (a group's id not removed, its
hosts current, its address free, room for it, the key binding) is the
verifier's, after signing. **Atem never signs these entries.** An app
signs a group entry (with each `host_enc_key` of its batch) only once
every verifier of the account passed the device check (groups.md §9;
`membership_required_version`, below); one fresh confirmation may cover
the batch, shown together: the `host_enc_key` entries the listed hosts
lack, then the `group_set`, at consecutive `seq`s (session-v1 R9.6
rule 4).

| call | effect for the app |
|---|---|
| `group_set_action(group, signed_at)` | a `group_set` of `group`, a `GroupInfo{id, name, address, hosts, messaging, repos_hash?}`: the group's whole new state, replacing any earlier one of that `id` (a rename included). `id` a lowercase UUID v4 the app mints once, `name` 1–256 bytes with no control character (apply the display-name rule, `display_name_check`, before signing and when showing it: the verifier doesn't), `address` 1–32 of `[A-Za-z0-9-]`, never `astation` (make it with `group_address`), `hosts` 0–64 host ids in any order, duplicates dropped, `messaging` whether its hosts may send each other messages and tasks, `repos_hash` the repos document's `group_repos_hash` or absent. `bad_group` otherwise. The verifier, on the chain: `group_removed`, `not_a_host`, `address_taken`, `too_many_groups` (`check_change` says the last first, `GroupsFull`). Purpose `Group` |
| `group_remove_action(group_id, signed_at)` | a `group_remove` (the group must be live: the verifier says `not_a_group`). Its id is never set again; its address is free. Purpose `Group` |
| `group_address_from_name(name, taken)` (JS `groupAddressFromName`) | the address an app gives a group named `name`: the name's ASCII letters and digits kept as written, every other run of characters one `-`, none at either end, cut to 32 characters, `group` when nothing is left; when that is one of `taken` (the live groups' addresses, compared ignoring ASCII case) or is `astation`, the first free of `<address>-2`, `<address>-3`, …, cut so each stays within 32. `MembershipLog::group_address(name)` passes the list's own addresses. Vectors: `r9-vectors-membership-log`'s `addresses` |
| `host_enc_key_action(host_id, host_trust_gen, enc_key, enc_sig_b64u, retire_previous, signed_at)` | a `host_enc_key`: install the X25519 `enc_key` the host vouched for with `enc_sig` (64 bytes of base64url, from the host over its channel), for its newest trust generation. `retire_previous` (false is omitted: its only form) retires the key this one replaces at once, after a suspected compromise. `wrong_alg` for a key that isn't X25519. The verifier: `not_a_host`, `host_trust_gen_not_current`, `bad_enc_sig`, `enc_key_reused` (a key set for the host since its newest `add_host` never comes back, a retired one included; `check_change` says it first). Purpose `HostEncKey` |
| `verify_host_enc_sig(host_key, account_id, genesis_hash, host_id, host_trust_gen, enc_key, enc_sig_b64u)` | `true` when `enc_sig` is the host's (`host_key`, Ed25519 strict) signature over exactly this account, genesis, host, generation and `enc_key`; `false` for anything else, malformed inputs included, never an error (JS `verifyHostEncSig` too: an unknown `hostAlg` or `encAlg`, or a `hostTrustGen` that isn't a non-negative safe integer, is `false`). Check what the host handed over before building the entry. The host signs `enc_sig` itself, in Rust (label `atem-host-enc-key-v1`); no binding signs it, and an app provider never sees that label except as `HostSigning` |

The queries are on `MembershipLog` (`host_membership_epoch`, `groups`,
`group`, `group_by_address`, `group_removed`, `host_groups`,
`messaging_groups`, `may_message`, `host_enc_key`, above), and a host's
machine proof is `HostInfo.machine` (`MachineInfo{kind, key?, value?}`,
groups.md §1). Their effects through `extend`/`evaluate`:
`GroupSet{group_id}`, `GroupRemoved{group_id}` and
`HostEncKeySet{host_id, retire_previous}`. The vectors (`others`: `P*`,
`F*`, `H7_machine_*`, `SV7_*`, `U*`, `EK*`, each with its `chain` on log L
and either `expect`, the state the queries above read, or `valid: false`
and its `reason`) run through
all three conformance suites: the queries against `expect`, the refusals
against `reason` (a set out of order, `array_not_canonical`, is refused by
the signed-object parse itself: `evaluate` throws it rather than stopping),
the hold against `unknown_action` (the stop and `unknown_action()`),
every builder against the vector's `jcs` byte for byte where a builder can
write the body (not another signer's entry, `retire_previous: false`, a
missing or extra field, or a set out of order; a shape the verifier refuses
by itself is the builder's `bad_group`, `malformed` or `wrong_alg` too),
`group_address_from_name` against `addresses`,
`check_change` on a 65th group and on a reused host
key, `change_advisories` (its refusal and `previous_key_window` on a host key
rotation over a previous key not retired, replaced within 24 h), `verify_host_enc_sig` on every `enc_sig`
whose binding fields parse,
and (Kotlin and Swift, whose providers see the request) the signing
purposes.

**The verifier's inventory** (session-v1 R9.2 "How a verifier reports itself").
`verifier_inventory()` returns `VerifierInventory{version, actions}` (JS
`verifierInventory()`: `{version, actions}`). It describes this binding's
own verifier: version 3, the fourteen actions `MembershipLog` accepts,
sorted by bytes. A verifier holds at an entry of any other action
(`unknown_action()`, above), so the device check counts each app's
verifier by this. `WelcomeInfo.verifier` is the host's inventory when its
`welcome` carried one; every Atem host sends one. It is the host's claim
about itself at that welcome.

**The device check** is designs/groups.md §9: before an app signs a
`group_set` or `group_remove` (with each `host_enc_key` of its batch),
or a service's `add` or `set_roles` whose scope holds `launch`, `message`
or `notify`, every verifier of the account must have confirmed that it
knows the entry's action, at a version at least the first that accepts
the entry (version 3 for each): a current host by the `verifier` of its
last welcome, a member device by its signed verifier report (below),
Station by a fresh answer. What counts, how long it is remembered and
what blocks a change are that section's; nothing else waits for the
check.

**The device check's requirement of an entry** (session-v1 R9.2 "The
device check's helper").
`membership_required_version(body_json)` (Swift
`membershipRequiredVersion(bodyJson:)`, Kotlin and JS
`membershipRequiredVersion`; the core's
`atem_client::membership::required_version`) takes an entry's unsigned body
as JSON text (not the `{body, sig}` object) and returns an optional
`VerifierRequirement{action, minimum_version}` (JS `null` or `{action,
minimumVersion}`):

- version 3 for `group_set` and `group_remove`, and for a service's
  `add` or `set_roles` whose scope holds `launch`, `message` or `notify`;
- none (`nil`, `null`) for every other entry: the other actions
  (`host_enc_key` among them: it waits only with the group entry of its
  batch, on that entry's requirement), a native member's `add` and
  `set_roles`, and a service's `add` or `set_roles` whose scope has R9.6's
  seven other ops only.

The body is read strictly (strict I-JSON, at most 16 KiB, no duplicate key
at any depth, integers only), then given the same `SignedObject`/`Entry`
parse as a received entry (after the strict parse and JCS): the 4,096-byte
body bound, canonical sets, key algorithms and the action's own fields and
rules. A body that doesn't parse is never read as needing none: it throws
`AtemError.Membership{code: "membership_invalid", detail, index: nil}` (JS
`kind: "membership"`, `code: "membership_invalid"`, `detail`), `detail` the
verifier's code for that shape (`malformed`, `too_large`, `unknown_field`,
`array_not_canonical`, `wrong_alg`, `bad_scope`, `bad_group`, …). An
action this build doesn't know is `malformed`, like any malformed field (a
refusal reason is part of the verifier's rules, so it keeps its code): to
tell a newer action from a damaged body, compare the body's `action` with
`verifier_inventory()`'s `actions`.

The helper checks no signature or chain (a body of the right shape may
still be refused on its chain), authenticates no verifier and confirms no
inventory: the check's other conditions (each verifier's answer, and
which answers count) are the app's, as groups.md §9 gives them.

Tests:
- `r9-vectors-required-verifier` covers all fourteen actions, every scope op
  in a service's `add` and `set_roles`, the strict reader's refusals, both
  size bounds and refused shapes of the group entries and of
  `host_enc_key`, each refusal
  with its `reason`: the core's and the FFI's `tests/required_verifier.rs`
  and all three suites check every case.
- All three suites check `verifier_inventory()` against
  `r9-vectors-delegated-wire`'s `verifier`.
- The end-to-end test (`check-atem-client-bindings.sh e2e`) checks
  `WelcomeInfo.verifier`: the Kotlin phone and the Node browser read a
  test host's report, and the Node bot gets `null` from a host that sends
  none.
- A malformed report refuses the welcome (`Invalid{malformed,
  verifier}`). That case is checked natively, in the FFI's
  `no_lock_during_signing.rs` and the core's `client_e2e.rs`, not by the
  end-to-end test.

**A member's signed verifier report** (session-v1 R9.2 "A member's signed
verifier report"; the core's `atem_client::member_report`; carriage,
challenge storage and single use, slots and lifecycle are Astation's). How
a native app, an SDK process or a service bot proves to a signer which
verifier its loaded core runs:

| call | what it does |
|---|---|
| `verifier_report_challenge(signer, slot, origin, connection, issued_at, expires_at)` (JS `verifierReportChallenge`) | the minter's challenge as canonical JSON, a fresh 32-byte nonce from the OS CSPRNG: `signer` `member:<device_id>` or `service:<device_id>`, `slot` 1–128 bytes of `[A-Za-z0-9._:-]`, `origin` the Station (normalized here), `connection` the slot's generation (1 to 2^53 − 1), `0 < expires_at − issued_at ≤ 30000` ms. Store it: only the minter can make it single use and check its own deadline |
| `parse_verifier_report_challenge(challenge_json)` | `VerifierReportChallenge{signer, slot, origin, connection, nonce, issued_at, expires_at}` (`nonce` base64url), read strictly: at most 4,096 bytes, exactly these fields, each one's grammar, the origin exact as `normalize_relay` writes it |
| `VerifierReportRequest(log, challenge_json, signer, slot, origin, key_id, now_ms)` | an immutable handle (UniFFI Object, a WASM class) on the body the core builds for this reporter: the head, account and genesis of `log`, this core's `verifier_inventory()`, its `verifier_report_process()`, the challenge echoed. Refused: a challenge for another Station than `origin` normalized (`origin_mismatch`, the reporter's own refusal), another signer than `signer` (`signer_mismatch`), another slot than `slot` (`slot_mismatch`), a lease out of range or a field out of its grammar (`malformed`), the log frozen (`frozen`; a client's log has no held state, so only frozen refuses), `signer` not a current native member or service (`unknown_signer`: the subject of a `recovery_add` still waiting among them; a native whose roles changed still reports), a service expired (`signer_expired`), the challenge expired at `now_ms` (`expired`) |
| `request.sign_request()` / `request.body_json()` | the `SignRequest` for `key_id` (purpose `VerifierReport`, `fresh_confirmation: false`, label `atem-verifier-report-v1`, `input` = `enc([label, body])`, `body_json` the held body), built inside the core from the held body; the held body, read only |
| `request.finish(signature)` | the report (canonical `{"body":<held body>,"sig":…}`) once `signature` (P-256 64-byte `r‖s`, either S, normalized to low S; or Ed25519) verifies under the signer's key at the log's head over the held body; a signature over any other body, under another label or by another key is `Report{bad_signature}`. The handle never changes |
| `sign_verifier_report(provider, log, challenge_json, signer, slot, origin, key_id, now_ms)` (Swift, Kotlin; JS `signVerifierReport(store, …)` with a `SoftwareKeyStore`, a bot's own key) | the request's checks, then the provider signs at once (no binding lock held while it signs): the report, or `Report{signing_failed}` when the provider declines or fails, `Report{bad_signature}` when `key_id` isn't the signer's key in the log |
| `verify_verifier_report(log, report_json, expected_challenge_json, now_ms)` | `VerifiedReport{signer, kind (ReportSignerKind.Native or .Service), slot, process, connection, head, at_head, inventory, expires_at}` against `log` at its current head and the challenge the minter stored, or `Report{code}`: the first failure of `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `signer_expired`, `bad_signature`, `stale_log`, `fork`, `signer_mismatch`, `slot_mismatch`, `challenge_mismatch`, `expired`. A report valid for another member or slot fails. `at_head` is false for a report at an ancestor head: the consumer decides whether that suffices. An expected challenge that doesn't read is `Invalid{malformed}` |
| `verifier_report_process()` | this loaded core's process generation (base64url, 16 bytes): drawn once per process image, per WASM instance, set by nothing; for logs. A child forked without `exec` shares it with its parent: a native app never forks, and an SDK consumer that forks workers after loading the core can't tell them apart by it |

No call takes an inventory, a process or a body back from the app. The
purpose `VerifierReport` never prompts: sign only with a key that needs no
interaction (R9.6 rule 3's live window included), else return
`ProviderError.Cancelled` and the slot stays unconfirmed; the core never
creates, rekeys or enrolls a key for it. **Before a provider signs a
`VerifierReport` request without a prompt, it checks that the request's
`label` is `atem-verifier-report-v1` and its `purpose` `VerifierReport`
(and that `input` is `enc([label, body_json])`); it never signs a request
of any other label without that label's own prompt.** A member key proves
the key's authority, not that one process holds it: two processes in one
slot are the consumer's conflict. Freshness is the minter's: the
primitive checks only the lease and `now_ms < expires_at` on the caller's
clock, not `issued_at` against the reporter's clock; a challenge whose
`issued_at` is far from it is the minter's never to mint, and the
minter's stored expectation and its own monotonic deadline bound how long a
report counts. In JS, a time or `connection` that isn't a non-negative safe
integer is refused before the report's checks, as every JS time is: `kind:
"invalid"`, `code: "malformed"`.

Tests: `r9-vectors-verifier-report` (the challenges, valid and refused
reports with every code, substitution by another member and another slot,
a native whose roles changed, the subject of a recovery still waiting, a
high-S signature, the builder's cases and the request's finishes) runs in the core's
`tests/verifier_report.rs`, the FFI's `tests/verifier_report.rs`, all three
suites and `scripts/check-r9-vectors.py`; the FFI's
`no_lock_during_signing.rs` checks the synchronous signer.

**A manager's signed signer report** (host-work-v1 §11.1 "The signer report";
the core's `atem_client::member_report::signer`, on the verifier report's core).
How a native manager reports its control-record signing journal to a Station
recovering from a rollback, so the replacement feed's snapshot includes every
stop of the plan that author can have signed. **The journal, its exclusive lock,
the barrier (B1 to B6), the report's exposure and the publication are your
adapter's**, and so is the journal's process roster: durably append
`attach{process}` (this loaded core's `verifier_report_process()`) the first
time a process takes the journal's lock, before that process can append any
`signing` entry (B6). These calls are the primitive only. A `v` 1 report (label
`atem-signer-report-v1`) is refused, `Report{malformed}`. The details (a) to (e)
are after the table:

| call | what it does |
|---|---|
| `signer_report_challenge(signer, slot, origin, connection, issued_at, expires_at, recovery)` (JS `signerReportChallenge`, `recovery` `{generation, planId, candidateFeedId, sourceHash, evidenceHash}`) | the Station's challenge as canonical JSON, a fresh 32-byte nonce from the OS CSPRNG: the verifier report's fields, `signer` a native member (`member:<device_id>`; (a) below), and `recovery: SignerReportRecovery{generation, plan_id, candidate_feed_id, source_hash, evidence_hash}` (`generation` a canonical decimal string, 1 to 2^63 − 1, no sign or leading zero; the ids UUID v4; the hashes lowercase hex SHA-256). Store it |
| `parse_signer_report_challenge(challenge_json)` | `SignerReportChallenge{signer, slot, origin, connection, nonce, issued_at, expires_at, recovery}`, read strictly: at most 4,096 bytes, exactly these fields at both levels, each one's grammar |
| `SignerReportRequest(log, challenge_json, signer, slot, origin, journal, key_id, now_ms)` | an immutable handle (UniFFI Object, a WASM class) on the body the core builds from `journal: SignerJournalView{id, since, revision, records, drafts, processes}`, which your adapter hands over under its journal lock after its barrier's durable commit (B1): `id` the journal's 16 random bytes (base64url), `since` the device-list `seq` at its creation, `revision` its append count, `records` the plan's bodies in `signing` or `signed` (one in `signing` with no saved signature included), `drafts` its unsigned drafts, each a control record's body as JSON, `processes` its roster, every process generation attached to the journal (base64url, `verifier_report_process()` among them, at most 4,096). The core reads each body strictly as one of the plan's records by this member (a service's `revoke` or `interrupt_running` naming the challenge's origin, (c) below, or a `host:` principal's `interrupt_running`), and counts and hashes them itself: you supply no hash. Refused: a challenge for another Station (`origin_mismatch`), signer (`signer_mismatch`) or slot (`slot_mismatch`), a `signer` that isn't `member:<id>` or a field out of its grammar (`malformed`), the log frozen (`frozen`), a signer that isn't a current native member (`unknown_signer`) or never held `manage` (`not_a_manager`), the challenge expired at `now_ms` (`expired`; (b) below), then a journal `id` that isn't 16 bytes, `since` 0, a body that isn't one of the plan's records by this member, a body twice in a set (`malformed`; the same body as a record and as a draft is read, (d) below), then a roster without this loaded core's own process, an id that isn't 16 bytes of base64url, an id twice, or more than 4,096 ids (`malformed`) |
| `signer_report_plan_record(log, body_json, member, origin)` (JS `signerReportPlanRecord`) | the plan predicate: whether `body_json`, a control record's body as your journal holds it, is one of the plan's records for `member` (`member:<device_id>`) at `origin` (the challenge's, exact), by exactly the rule `SignerReportRequest` reads a journal's bodies with, so your adapter selects its records and drafts, and checks its barrier before drafting and at the key-signing boundary, by the builder's own rule. `SignerPlanRecord::InPlan` (the request takes it; while the plan's barrier holds, refuse to draft or sign it), or `NotInPlan{reason}` (leave it out of this plan's report; this plan's barrier doesn't hold it), `reason` in the order checked: `another_account`, `another_genesis`, `another_signer` (another member, or the principal's own key), `another_origin` (a service's `revoke` or `interrupt_running` naming another origin); a `host:` principal's `interrupt_running` is `InPlan` at every origin. `Report{malformed}`: this member's `cover`, `hold` or `release` ((c) below, judged after the signer and before the origin: never skip it), a body that isn't a control record's, a `member` that isn't `member:<id>`, an `origin` not in its exact form. Bodies only: the list's freeze and the member's standing change no answer. JS: `{type: "in_plan"}` or `{type: "not_in_plan", reason}` |
| `request.sign_request()` / `request.body_json()` | the `SignRequest` for `key_id` (purpose `SignerReport`, `fresh_confirmation: true`, label `atem-signer-report-v2`, `input` = `enc([label, body])`, `body_json` the held body); the held body, read only |
| `request.finish(signature)` | the report (canonical `{"body":<held body>,"sig":…}`) once `signature` (P-256 64-byte `r‖s`, either S, normalized to low S; or Ed25519) verifies under the signer's key at the log's head over the held body; anything else is `Report{bad_signature}`. The handle never changes |
| `sign_signer_report(provider, log, challenge_json, signer, slot, origin, journal, key_id, now_ms)` (Swift, Kotlin; JS `signSignerReport(store, …)` with a `SoftwareKeyStore`, for tests and tools: a native's key is never a software key) | the request's checks, then the provider signs at once after the owner's fresh confirmation (no binding lock held meanwhile): the report, or `Report{signing_failed}` when the owner cancels or the provider fails, `Report{bad_signature}` when `key_id` isn't the signer's key in the log |
| `verify_signer_report(log, report_json, expected_challenge_json, exported_records_json, exported_processes, now_ms)` | `VerifiedSignerReport{signer, slot, process, connection, head, at_head, recovery, journal: SignerReportJournal{id, since, revision, records, records_hash, drafts, drafts_hash, processes, processes_hash}, records, processes}` against `log` at its current head, the challenge the Station stored, the signed records and the roster exported with the report (`exported_processes`: base64url process generations), or `Report{code}`: the first failure of `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `not_a_manager`, `bad_signature`, `stale_log`, `fork`, `signer_mismatch`, `slot_mismatch`, `challenge_mismatch`, `recovery_mismatch`, `records_mismatch`, `processes_mismatch`, `expired`. `records_mismatch`: an exported record that isn't a signed control record of the plan by this member, one whose signature doesn't verify under its `auth_key`, a duplicate, or another count or `records_hash` than the report's. `processes_mismatch`: an exported roster with a malformed id, a duplicate, another count or `processes_hash` than the report's, or without the report's own `process`. `records` are the verified records, as given; `processes` the verified roster, sorted by bytes. **What `processes` proves:** the signer attested that these processes attached to journal `id`, your adapter's word under B6, exactly as strong as `records`; never evidence about a process absent from the set, nor about another journal. **The resolution rule:** a displaced process P of member M is accounted for by a verified report R iff R's signer is M and P is in R's `processes`; comparing journals and generations is the Station's. An expected challenge that doesn't read is `Invalid{malformed}` |

**Details** (each fails closed):

- (a) A challenge's `signer` is `member:<device_id>` only: a challenge
  naming a `service:` signer is `Report{malformed}` when it is read. A
  report body naming a service, a host, a grant or `recovery` is
  `unknown_signer`.
- (b) The builder (`SignerReportRequest`, `sign_signer_report`) also takes
  `now_ms` and refuses a challenge expired on the reporter's clock
  (`expired`), as the verifier report's builder does.
- (c) A service's records of the plan are its `revoke` and
  `interrupt_running` only (a native manager signs no other action): a
  `cover`, `hold` or `release` this member's journal holds refuses the
  request (`malformed`), never skipped, and `signer_report_plan_record`
  refuses it too (after the account, genesis and signer and before the origin).
- (d) One body may be both a record and a draft: each set is read on its
  own; only a body twice in one set is `malformed`.
- (e) `journal.since` is compared with nothing, `head.seq` included:
  whether the member held `manage` before it is the Station's to judge.

The purpose `SignerReport` asks a **fresh confirmation** of the body,
never in the background or a notification extension: show the plan (the
recovery's `generation`, `plan_id` and `candidate_feed_id`), the Station
(`challenge.origin`), the counts (`journal.records`, `journal.drafts`),
and that this device's barrier holds its stops of the plan (a service's
`revoke` or `interrupt_running` at that origin) until the plan ends; the
owner keeps the device-list entries and `work_interrupt` over a channel. The report
proves its signature and that the export matches it: **consistency only,
never completeness of anything outside the journal**. A body your journal
holds as `signing` with no saved signature is in `records` and can't be
exported as signed, so the Station gets `records_mismatch` until its exact
signature is recovered: never drop the body to make the check pass. In JS, a
time, `connection`, `since` or `revision` that isn't a non-negative safe integer
is refused before the report's checks (`kind: "invalid"`, `code: "malformed"`);
`generation` is a string in every language, since it may exceed 2^53.

Tests: `r9-vectors-signer-report` (the challenges; valid reports at the
head and at an ancestor, with drafts, with zero records, a reinstalled journal, a demoted
manager, an Ed25519 manager, a manager added by the Recovery Kit once its
recovery took effect, rosters of one, two and three processes; refused
ones with every code, each challenge and recovery field mismatched,
`records_mismatch` and `processes_mismatch` in each form, a v1 report, a
high S, substitution; the builder's cases (each runner adds its own
process to the case's roster when `own_process` says so, and checks the
roster's hash itself) and the request's finishes; the plan
predicate's bodies, each answer and reason, with the builder taking
exactly the bodies in the plan) runs in the core's
`tests/signer_report.rs` (with `tests/member_report_signer.rs`), the
FFI's `tests/signer_report.rs`, all three suites and
`scripts/check-r9-vectors.py`; the FFI's `no_lock_during_signing.rs`
checks the synchronous signer.

**A manager's Station binding proof** (the core's
`atem_client::station_binding`, on the reports' core). How a native manager
binds, transfers or unbinds an R9 account's Agora.Build owner at a Station: it
decides which Agora.Build account's state controls whether that Station serves
the account's hosts. **A voluntary unbind needs the same proof as a bind or a
transfer** (the current owner's valid Agora.Build session and a current
manager's fresh, signed `atem-station-binding` confirmation with `action:
"unbind"`; an admin release and an account deletion have their own rules). The
Station mints the whole body and stores it; the manager signs exactly what was
minted. The proof is `{"body":<the challenge>,"sig":…}`, signed over
`enc(["atem-station-binding-v1", jcs(body)])` by the manager's `auth_key`. **The
token's validation, the nonce's single use, a transfer's consent, the
disabled-account and `binding_attempt` rules, the commit-time recheck and exact
retries are the Station's**; these calls are the primitive only:

| call | what it does |
|---|---|
| `station_binding_challenge(action, origin, claims, account_id, genesis_hash, head, signer, expected_binding, issued_at, expires_at)` (JS `stationBindingChallenge`, `claims` `{issuer, subject, authTime}`, `head` `{seq, hash}`, `expectedBinding` `{type: "never_bound"}` or `{type: "bound" \| "unbound" \| "released", bindingId, version, owner}`) | the Station's challenge as canonical JSON, a fresh 32-byte nonce from the OS CSPRNG: `action: BindingAction` (`Bind`, `Transfer`, `Unbind`), `origin` the Station (normalized here), `claims: AuthClaims{issuer, subject, auth_time}` the token's exact `iss` and `sub` (1–256 bytes of printable ASCII) and its `auth_time` in Unix **seconds** (`auth_time × 1000 ≤ issued_at`), `account_id` (1–128 bytes of `[A-Za-z0-9._:-]`), `genesis_hash` and `head` the R9 account at the Station's applied head, `signer` `member:<device_id>`, `expected_binding: ExpectedBinding` (`NeverBound`, or `Bound`, `Unbound`, `Released` with `binding_id`, `version`, `owner`), `0 < expires_at − issued_at ≤ 30000` ms. Per action: a `Bind` names `NeverBound`, `Unbound` or `Released`; a `Transfer` `Bound` with `subject ≠ owner`; an `Unbind` `Bound` with `subject = owner`. Store it |
| `parse_station_binding_challenge(challenge_json)` | `StationBindingChallenge{action, origin, issuer, subject, auth_time, account_id, genesis_hash, head, signer, expected_binding, nonce, issued_at, expires_at}` (`nonce` base64url), read strictly: at most 4,096 bytes, exactly the fifteen fields at every level (`type` `atem-station-binding`, `v` 1), each one's grammar and the per-action rules. For the confirmation, and for the Station to check what it minted |
| `StationBindingRequest(log, challenge_json, signer, origin, expected, key_id, now_ms)` | an immutable handle (UniFFI Object, a WASM class) holding the challenge as the body, once the core checked it against `log`, `signer` (this app, `member:<id>`), `origin` (its configured Station) and `expected: AuthClaims` (the sign-in it was told: always the app's own login, for a transfer too, since the new owner's authenticated session makes a transfer request). **Never fill `expected` from the challenge or anything the Station sent; it always comes from the app's own login**: else `binding_mismatch` can never fire. Refused, in this order: `malformed` (the challenge, `signer`, `origin` or `expected` outside its grammar), `frozen`, `wrong_account` (another R9 account or genesis), `origin_mismatch` (another Station), `signer_mismatch`, `unknown_signer` (a `member:` that isn't a current native member: removed, never added, a service named as a member, `recovery`, the subject of a `recovery_add` still waiting; a `service:`, `host:` or `browser:` signer is outside the grammar, `malformed`), `not_a_manager` (no `manage` at the log's head), `stale_log` (the challenge's head beyond the log's: fetch first) or `fork`, `binding_mismatch` (`issuer`, `subject` or `auth_time` other than `expected`), `expired` |
| `request.sign_request()` / `request.body_json()` / `request.challenge()` | the `SignRequest` for `key_id` (purpose `StationBinding`, `fresh_confirmation: true`, label `atem-station-binding-v1`, `input` = `enc([label, body])`, `body_json` the held body, the challenge's canonical JSON); the held body, read only; the challenge's fields, for the confirmation |
| `request.finish(signature)` | the proof (canonical `{"body":<held body>,"sig":…}`) once `signature` (P-256 64-byte `r‖s`, either S, normalized to low S; or Ed25519) verifies under the signer's key at the log's head over the held body; anything else is `Report{bad_signature}`. The handle never changes |
| `sign_station_binding(provider, log, challenge_json, signer, origin, expected, key_id, now_ms)` (Swift, Kotlin; JS `signStationBinding(store, …)` with a `SoftwareKeyStore`, for tests and tools: a native's key is never a software key) | the request's checks, then the provider signs at once after the owner's fresh confirmation (no binding lock held meanwhile): the proof, or `Report{signing_failed}` when the owner cancels or the provider fails, `Report{bad_signature}` when `key_id` isn't the signer's key in the log |
| `verify_station_binding(log, proof_json, expected_challenge_json, now_ms)` | `VerifiedStationBinding{action, signer, head, at_head, account_id, genesis_hash, issuer, subject, auth_time, expected_binding, nonce, expires_at}` against `log` at its current head and the challenge the Station stored, or `Report{code}`: the first failure of `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `not_a_manager` (at the verifier's head, so a manager demoted after it signed fails), `bad_signature`, `stale_log`, `fork`, `challenge_mismatch` (the body isn't the stored challenge, compared on its canonical JSON), `expired`. **The Station requires `at_head`**, as its commit-time recheck does. An expected challenge that doesn't read is `Invalid{malformed}` |

The purpose `StationBinding` asks a **fresh confirmation every time**:
never the 5-minute reuse, never in the background or a notification
extension. Show the Station (`origin`), the action, the R9 account
(`account_id`), the Agora.Build account in `subject` (for a transfer, the
old owner too, `expected_binding.owner`), and the line "This decides which
Agora.Build account's state controls whether <Station> serves this
account's hosts." The builder takes no intended action: before it
prompts, the app compares the challenge's `action` (and, for a transfer,
its `expected_binding.owner`) with what the user started. The lease is at
most 30 s: fetch the challenge immediately before the fresh confirmation;
an expired one needs a new challenge and a new confirmation. The rooms that move
aren't in the body (the nonce names the Station's frozen context; they are all
the R9 account's): say so in the confirmation. For a bind, also say that rooms
of other Agora.Build accounts move only with their owners' consent.

**The first binding of a legacy room**: the proof is a `bind` naming
`never_bound`, each foreign room owner consents to that stored challenge at the
Station with its own native login, and no field is added to the proof.

**A transfer**: the new owner's authenticated session starts it, its expected
subject from the app's own login; the previous owner independently
consents to the same challenge; at commit the Station checks both owners,
the binding version and the fresh native manager proof.

**Details:**

- `owner` is named in the `unbound` and `released` states too, not only in
  `bound`: an `ExpectedBinding.Unbound` or `.Released` without its owner
  is `malformed`.
- The builder compares a transfer's `subject`, like every action's, with
  the `subject` the app supplies in `expected`: the new owner, the app's
  own signed-in user, whose session makes a transfer request. Never fill
  `expected` from the challenge or anything the Station sent.
- A binding's `signer` is `member:<device_id>` only, so a `service:`,
  `host:` or `browser:` signer is `malformed`, where the reports answer
  `unknown_signer`.

In JS, a time, `authTime` or `version` that isn't a non-negative safe integer is
refused before the binding's checks (`kind: "invalid"`, `code: "malformed"`).

Tests: `r9-vectors-station-binding` (three examples of Astation's, verify-only,
through `canonical_json`, `signing_input` and `verify_signature`; the
challenges; P-256 and Ed25519 managers' proofs of each action at the head and at
an ancestor; refused ones with every code, each grammar form and per-action
rule, a demoted manager, high S, relabelled bodies and each field against the
stored challenge; the builder's refusals in its order and the request's
finishes) runs in the core's `tests/station_binding.rs` (with
`tests/station_binding_rules.rs`), the FFI's `tests/station_binding.rs`, all
three suites and `scripts/check-r9-vectors.py`; the FFI's
`no_lock_during_signing.rs` checks the synchronous signer.

### Account Credentials

`atem_client_ffi::credentials` over the core's `atem_client::credentials`
(designs/credentials.md, and e2e-encryption.md "Credentials formats (build step
5)" for the statements) is the one definition of the formats a manager writes
with (the Mac and phones: any current manager whose `auth_key` is P-256) and a
host reads with; Astation calls these, with no format, hmac, seal, confirmation
or base-URL rule of its own. Hashes and hmacs are 64 lowercase hex characters;
keys, statements, `c1.` payloads and signatures are bytes. In JS every counter,
`version` and `dirCounter` comes back a `bigint` (a counter goes to 2^62) and is
taken as a number or a `bigint`; the enums are strings (`"row"`, `"manifest"`,
`"directory"`, `"grant"`; `"value"`, `"display_name"`; `"index"`, `"scope"`;
`"global"`, `"host"`, `"group"`, `"repo"`; `"value"`, `"connection"`,
`"names"`, `"tools"`; `"tool"`, `"rule"`; `"routine"`, `"fresh"`), and an enum
with data is an object with its `type` (`CredContent`: `"value"`,
`"connection"`, `"names"`, `"tools"`; `CredChange`: `"put"`, `"delete"`,
`"add_scope"`, `"delete_scope"`, `"new_key"`, `"new_index_key"`, `"names"`,
`"tools"`, `"remove_sessions"`). Every refusal is
`Credential{code, detail}`: `code` the class, `detail` the reason in the
vectors' words. In JS an argument of another shape is `malformed` too: its
`detail` names the argument and what it takes, never what was given.

What an app passes:

- **A scope**, `CredScope{kind, id?}`: `Global` (no `id`), `Host` (`id` its
  `host_id`), `Group` (`id` its `group_id`, a lowercase UUID v4) or
  `Repo` (`id` a repo key by the core's `is_repo_key`: exactly what
  `repo_key_of_remote` makes of a remote; never a `local:` key, a label
  or a remote as typed, and never text holding `@`, `:`, `?` or `#`). A scope
  outside its rule is `malformed` wherever it is passed: no scope is made
  for it.
- **A reference**, a string: a named value's name, a connection
  `Service:name`, or, in `global` only, `atem.names` (the list of names) or
  `atem.tools` (the agent tools).
  Two spellings that differ only in ASCII case are one reference.
- **A content**, `CredContent`, what a row's sealed value holds, by the
  kind of its reference: `Value{value, sessions}`,
  `Connection{public_fields, secret_fields, sessions}` (each a list of
  `CredField{name, value}`), `Names{list}` or `Tools{tools}`. `sessions` are
  the session ids a row in a host scope is for; empty, the row is for every session.
- **The list of names**, `CredNamesList{entries, defaults}`:
  `CredListEntry{reference, service?, description, scopes}` (a named
  value's `service`; a connection's is its reference's; a named value has
  one scope, a connection 0 to 64: one with none is ticked as a whole and
  has no row, so every host sees it and none can use it) and
  `CredListDefault{service, reference, group_id?}` (a service's default
  credential in one group, or everywhere).
- **The agent tools**, `CredAgentTools{tools, rules}`, each a list of
  `CredToolsEntry{id, on, scopes, name?, command?, text?}` in the order
  agents see (credentials.md "Agent tools").
- **A key**, `CredKey{kid, key}`: the index key or a scope's (32 bytes)
  with its kid.

A key argument is wiped once used, and so is a secret a record carries in
(`CredKey.key`, a `CredContent`'s value and secret fields); in Rust such a
record never prints its secret. **An opened `CredContent` crosses the
boundary as plain strings**, which no one can wipe: open a value only where
it is shown or used, and hold it no longer.

| call | what it does |
|---|---|
| `cred_name_valid(name)` / `cred_service_valid(service)` | a named value's name rule, `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, and a service's: 1 to 32 characters of `[A-Za-z0-9 ._-]`, the first and the last a letter or a digit |
| `cred_reference(reference)` | a reference read by its rule: `CredReference{kind, service?, key}`, `kind` `Value`, `Connection` (a `:`; the first one ends the service, the rest a display name in its canonical form, an MCP server's by its own rule too), `Names` or `Tools` (`atem.names` and `atem.tools` in any ASCII case), `key` its ASCII-lowercase form, which two spellings of one reference share; `malformed` with the reason for a name, a service or a connection's name outside its rule |
| `cred_read_order(repo_key?, group_id?, host_id?)` | the scopes a lookup takes, in order: the repo's, the group's, the host's, then `Global`, each present only when the caller has it (a `local:` repo key is no repo) |
| `cred_scope_hmac(index_key, scope)` | `scope_hmac` of a `CredScope` under the 32-byte index key |
| `cred_name_hmac(index_key, scope_hmac, reference)` | `name_hmac` of `reference` in that scope (`malformed` outside its rule) |
| `cred_associated_data(kind, binding)` | a `c1.` text's associated data; `kind` `Value` (`atem-cred-v1`) or `DisplayName` (`atem-cred-name-v1`), `binding: CredTextBinding{account, scope_hmac, kid, name_hmac, version}` |
| `cred_seal_value(scope_key, binding, reference, scope, content)` / `cred_open_value(scope_key, binding, reference, scope, text)` | a row's value, the `c1.<kid>.<base64>` text of its sealed JSON under the 32-byte scope key `binding.kid` names (XChaCha20-Poly1305, a fresh random nonce). The content must be what the row named `reference` in `scope` may hold (`malformed` otherwise, with the reason): its kind the reference's; `sessions` only in a host scope; the list of names and the agent tools only in `global`; an MCP server's members by `cred_mcp_check`; an `Agora` connection's `app_id` (and `certificate`, if any) 32 lowercase hex; a `base_url` by the launch mode's rule and only beside an `api_key`; at most 65,536 bytes of JSON. Open refuses a text that doesn't read (`malformed`), and one naming another kid, not opening under the binding, not the sealed JSON or holding what this row may not (`mismatch`). `cred_seal_value_with_nonce` (feature `test-vectors` only) reproduces the vectors |
| `cred_seal_name(scope_key, binding, reference)` / `cred_open_name(scope_key, binding, text)` | a row's display name: the reference in the spelling it was written with (`mismatch` for a text that doesn't open to a reference). `cred_seal_name_with_nonce` (feature `test-vectors` only) reproduces the vectors |
| `cred_content_json(reference, scope, content)` / `cred_content_parse(json)` | the sealed JSON itself, as `cred_seal_value` writes it (no white space, the members in the document's order, a connection's fields by name) and as `cred_open_value` reads it (strict: any member order and white space, no member twice or unknown, `v` exactly 1). An app needs neither to write or read a row; the conformance suites run the vectors' JSON through them |
| `cred_names_entry(list, reference, scope)` / `cred_names_has_name(list, word)` / `cred_names_service_alone(list, service, group_id?)` | the list of names read: the entry that holds `reference` in `scope`; whether a word with no `:` is a named value of the list (else it is read as a service); and what a service alone means for a session of `group_id`: `CredServiceAlone{group_default?, default_everywhere?, credentials, only?}`, its default in that group, its default everywhere, the service's credentials (each reference once, in the list's order) and its one credential when it has exactly one. A list outside its rules is `malformed` |
| `cred_tools_built_in()` | the built-in agent tools and rules, `CredBuiltInTool{id, kind, name, command?, text?, on}`: their words, and `on`, the tick each has while the row doesn't hold it. `memory` has no `text` |
| `cred_tools_effective(tools?)` / `cred_tools_total(tools?)` | what agents see, of a row or of none (no such row yet): every entry in their order, `CredShownTool{id, kind, built_in, text_changed, on, scopes, name, command?, text?}`, the rules before the tools, a built-in one with its words filled in; and the bytes of the texts that are on, `memory` as 600. A row outside its rules is `malformed` |
| `cred_tools_check(tools)` | why a row can't be saved, or none: `CredToolsRefusal{code, kind?, index?}`, `code` a `CredToolsCode` (`Count`, `Id`, `UnknownId`, `IdTwice`, `Member`, `Name`, `Command`, `Text`, `Scopes`, `Total`, `Size`), `kind` and `index` the list and the entry in it, from 0. A row on the way over the 8,192 bytes of `Total` still reads, so an app can show it |
| `cred_mcp_check(name, public_fields, secret_fields)` / `cred_mcp_agent_name(name)` | why the connection `MCP:<name>` can't be saved, or none: `CredMcpRefusal{code, member?, name?}`, `code` a `CredMcpCode` (`Name`, `Member`, `Length`, `Address`, `Url`, `Command`, `Args`, `Off`, `Headers`, `Query`, `Env`), `member` the member that `Member` or `Length` is about, never a value; and the name agents see it by. The list of names refuses an MCP server with no scope and two that agents would see by one name |
| `cred_mcp_split_address(address)` | an address as the owner typed it, split at its first `?`: `CredMcpAddress{url?, query?, refusal?}`, ready for `public.url` and `secret.query` (absent with no query), or only the `refusal` when it isn't allowed: `Url`, `Query`, or `Length` with its `member`. `http` to this machine has no query |
| `cred_mcp_read_pasted(text)` | the settings a server's own instructions print, read: `CredPasted{servers, refusal?}`. The text is one JSON object of at most 65,536 bytes: `{"mcpServers": {…}}`, `{"servers": {…}}`, the servers by name themselves, or one server alone (an object whose `command` or `url` is a string), whose name is then empty and refused as `Name`. Each `CredPastedServer{name, name_refusal?, public_fields, secret_fields, refusal?}` has its connection's fields (its address split as `cred_mcp_split_address` does, all of `headers` and `env` secret), or has none and a `refusal`: a rule of `cred_mcp_check`'s, `Sse`, `Member` with the first member that a connection has no place for, `Placeholder` for a value with `${` … `}` (`member` says where, and `name` which header or variable), or `NotObject`. A `name_refusal` comes with the fields: the server needs another name, because its own isn't allowed (`Name`) or agents would see it as an earlier one's (`NameTwice`). The text itself is refused with `Size`, `Json` or `Servers`; in the bare form what isn't an object, such as `"$schema"`, is left out. The text and the fields hold the owner's keys: keep neither |
| `cred_ct_hash(text)`, `cred_statement_hash(statement)` | SHA-256 of a `c1.` text's exact bytes (`ct_hash`, `name_ct_hash`), of a statement's (`manifest_hash`, a directory's floor hash) |
| `cred_statement_encode(statement)` | a `CredStatement` (`Row{row}`, `Manifest{manifest}`, `Directory{directory}`, `Grant{grant}`; records `CredRow`, `CredManifest` with `CredManifestEntry`s, `CredDirectory` with `CredDirectoryPin`s, `CredGrant`) as its exact bytes, each its own signing input: a manifest's entries and a directory's scopes sorted, then the reader's own parse (a name twice, a counter of 0 or above 2^62, more than 1,024 entries, an index grant naming a scope: `malformed`) |
| `cred_statement_parse(kind, statement)` | the strict parse, in the generator's order (`malformed`, the reason naming the field) |
| `verify_cred_statement(log, kind, statement, signature, device?, value_c1?)` | a statement against the app's log at its head, in the design's order: the parse (a statement over 256 KiB refused before its fields are decoded); the signer's class (a frozen log `list_frozen`, exit 5, before any signer is judged; absent `signer_unknown`, exit 1; removed, a service, a host current or removed, the recovery key or no `manage` `signer_not_manager`, and the subject of a `recovery_add` still pending or cancelled; a manager whose key isn't P-256 `signer_not_p256`); the signature (64 bytes, low S, `bad_signature`); the account (the log's) and a grant's host (`device: CredDevice{device_id, device_pub}`, **required for a grant**: without it `mismatch`) and, given it, a row's value text (its kid the row's, `ct_hash` its SHA-256): `mismatch` |
| `verify_cred_grant_any_device(log, statement, signature)` | a grant's parse, signer, signature and account for any device: the Station's check of the grants it stores for every host. Never a host's read; nothing opens from it |
| `cred_refusal_exit(code)` | `atem cred get`'s exit code for a refusal class (none for an unknown code) |
| `cred_grant_info(account, grant_type, device, kid, scope_hmac?)` / `cred_seal_grant(…, key)` | a grant's HPKE `info`, and the 32-byte key sealed to the host's device key (a fresh ephemeral): `CredSealedGrant{encapped_key, ciphertext, sealed_hash}` for the grant statement. **Authenticate the host's device key first** ("Before a manager seals a grant to a host": the certificate bound to the host's newest current `add_host`); never take it from the Station's row. `cred_seal_grant_with_ikm` (feature `test-vectors` only) reproduces the vectors |
| `cred_floor_after_grant(floor, dir_counter)` / `cred_floor_accept_directory(floor, counter, hash)` | a floor `CredFloor{counter, hash?}` (`(0, none)` at the start) raised by a grant, or after a directory (`mismatch` below the floor or with other bytes at it, the reason naming the floor). A counter above 2^62, in the floor given or the one asked, is `malformed`: nothing jams a floor past what a directory can follow. A manager keeps its own, durably, and never builds on a Station state below it |
| `cred_check_directory(log, floor, directory)` | a directory `CredSigned{statement, signature}` verified, then against the floor: `CredCheckedDirectory{directory, floor}` (record the floor before using the directory) |
| `cred_check_manifest(log, floor, directory, scope_hmac, manifest)` | the directory (`CredSigned`) verified again inside, against `log` and `floor` (the floor recorded when `cred_check_directory` accepted it: the same bytes at its counter pass), then the manifest verified and checked against its pin: `CredManifestPin.Pinned{manifest}` (counter, hash, kid exactly), or `AbovePin{manifest}` (fetch the directory once more; still not its pin, `mismatch`). Nothing is read from unverified bytes |
| `cred_check_row(log, floor, directory, scope_hmac, manifest, name_hmac, row, value_c1, name_c1)` | the directory and the manifest verified again inside (the manifest exactly the directory's pin; above it, `mismatch`), then the row verified with its value's text and exactly the manifest's entry and kid, both texts naming that kid, `name_ct_hash` the display name's |
| `cred_check_read(log, input)` | every check of "Reading" over one read's statements (`CredReadInput{device, floor, grants, directory, refetch?, scope_hmac, name_hmac, manifest, row, value_c1, name_c1}`): `CredReadOutcome{exit, code?, reason?, row?, floor}`, the floor after the read whatever its outcome |
| `cred_key_valid(value)` / `cred_base_url_valid(value)` / `cred_default_upstream()` / `cred_default_openai_base_url()` | the `credentials` launch mode's rules (`OPENAI_API_KEY` and `OPENAI_BASE_URL` under the same ones, Codex's; `OPENAI_BASE_URL` with its `/v1`, as OpenAI's SDKs take it, `https://api.openai.com/v1` without one): a key of 1 to 4,096 bytes of visible ASCII; `ANTHROPIC_BASE_URL` an `https://` DNS name (WHATWG's "ends in a number" on the last label, so never an IP literal in any WHATWG form; the host also run through the WHATWG host parser, so an `xn--` label must be what UTS 46 `domain_to_ascii` takes: `xn--a.com` is refused), an optional port of 1 to 65535 with no leading zero and an optional path of RFC 3986 `pchar` and `/` (no `\`; `%` only before two hex digits), visible ASCII, no `?` or `#`, at most 2,048 bytes; `https://api.anthropic.com` without one. A single-label name, `localhost` included, is a DNS name: TLS to that name is the guard |
| `cred_check_counter(highest_verified, counter)` / `cred_takeover_counter(highest_read)` | the counter rules a writer keeps: above the highest it can verify, at most 2^33 above, at most 2^62 (`counter_refused`); a takeover's first counter exactly 2^32 above the highest it read |
| `CredCommit(log, input, changes, key_id)` | **one write, whole**: an immutable handle (UniFFI Object, a WASM class) holding the commit the core built. `input: CredCommitInput{signer, index, floor, directory?, scopes}`: the signer (this app's `device_id`), the index key, the app's floor, the current directory as received (none for an account with none yet) and each scope the commit touches, once, as `CredScopeState{scope, key, manifest, rows}`: its key at its manifest's kid, its manifest as received, and the stored rows the commit needs, each `CredStoredRow{row, value_c1, name_c1}`: every row of a scope that gets a new key; every scope with every row for a new index key; `global`'s `atem.names` row for a commit that puts or deletes a row, deletes a scope or changes the list; `global`'s `atem.tools` row for a commit that changes the agent tools; a row whose sessions it changes; a connection's committed row for its new version to be routine (without it the commit is `Fresh`). `changes` is a list of `CredChange`: `Put{scope, reference, content}` (a new row, or its next version), `Delete{scope, reference}`, `AddScope{scope, key}` (a scope the directory doesn't hold, with its first key), `DeleteScope{scope}`, `NewKey{scope, key}` (at a new kid: every row sealed again at its version), `NewIndexKey{key}` (the account's new index key, at a new kid: every scope and row written again under its new name, a row at its version, every manifest at the new directory's counter, every old `scope_hmac` deleted and every key to grant again; beside it only `DeleteScope` and `NewKey`), `Names{list}` (the list of names, put or changed), `Tools{tools}` (the agent tools, put or changed, by `cred_tools_check`; refused over a committed row that isn't given or doesn't read) and `RemoveSessions{scope, reference, sessions}` (ids taken from a `sessions` row, the row deleted when none is left). The directory is verified again inside against `log` and `floor`, and each manifest against `log` and exactly the directory's pin, so nothing is taken from unverified bytes; with no directory, the floor must show none existed (`counter_refused`). The core then keeps the rules a writer must: the list of names after the commit names every row it puts that carries no `sessions`, in the entry's own spelling, and none it deletes; a connection's rows are written together, one in each scope of its entries, with the same content (none for a connection whose entry has no scope); a row is changed once; a version is the row's next (1 for a new one); the directory's counter the next, each touched manifest's the next, an added scope's kid and a new key's kid never one the directory pins. Refused, in this order: the binding's own checks of the state (`malformed`, `bad_signature`, `mismatch`, `counter_refused`); a signer that may not sign (`list_frozen`, `signer_unknown`, `signer_not_manager`, `signer_not_p256`); a state that isn't the directory's (`mismatch`); a new index key beside another change (`malformed`), for an account with no directory, at the kid of the index key or a scope key the directory names, without a scope the directory holds, or without a row of a scope (`mismatch` each, the last two naming what is missing); a change that breaks a rule (`malformed`; `not_listed` for a row to delete or take sessions from that its manifest doesn't list); a counter out of its rule (`counter_refused`); for a new index key, a stored row whose display name isn't its name (`mismatch`); a commit over its size (`too_large`, below). `CredCommit.with_nonces(…, nonces)` (feature `test-vectors` only; two nonces per sealed row) reproduces the vectors |
| `commit.confirmation()` | `Routine` or `Fresh`, **decided by the core from the changes, never by the app** (credentials.md "The two kinds"): `Routine` only when every change is a `RemoveSessions`, or a `Put` of a connection whose row its manifest already lists (a new version in the same scopes, the list of names untouched) and whose committed row was given in `rows` and has the same public fields and the same `sessions` as the new content (none in both included), so that only the secret changes: an MCP server's new secret, a changed `base_url` or `app_id`, a row made for every session or for other sessions, and a committed row the commit wasn't given are `Fresh`; or when the one change is `Names` and the new list is the committed one with entries added, each a connection's with no scope (a connection ticked as a whole: the entries it held, in their order, and the defaults as they were); or when the one change is `Tools` and, over the committed row, it only changes `on`, `scopes` or the order, removes an entry or a built-in one's `text`, or adds a built-in one without a `text`; or when every change is a `Put` of one MCP server's committed rows, given in `rows`, in which only `off` differs; every other commit is `Fresh` |
| `commit.rows()` / `deleted_rows()` / `manifests()` / `deleted_scopes()` / `directory()` / `grants()` / `statements()` | what the commit writes: the rows (`CredCommitRow{scope, scope_hmac, name_hmac, value_c1, name_c1, statement}`, by `scope_hmac` then `name_hmac`), the rows deleted (`CredDeletedRow{scope_hmac, name_hmac}`), each touched scope's next manifest, the `scope_hmac`s the new directory no longer holds, their rows gone with them (the scopes deleted, and with a new index key every one of the directory before: the scopes that stay are written under their new `scope_hmac`), the next directory, the keys the commit made (`CredKeyToGrant{grant_type, scope?, scope_hmac?, kid, dir_counter}`: the index key with the account's first directory, an added scope's key, a scope's new key; every key with a new index key), each to grant to the hosts its scope covers; and every statement to sign, in the commit's order: the rows, the manifests, the directory |
| `commit.size()` | what the commit puts into the Station's request, in bytes (JS a number), counted as credentials.md "Scopes and keys" says: at most 15 MiB, else the commit is refused `too_large`. The keys to grant are in the count, each at the size of its sealed grant for every host it may go to: a `host` scope's one, a group's own by the device list, every current host for the others (a repo's too, whose groups the list doesn't name) |
| `commit.sign_requests()` / `commit.finish(signatures)` | the `SignRequest`s for `key_id`, one per statement of `statements()`: purpose **`CredentialsRoutine`** (`fresh_confirmation: false`: no confirmation) for a `Routine` commit, else `Credentials` (`fresh_confirmation: true`; one confirmation may cover this one commit's statements); `label` the statement's, `input` the statement itself, no `body_json`. `finish` gives the signed statements (`CredSigned`, in that order) once each signature verifies under the signer's key over its statement (`bad_signature` otherwise; `malformed` for another number of signatures) |
| `sign_cred_commit(provider, commit)` (Swift, Kotlin; JS `signCredCommit(store, commit)` with a `SoftwareKeyStore`, tests and tools only) | the provider asked each of `sign_requests()` in order, then `finish`: `signing_failed` when it declines (the owner cancelled) or fails, nothing asked after it |
| `cred_key_to_grant_index(log, floor, directory)` / `cred_key_to_grant_scope(log, floor, directory, index, scope)` | a key a committed directory already pins, as a `CredKeyToGrant` (a host that joined a group, a new host): the directory verified against `log` and `floor`; `mismatch` when it doesn't hold the scope |
| `cred_grant_request(log, signer, grant, key, device)` | `key` (the one `grant` names: `mismatch` at another kid) sealed to one host, and the grant's statement, checked against `log` as `signer`: `CredGrantToSign{sealed, statement}`. Sign the statement with a `CredStatementRequest` of kind `Grant` (purpose `Credentials`). `device` must be a current host of `log` (`mismatch` for one the list doesn't hold or removed), and a `host` scope's key goes to that host only (`mismatch` for any other device; which hosts get a group's or a repo's key is `cred_keys_called_for`'s to say and the app's to follow). **Authenticate the host's device key first**, as for `cred_seal_grant`. `cred_grant_request_with_ikm` (feature `test-vectors` only) reproduces the vectors |
| `cred_keys_called_for(view, scopes)` / `cred_change_calls_for(before, after, scopes)` | who holds which key, from the device list's part that decides it, `CredListView{hosts, groups}` (its current hosts and its live groups, `CredLiveGroup{group_id, hosts, repos}`, its repos' keys; a host or a group there twice, or a group's host that isn't a current host, `malformed`), over `scopes`, the scopes the directory holds. The first gives, per current host, the scopes whose key it holds (`CredHostKeys{host_id, scopes}`: `global`, its own, its groups' and the repos its groups hold; every host listed also holds the index key). The second gives what one entry of the device list calls for, `CredKeyChanges{index_key, new_keys, deleted}`: the scopes that get a new key because a host that held it no longer does (it left a group, the group or a repo left it, or it left the list), the scopes deleted (a removed group's, a removed host's own) and whether the index key is rotated (a host left the list). **Call it once per device-list entry**: `before` is the list before that entry and `after` the list after it. A view carries host ids only, so across several entries a host removed and added again (the same id, new device keys) is in both views, and the rotation its removal calls for would be missed |
| `CredStatementRequest(log, kind, statement, signer, key_id)` | one statement to sign, as an immutable handle (UniFFI Object, a WASM class) holding it once the core checked it against `log` as `signer` (this app's `device_id`): a grant's (`cred_grant_request`), or a statement an app built itself. Refused, in this order: `malformed`; `signer_mismatch` (the statement names another signer); `list_frozen`, `signer_unknown`, `signer_not_manager`, `signer_not_p256`; `mismatch` (another account) |
| `request.sign_request()` / `request.statement()` / `request.statement_bytes()` / `request.finish(signature)` | the `SignRequest` for `key_id` (purpose `Credentials`, `fresh_confirmation: true`, `label` the statement's, `input` the statement itself, no `body_json`); the held statement's fields, for the confirmation; its bytes; the signature normalized to low S once it verifies under the signer's key over the held statement (`bad_signature` otherwise) |
| `sign_cred_statement(provider, log, kind, statement, signer, key_id)` (Swift, Kotlin; JS `signCredStatement(store, …)` with a `SoftwareKeyStore`, tests and tools only) | the request's checks, then the provider signs at once after the owner's fresh confirmation (no log lock held meanwhile): the signature, or `signing_failed`, `bad_signature` |

**When a host is removed**, its `remove_host` is taken first. Then
`cred_change_calls_for`, over the list before and after that entry, names the
scopes to delete and those that get a new key, and says `index_key`. If the
list of names still names a scope to delete, a first commit writes the list
without it (`Names`) and deletes it (`DeleteScope`), since a commit with
`NewIndexKey` changes no list. The rotation is then one commit: `NewIndexKey`,
a `NewKey` for each scope named, and a `DeleteScope` for each scope to delete
that the directory still holds. Before it is sent, each key of `grants()` is
sealed to each host that `cred_keys_called_for` names and each grant's
statement signed (`cred_grant_request` needs only the built commit). The
grants go in the same request as the commit, and the Station takes both or
neither: a host that read the new directory without its grant could read no
credential. An app that stopped on the way asks again with the same two views
and the scopes the directory holds now: `index_key` and the new keys are the
entry's, so the answer still names them after the first commit, and the app
keeps the entry as open until the Station holds its rotation. A host the app
couldn't seal to at that time gets its grants later, made from the committed
directory (`cred_key_to_grant_index`, `cred_key_to_grant_scope`).

The purpose `Credentials` asks a **fresh confirmation every time**, never a
cached approval. One confirmation may cover the statements of one commit
(its rows, manifests and directory: show the scopes, the names and what
changes) or of one grant (the host and the scope); how is the app's. The
purpose `CredentialsRoutine` asks **none**: only `CredCommit` sets it, and
only for a commit the core found routine, so an app never decides which
write needs the owner. The statement isn't JSON, so `body_json` is absent:
show the commit's rows and what the app itself knows (the names, the
scope's label).

The core's details (e2e-encryption.md "The shared core's readings"): a signer in
the list but not in effect (a `recovery_add` still pending or cancelled) is
`signer_not_manager`; a host (current or removed) or the recovery key named as
the signer is `signer_not_manager` too, never `signer_unknown`; a display name's
text must name the row's kid too; a text that isn't a repo key (`is_repo_key`)
gets no scope; a manifest above the pin with no directory fetched again is
`mismatch`; a frozen log is `list_frozen` (exit 5, as the design fails a frozen
list closed).

Tests: `credentials/credentials-v1.json` (every derived value, `c1.` text,
statement and RFC 6979 signature byte for byte; the four scopes, the
references, the sealed values of each kind and the list of names with
their refusals; the agent tools' built-in entries, the 5 rows as agents see
them, the 33 a rule refuses with the code and the entry, and the limit; the 9
MCP servers taken and the 54 refused, the 12 addresses split and the 24 pasted
texts; the 37 commits with their confirmation and size and the 48 a rule
refuses; the commit at its size and the one over it; a commit's grants and
the 4 refused; who holds which key; the 44 refusals with their
class and reason, the 3 statements at the cap, the 15 whole reads, the floor
sequence, and the base-URL and key rules of the `resolve_anthropic` and
`resolve_openai` cases), with `credentials/device-list-v1.json` as the
committed device list (its `inputs.device_list` signed, with the reading
host `dev-1`, a removed host and a `fork` entry that freezes it), runs in
the core's `tests/credentials.rs`, the FFI's `tests/credentials.rs` (the
vectors' fixed seals and commits with `test-vectors`), and all three suites
(CryptoKit's and the JDK's signatures checked to verify);
`python3 -I scripts/gen-cred-vectors.py --check` checks the file
independently; the FFI's `no_lock_during_signing.rs` checks the synchronous
signer.

### The host lock statement

A manager locks one host by hand, or switches its automatic unlock off,
with one signed statement per host (designs/credentials.md, "Unlock", the
part "Lock by hand, and the off switch"; the core's
`credentials::host_lock`):

`atem-host-lock-v1 = enc(["atem-host-lock-v1", account, signer, host_id, u64(counter), locked, auto, u64(time)])`

signed and put on the wire, `{"statement", "signature"}`, as a credential
statement is (P-256 ECDSA over SHA-256 of its exact bytes by the signer's
`auth_key`, 64-byte `r‖s` with low S). `counter` is 1 to 2^53-1; `locked` and
`auto` are one byte each, `0x00` or `0x01`; `signer` and `host_id` follow
the id rule; `time` is the signing time in ms. Every refusal is
`AtemError.Credential{code, detail}` with a credential statement's codes.
In JS `counter`, `time` (out), `heldCounter`, `highestSeen` and
`appliedCounter` are bigints; a request's `time` goes in as a number.

| call | what it does |
|---|---|
| `host_lock_parse(statement)` | the statement's fields, `HostLock{account, signer, host_id, counter, locked, auto, time}`, read strictly (`malformed` otherwise, with the reader's reason); nothing is verified |
| `HostLockRequest(log, signer, host_id, locked, auto_unlock, time, previous, key_id)` (`auto_unlock` is the statement's `auto`, which a C header can't name; WASM keeps `auto`) | the next statement of `host_id` to sign, as an immutable handle (UniFFI Object, a WASM class), built against `log` at its head for `signer` (this app's `device_id`). `previous` is the host's newest statement **as the Station gave it**, a `CredSigned{statement, signature}` (JS: `{statement, signature}`, two `Uint8Array`s), or none (`nil`, `null`) when the host has none. The app passes the Station's bytes through and never verifies or parses them first: the builder checks them. The counter is one above `previous`', or 1. Refused, in this order, the first check that fails deciding: (1) a `host_id` outside the id rule, `malformed`; (2) a `previous` whose statement doesn't read, `malformed` with the reader's reason; (3) the signer's class: `list_frozen`, `signer_unknown`, `signer_not_manager`, `signer_not_p256`; then `previous` as a verifier refuses it, each `detail` beginning `the previous statement`: (4) its signer, when it isn't a current manager with a P-256 `auth_key`: absent from the log (`signer_unknown`), in the log with no `auth_key` recorded for it (`signer_not_manager`: a host, the recovery key, a recovery not in effect) or with one that isn't P-256 (`signer_not_p256`, a current manager's too); (5) its signature over its exact bytes under its signer's key, `bad_signature`; (6) its account, the log's, `mismatch`; (7) its host, `host_id`, `mismatch`; (8) its counter at 2^53-1, which no statement follows, `counter_refused` |
| `request.confirmation()` | **which confirmation the statement asks, decided by the core**: `Routine` (none) when no flag moves toward access, `Fresh` (the owner's fresh confirmation) when one does (`locked` set to clear, or `auto` clear to set), against: no `previous`, `locked` clear and `auto` set, so a first statement is always `Routine`; a `previous` signed by a current manager with a P-256 `auth_key` at the log's head, its flags (`locked` clear to set, `auto` set to clear, or both flags as they were is `Routine`); a `previous` signed by any other device the log recorded a P-256 `auth_key` for (removed, or without `manage`), which **can't be checked** (credentials.md, "Lock by hand, and the off switch"): its flags aren't trusted, and every statement is `Fresh` but the one with `locked` set and `auto` clear, which is `Routine`. The counter is one above `previous`' in each case |
| `request.sign_request()` / `request.statement()` / `request.statement_bytes()` / `request.finish(signature)` | the `SignRequest` for `key_id`: purpose **`HostLockRoutine`** (`fresh_confirmation: false`) for a `Routine` statement, else **`HostLock`** (`fresh_confirmation: true`); `label` `atem-host-lock-v1`, `input` the statement itself, no `body_json`. The held statement's fields, for the confirmation; its bytes; the signature normalized to low S once it verifies under the signer's key over the held statement (`bad_signature` otherwise) |
| `sign_host_lock(provider, request)` (Swift, Kotlin; JS `signHostLock(store, request)` with a `SoftwareKeyStore`, tests and tools only) | the provider asked `sign_request()` at once, then `finish`: the signature, or `signing_failed` when it declines (the owner cancelled) or fails, `bad_signature` when the key isn't the signer's in the log |
| `verify_host_lock(log, statement, signature, held_counter)` | **a Station's** check, against `log` at its head, holding `held_counter` for the statement's host (0 when it holds none): the statement's fields, or refused, the first check that fails deciding: (1) the parse, `malformed`; (2) the signer's class, a credential statement's: `list_frozen`, `signer_unknown`, `signer_not_manager`, `signer_not_p256`; (3) the signature over the exact bytes, `bad_signature`; (4) the account, the log's, `mismatch`; (5) the counter, exactly one above `held_counter`, `counter_refused`. Not a custodian's: its counter rule is the next call's |
| `verify_host_lock_for_custodian(log, statement, signature, highest_seen)` | **a custodian's** check of the statement it read from the Station for a request (automatic unlock's condition 2), against `log` at its head: `highest_seen` is the highest counter this custodian has seen for the statement's host (0 when it has seen none; the app keeps it per host and raises it to each accepted statement's counter). Refused as `verify_host_lock` through (4); then (5) the counter, not below `highest_seen`, `counter_refused`. A counter equal to `highest_seen` is the statement the custodian saw already, read again, and is accepted. A statement refused `signer_not_manager` can't be checked (its signer was removed or lost `manage` after the Station took it): the app asks a person, and passes that statement to `HostLockRequest` as `previous` for the one their approval signs. One refused `signer_unknown` names a signer this app's log doesn't hold, which may be behind the Station's: fetch the log and check again |
| `verify_host_lock_for_host(log, statement, signature, host_id, applied_counter)` | the host's own check, against its committed `log` **at its committed head whatever the log's state** (a frozen log too: this check has no `list_frozen`, so a lock or an off switch still reaches a host whose log froze, and a clearing statement is still judged by its signer's standing there): `host_id` its own id, `applied_counter` the counter of the last statement it applied (0 when none). Refused, the first check that fails deciding: (1) the parse, `malformed`; (2) the signer's class: `signer_unknown`, `signer_not_manager`, `signer_not_p256`, but a statement with `locked` set or `auto` clear, which only takes access away, is also taken from a device that held `manage` at an earlier entry of the log (removed, or without `manage` since), under the `auth_key` the log recorded for it (`signer_not_p256` when that key isn't P-256); (3) the signature, `bad_signature`; (4) the account, `mismatch`; (5) the host, this one, `mismatch`; (6) the counter, above `applied_counter`, `counter_refused` |

An app never decides which statement needs the owner: it asks the purpose
`sign_request()` carries. `HostLock` asks a fresh confirmation every time
(show the host and what changes: unlocked by hand, or automatic unlock
allowed again); `HostLockRoutine` asks none, so the apps also sign it by
themselves when the Station reports a second copy of the host. A provider
asked the bare label `atem-host-lock-v1` outside a `HostLockRequest` is
asked the fresh purpose.

The core's details: the verifiers' order is the credential verifiers' (the
signer's class and the signature before the account); a frozen log refuses
`list_frozen` in the builder, in a Station's verifier and in a custodian's (a
custodian on a frozen log releases nothing), and nothing at the host, which
judges at its committed head; a past manager's key is the one the log recorded
for it and must be P-256; neither the builder nor a Station's or a custodian's
verifier asks that `host_id` names a host of the log (the Station keeps a host
id's statement across a re-pairing: credentials.md, "At pairing"); `time` is any
8-byte value. On `previous`: the builder checks its signature whoever signed it,
a current manager's under its key and any other signer's under the key the log
recorded for it, so a statement whose flags were changed is refused
(`bad_signature`) and never decides a confirmation; a `previous` whose signer
the log recorded no P-256 `auth_key` for can't have a signature that verifies,
and is refused with the verifier's code (`signer_unknown` for a signer absent
from the app's log, which may be behind the Station's: fetch the log and build
again); with no `previous` the builder can't tell a host that has no statement
from a Station that withheld one: a statement at counter 1 is then refused by a
Station that holds one and by a host that applied one. A custodian's verifier
compares counters only: a statement at exactly `highest_seen` is taken as the
one seen already, whatever it says.

Tests: `credentials/host-lock-v1.json` (10 statements read and written
exactly; the 28 the reader refuses; the builder's 89 cases, each with the
`previous` a Station gave (`{statement, signature}` or null), its counter,
its confirmation and its RFC 6979 signature byte for byte, or its refusal:
25 routine, 23 fresh, 41 refused, among them no `previous`, one that
verifies in every pair of states, one that can't be checked in every pair
of states (a removed manager's, a member's without `manage`, a service's),
and forged ones (flags changed under the old signature, a current
manager's and a removed one's); the 40 cases of a Station's verifier, the
42 of a custodian's and the 48 of the host's own, 11 of them on a frozen
list, with each function's refusal codes in their order), over
`credentials/device-list-v1.json` and its keys, runs in the core's
`tests/host_lock.rs` (which also pins every adjacent pair of each order,
and a demoted manager and a removed Ed25519 one, which the vectors' list
doesn't hold, at the host, frozen too, and as the signer of `previous`),
the FFI's `tests/host_lock.rs` and all three suites (CryptoKit's and the
JDK's signatures checked to verify);
`python3 -I scripts/gen-host-lock-vectors.py --check` checks the file
independently.

### Unlock custody (#234)

`atem_client_ffi::custody` and `push`'s unlock hint over the core's
`atem_client::custody` and `session::unlock` (e2e-encryption.md "Unlock custody
(#234)"; W = 7 days) are the one definition a custodian (the Mac and the phones:
any native manager in effect with a P-256 `auth_key`), the Station and the host
share; Astation calls these, with no format, order, window or grant rule of its
own. **The bindings make and open no HPKE seal for the app**: the app opens a
copy's seal itself with its `enc_key`, between `custody_check_copy` and
`finish_open`, and a grant's seal to the request's `e_pub` is made inside the
core by `UnlockGrantRequest`. Hashes are 64 lowercase hex, kids 8 (storage) or
16 (`enc_kid`) lowercase hex, keys, seals and statements bytes; a copy the app
holds (`held_json`, `newer_json`) is the custody object's JSON as it read it (or
as a handoff carried it). Every custody judgment is `Custody{code, detail,
denied}` (§4): `denied` is set exactly when the refusal is a custodian's
`unlock_answer` denial, ready to send as it is (its `held` for
`storage_kid_not_current`; a reason that isn't service text replaced by the
code); a wire shape a reader refuses is `Invalid{malformed}`. All times are ms
below 2^53 but a request's `time` (Unix seconds; in JS a `bigint`). In JS the
enums are strings (`"prompt"`, `"stale"`; `"fresh"`, `"stale_key"`; the
`denied.code`s, the standings).

**The custody object, for a custodian:**

| call | what it does |
|---|---|
| `custody_parse(object_json)` | step 1, the strict read (at most 16 KiB, strict I-JSON, exactly `body`, `sig`, `enc`, `ct`, the body's fields by their rules): `CustodyObjectInfo{body, jcs, body_hash, floor, sig, enc, ct}`, `body` a `CustodyBodyInfo{rotation: CustodyRotation, custodian: CustodyCustodianRef{device_id, enc_kid}, key_check, sealed_hash}`; nothing verified |
| `custody_seal_info(rotation, custodian)`, `custody_key_check(rotation, storage_key)`, `custody_sealed_hash(enc, ct)` | the seal's HPKE `info` (`atem-custody-seal-v1`, open with an empty AAD), a key's `key_check` (a key whose `key_check` is a verified copy's is its key; the key argument wiped once used), `SHA-256(enc([enc, ct]))` |
| `custody_custodians(log)`, `custody_standing(log, device_id)` | the custodians at the log's head (`CustodianInfo{device_id, auth_key, enc_key, enc_kid}`), and any device id's `CustodyStanding` (`Custodian`, `NotP256`, `NotManager`, `Service`, `Pending`, `Cancelled`, `Removed`, `Absent`) |
| `custody_check_copy(log, object_json, reader, floor?, now)` | a custodian's checks 1 to 13 in the design's order (`malformed`, `binding`, `list_behind`: fetch the list at most once a minute per host and read again, `host_not_current`, `host_trust_gen_not_current`, `bad_signature`, `head_mismatch`, `not_for_this_device`, `not_a_custodian`, `not_for_this_key`, `bad_sealed`, `created_in_future`, `stale`, `conflict`), with its `floor` for the copy's own host (none before its first read) and its clock: the `CustodyCheckedCopy` handle, whose `info()`, `enc()` and `ct()` the app opens |
| `checked.finish_open(opened?)` | checks 14 and 15 on what the app's open gave (`None` when the seal didn't open: `open_failed`; a plaintext not 32 bytes: `open_failed`; another key: `key_check_mismatch`): `CustodyOpened{storage_key, host_id, floor, body}`. **When the key store itself fails** (the Secure Enclave or the Keystore errs, is locked, the key is gone), don't call it: nothing is decided, read again later. **`storage_key` crosses the boundary as plain bytes**, which no one can wipe: answer at once, keep it no longer than the app's key store does |
| `custody_read_copy(provider, log, object_json, reader, floor?, now, enc_key_id)` (Swift, Kotlin; JS with a `SoftwareKeyStore`, tests and tools) | both phases through the provider's `hpke_open`; a provider failure other than `ProviderError.OpenFailed`, or a key that isn't the `enc_key` the list names for `reader`, is `unavailable` (never report the host for it) |
| `custodian_now(wall, high_water)`, `custody_floor_raise(current?, read)` | a custodian's clock (store the result as the new high-water mark before acting on it), and a floor raised to an accepted read's, never lowered (`CustodyFloorRaise{floor, moved}`; keep a read's key as current only if the floor kept is its floor). A floor is `CustodyFloor{host_trust_gen, epoch, body_hash}`, kept per copy's `host_id`, never per slot asked |
| `custody_check_bridge(log, object_json, handing, receiver, floor?, now, storage_key)` | the receiving manager's check of a handoff's copy and key: the receiver's new floor; a read's refusals (`not_for_this_device`, `not_a_custodian` for the handing manager then the receiver, `key_check_mismatch`; never `conflict`). The handoff's format is Astation's |

**The Station** (the built-in Station links `atem_client::custody`
directly; these are the same code): `custody_put_check(object_json,
link_host, log, slot?)` → `CustodyPutAnswer{outcome, reason, slot?,
stored?, slot_unreadable}` (`outcome` the wire's: `stored`, `unchanged`,
`custody_conflict`, `custody_superseded`, or a refusal `malformed`,
`not_this_host`, `binding`, `head_unknown`, `host_not_current`,
`host_trust_gen_not_current`, `bad_signature`, `head_mismatch`,
`not_a_custodian`, `not_for_this_key`, `bad_sealed`; `stored` the slot's
object after the put, verbatim). The slot's bytes go in, and `stored`
comes out, **as bytes** (`Data`, `ByteArray`, `Uint8Array`), as the core
takes them: bytes that aren't UTF-8 are passed as they are and count as
empty (`slot_unreadable`), never read lossily. `custody_slot_of(object_json)`;
`custody_station_keeps(slot, copy, log)` (the deletions at a head; `copy`
the slot's bytes).
**The read, the judgment and the write are one atomic step per slot** (a
compare-and-swap, or the slot's row locked), as are the deletions. The
frames are `relay_decode_to_station`'s `CustodyPut{request_id,
object_json}` and `relay_decode_to_host`'s `CustodyPutResult{request_id,
outcome, stored_json?}` (each object kept as its exact text), with
`relay_custody_put`, `relay_custody_put_answer(request_id, answer)` (the
frame straight from `custody_put_check`'s answer; `stored` that isn't
UTF-8 is refused `malformed`, never changed), `relay_custody_put_result`
and `relay_custody_put_result_answers(put, result)` (§9 "Custody puts"). The
per-device read's challenge is Astation's format; the core reserves only
its label, `custody_read_label()` (`astation-custody-read-v1`).

**Astation's own labels, reserved.** Two more labels are Astation's, as
the read challenge's is: the core gives each as a string and builds, signs
and reads nothing under it, and no Atem label equals either.

| Function (WASM) | Label | What Astation signs under it |
|---|---|---|
| `rows_request_label()` (`rowsRequestLabel`) | `astation-rows-request-v1` | an app's request to its Station for memory, skill and vault rows, by its device's `auth_key` (designs/memory-and-vault-scopes.md) |
| `host_unlocked_label()` (`hostUnlockedLabel`) | `astation-host-unlocked-v1` | a custodian's report to its Station that a host accepted its grant and was unlocked (designs/credentials.md "Unlock") |

**Unlock, for a custodian:**

| call | what it does |
|---|---|
| `unlock_request_parse(statement)`, `unlock_request_hash(statement)`, `unlock_info(account, device_id, storage_kid, request_hash)` | `atem-unlock-request-v1`'s one reader (at most 1 KiB, nine fields by their rules: `Custody{malformed}`), its SHA-256 (what a grant names and a hint seals), and the HPKE `info` of a key released to its `e_pub` |
| `unlock_check_request(log, custodian, held_json?, statement, signature, now, mode)` | the custodian's checks 1 to 7 before any prompt (`not_a_custodian`, also on a frozen list; `bad_request`; `no_custody`; `bad_request`; `storage_kid_not_current` with `held`; `time`, 300 s; `copy_too_old`, beyond W outside the stale-key path), `mode` `Prompt` or `Stale` (the stale-key path the owner chose); an unlock without the owner is `unlock_check_request_auto`'s alone (below): the `CheckedUnlockRequest` handle (`request()`, `statement()`, `request_hash()`, `held()`, `custodian()`, `mode()` (none for an automatic unlock), `verdict()`: `Prompt`, `StaleKeyPrompt{stale_key: UnlockStaleKey{days, host, date, text}}` or `AutoRelease`, and `confirmations()`). Each refusal's `denied` is recorded by the host and never ends the unlock |
| `UnlockGrantRequest(log, checked, storage_key, now, key_id)` | the grant built at the custodian's list and clock, the checks run again (the owner may have taken a while: a verdict that would now ask more, `copy_too_old`; a key that isn't the held copy's, `no_custody`; each with `denied`), the key sealed to `e_pub` with a fresh ephemeral, held as its exact bytes (an immutable handle; the key argument wiped once used). `UnlockGrantRequest.with_ikm` (feature `test-vectors` only) reproduces the vectors |
| `request.sign_request()` / `statement()` / `statement_bytes()` / `signer()` / `confirmations()` / `verdict()` / `stale_key()` / `encapped_key()` / `ciphertext()` | the `SignRequest` for `key_id`: purpose `UnlockGrant`, `fresh_confirmation: true` (for an `AutoRelease` verdict `UnlockGrantRoutine`, false), `label` `atem-unlock-grant-v2`, `input` the statement itself, `body_json` `{"type":"atem-unlock-grant-v2","account","signer","device_id","storage_kid","request_hash","sealed_hash","confirmations","stale_key"?}` (§3); the held statement's fields (`UnlockGrantInfo`) and bytes; the confirmations the owner gives, in order; the stale-key facts |
| `request.finish(signature, confirmed, log, now)` | the grant on the wire (`UnlockGrantWire{statement, signature, encapped_key, ciphertext}`), released only if `confirmed` are exactly the verdict's (`Custody{confirmations}`: the stale-key one is never skipped), the signature (64-byte `r‖s`, either S, normalized to low S) is the custodian's over the held statement (`bad_signature`), and every check holds at **the app's list and clock as they are after the prompt returned** (`Custody{code, denied}`: a host removed, the custodian demoted, a request past 300 s meanwhile) |
| `sign_unlock_grant(provider, request, confirmed, log, clock)` (Swift, Kotlin; JS `signUnlockGrant(store, request, confirmed, log, now)` with a `SoftwareKeyStore`, tests and tools) | the provider asked (only when `confirmed` are the verdict's), then `log` (the app's live list) and the `CustodianClock` (`now_ms()`: the app's `custodian_now`, its high-water mark stored first) read once it returned, then `finish`: `cancelled` when the owner declines (`ProviderError.Cancelled`: answer nothing, the unlock stays open for the other custodians), `signing_failed` when the provider fails otherwise |
| `unlock_released(held_json, released_at)`, `unlock_release_alarm(log, newer_json)` | the release log's entry for a release (`UnlockReleased`, kept durably per host), and the alarm a newer copy raises against it (`UnlockReleaseAlarm{host, released, date, text}`, or none): pass only a copy whose read passed checks 2 to 13 |
| `unlock_check_grant(log, grant, request, account_id, device_id)` | the host's check of a grant for its request in flight, steps 1 to 4 at its committed head (`malformed`, `signer_unknown`, `signer_not_p256`, `signer_not_custodian`, `bad_signature`, `mismatch`): the `UnlockCheckedGrant` handle (`grant()`, `signer()`, `storage_kid()`, `info()`, `encapped_key()`, `ciphertext()`, `finish_open(opened?)`: step 5, `open_failed`); a custodian may check its own grant so |
| `unlock_grant_parse(statement)`, `unlock_grant_to_json(grant)`, `unlock_grant_from_json(json)` | a grant's statement read strictly (a v1 grant `malformed`), and its wire JSON (`unlock_answer`'s `grant`, the Mac link's `unlockGrant`) written canonically and read strictly |

**The `host.unlock` ops** (session-v1 R9.15): `unlock_allowed(features)`;
`ClientConnection::send_unlock_get(unlock_id, hinted, now)` (WASM
`sendUnlockGet`) with the hint's `UnlockPlain{request_hash}` (an
`unlock_pending` whose request isn't the hinted one fails `on_frame`
`malformed` and closes the channel: show the owner nothing) and
`send_unlock_answer(unlock_id, body, now)` with an `UnlockAnswerBody`:
`Grant{grant}` or `Denied{denied: UnlockDenied{code, reason, revoked?,
held?}}` (`unlock_denied(code, reason)` checks a reason; "Deny and revoke"
is `OwnerDenied` with `revoked: true`, then the manager commits
`remove_host`); both refused (`Request` "host feature not available",
nothing sealed) without `host.unlock`, and a hand-built `unlock_get`
through `send_json` is refused. The answer to `send_unlock_get` or
`send_unlock_begin` also fails `on_frame` `malformed` when its request
doesn't read or names another host than the channel's. Their answers arrive as
`session` `Family` events: `unlock_pending_read(message_json)` →
`UnlockPendingInfo{id, re, unlock_id, request, signature, request_hash,
ask}` (`ask` below; `unlock_pending_matches(pending, hinted)`), `unlock_result_read` →
`UnlockResultInfo{id, re, unlock_id, outcome}` (`Accepted`, `Recorded`,
`Refused`: tell the owner the host couldn't open the key sent, `Ended`);
refusals as `ClientEvent::Error` (`forbidden`, `stale_target`,
`invalid_request`, `unsupported_version`). After a lost result send the
same answer again: the host gives it its first copy's outcome.
`unlock_get_message`/`unlock_answer_message` build the messages
themselves; `unlock_get_read`/`unlock_answer_read` (with the resend's
digest) are the host's readers (feature `host`).

**The `unlock_requested` hint** (session-v1 R9.9):
`verify_unlock_hint(hint_json, log, now, verifier)` → `UnlockHint`
(`unlock()`: `UnlockRef{account_id, genesis_hash, host_id, host_trust_gen,
unlock_id}`; `state()`: `Open{device_id, enc_kid, sealed_hash}` or
`Resolved{reason: Granted | Denied | Expired, resolved_at}`; `created_at()`,
`expires_at()`, `ack_json()`, `json()`, `check_sealed()`; `open(provider,
enc_key_id, device_id)` → `UnlockPlain`, refused `malformed` for another
device or `enc_key`, or a resolved hint). `verify_push_hint` refuses this
kind `malformed` and `verify_unlock_hint` the other two.
`PushHintBook::offer_unlock(hint)` keeps it (a resolved hint dominates its
unlock's opens in either order: `IgnoredAfterResolved`; `duplicate`,
`bad_sealed`) and `is_unlock_resolved(unlock)` closes a prompt; its ack goes
through `push_ack_message`/`parse_push_ack` unchanged (`device_id` on an
open only; the Station sends `ack_json` verbatim). One prompt per
`unlock_id`: a retry is a new unlock, and the host signs a resolved hint
for both when either ends. The host's builders (`sign_unlock_hint`,
`sign_unlock_resolved_hint`, `custody_seal_copy`, their `_with_ikm`
forms) are feature `host`, never in an app build.

Tests: `custody/custody-v1.json` runs in the core's `tests/custody.rs` and
`tests/custody_unlock.rs`, the FFI's `tests/custody.rs` (every object,
read, bridge, Station sequence, `station_keeps` case, request check,
release log, grant and grant check; the host's builders and the grants'
`ikm_e` with `host` and `test-vectors`) and thirteen checks in each
conformance suite (the file's own `unlock_hints` among them);
`r9-vectors-push-hint`'s `unlock_*` in the core's
`tests/unlock_carrier.rs`, the FFI's `tests/unlock_hints.rs` and the
suites; `r9-vectors-station-calls`' `custody` section in the FFI's
`tests/station.rs` and the suites. `ClientConnection::send_unlock_get` and
`send_unlock_answer` run against the test host in the FFI's
`tests/no_lock_during_signing.rs` (refused without `host.unlock`, the
hinted request, a denial and a grant, a request that isn't the hinted one),
and their argument conversions in the WASM flows. **The suites skip
`host_answers` on purpose** (13 cases): they are the host's own reading of
its Station's answers (`custody::read_answer`, with its write log and the
keys it holds), which the bindings deliberately don't export; the FFI's
`tests/custody.rs` writes and reads each one's frames, and the core's
`tests/custody.rs` runs the readings. The host's own reading of the
Station's answers (`custody::read_answer`) and its run (`UnlockRun`)
aren't exported:
the core's tests run `host_answers` and `unlock_runs`.

### Credential requests, lock states and automatic unlock

`atem_client_ffi::cred_requests` and `auto_unlock` over the core's
`credentials::CredRequest`, `push`'s `cred_requested` hint, `session::creds` and
`custody::unlock`'s `ask` and `auto` (designs/credentials.md "Requests", "Lock
states", "Unlock"). What a reader refuses is `Invalid{malformed}`
(`not_strict_json` for JSON that isn't strict), a hint `Push{code}`. In JS the
names are camelCase, the enums without data are strings (`"session"`,
`"denied"`; `"recorded"`; `"start"`), the others objects with a `type`.

**The lock state.** `CredState{state: LockState, since, cause: CredCause, by?,
lock, defaults, tools?}`: `LockState` is `Locked`, `Unlocked` or
`Session{sessions}`; `CredCause` is `Start`, `Command`, `Manager`, `SessionEnd`, `Removed` or
`Grant` (`Grant` with the two open states only); `by` is the manager's device
id, only with `Manager` or `Grant`; `defaults` are `HostDefault{service,
reference, scope}` with `scope` `Host`, `Group{group_id}` or
`Session{session_id}`, one for each service and scope, services compared
ignoring ASCII case and a connection's reference of that service, as in the
list of names; `tools` is `HostTools{version, missing}`, the version of the
`atem.tools` row the host uses and the ids of the tools whose command it
hasn't (left out by a host that doesn't send it yet). `WelcomeInfo.cred` gives
it (none from a host that sent none; one that doesn't read refuses the welcome,
`Invalid{malformed}`), and each `ClientEvent::CredChanged{cred}` replaces it.

**The `host.creds` requests** (R9.17), each refused (`Request` "host feature
not available", nothing sealed) by a connection whose welcome doesn't list
`host.creds`. The answers arrive as `session` `Family` events with `re` the
request's `id`; an answer to nothing asked, of another kind or for another
request fails `on_frame` `malformed` and closes the channel. Refusals arrive as
`ClientEvent::Error`: `unsupported_version`, `invalid_request`, `forbidden`
(not a custodian at the host's head), `stale_target` (`unlock_begin` on a host
that is `unlocked`).

| call (WASM) | what it asks | the answer |
|---|---|---|
| `send_cred_requests(now)` (`sendCredRequests`) | the access requests the host has open | `cred_requests_result_read` → `CredRequestsResult{id, re, requests}`, oldest first, at most 64 |
| `send_cred_answer(request_id, answer, now)` (`sendCredAnswer`) | the owner's answer, `CredAnswer` `Session`, `Repo`, `Group`, `Host`, `Global` or `Denied`: on an approval, after the credentials commit was stored | `cred_answer_result_read` → `CredAnswerResult{id, re, request_id, outcome}`, `Recorded`, or `Ended` when it already had an answer or had ended |
| `send_host_lock(lock, now)` (`sendHostLock`) | the host's newest lock statement (`HostLockRequest`'s `CredSigned`), after the Station took it | `host_lock_result_read` → `HostLockResult{id, re, counter}`, the counter of the newest statement the host applied |
| `send_unlock_begin(now)` (`sendUnlockBegin`) | Unlock Host: an unlock for the whole host, or the one that is open | `unlock_pending_read` → `UnlockPendingInfo`, answered with `send_unlock_answer` |

**An access request**, `CredRequest{request_id, reference, why, session_id?,
group_id?, repo?, created_at, expires_at}`: `cred_request_read(json)` reads
one strictly (`reference` a reference, a service or an App ID; `why` 1 to 256
bytes, not blank, no control or format character; `expires_at` exactly 24
hours after `created_at`).

**The `cred_requested` hint** (R9.9):
`verify_cred_request_hint(hint_json, log, now, verifier)` → `CredRequestHint`
(`request()`: `CredRequestRef{account_id, genesis_hash, host_id,
host_trust_gen, request_id}`; `state()`: `Open{device_id, enc_kid,
sealed_hash}` or `Resolved{reason: Approved | Denied | Ended, resolved_at}`;
`created_at()`, `expires_at()`, `ack_json()`, `json()`, `check_sealed()`;
`open(provider, enc_key_id, device_id)` → `CredRequest`, refused `malformed`
for another device or `enc_key`, a resolved hint, or a sealed request with
another `request_id` than the hint's). The other kinds' verifiers refuse it
`malformed`, and it refuses theirs. `PushHintBook::offer_cred_request(hint)`
keeps it (a resolved hint dominates its request's opens in either order:
`IgnoredAfterResolved`; `duplicate`, `bad_sealed`) and
`is_cred_request_resolved(request)` closes a card; its ack goes through
`push_ack_message`/`parse_push_ack` unchanged (`device_id` on an open only). An
open hint ends 15 minutes after it was signed; the request stays open on the
host, for `send_cred_requests`, up to its 24 hours.

**An unlock's `ask`** (`UnlockPendingInfo.ask`): `UnlockAsk{by, machine?}`,
`by` `Auto`, `Person` or `Session{session_id}`, `machine` a
`MachineProof`: `SecureEnclave{sig}`, `Tpm2{sig}` (64-byte `r‖s`) or
`Fingerprint{value}` (64 lowercase hex). An `unlock_pending` without `ask`
doesn't read. It isn't signed: show it, and give it to
`unlock_check_request_auto` as it came.

`verify_machine_proof(log, host_id, request_hash, proof)` checks a proof
against the `machine` of the host's newest `add_host` at the log's head:
`Custody{code}`, the first of `host_not_current`, `no_machine`, `other_kind`,
`bad_signature` (a high S too), `other_fingerprint`. The automatic unlock runs
it; an app needs it alone only to show whether a host proved its machine.

**Automatic unlock.** `unlock_check_request_auto(log, custodian, held_json?,
statement, signature, now, ask, evidence)` decides whether the app grants a
request with no confirmation. It takes what `unlock_check_request` takes but
the mode, the `ask` beside the request, and
`AutoUnlockEvidence{own_channel, lock, highest_seen, same_network,
only_link}`:

| evidence | what makes it true |
|---|---|
| `own_channel` | the request is the answer of `send_unlock_get` or `send_unlock_begin` on a connection this app made to that host, which takes only a request that names it. A request the Mac got over its Astation link isn't |
| `lock` | what the Station answered about the host's lock statement for this request, a `StationLock`: `Statement{signed}`, the statement as it came, or `HasNone`, that it has none (JS `{type: "statement", signed}` or `{type: "has_none"}`; left out, it throws) |
| `highest_seen` | the highest counter this custodian has seen in the host's lock statements, 0 for none: the app keeps it |
| `same_network` | the Station says the host's link comes from the network of its last unlock |
| `only_link` | the Station says no other link claims to be this host |

If the Station didn't answer (the read failed), there is no evidence: don't call
the function, ask a person.

`unlock_check_request`'s checks but the 7-day window's come first, and their
refusals are that function's (`Custody{code}` with `denied`). Then the five
conditions, in the contract's order: (1) `ask.by` is `Auto`, on `own_channel`;
(2) `verify_host_lock_for_custodian` takes `lock` at `highest_seen`, it names
the request's host, `locked` is clear, `auto` is set; `HasNone` passes only
at `highest_seen` 0; (3) `same_network` and `only_link`; (4) the machine proof;
(5) the held copy is inside the 7-day window. All hold: `Release{checked}`, a
`CheckedUnlockRequest` whose verdict is `AutoRelease` and whose
`confirmations()` are none: it goes into `UnlockGrantRequest` as a person's
does, which signs under `UnlockGrantRoutine` (§3) and finishes with no
`confirmed`. One fails: `AskPerson{condition, reason}`, the first that failed
(1 to 5) and why: show it, ask the owner, and check the request again with
`unlock_check_request`.

**The order an app calls them in:**

- **Show a host's lock state:** `WelcomeInfo.cred`, then each `CredChanged`.
- **Answer a request:** `verify_cred_request_hint`,
  `PushHintBook::offer_cred_request`, `open`, or `send_cred_requests` on a
  channel to the host and `cred_requests_result_read`; the owner chooses; on an
  approval a `CredCommit` ("Account Credentials" above) stored at the Station;
  `send_cred_answer`, `cred_answer_result_read`.
- **Lock a host:** `HostLockRequest` with `locked` set, `sign_host_lock`, the
  statement to the Station, `send_host_lock`, `host_lock_result_read`; the host
  is locked once its `cred` says so.
- **Unlock by a person:** `send_unlock_begin` (or a hint's `send_unlock_get`),
  `unlock_pending_read`, `unlock_check_request`; for a host locked by hand a
  `HostLockRequest` with `locked` clear first, under the same confirmation;
  `UnlockGrantRequest`, `sign_unlock_grant`, `send_unlock_answer`,
  `unlock_result_read`.
- **Unlock by itself:** a hint's `send_unlock_get`, `unlock_pending_read`, the
  lock statement and the two answers from the Station,
  `unlock_check_request_auto`; `Release`: `UnlockGrantRequest`,
  `sign_unlock_grant` with no confirmation, `send_unlock_answer`,
  `unlock_result_read`; `AskPerson`: by a person, as above.

The host's functions are feature `host`, never in an app build:
`cred_request_json`, `sign_cred_request_hint`,
`sign_cred_request_resolved_hint`, `creds_request_read` (`CredsRequest`),
`cred_requests_result_message`, `cred_answer_result_message`,
`host_lock_result_message`, `cred_state_json`, `unlock_pending_message`,
`machine_proof_input`, `machine_proof_signed`. For the vectors only (feature
`test-vectors`): `cred_state_read`, `sign_cred_request_hint_with_ikm`.

Tests: `credentials/cred-requests-v1.json` (48 access requests, 42
`host.creds` and `unlock_pending` messages, 24 `ask`s, 15 machine proofs, 35
automatic unlocks and 49 lock states, taken and refused, over
`credentials/device-list-v1.json` and its keys) runs in the core's
`tests/cred_requests.rs`, the FFI's `tests/cred_requests.rs` and all three
suites; `r9-vectors-push-hint`'s `cred_*` in the core's
`tests/cred_request_hint.rs`, the FFI's `tests/cred_requests.rs` and the
suites; the core's `tests/auto_unlock.rs` pins every adjacent pair of the
conditions' order. The four `send_*` run against the test host in the FFI's
`tests/no_lock_during_signing.rs`.
`python3 -I scripts/gen-cred-request-vectors.py --check` checks the file
independently.

### K rotation v2 (#234)

`atem_client_ffi::account_key`, `push`'s key hint and `ClientConnection`'s key
ops over the core's `atem_client::account_key`, `session::keys` and `push`
(e2e-encryption.md "K rotation v2 (#234)", session-v1 R9.9 and R9.16): what a
manager (the Mac and the phones: any native manager in effect with a P-256
`auth_key`, a custodian) signs to hand the account key `K` to a host, the hint
that asks for it and the ops it travels by. **`K` never leaves the app through
the bindings**: a grant's seal is made inside the core by `key_grant_request`,
from the 32 bytes the app passes (wiped once used). Kids are 8 lowercase hex,
hashes 64, statements and seals bytes. Every refusal is `Keys{code, detail}`
(§4). In JS the enums are strings (`"enabling"`, `"on"`; `"grant"`, `"state"`,
`"on"`; `"applied"`, `"duplicate"`, `"pending"`, `"refused"`).

**The order and signing:**

| call | what it does |
|---|---|
| `key_current_kid(log)`, `key_listed_kids(log)` | `kids[0]` of the newest `k_backup` at the log's head (none: no key yet), and every kid it lists, current first (a grant counts for any of them) |
| `key_state_request(log, signer, mode, kid)` | an `atem-account-state-v2` (`KeyModeKind` `Enabling` or `On`) of the current kid by `signer` (the app's own device-list `device_id`) at the log's head, as an immutable `KeyStatementRequest`; refused before any signature as a host would refuse it at that head: a frozen log (`signer_not_manager`), the signer's class (`signer_unknown`, `signer_not_p256`, `signer_not_manager`), a kid not 8 lowercase hex (`malformed`), unlisted (`kid_not_listed`) or not current (`not_current_kid`) |
| `key_grant_request(log, signer, host, kid, key)` | an `atem-grant-v2` of a listed kid's `K` (`key`, 32 bytes, never returned) to `host` (`KeyHost{device_id, device_pub}`, from the host's `key_info` over its channel: `key_info_host(info)`), sealed with a fresh ephemeral; refused before any signature: a frozen log, the signer's class, a host of another account or not current in the log (`mismatch`), a kid the newest `k_backup` doesn't list (`kid_not_listed`). `key_grant_request_with_ikm` (feature `test-vectors` only) reproduces the vectors |
| `request.statement()` / `statement_bytes()` / `signer()` / `signing_request(key_id)` | the held statement's fields for the confirmation (`KeyStatementInfo`: `State{fields: KeyStateFields{account, signer, mode, kid}}` or `Grant{fields: KeyGrantFields{account, signer, device_id, device_pub, kid, sealed_hash}}`), its exact bytes, the signer, and the `SignRequest` (purpose `KeyState` or `KeyGrant`, §3; `label` `atem-account-state-v2` or `atem-grant-v2`, `input` the statement itself, no `body_json`) |
| `request.finish(signature)` | the item a host takes (`KeySigned`: `State{state: KeySignedState{statement, signature}}` or `Grant{grant: KeyGrantWire{statement, signature, encapped_key, ciphertext}}`), the signature (64-byte `r‖s`, either S) normalized to low S once it verifies under the signer's key over the held statement (`bad_signature` otherwise) |
| `sign_key_statement(provider, key_id, request)` (Swift, Kotlin; JS `signKeyStatement(store, keyId, request)` with a `SoftwareKeyStore`, tests and tools) | the provider asked, then `finish`: `signing_failed` when the provider declines (the owner cancelled) or fails, `bad_signature` when `key_id` isn't the signer's key in the log |

**Reading and checking:** `key_state_parse(statement)` and
`key_grant_parse(statement)` (strict: `malformed` otherwise);
`key_check_state(log, statement, signature)` (a state judged as a host would, steps 1 to
5: its fields, or the code; `signer_unknown` and `kid_not_listed` are what
a host keeps pending); `key_grant_info(account, device_id, device_pub,
kid)` (the seal's HPKE `info`); the wires `key_state_to_json`,
`key_grant_to_json` and `key_grant_from_json` (standard base64, read
strictly); `key_verify_migration_report(key, account, device_id, kid,
state_hash, report)`:
a custodian holding the kid's `K` checks a host's `key_info.migration`
(`KeyMigrationReport{kid, state_hash, remaining, key_proof}`, constant
time) before it signs `on`, against the `enabling` it expects (`kid` and
`state_hash`, 64 lowercase hex: from `key_info.state` and the statement it
signed or read; a report of another kid or state is `false` whatever its
proof). `remaining` (Swift `UInt64`, Kotlin `ULong`, JS a non-negative
safe integer; at most 2^53−1, else `Keys{malformed}`) is the rows the
host's pass left under repos it can't name: the proof binds it, and the
custodian takes it as given (the Station refuses `on` while a field under
an older kid remains). `key_migration_report(key, account, device_id, kid,
state_hash, remaining)` computes one: host role and vectors only (features
`host`, `test-vectors`), never in an app package.

**The `host.keys` ops** (session-v1 R9.16): `keys_allowed(features)`;
`ClientConnection::send_key_get(now)` (WASM `sendKeyGet`) and
`send_key_put(state?, grants, now)` (WASM `sendKeyPut`; at least one item
(none: `Request` "no item", nothing sealed, where `key_put_message` gives
`Keys{malformed}`),
at most 8 grants, read as the host reads it before it is sealed), both
refused (`Request` "host feature not available", nothing sealed) without
`host.keys`. Their answers arrive as `session` `Family` events:
`key_info_read(message_json)` → `KeyInfoMessage{id, re, device_id,
device_pub, head, current_kid, locked, held, lacking, state:
KeyCountingState{kid, mode}?, need: KeyNeedKind?, pending, migration?}`
(its fields consistent with each other; JSON that isn't strict
`Invalid{not_strict_json}`, a refused shape `Keys{malformed}`, the rule of
every reader here and of custody's; a `key_info` naming another device
than the welcome's fails `on_frame` `malformed` and closes the channel:
never seal to it), and `key_put_result_read` → `KeyPutResultInfo{id, re,
state?, grants}`, one `KeyItemResult{outcome, code?, detail?}` per item,
the grants in the put's order (`KeyItemOutcome` `Applied`, `Duplicate`,
`Pending`: kept and judged again when the host's list moves or at its
unlock, `Refused`). Refusals arrive as `ClientEvent::Error`: `forbidden`
(not a custodian at the host's head), `invalid_request`,
`unsupported_version`, `busy` (the cred agent unavailable, too many key
calls). After a lost result send the same items again: the host judges
them again (`duplicate` for what applied); read `key_info` again rather
than expecting it in the result. `key_get_message` and `key_put_message`
build the messages themselves.

**The `key_needed` hint** (session-v1 R9.9):
`verify_key_hint(hint_json, log, now, verifier)` → `KeyHint` (`need()`:
`KeyNeedRef{account_id, genesis_hash, host_id, host_trust_gen, need_id}`;
`state()`: `Open{device_id, enc_kid, sealed_hash}` or `Resolved{reason:
Applied | Ended, resolved_at}`; `created_at()`, `expires_at()`,
`ack_json()`, `json()`, `check_sealed()`; `open(provider, enc_key_id,
device_id)` → `KeyPlainInfo{kid, need}`, refused `malformed` for another
device or `enc_key`, or a resolved hint). The other kinds' verifiers refuse
it `malformed`, and `verify_key_hint` theirs. `PushHintBook::offer_key(hint)`
keeps it (a resolved hint dominates its episode's opens in either order:
`IgnoredAfterResolved`; `duplicate`, `bad_sealed`) and
`is_key_resolved(need)` closes a prompt; its ack goes through
`push_ack_message`/`parse_push_ack` unchanged (`device_id` on an open
only). Answer an open hint by opening a channel to the host, `key_get`,
then what `need` asks: `grant` a grant of `lacking`, `state` an
`enabling` (or `on`) of `current_kid`, `on` a checked migration report's
`on` (asked only for a report that left nothing, `remaining` 0). The host's builders (`sign_key_hint`, `sign_key_resolved_hint`,
`sign_key_hint_with_ikm`) are feature `host`, never in an app build.

Tests: `keys/keys-v1.json` runs in the core's `tests/account_key.rs` and
`tests/key_carrier.rs` and the FFI's `tests/account_key.rs` (the builders'
statements, signatures and seals byte for byte, every judgement of a state
and the readers, the ops' messages, the migration reports; the host
builders and `ikm_e` with `host` and `test-vectors`), and eight checks in
each conformance suite (the order at each head; a manager's states, the
vectors' bytes; its grants, naming this host and kid, and with the
vectors' ephemeral the vectors' bytes; the builders' refusals before signing;
every state judged at every head; the `host.keys` messages read or
refused; the migration reports; the `key_needed` hints);
`r9-vectors-push-hint`'s `key_*` in the core's `tests/key_carrier.rs`, the
FFI's `tests/account_key.rs` and the suites.
`ClientConnection::send_key_get` and `send_key_put` run against the test
host in the FFI's `tests/no_lock_during_signing.rs` (refused without
`host.keys`, a `key_info` read, a put's results, a `key_info` naming
another device refused and the channel closed), as do
`sign_key_statement` (a state's and a grant's routine signatures, no
confirmation, while another thread reads the same log) and `KeyHint.open`
(while another thread reads the log and offers the hint to a book).

### The field seal and a group's repos document

`atem_client::field_seal` and `atem_client::group_repos` ([groups.md](../groups.md)
§3; the seal is e2e-encryption.md "What gets encrypted"). The host's cred
agent uses the same field seal: there is one definition.

- `field_seal(kid, account_key, record, field, plain)` → the `e1.` text
  (XChaCha20-Poly1305, a fresh random nonce, associated data
  `<record>\n<field>`; `""` for empty plain text) and `field_open(kid,
  account_key, record, field, text)` → the plain bytes. `field_kid(text)`
  says which key a text needs; nothing is authenticated until it opens.
- `group_repos_build(group_id, labels)` → `GroupReposData{group_id,
  repos, labels, document, repos_hash}`: a new document with a fresh random
  salt, of the repos' labels (as Git spells them, any order, 1 to 256, no two
  of one repo; a label holds none of `@`, `:`, `?` and `#`). Of the result,
  show `labels` and compare `repos`, their keys; each is sorted by bytes, so
  their orders can differ.
  Build one whenever a group's repos change. `document` is its exact bytes:
  never encode it again.
- `group_repos_read(document)` reads bytes strictly;
  `group_repos_hash(document)` is the entry's `repos_hash` (lowercase hex
  SHA-256 of the exact bytes).
- `group_repos_seal(kid, account_key, document)` → the `e1.` text the
  Station keeps: the bytes as they are, after a strict read, sealed as the
  group the document names (record its id, field `atem-group-repos-v1`).
  When the account key changes, seal the same bytes under the new key: the
  digest stays, no entry is signed; at that change an app seals the exact
  bytes it opened, and when this SDK's reader refuses the document (a later
  version) it seals those bytes with `field_seal` under record = the
  group's id and field `atem-group-repos-v1`. `group_repos_open(kid, account_key,
  group_id, text)` → the bytes (`Field{too_long}` for a text over 131,072
  bytes).
- `group_repos_accept(document, repos_hash, group_id)` checks an opened
  document against its signed entry, in order: the digest; strict JSON of at
  most 65,536 bytes with an integer `v`; `v` is 1; exactly the fields within
  their rules; the group. Use nothing of a document before it. On
  `unsupported_version` a later version wrote it: say "update".

The account key crosses as bytes, as in `key_grant_request`: the `Vec` it (or
a field's plain text) arrives in is wiped before the call returns; the app
wipes its own copy and what an open gives it. A refused seal or open is
`Field{code, detail}`, a refused document `Repos{code, detail}` (§4). JS has
the same functions in camelCase (`fieldSeal`, `groupReposAccept`, …). The
known-answer `field_seal_with_nonce`, `group_repos_seal_with_nonce` and
`group_repos_build_with_salt` exist only with `test-vectors`, never in a
shipped package.

Tests: `groups/group-repos-v1.json` (written by
`scripts/gen-repos-vectors.py`) runs in the core's and the FFI's
`tests/group_repos.rs` and in five checks of each conformance suite.

### Which group a session belongs to

`atem_client::session_group` ([groups.md](../groups.md) §4), the
functions a host judges with. The app passes what it holds; nothing is
fetched.

- `matching_groups(groups, documents, host_id, repo_key?)` → the
  `GroupInfo`s that match a session on `host_id` whose workspace has
  `repo_key` (the key of a `WorkspaceInfo`'s `repo`, "Repo keys" above, never
  its name; none: nothing matches):
  `groups` the log's `groups()`, `documents` the exact bytes of the
  repos documents it accepted, any order. A group whose document isn't
  among them has no repos. A document that doesn't read is
  `Repos{malformed}`.
- `session_group(matches, named?)` → the session's group among them:
  the one match; among several, the one `named` (a group's id) while it is
  among them; else none.
- A launch names one with `host_launch`'s optional `group_id`
  (host-work-v1 §3), in the request's JSON as its other fields. With several
  matches an app asks the user and names it; the host's refusals are
  `forbidden` with the detail `the workspace is in several groups; name
  one` or `the workspace isn't in that group`.
- `SessionInfo.group_id` is what the host says of a running session.

JS: `matchingGroups(groups, documents, hostId, repoKey)` with
`documents` an array of `Uint8Array`, and `sessionGroup(matches, named)`.

Tests: `host-work/requests-v1.json`'s `session_groups` in the core's and
the FFI's `tests/session_groups.rs` and in one check of each conformance
suite.

### Memory, skill and vault rows

`atem_client::rows`
([memory-and-vault-scopes.md](../memory-and-vault-scopes.md)): what each text
of a row is sealed for, its keyed hashes and its scope fields. An app builds
and opens rows with these calls, not with `field_seal`: a text sealed for
another record or field opens on no host.

`RowScopeData{scope, host, group, repo}` is the four scope fields as a row
carries them.

| Call | Gives |
|---|---|
| `row_scope_global()` | the `global` scope |
| `row_scope_host(atem_id)`, `row_scope_group(group_id)` | a host's, a group's |
| `row_scope_repo(kid, account_key, repo_key)` | a repo's, by its repo key (`repo_key_of_remote`), hashed under the account key; anything else is refused, a `local:` key too, since such a folder has no repo |
| `row_scope_check(scope)` | nothing, or the refusal of a row whose four fields don't fit the contract's table. Every call below that takes a scope checks it the same way |
| `fact_seal(kid, account_key, id, scope, content)` | `SealedFactData{scope, content, content_hash}`, what the fact's row carries: `content` sealed for the fact's id, `content_hash` the keyed hash of the exact text. Empty `content` is refused |
| `fact_open(kid, account_key, id, content)` | the plain text; a deleted fact's blank `content` is `""` |
| `skill_seal(kid, account_key, scope, name, version, files)` | `SealedSkillData{files, content_hash}` for `files`, a list of `SkillFileData{path, bytes}`. The result's `files` is the row's own object, each sealed path with its sealed file (`""` for an empty one), sent with `files_encoding: "e1-text"`. A path given twice and an empty path are refused |
| `skill_open(kid, account_key, scope, name, version, files)` | the plain files by path, from an `e1-text` row's `files`. Refused: a path or a file that isn't sealed, two paths that open to one |
| `vault_summary_seal(kid, account_key, id, summary)`, `vault_summary_open(kid, account_key, id, text)` | a vault's summary, sealed for the vault's id |
| `vault_entry_seal(kid, account_key, id, content)`, `vault_entry_open(kid, account_key, id, text)` | an entry's content, sealed for the vault's id |

- A skill's files are sealed for the scope's name (`global`, `host`,
  `group`, `repo`), the skill's name and its version: open the files and
  seal them again for another of the three. `content_hash` stays the same
  under one account key.
- Nothing binds a fact or a vault to its scope: `scope` in `fact_seal` is
  only checked and handed back beside the text.
- A row under another kid is refused as `field_open` refuses it
  (`unavailable_kid`; `field_kid` says which key a text needs).

A refusal is `Field{code, detail}` (§4), `bad_row` for a malformed row. Keys
and plain text cross as in the section above. JS has the same functions in
camelCase (`factSeal`, `rowScopeRepo`, …), a version as a number, and the map
`files` as a plain object; a `ResealedRowData` is
`{type: "unchanged"}`, `{type: "rewrite", body}` or `{type: "unnamed_repo"}`.

When the account key changes, a manager's app seals the rows no host will
([memory-and-vault-scopes.md](../memory-and-vault-scopes.md), "Changing the
account key"). It hands in each stored row and sends what it gets back:

| Call | A `Rewrite`'s `body` |
|---|---|
| `fact_reseal(keys, kid, repo_keys, row)`, `row` a `StoredFactData{id, scope, content, content_hash}` | one op for `POST /api/memory/batch`'s `{"ops": […]}` |
| `skill_reseal(…, row)`, `row` a `StoredSkillData{scope, name, version, files, content_hash}` (a deleted version has no files) | one op for `POST /api/skills/batch` |
| `vault_reseal(…, row)`, `row` a `StoredVaultData{id, scope, summary, entries}`, `entries` of `StoredVaultEntryData{entry_no, version, content}` from the vault's history | the whole body of `POST /api/vault/<id>/encryption` |

- `keys` is a list of `AccountKey{kid, k}` (JS `[{kid, k}]`): the key to seal
  under, which `kid` names, and each older one that no `on` has retired. There
  can be two older ones, when the key changed once more before its `on`.
  **Never hand in a retired key,** also when a `k_backup` still lists it. A
  removed device may hold it, and a row it forged under it would be sealed
  again under the new key, which every host trusts. Without the key, such a
  row is refused `unavailable_kid`. No other row is lost: the Station refused
  that `on` while one was under the key.
- Each gives a `ResealedRowData`: `Unchanged` (the row is under the new key:
  nothing to send), `Rewrite{body}` (`body` is JSON text) or `UnnamedRepo`:
  no repo key has the row's repo hash, so it can't be hashed again. The app
  counts it.
- `repo_keys` are the repos the app knows, by label or repo key: the labels of
  every group's repos document and the repos its hosts name in
  `workspace_list`
  ([memory-and-vault-scopes.md](../memory-and-vault-scopes.md), "Repo names").
- `vault_reseal` seals the summary and only the entry versions that aren't
  under the new key. The Station keeps the versions a body doesn't list, so a
  vault too large for one call is handed in with some of its `entries` at a
  time. Each part carries the vault's stored `summary`, read again just before
  the part: the Station replaces the summary with each body's, so an empty one
  would erase it. The entries go in the history's order and the parts one after
  the other, since the Station orders the history as they arrive. A text sealed
  again is as long as before.
- The Station answers a skill's op `ok: false` when no version is left under
  its `old_repo`: a host sealed it again meanwhile, or the call was sent twice.
  The app reads the row again, and `Unchanged` means that it was done already.
- A row that doesn't open is refused as `fact_open`, `skill_open` and
  `vault_entry_open` refuse it: `unavailable_kid` when it names a kid that
  isn't in `keys`. The keys themselves are refused with `bad_key` (one isn't 32
  bytes), `key_conflict` (a kid is listed twice with different keys) or
  `unavailable_kid` (`kid` isn't in the list).

Tests: `rows/rows-v1.json` (written by `scripts/gen-row-vectors.py`) runs in
the core's and the FFI's `tests/rows.rs` and in five checks of each
conformance suite. The core's test also passes the skill transport's vectors
(`skills-wire/`) through the same reader and writer.

### Items (designs/messages-and-tasks.md)

The shapes of messages and tasks, from the shared core's
`session::items`, so an app, a host and the Station read one item the same
way. In every package (UniFFI and WASM). Vectors
`designs/protocol/fixtures/host-work/items-v1.json`.

| call | effect |
|---|---|
| `item_status_read(name)` | the `ItemStatus` a wire name is (`sent`, `relayed`, `delivered`, `consumed`, `working`, `paused`, `completed`, `cancelled`; §5), none for any other text |
| `item_status_info(status)` | `ItemStatusInfo{name, in_receipt, message, task}`: its wire name, whether a receipt may carry it (never `sent` or `relayed`), and whether a message or a task can have it |
| `item_finished(kind, status)` | whether an item of that kind with that status is finished (§5): `completed` or `cancelled`, or, for a message, `consumed`. The one answer to "is this item over": a status alone doesn't say |
| `item_reason_read(status, text)` | the reason beside a status (§6), `ItemReason{text, kind, host, k, n, sessions, turn_over}`: `kind` an `ItemReasonKind`, one of the table's 23 or `Unknown` for a text the table doesn't hold beside that status (show `text` as it is); `host` for `<host> is offline`, `k` and `n` for `taken by <k> of <n> agents`, `sessions` for `several agents match: <session ids>`; `turn_over` for a Paused task's reason, false while its turn waits for a person, true once the turn is over and a person decides (`send_work_resume`, `send_work_done` or a cancel). None for a text no reason may be (empty, over 256 bytes, a control or format character) |
| `item_read(item_json)` | an item's status on one host as a channel request is answered (§4.2), `ItemInfo{id, kind, status, reason, n, at, content}`: `n` the status's counter on the target host, from 1, or 0 for a sending host's own status before the target's first receipt (`sent` and `relayed` only with `n` 0; `n` 0 only with `sent`, `relayed` or `cancelled`); `content` (`ItemContent{text, context, from_session}`: text that isn't blank, or at least one context snapshot) only on a message to `astation` read by a manager (§4.3) |
| `item_replaces(n, held_n)` | whether a status with counter `n` replaces the one held with `held_n` for the same item on the same host: the higher counter wins (§7) |
| `item_address_parse(text)` | an address (§3): `ItemAddress` `Astation` (the word `astation`, any case) or `Group{group, host, repo, session}` (`group[/host[/repo[/session]]]`); a repo part holds no control or format character and no white space |
| `item_address_format(group, host, repo, session)` | the text `item_address_parse` reads back as those parts; a repo or session part needs the host part |
| `item_target_session(account_id, atem_device_id, host_trust_gen, session_id, process_gen)`, `item_target_group(account_id, atem_device_id, host_trust_gen, group_id, repo, session)` | a channel request's `target` (§4.2) as canonical JSON: the welcome's host triple with one session named directly, or a group's id with an address's repo and session parts |
| `ClientConnection::send_work_resume(task_id, request_id, now)`, `send_work_done(task_id, request_id, now)` | → `Outgoing{id, frame}`: a person's decision about a task Paused with its turn over (§9): deliver it to its agent again, or take it as done as it stands. Only to a host listing `host.work` (else `Request`, "host feature not available", nothing sealed); `request_id` a UUID v4 the app keeps, the same request again returning the task's status |
| `ClientConnection::send_json(message_json, now)` with a `message_publish` | → the frame: a message to one session or to an address (§4.2). The app builds the whole session message, `{"type":"session","data":{"v":1,"op":"message_publish","id","host","message"}}`: `message` `{message_id, workflow_id, sender, created_at, expires_at, target, text, context}`, `sender` this connection's principal (`member:<device_id>`), `target` from `item_target_session` or `item_target_group`, `framing_checked_len` of its text and context at most 32,768. Only to a host listing `host.messages`. Answered with the message's status, as a cancel is |
| `ClientConnection::send_work_cancel(item_id, now)` | → `Outgoing{id, frame}`: cancel a task or a message (§9, §10), `item_id` either one's id. Only to a host listing `host.work`. Answered with the item's status in the one status shape (`item_result_read`) |
| `ClientConnection::send_work_query(task_id, now)`, `send_message_query(message_id, now)` | → `Outgoing{id, frame}`: a task's status, a message's status (§4.2). Only to a host listing `host.work`; `host.messages` for a message's. Answered as a cancel is; a message to `astation` a member device reads comes with its `content` (§4.3); its id is its activity entry's (`to` `Astation`) or the hint's |
| `ClientConnection::send_work_interrupt(task_id, rollback_task_id, now)` | → `Outgoing{id, frame}`: interrupt a task's running turn (host-work-v1 §11.2), answered with the task's status. Only to a host listing `host.work`. With `rollback_task_id`, a fresh UUID v4 other than `task_id`, the host also queues a rollback task under that id (follow it with `send_work_query`); that form goes only to a host listing `host.interrupt_rollback` too |
| `ClientConnection::send_activity_list(group_id, after, now)` | → `Outgoing{id, frame}`: the host's activity entries with `seq` above `after` (0 for the start), of one group with `group_id`, at most 64 a page (§12). Only to a host listing `host.activity` |
| `item_result_read(message_json)` | the answer to one of the eight, a `session` `Family` event with `op` `host_work_result` (its `json`, the whole session message): `ItemResultMessage{id, re, result}`, `result` an `ItemResult` `Item{item}` or `Activity{page}` (`ActivityPage{entries, next, more}`: ask again with `next` as `after` while `more`). Its other two are a schedule's ("Schedules" below) |
| `activity_changed_read(message_json)` | after an answered `activity_list`, each change arrives on that channel as a `session` `Family` event with `op` `activity_changed`: `ActivityChangedMessage{id, entry}`. The app gets every `activity_changed` the host sends on that channel: the host decides which changes follow (the channel's latest answered `activity_list`), and the bindings filter none by group |
| `activity_entry_read(entry_json)` | one entry (§12), `ActivityEntry{seq, id, kind, group_id, schedule_id, from, to, status, reason, n, created_at, changed_at}`: `schedule_id` the schedule a task is a run of (§16), `from` an `ActivityFrom{sender, session}`, `to` an `ActivityTo` `Host{host_id, sessions}` or `Astation`; any of the eight statuses, `n` 0 before the target's first receipt (`sent`, `relayed`, or a `cancelled` the host recorded itself), else from 1; no text, context or answer |
| `item_request_check(message_json)`, `item_request_available(message_json, features)`, `item_result_answers(request_json, result_json)` | the checks the connection applies, for a message an app holds: the eight requests' strict reader (nothing returned; one it refuses is `Invalid{malformed}` with why as its `detail`), its feature check (a `work_interrupt` with `rollback` needs `host.interrupt_rollback` beside `host.work`), and whether a result answers a request: the status of the item it names, a task's for a decision, a `work_query` and a `work_interrupt` (never the rollback task's), a task's or a message's for a `work_cancel`, a message's for a `message_publish` and a `message_query`, which alone may come with the message's content (not the channel binding, which only the connection has). Each takes the whole session message, and the four of schedules too |

The connection tracks each of the eight requests: a result that doesn't
answer it (another item or kind, a page that doesn't follow the cursor or
the group asked for) fails `on_frame` with `malformed` and closes the
channel, and an `activity_changed` before an `activity_list` was answered
on the attachment is refused the same way. One an app built itself goes
through `send_json` under the same checks. A refused request arrives as
`ClientEvent::Error` with `re` its `id`. A refused value is
`Invalid{malformed}` with the core's reason as its `detail` (the member or
rule that refuses it, the vectors' `why`); JSON that isn't strict is
`Invalid{not_strict_json}`. JS: `itemStatusRead` and `itemReasonRead`
return `null` for none, statuses and kinds are their wire names (a
reason's `kind` its snake_case name, `"unknown"` included), `ItemResult`,
`ActivityTo` and `ItemAddress` objects carry a `type` tag (`"item"`,
`"activity"`; `"host"`, `"astation"`; `"astation"`, `"group"`),
`itemFinished(kind, status)` takes the two wire names, `itemRequestCheck`
throws for a refused request, and
`sendWorkResume(taskId, requestId, nowMs)`, `sendWorkDone`,
`sendWorkCancel(itemId, nowMs)`, `sendWorkQuery(taskId, nowMs)`,
`sendMessageQuery(messageId, nowMs)`,
`sendWorkInterrupt(taskId, rollbackTaskId?, nowMs)` and
`sendActivityList(groupId?, after, nowMs)` are the sends. The receipt a
host seals in an `atem-result` (§7) and a target's reader are the core's
only (hosts read them), not exported.

**The `astation_message` hint** (§4.3; session-v1 R9.9's push hints): an
agent's message to the people in Astation, one hint to each member device
holding `manage`. `verify_astation_message_hint(hint_json, log, now,
verifier)` → `AstationMessageHint` (`hint()`: a `TaskHintRef` with the
account, genesis, host, trust generation and the hint's `hint_id`, on
which the notification collapses; `device_id()`, `enc_kid()`,
`sealed_hash()`, `created_at()`, `expires_at()`, `ack_json()`, `json()`,
`check_sealed()`; `open(provider, enc_key_id, device_id)` →
`AstationMessageInfo{message_id, from_session, text}`: the message's id,
the session that sent it (none from the owner's terminal) and the start of
its text, at most 256 bytes under the `task_status` detail's rules;
refused `malformed` for another device or `enc_key`). The other kinds'
verifiers refuse it `malformed`, and `verify_astation_message_hint`
theirs. `PushHintBook::offer_astation_message(hint)` keeps it by its `hint_id`
and `device_id` (`accepted`, the same bytes again `idempotent`; any other
hint for that pair, another `created_at` included, `duplicate`;
`bad_sealed`); nothing dominates it and it has no resolved hint. Its ack
goes through `push_ack_message`/`parse_push_ack` unchanged (eight fields,
as a task hint's, with the kind `astation_message`). The host's builders
(`sign_astation_message_hint`, `sign_astation_message_hint_with_ikm`) are
feature `host`, never in an app build. JS: `verifyAstationMessageHint`,
`PushHintBook.offerAstationMessage`, `open(store, encKeyId, deviceId)`
with `software-keys`.

Tests: `host-work/items-v1.json` runs in the core's `tests/items.rs` and
the FFI's `tests/items.rs`, and in four checks of each conformance suite
(every status and reason; items, entries and addresses read and targets
built; the eight requests, their results and `activity_changed`, with an
unattached connection refusing each send; `work_cancel`, `work_query`,
`message_query` and `work_interrupt` with their features, a rollback's
gate, their answers and their sends); `r9-vectors-push-hint`'s
`astation_message*` in the core's `tests/astation_message_hint.rs`, the
FFI's `tests/astation_message_hints.rs` (the host's builder byte for byte
with `host` and `test-vectors`) and two checks of each suite (both
verifiers, open, acks; the 29 refusals with the book, sequences, refused
facts, the other kinds). The typed sends run against the test host in the
core's `tests/client_e2e.rs` and the FFI's
`tests/no_lock_during_signing.rs` (refused without the features, a
decision's status read, a page and an `activity_changed` read; a cancel's,
a query's and an interrupt's status read, a message's query's with its
content, an answer in host work's own shape refused).

### Schedules (designs/messages-and-tasks.md §16)

A task that a host makes again in each interval, from the shared core's
`session::items`. In every package (UniFFI and WASM). Vectors
`designs/protocol/fixtures/host-work/schedules-v1.json`. The four sends go
only to a host listing `host.schedules` (else `Request`, "host feature not
available", nothing sealed), and the host takes them only from a native
member holding `control`.

| call | effect |
|---|---|
| `ClientConnection::send_schedule_list(now)` | → `Outgoing{id, frame}`: every schedule of the host. Answered with `ItemResult` `Schedules{schedules}` (`item_result_read`): at most 20 `ScheduleInfo`, in the order they were made |
| `ClientConnection::send_schedule_get(schedule_id, now)` | → `Outgoing{id, frame}`: one schedule. Answered with `ItemResult` `Schedule{schedule, detail}`, `detail` a `ScheduleDetail{text, runs}`: its whole text and its last runs, at most 50, newest first |
| `ClientConnection::send_schedule_put(schedule_id, request_id, rev, text, run_ms, timing, session, now)` | → `Outgoing{id, frame}`: with `rev` 0 makes a schedule (`schedule_id` a fresh UUID v4, `timing` a `ScheduleTiming{every_ms, length_ms, first_at}`, `session` a `ScheduleSession{session_id, process_gen}`, the live session it is for); with the `rev` last read changes that one (no `session`; its times stay without `timing`, and with it the schedule starts anew). `request_id` is a UUID v4 the app makes once per change and keeps for a retry after a lost answer: the one the schedule accepted last, sent again, changes nothing more. Answered with `Schedule{schedule, detail: none}`; a `rev` that isn't the schedule's any more is refused `stale_target`: read it again. A field outside its limits is refused here (`Request`, "invalid_request", nothing sealed) |
| `ClientConnection::send_schedule_act(schedule_id, request_id, rev, act, now)` | → `Outgoing{id, frame}`: `act` a `ScheduleAct`: `Pause` an active schedule, `Resume` a paused one, `Renew` with `may_renew`, `LetEnd` with `asks_renewal`, `End` one that hasn't ended; in any other state the host refuses it `invalid_request`. `request_id`, `rev` and the answer are a put's |
| `schedule_changed_read(message_json)` | after an answered `schedule_list`, each change of a schedule or of its runs arrives on that channel as a `session` `Family` event with `op` `schedule_changed`: `ScheduleChangedMessage{id, schedule}`, the whole schedule as it is now. Take each as its new state, whatever its `rev`: that rises only with an accepted put or act and when the host itself pauses or ends the schedule, so most changes leave it as it was. None says that a schedule is gone: drop one that a request is answered `forbidden` for |
| `schedule_read(schedule_json)` | one schedule (§16.6), `ScheduleInfo{schedule_id, rev, sender, agent, text, every_ms, length_ms, run_ms, starts_at, ends_at, state, asks_renewal, may_renew, next_at, waits, done, failed, missed, failures, last, last_missed}`: `sender` a principal (`member:<device_id>`); `agent` a `ScheduleAgent{provider, cwd_label, session}`; `text` its first 256 bytes; `state` a `ScheduleState` `Active`, `Paused{reason}` (`SchedulePauseReason` `ByOwner` or `SenderRemoved`) or `Ended{at, by}`: when the host ended it, and a `ScheduleEndedBy` `Time` (its end came) or `Member{device_id}` (that device ended it); `waits` and `last_missed` a `ScheduleDueRun{due_at, reason}` (`ScheduleRunReason`: `NoAgentRunning`, `AgentNotReady`, `AgentWorking`, `HostNotReady`, and of a missed run also `RunNotOver` and `ByOwner`); `last` a `ScheduleRun{task_id, due_at, status, reason, at, answer}`, `status` and `reason` as an item's, `answer` the first 256 bytes of a completed run's, none of an empty one (the whole one is a `reply_query`'s, by `task_id`) |
| `schedule_text_ok(text)` | whether a schedule may have that text: not blank, at most 17 KiB, no control character but a newline and a tab |
| `schedule_limits()` | the limits of §16.7, for the form that makes a schedule: `ScheduleLimits{every_min_ms, every_max_ms, length_min_ms, length_max_ms, run_min_ms, run_max_ms, start_ahead_max_ms, text_bytes, schedules}`. `length_ms` is also longer than `every_ms` |

`item_request_check`, `item_request_available` and `item_result_answers`
take the four requests too. The connection tracks each as it does an item's:
an answer for another schedule, one without its text for a `schedule_get`,
or one whose `rev` isn't past the one a `schedule_put` or a `schedule_act`
was sent with fails `on_frame` with `malformed` and closes the channel, and
so does a `schedule_changed` before a `schedule_list` was answered on the
attachment. Refusals are as the items'. JS: `scheduleRead`,
`scheduleChangedRead`, `scheduleTextOk`, `scheduleLimits`,
`sendScheduleList(nowMs)`, `sendScheduleGet(scheduleId, nowMs)`,
`sendSchedulePut(scheduleId, requestId, rev, text, runMs, timing?, session?,
nowMs)` with `timing` `{everyMs, lengthMs, firstAt?}` and `session`
`{sessionId, processGen}`, and `sendScheduleAct(scheduleId, requestId, rev,
act, nowMs)`; acts and reasons are their snake_case names (`"let_end"`,
`"no_agent_running"`), and `state` carries a `type` tag (`"active"`,
`"paused"`, `"ended"`), as an ended one's `by` does (`"time"`, `"member"`).

Tests: `host-work/schedules-v1.json` runs in the core's `tests/schedules.rs`
(with the host's own rules: where a schedule starts, 20 schedules, 50 runs)
and the FFI's `tests/schedules.rs`, and in three checks of each conformance
suite (the schedules and the limits; the four requests, with an unattached
connection refusing each send; their results and `schedule_changed`). The
sends run against the test host in the core's `tests/client_e2e.rs` and the
FFI's `tests/no_lock_during_signing.rs`.

### Control records (delegated host work)

`build_control_record`, `control_record_signing_input`,
`control_record_with_signature`, `parse_control_record`,
`verify_control_record` and `ControlStateHandle` (whose `apply` returns a
`ControlTransition`): the signed stops a
Station issues for the integrations it hosts and a native manager signs
for a service. Production exports for Station builders:
§9. An app (Astation) signs a native manager's `revoke` or
`interrupt_running` with `build_control_record` under purpose
`ControlRecord` (§3).

### Station calls and the acknowledgment ledger (delegated host work)

`relay_decode_to_station`, `relay_decode_to_host`, the relay builders
(`relay_control_sync`, `relay_control_sync_result`, `relay_heads`,
`relay_control_ack`, `relay_membership_fetch`,
`relay_membership_fetch_result`), `relay_control_sync_answers` (whether a
`control_sync_result` answers a `control_sync`), `AckLedgerHandle` (whose
calls return an `AckTransition`), `report_answer` and
`check_control_snapshot_consistency` (a replacement feed's snapshot checked
for consistency, never completeness, with what a restored Station
retained): a Station's side of its hosts' feed calls and acknowledgments,
its reports to the Portal and its recovery from a rollback. Production exports
for Station builders: §9. An app (Astation) uses `relay_control_sync`,
`relay_decode_to_station`, `relay_decode_to_host` and
`relay_control_sync_answers` for a feed it reads over HTTPS during a recovery
(correlation, §9 "Station calls"), and none of the others.

### Host senders' mailbox calls (delegated host work)

`relay_mailbox_decode_to_station` and `relay_mailbox_decode_to_host` (the
strict readers of a host's `mailbox_put`, `mailbox_sync`, `mailbox_done`
and of its Station's answers and refusals, each object as its exact text
as received), `relay_mailbox_answers` (whether an answer answers a call:
the same `request_id`, then the echoed object id, mailbox id, `after` or
`position`), `mailbox_object_hash` (an object's identity in its mailbox,
a host's object or a native's), `relay_mailbox_put` (a put's frame for an
object, a fresh `request_id` each put), `relay_decode_to_host_with`
(`heads` with the host's own mailbox, `RelayAccept{mailbox: true}`, and
its native mailbox, `RelayAccept{native_mailbox: true}`, defaulting to
false: designs/offline-tasks.md §2.4) and `relay_host_features` /
`relay_decode_host_features` (a host's announcement of `host.senders` and
`host.native_mail` on its connection, one message): host-work-v1 §11.5's mailbox calls and rule 6's `heads`.
`relay_mailbox_decode_to_station` reads a native member's put too, as
`RelayMailboxToStation::NativeMailboxPut{request_id, object_json,
object_hash, body}`, `body` a `NativeBodyData` (the native's `device_id`
in place of a sending host): a phone's put of its native envelope over
HTTPS (offline-tasks.md §2.2). The Station's checks of such a put,
`native_put_check`, are the `atem-client` crate's, which the Station
links; no binding exports them. An app (Astation) uses these on its phones, to
frame their puts and read the answers; a Station builder uses them too (§9
"Mailbox calls"). Production exports, in the default UniFFI build and in the
`wasm`-only package.

### A phone's native mail (offline tasks; designs/offline-tasks.md §1, §7.3)

A native member's sealed object for a host's native mailbox,
`atem-native-envelope` (host-work-v1 §11.5 "Native envelopes"): a task, or
a cancel or an interrupt (with an optional rollback) of one,
that the Station holds while the host is offline. **Phone role, in the
shipped packages** (UniFFI; WASM only with `software-keys`, for tests: a
browser or a bot is never a native). Built from what the phone chooses and
its own verified device list; the recipient, the pin and the head are the
list's, the object's id the core's, never the app's.

| call | effect |
|---|---|
| `native_mail_recipient(log, host_id)` | `NativeRecipientInfo`: `Recipient{host, enc_kid}` (the host's newest `add_host` generation, `host` a `MailHostData`, and the current `host_enc_key`'s id: where an object to it is sealed) or `NoRecipient{reason}` (`unknown_host`, `host_removed`, `no_host_enc_key`: it can't take offline tasks; say so). Offer offline sending only to a host this names and whose last welcome listed `host.native_mail` |
| `native_mail_standing(log, device_id, signed_seq)` | `None` when the device is an active native holding `control` at the list's head and at every head since `signed_seq` (pass the head for an object about to be signed), else the reason (`signed_at_head_ahead`, `unknown_sender`, `not_a_native`, `removed_sender`, `sender_not_active`, `signed_at_head_before_member`, `no_control`, `control_lapsed`) |
| `native_mail_seal_task(provider, auth_key_id, log, mail, task_json)` | a task (`task_json`: `work_enqueue`'s `task`, `{task_id, workflow_id, target, expires_at, prompt, context}`, no attachments and no mark, read strictly): `NativeMailObject{id, object_json}`, the object's id (a fresh UUID v4 the core minted) and its wire JSON (canonical). `mail` is `NativeMailData{device_id, host_id, created_at, expires_at}`; the task's `target` names the host at the generation `native_mail_recipient` gives and its `expires_at` is `mail.expires_at`. The plaintext is padded with spaces so the object is over 4 KiB (so the Station's reserve for objects of at most 4 KiB stays free for a cancel or an interrupt). The provider signs with `auth_key_id` (this device's `auth_key`) under purpose `NativeMail`, once; keep the object and put it again byte for byte (a resend never seals again) |
| `native_mail_seal_stop(provider, auth_key_id, log, mail, stop)` | the same for a stop of a task this phone sent: `NativeStopData` `Cancel{task_id}` or `Interrupt{task_id, rollback_task_id}` (with `rollback_task_id`, a fresh UUID v4 other than `task_id`, stop and roll back); never padded |

Both builders refuse before anything is signed, `Invalid{malformed}` with
the reason at the end of `detail`: a host `native_mail_recipient` names
none for, a device whose standing fails at the head, a provider key other
than the `auth_key` the list pins for the device (`auth_key_mismatch`),
times no host takes (`times`: `expires_at` not after `created_at`, or
more than 24 h after it), a plaintext the host would refuse
(`plaintext_mismatch` for a task naming another host, generation or
expiry; `attachments_not_allowed`; `invalid_task`; a stop's ids out of
their grammar); and `too_large` over the bound. No binding lock is held
while the provider signs. Put the object with `relay_mailbox_put` (the
HTTPS body, offline-tasks.md §2.2) and read the answer with
`relay_mailbox_decode_to_host` and `relay_mailbox_answers`.

For the vectors only: `seal_native_envelope_with_ikm(provider, auth_key_id,
fields, plain_json, recipient_enc, ikm_e)` (feature `test-vectors`;
`fields` a `NativeFieldsData`) reproduces the objects of
`r9-vectors-native-envelope` byte for byte, and `open_native_envelope(
object_json, log, me, provider, now_ms)` (feature `host`, host role: the
receiver's checks 1 to 6, `NativeVerdictInfo` `Open{plain_json, sender}`,
`Pending{device_id}`, `Refused{reason, evidence}`,
`RefusedAuthenticated{object_id, reason, device_id, closed}` with
`closed` a `NativeClosedData{task_id, workflow_id, expires_at}` or none,
`Unavailable{code, detail}`) runs its checks; neither ships. JS
(`software-keys`): `nativeMailSealTask`, `nativeMailSealStop` (`mail`
`{deviceId, hostId, createdAt, expiresAt}`, `stop` `{type: "cancel",
taskId}` or `{type: "interrupt", taskId, rollbackTaskId?}`), returning `{id, objectJson}`;
`nativeMailRecipient`, `nativeMailStanding` (any build);
`sealNativeEnvelopeWithIkm`, `openNativeEnvelope` (test builds).
`RelayAccept.native_mailbox` defaults to false (UniFFI), absent in JS.

### Mail between hosts (delegated host work; host role)

The `atem-envelope` a host sender seals to another host of the account (a
request or a cancel) and the `atem-result` the receiving host sends back,
a receipt (designs/messages-and-tasks.md §7): host-work-v1 §11.5, the
objects, seals, plaintexts, the receiver's checks and their verdicts. **Host
role only** (feature `host`, never in an app build, like `sign_seen`):
only an Atem host sends them, through the Rust core, not
the bindings, and an app never
holds a host's keys.
The bindings carry them so the Swift, Kotlin and WASM suites run
`r9-vectors-host-envelope` through the host's own code.

| call | effect |
|---|---|
| `seal_envelope(provider, host_key_id, fields, plain_json, recipient_enc)`, `seal_result(…)` | the object's wire JSON (canonical): `plain_json` (one plaintext shape, read by the receiver's own strict parse: no `null`, exactly its fields; its canonical form is what is sealed; within its bound) sealed to the recipient host's X25519 encryption key, whose `enc_kid` must be `fields.enc_kid` (`malformed` otherwise), and the body signed with the Ed25519 `host_key_id` (purpose `HostSigning`). `fields` is `MailFieldsData{account_id, genesis_hash, sender, recipient, enc_kid, id, created_at, expires_at, signed_at_head, item}`, its `item` an envelope's `MailItemData{kind, group_id}` (none for a result; designs/messages-and-tasks.md §4.1), its `sender` and `recipient` each a `MailHostData{host_id, host_trust_gen}` |
| `seal_envelope_with_ikm(…, ikm_e)`, `seal_result_with_ikm(…, ikm_e)` | the same with the ephemeral `DeriveKeyPair(ikm_e)`: the vectors' objects byte for byte (feature `test-vectors`) |
| `open_envelope(object_json, log, me, provider, now_ms)` | the receiver's checks 1 to 6 against its device list: `EnvelopeVerdictInfo` `Open{plain_json, sender}`, `Pending{host_id, host_trust_gen}`, `Refused{reason, evidence}`, `RefusedAuthenticated{object_id, reason, sender_host}` or `Unavailable{code, detail}`. `Pending` may also mean the object is sealed to a key this host made but hasn't applied yet (signed at a head beyond its own): judge it again after each device-list advance and each change of `me.keys`. `Refused` (any refusal before the copy is shown to be the sender's, signed and intact: steps 1 to 4, for example a bad signature or a sealed part its `sealed_hash` doesn't name) claims no id and is never reported; the ids `Open` and `RefusedAuthenticated` claim are the authenticated sender's, `(sender_host.host_id, id)`, and `RefusedAuthenticated.sender_host` is that sender, a `MailHostData{host_id, host_trust_gen}` (its `host_trust_gen` says which `add_host` key verified the copy; it is no part of the claim; named apart from `Open`'s `sender`, the principal string, so one field name has one type; the `sender` of host-work-v1 §11.5 and of the host-envelope vectors' `expect` is this field). `me` is `MailRecipientData{host_id, host_trust_gen, keys, generated}`: the host's own trust generation from its pairing (never one read from its device list), the keys it accepts now (`MailKeyData{key_id, enc_kid}`) and the `enc_kid` (16 hex) of every key it made in that generation, from its own record, each written durably before the key was handed out (design II.4.1); a key in `keys` counts as made, listed here or not (a key id in neither is refused `enc_key_not_accepted` even beyond its head, for good; one only in `generated` waits there) |
| `accept_result(object_json, log, me, outbox, provider, now_ms)` | the sending host's check of a receipt against its row `MailOutboxData{recipient, item_id}`: `ResultVerdictInfo` `Accepted{plain_json, sender}` (the receipt's canonical JSON), `NotDelivered{plain_json, sender, reason}` (kept as data, never delivered: the result of a host the list removed, `reason` `result not delivered: sender removed`, or of a current host no live group with `messaging` holds with this one, `result not delivered: no group with messaging holds both hosts`; designs/groups.md §6), and the same `Pending`, `Refused`, `RefusedAuthenticated`, `Unavailable` |

The verdict functions throw only for bytes that don't parse as a signed
object: for example not strict JSON (a duplicate key, a float, a `null`),
over 512 KiB, not an object, no `body` or `sig`, a `sig`, `enc` or `ct`
that isn't base64url, an unknown top-level field, a `kit_sig`, `enc`
without `ct`, a body without a known `type` or with `v` other than 1, an
array in a mail body, or a body over 4,096 bytes; or anything else the
signed-object parse refuses. The host refuses
those bytes too, under the SHA-256 of the bytes as fetched (host-work-v1
§11.5). Anything about a signed object's content is a verdict. JS: `sealEnvelope`, `sealResult`,
`sealEnvelopeWithIkm`, `sealResultWithIkm`, `openEnvelope`, `acceptResult`
with a `SoftwareKeyStore` (builds with `software-keys` and `host`), the
fields and records as camelCase objects (the receiver `{hostId,
hostTrustGen, keys: [{keyId, encKid}], generated: [encKid]}`), the verdicts
as `{type, …}` (an authenticated refusal's `senderHost` as `{hostId,
hostTrustGen}`).

### Encoding helpers

`canonical_json`, `encode_fields`, `hash_fields` (SHA-256 of `enc`),
`signing_input(label, payload)`, `verify_signature(key, label, payload, sig)`
(`label` a `SignLabelKind`, session-v1 R9.1's labels by name: `MembershipEntry`,
`RecoveryCosign`, `BrowserGrant`, `PushHint`, `Seen`, `ChannelHost`,
`ChannelClient`, `HostWorkControl`, `VerifierReport`, `SignerReport`,
`StationBinding`, `CredRow`, `CredManifest`, `ScopeDirectory`, `CredGrant`,
`HostLock`, `Custody`, `UnlockGrantV2`, `AccountStateV2`, `GrantV2`, `Command`),
`signed_object_info`, `verify_signed_object`, `enc_kid`,
`ed25519_public_to_x25519` (the kit's HPKE key; CryptoKit lacks it),
`check_public_key`.

### Prompt framing

The host renders every prompt around a task's sender text: a tag drawn after
the text is fixed, counted blocks and an escaping of the sender's lines that
could pass for Atem's own (`atem_client::session::framing`). A client never
renders a prompt. What it can use is how its text will be escaped and what a
task will cost in bytes. These four calls are in every package (JS:
camelCase, `framingEscape`, …; `FramingEscaped` is `{escaped, barsAdded}`):

| call | effect for the app |
|---|---|
| `framing_unicode_version()` | the Unicode version (`18.0.0`) of all the folding data (normalization, general categories, confusables, the lowercase mapping, White_Space). A build with other data would escape other lines, so the vectors pin it |
| `framing_escape(text)` | `FramingEscaped{escaped, bars_added}`: the text as it goes into a counted block, a `\|` in front of every line (a line ends at LF, CR, VT, FF, NEL, U+2028 or U+2029) that, after the `\|`s it already starts with, folds to Atem's marker `[atem`; nothing else changes (`escaped` is `bars_added` bytes longer). For a preview or a check of what the agent will be shown |
| `framing_folds_to_marker(line)` | whether one line folds to the marker (Cf removed, NFKC, lowercase, the UTS #39 skeleton, three forms; after leading white space). The line is taken as it is: the escaping tests it after the `\|`s it starts with, so strip those first to mirror it |
| `framing_checked_len(text, mark_json, context_json)` | a task's size for a **preflight**, before it is enqueued. It calls the shared `framing::checked_len`: the exact size of the framed text, mark and context blocks with the longest lines of Atem's any sender gets, and no screenshot lines (their room is the 4,096-byte attachment reserve). `mark_json` is a host-work `MarkTask` (`None`: no mark), `context_json` a JSON array of host-work `ContextSnapshot`s (`[]`: none): strict JSON of exactly those shapes, else `Invalid`: `not_strict_json` (not JSON, not strict, or over the 1 MiB the bindings parse) or `malformed` (strict JSON of another shape) |

`framing_checked_len` is a **size-only preflight**; the host stays
authoritative. It does not check a snapshot's digest against its text, an
id, a kind's use (a `result` snapshot is sized like any other) or any limit
but the size, and it takes the complete task, not a byte count: each snapshot
adds its own block (its kind, id, version, digest and provenance lines) and
its own escaping, so equal text bytes in different snapshots render to
different sizes (`framing-size-v1.json`).

The bound the result is compared with is 32,768 bytes, or 28,672 (32,768
minus the 4,096-byte attachment reserve, their screenshot lines being added
at dispatch) when the task has attachments or a mark. **A mark always has a
screenshot, so a mark's bound is 28,672, never 32,768**; a
sender that preflights a Chisel mark against 32,768 is told "fits" for
28,673 to 32,768 bytes and the host refuses it. Above 32,768 the value is
only a lower bound, since once the raw bytes alone are over it nothing is
escaped. The host makes the same calculation (`framing::checked_len`, through
`WorkTask::checked_len`) when it checks a task (`WorkTask::valid`: at most
four screenshots, a mark's among them). JS returns a number.

**Rendering is vectors-only.** `framing_render_for_vectors(input_json,
tag_bits)` exists only with the `test-vectors` feature (the conformance builds)
and is never in a shipped package: it renders the vectors' prompts with a
chosen tag so the Swift, Kotlin and JS suites compare them byte for byte
(`tag_bits`: `UInt64`, Kotlin `ULong`, JS a `BigInt`; the tag is its low 60
bits, 12 Crockford base32 characters). A client that rendered a prompt
itself would draw its tag before the text was fixed, which the framing exists
to prevent. The package checks look for it in the WASM package's files (and
`framingRenderForVectors` must be `undefined` on its packaged Node build), in
the generated Kotlin and Swift sources, and in the Android libraries' dynamic
symbols (`scripts/check-atem-client-packages.sh`, the Apple check and the
workflow's macOS grep); the JVM `.so` and the Apple static libraries are not
symbol-scanned (the scripts build them without the `test-vectors` feature).
What the core refuses to render (a line of Atem's that isn't one line, a
snapshot that doesn't match its digest) is `Invalid` `malformed`.

Its input's `header` has the `kind` `task`, `result` (a principal and its
session) or `host_result`: another host's reply (host-work-v1 §11.5, "The
delivery"), `{kind, task_id, sender}`, rendered `Result of task <task_id> from
host:<host_id>, as data, not the owner's instruction`. It names no session: a
`host_result` header with a `session` is refused. The shared core refuses the
rest of what another host's reply never is: a `sender` that isn't a
`host:<host_id>` principal the device list's grammar allows, `snapshots`
`read_back` (its context is the replying host's own), a `closing` (a delivered
result has no closing line: only a task's prompt has one, `answer`), a `mark` or
`screenshots`. Each is `Invalid` `malformed`. Vectors:
`fixtures/host-work/framing-host-result-v1.json`.

### Pairing ceremony

`verify_commit_host_trust_gen(message_json)` (JS `verifyCommitHostTrustGen`)
reads `verifyCommit.host_trust_gen` as §R9.2 requires: strict JSON, a JSON
integer 1 ≤ n ≤ 2^53−1, present. It fails `Invalid{code}` with `malformed`,
`not_verify_commit`, `absent` or `out_of_range`; answer `verifyAbort`.
Astation must read the field with this function, never by decoding it
itself: Swift's `JSONDecoder` accepts `3.0` and `3e0` as an `Int`, which
the contract refuses (vectors `r9-vectors-pairing`).

## 3. The KeyProvider contract and signing purposes

```text
trait AppKeyProvider (Swift protocol / Kotlin interface):
  public_key(key_id) -> PublicKeyData{alg, raw}
  sign(SignRequest{key_id, purpose, fresh_confirmation, label, input, body_json}) -> bytes
  x25519(key_id, peer) -> 32 bytes
  hpke_open(key_id, enc, ct, info, aad) -> plaintext
errors: ProviderError.Cancelled{reason} | UnknownKey | OpenFailed | Failed{reason}
```

- **`ProviderError.OpenFailed`.** From `hpke_open` only, when the seal doesn't
  open under the key: the AEAD refuses the ciphertext (CryptoKit's
  authentication failure, the JDK's `AEADBadTagException`), or `enc` isn't a
  valid X25519 public key. The core reads it as the seal's own failure
  (`open_failed`), as it reads `UnknownKey` as `unknown_key`, and the host
  refuses the object as the sender's doing. Any other failure (a missing or
  locked key, a cancelled prompt, the provider's own fault) is `Failed` or
  `Cancelled`: the host decides nothing and tries again later (`Unavailable`). A
  provider that reports a failed open another way only delays that refusal to
  the object's expiry. `SoftwareKeyStore` returns it for exactly those cases.
  WASM has no foreign provider (JS passes a `SoftwareKeyStore`), so there a
  failed open is the core's `open_failed` code already, as `unknown_key` is.

- **Formats.** P-256: public key SEC1 uncompressed (65 bytes); signature
  ECDSA over SHA-256 of `input`, 64-byte `r‖s`, either S (the core
  normalizes to low S and verifies it before use). Ed25519: 32-byte public
  key, signature over `input`. X25519: 32-byte keys; `x25519` returns the
  raw shared secret (the core refuses all-zero). HPKE: RFC 9180 base mode,
  DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (CryptoKit
  `HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly`, macOS 14 / iOS 17; Tink
  on Android).
- **Purposes** (`SignRequest.purpose`, derived by the binding from the
  signing label and, for entries, the body's `action`):

  | purpose | what is signed | confirmation (R9.6) |
  |---|---|---|
  | `Channel` | `sig_c` over the transcript (`body_json` none) | may reuse one owner confirmation ≤ 5 min; cleared on lock and background; none for the automatic unlock's channel (R9.6 rule 3) |
  | `NativeMail` | a native envelope (`atem-native-envelope`, §2 "A phone's native mail"): a task or a stop of one for a host's native mailbox; `body_json` the envelope's body (the plaintext is sealed: show what the app composed) | R9.6 rule 3's routine class, as `Channel` (sending a task through the mailbox is the same act as over a channel): one owner confirmation reused ≤ 5 min, cleared on lock and background; in the foreground only, never in a notification extension; a resend is the same bytes and never signs (offline-tasks.md §1.3) |
  | `Genesis` | the account's first entry | fresh, bound to `body_json` |
  | `Enroll` | `add` | fresh |
  | `Remove` | `remove` | fresh |
  | `Roles` | `set_roles` | fresh |
  | `Host` | `add_host`, `remove_host` | fresh |
  | `Group` | `group_set`, `group_remove`: a group, which hosts it holds and whether their agents may message each other (show the name, the address, the hosts and `messaging`, or the removal) | fresh; one confirmation may cover a group's batch, the `host_enc_key` entries its hosts lack, then its `group_set` (session-v1 R9.6 rule 4) |
  | `HostEncKey` | `host_enc_key`: install the encryption key a host vouched for, which other hosts seal mail to (show the host, its trust generation, the key's `enc_kid` and `retire_previous`) | fresh |
  | `ControlRecord` | a native manager's control record (`signer` `member:<device_id>`): `revoke` or `interrupt_running` of a service (show the principal, the action and `interrupt_running`) | fresh |
  | `ServiceControl` | a control record signed with the principal's own service key (`signer` equal to a `service:` principal): the Station that hosts the integration signs it on its own, from the Portal's feed (§9) | none; never asked of a native member's key (refuse it: such a signature would never verify) |
  | `Recovery` | `recovery_add`, `recovery_approve`, `recovery_veto` | fresh |
  | `Kit` | `set_recovery_key`, the current kit's co-signature | fresh |
  | `KeyBackup` | `k_backup` | fresh (a manager entry like the others) |
  | `BrowserGrant` | a browser grant | fresh |
  | `HostSigning` | `sig_h`, push hints, seens, a host's `enc_sig` | never asked of a client |
  | `VerifierReport` | a member's signed verifier report (`atem-verifier-report`, §2 "A member's signed verifier report"): read-only reporting of this core's verifier, the body built by the core | none, and never a prompt: first check that `label` is `atem-verifier-report-v1`, then sign only with a key that needs no interaction, else `Cancelled` (the slot stays unconfirmed); never sign another label without its prompt |
  | `SignerReport` | a native manager's signed report of its control-record signing journal (`atem-signer-report`, §2 "A manager's signed signer report"), for a Station recovering from a rollback; the body built by the core from your journal's bodies (show the plan, the origin, the counts, and that the barrier holds this device's stops of the plan until it ends) | fresh |
  | `StationBinding` | a native manager's Station binding proof (`atem-station-binding`, §2 "A manager's Station binding proof"): it decides which Agora.Build account's state controls whether a Station serves this account's hosts; the body is the Station's challenge, checked by the core (show the Station, the action, the R9 account, the Agora.Build account in `subject`, for a transfer the old owner too, and that line) | fresh, every time: never the 5-minute reuse |
  | `Credentials` | a manager's account Credentials statement (`atem-cred-row-v1`, `atem-cred-manifest-v1`, `atem-scope-directory-v1`, `atem-cred-grant-v1`, §2 "Account Credentials"), signed over its fields by a current manager's P-256 key; no `body_json` (show the request's `statement()` and what the app knows: the scope, the names, what changes; for a grant, the host and the scope); one confirmation may cover one write's statements | fresh, every time: never a cached approval |
  | `CredentialsRoutine` | a statement of a credentials commit the core found routine (§2 "Account Credentials", credentials.md "The two kinds"): a connection's new secret in the same scopes (no MCP server's, its public fields and its sessions as committed), ended sessions taken from a `sessions` row, connections' entries with no scope added to the list of names, a tick of the agent tools or an MCP server's `off`, and nothing else; the same labels and input as `Credentials`, no `body_json`. Asked only by `CredCommit.sign_requests()` and `sign_cred_commit`, never chosen by the app | routine: no confirmation; the Mac signs it in the background, a phone while Astation is in the foreground |
  | `HostLock` | a manager's host lock statement that moves a flag toward access (`atem-host-lock-v1`, §2 "The host lock statement"): `locked` cleared (a host locked by hand unlocked) or `auto` set (automatic unlock allowed again), or any statement but `locked` set with `auto` clear after a previous statement that can't be checked, signed over its fields by a current manager's P-256 key; no `body_json` (show the request's `statement()`: the host and what changes) | fresh, every time: never a cached approval |
  | `HostLockRoutine` | a host lock statement the core found routine: `locked` set, `auto` cleared, or both flags as the host's previous statement had them (after a previous statement that can't be checked, only `locked` set with `auto` clear); the same label and input as `HostLock`, no `body_json`. Asked only by `HostLockRequest.sign_request()` and `sign_host_lock`, never chosen by the app | routine: no confirmation; the Mac signs it in the background, a phone while Astation is in the foreground |
  | `UnlockGrant` | a custodian's unlock grant (`atem-unlock-grant-v2`, §2 "Unlock custody (#234)"): one host's storage key released to one unlock request, signed over its fields by the custodian's P-256 `auth_key`; `body_json` always present (refuse an `UnlockGrant` request without it): the statement's fields, `confirmations` (`["fresh"]`, or `["fresh","stale_key"]`) and for a copy beyond W `stale_key{days, host, date}`. Ask each confirmation in order and sign only once each was given: the stale-key one is distinct, after the first, states the key's age in days, the host and the date (normative; the wording is the app's: "If <host> was used after <date>, deny and reset it"), never remembered, batched or reused | fresh, every time: never the 5-minute reuse, never in the background or a notification extension |
  | `UnlockGrantRoutine` | an unlock grant `unlock_check_request_auto` released (§2 "Credential requests, lock states and automatic unlock"): the same label, input and `body_json` as `UnlockGrant`, its `confirmations` empty. Asked only by `UnlockGrantRequest.sign_request()` and `sign_unlock_grant` for an `AutoRelease` verdict, never chosen by the app | routine: no confirmation; the Mac signs it in the background, its screen locked too, a phone while Astation is in the foreground |
  | `KeyState` | a manager's `atem-account-state-v2` (§2 "K rotation v2 (#234)"): `enabling` starts a kid's migration on every host, `on` finishes it; signed over its fields by the manager's P-256 `auth_key`; no `body_json` (the statement isn't JSON): the kid and the mode are `KeyStatementRequest.statement()` | routine: no confirmation; the Mac signs it in the background, a phone while Astation is in the foreground |
  | `KeyGrant` | a manager's `atem-grant-v2`: one listed kid's `K` sealed to one host's device key, answering its `key_needed` hint over its channel; no `body_json`: show the host and the kid from `statement()` | routine: it hands a key the account already shares to a host the device list holds current, so the Mac signs it in the background, a phone while Astation is in the foreground |
  | `Command` | a shell command of the owner's, a `!` command of the chat too, or turning commands on at a host (`atem-command-v1`, §2 "Commands of the owner"), signed over its fields by this device's P-256 `auth_key`; no `body_json`: show `statement()`, or read `input` with `command_statement_read`. Show the whole text on a page of the app's own; the system's window shows only its start | fresh, every time: never the 5-minute reuse |

  `fresh_confirmation` is true for every purpose but `Channel`,
  `NativeMail`, `HostSigning`, `ServiceControl`, `VerifierReport`,
  `CredentialsRoutine`, `HostLockRoutine`, `UnlockGrantRoutine`, `KeyState` and
  `KeyGrant`. A control record's purpose comes from
  the signer its body names, never from the key asked. A fresh confirmation covers exactly `body_json` (show the
  account, head and seq, applicant keys, roles, scope, expiry); a changed
  body needs a new one; never in the background or a notification
  extension. Managers' keys need owner authentication (biometrics with the
  passcode fallback), which the app asks for, not the key itself: a purpose
  that needs no confirmation signs without a prompt (R9.6 rule 2).
- **Cancel.** Return `ProviderError.Cancelled`: nothing is sent; the call
  fails with `Channel{code: signing_failed}` (handshake), `Report{code:
  signing_failed}` (a verifier or signer report) or `Publish{code: sign}` /
  `Invalid{code: provider_error}`.
- **Asynchronous signers** (WebCrypto, or an app whose owner-auth prompt
  must not block a thread): `on_accept_deferred` returns the
  `SignRequest`; sign `input` and call `finish_with_signature(signature,
  now)` within the 10 s step. The signature is normalized and verified
  with the identity's own key before anything is sent: the member's
  `auth_key` in the client's verified log, or the grant's `browser_key`
  (a device missing from its own log is refused `Request{this device is
  not in the verified log}` at `on_accept`). Browsers do this with a
  non-extractable WebCrypto P-256 key:

  ```js
  const keyPair = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, false, ["sign"]);
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", keyPair.publicKey));
  const req = conn.onAcceptDeferred(acceptFrame, log, now());
  const sig = new Uint8Array(await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, keyPair.privateKey, req.input));
  socket.send(conn.finishWithSignature(sig, now()));
  ```
- **Bots** (`service` principals; R9.6 rule 5) hold a software key from
  their own secret store: feature `software-keys` exports
  `SoftwareKeyStore` (`insert_p256`, `insert_ed25519`, `insert_x25519`,
  `generate`; `provider()` in Swift/Kotlin, passed directly in JS). Never
  for a native member's keys; not in the shipped app artifacts.

## 4. Errors

`AtemError` (Swift `AtemError`, Kotlin `AtemException`, JS a thrown
`Error` with `kind`, `code`, `detail` and the variant's fields):

| variant | `code` (stable) |
|---|---|
| `Invalid{code, detail}` | the crate's: `not_strict_json`, `not_canonical`, `too_large`, `null_value`, `malformed`, `unknown_type`, `array_not_canonical`, `kit_sig_missing`, `kit_sig_unexpected`, `bad_key`, `weak_key`, `wrong_alg`, `high_s`, `bad_signature`, `zero_shared_secret`, `open_failed`, `backup_invalid`, `kit_tag_mismatch`, `genesis_mismatch`, `unknown_key`, `provider_error`; `not_canonical` also for a caller's integer above 2^53 − 1 (a time, a version) that would enter a signed body; `malformed` for a `HostClock` time above 2^53 − 1; for a control record its parse refuses (§9), also `wrong_type`, `unknown_field`, `field_not_allowed` (`detail` names the field); for a copy `check_resigned_copy` refuses (§9 "The copy check"), also `not_a_stop`, `original_invalid`, `copy_invalid`, `same_record_id`, `intent_mismatch`, `feed_mismatch` (`detail` exactly what the refusal names: the first field that differs, the copy's verdict) |
| `Membership{code, detail, index}` | `membership_invalid`; `detail` the verifier's (`bad_signature`, `gap`, `signer_not_manager`, `blob_version_not_increasing`, `kit_sig_missing`, …); `index` into what was passed |
| `Channel{code, detail}` | `handshake_failed`, `stale_target`, `account_frozen`, `busy` (also as the host's clear, advisory error before the channel opens), `unknown_host`, `record_rejected`, `limit`, `too_large`, `closed`, `signing_failed`, `invalid_hello`, `cannot_carry` (a divergence deeper than any carriage) |
| `Refused{code, detail, error_json, next}` | the host's session error code (`unauthorized`, `membership_invalid`, `membership_incomplete`, `recovery_pending`, `account_frozen`, `unsupported_version`, `busy`, …) |
| `BadWelcome{check}` | `bad_welcome` (`check`: `revision`, `re`, `channel_id`, `principal`, `account_id`, `host`, `head`) |
| `Request{detail}` | `request` (`unknown session`, `no lease`, `too many requests in flight`, `not attached`, …) |
| `Restore{code, detail}` | `kit_tag_mismatch`, `genesis_mismatch`, `membership_invalid`, `no_host_reachable`, `log_behind_host`, `kit_not_current`, `no_backup`, `backup_hash_mismatch`, `backup_invalid` |
| `Publish{code, detail}` | `outstanding` (also: another publisher or writer of this device holds a prepared body), `not_on_head`, `nothing_prepared`, `sign` |
| `Push{code, detail}` | `malformed`, `binding`, `bad_signature`, `invalid_times`, `skew`, `stale`, `bad_sealed`, `duplicate` |
| `Stored{code, detail}` | a stored snapshot didn't load. `MembershipLog::from_stored`: `too_large` (over 16 MiB), `malformed` (not strict JSON, not an object, no `v`, no `account_id`/`genesis_hash`), `unsupported_version` (a `v` other than 1), `account_mismatch`, `genesis_mismatch` (the snapshot's are not the caller's anchors), `stored_invalid` (the shared verifier refused it, or it isn't exactly `stored_json()`'s form); a malformed anchor argument is `Invalid`. `ControlStateHandle::from_json` (§9): `too_large` (over 64 MiB), `malformed` (not strict JSON, not an object, no `v`, an `account_id` or `genesis_hash` missing or not readable: such a header names no list), `unsupported_version` (a `v` other than 2), `account_mismatch`, `genesis_mismatch` (a well-formed header naming another device list: delete the state and start with `new`), `stored_invalid` (the state's own rules refuse it, or it isn't exactly `to_json()`'s form). `control_state_from_parts` (§9): `too_large` (over 64 MiB in all), `malformed` (a part that isn't strict JSON), `stored_invalid` (a principal given twice; a part of this list its rules refuse, that isn't exactly `part()`'s form, or whose principal is no principal; a part whose device list can't be read); never `account_mismatch` or `genesis_mismatch` (another list's parts are reported in `foreign`) |
| `Report{code, detail}` | a member's verifier report, its challenge or its build refused: `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `signer_expired`, `bad_signature`, `stale_log`, `fork`, `signer_mismatch`, `slot_mismatch`, `challenge_mismatch`, `expired` (the verifier's order); the reporter's `origin_mismatch` and `signing_failed` (JS `kind: "report"`). A manager's signer report (§2 "A manager's signed signer report") adds `not_a_manager`, `recovery_mismatch`, `records_mismatch` and `processes_mismatch` (its roster), in its own order. A manager's Station binding proof (§2 "A manager's Station binding proof") uses `malformed`, `frozen`, `wrong_account`, `unknown_signer`, `not_a_manager`, `bad_signature`, `stale_log`, `fork`, `challenge_mismatch`, `expired` in its verifier's order, and its builder adds `origin_mismatch`, `signer_mismatch` and `binding_mismatch` |
| `Credential{code, detail}` | an account Credentials statement, value, grant, floor or read refused (§2 "Account Credentials"): the reader's classes in its order, `malformed`, `list_frozen` (exit 5), `signer_unknown`, `signer_not_manager`, `signer_not_p256`, `bad_signature`, `mismatch`; a read's `no_grant` and `not_listed`; a manager's `signer_mismatch`, `counter_refused`, `too_large`, `signing_failed`; `detail` the reason in the vectors' words; `cred_refusal_exit(code)` its `atem cred get` exit code (JS `kind: "credential"`) |
| `Custody{code, detail, denied}` | unlock custody refused (§2 "Unlock custody (#234)"): a custodian's read and the bridge (`malformed`, `binding`, `list_behind`, `host_not_current`, `host_trust_gen_not_current`, `bad_signature`, `head_mismatch`, `not_for_this_device`, `not_a_custodian`, `not_for_this_key`, `bad_sealed`, `created_in_future`, `stale`, `conflict`, `open_failed`, `key_check_mismatch`, and `unavailable`: the key store failed, nothing decided); a custodian's checks of an unlock request and its grant's builder (`not_a_custodian`, `bad_request`, `no_custody`, `storage_kid_not_current`, `time`, `copy_too_old`), each with `denied`, the `UnlockDenied` to answer with as it is; the host's check of a grant (`malformed`, `signer_unknown`, `signer_not_p256`, `signer_not_custodian`, `bad_signature`, `mismatch`, `open_failed`); a grant's signing (`cancelled`: the owner declined, answer nothing; `signing_failed`: the provider failed; `confirmations`, `bad_signature`); `denied` none but for a custodian's refusal (JS `kind: "custody"` with `denied`) |
| `Keys{code, detail}` | K rotation v2 refused (§2 "K rotation v2 (#234)"): a statement, grant, report or `host.keys` message read or judged (a reader given JSON that isn't strict answers `Invalid{not_strict_json}` first, as every reader of the bindings does; `Keys{malformed}` is a shape it refuses), in the host's order (`malformed`, `signer_unknown`, `signer_not_p256`, `signer_not_manager`, `bad_signature`, `mismatch`, `kid_not_listed`, `not_current_kid`, `locked`, `open_failed`, `key_conflict`; `signer_unknown`, `kid_not_listed` and `locked` are what a host keeps pending), a manager's builder refusing before any signature as a host would at the signer's head, and the signer's `signing_failed` (the provider declined or failed); `detail` the reason (JS `kind: "keys"`) |
| `Field{code, detail}` | a field sealed under the account key (§2 "The field seal and a group's repos document"): an open's, in its order, `malformed`, `unavailable_kid` (the text is under another kid), `invalid` (not base64), `too_short`, `auth_failed`; a seal's `bad_kid`, `seal_failed`; `bad_key` (not 32 bytes); a reseal's `key_conflict` (one kid with two keys); `group_repos_open`'s `too_long`; `bad_row`, a memory, skill or vault row that is malformed (§2 "Memory, skill and vault rows") (JS `kind: "field"`) |
| `Repos{code, detail}` | a group's repos document refused (the same section): `digest_mismatch`, `malformed` (the builder's only code; in a reader, not strict JSON or no integer `v`, and in version 1 a field outside its rule), `unsupported_version` (any other integer `v`), `wrong_group`; `detail` the reason in the vectors' words (JS `kind: "repos"`) |
| `State{detail}` | `state` (a call out of order: `already started`, `not waiting for accept`, `no signature pending`, …; or the object changed while the provider was signing) |

`detail` is for logs and may change; branch on the variant and `code`.

## 5. Threading

- Every object is thread-safe (an internal lock held only for the call)
  and can be used from several threads at once: `MembershipLog`,
  `ClientConnection`, `EntryPublisher`, `KBackupWriter`, `RestoreSession`,
  `PushHint`, `PushHintBook`, `RecoveryKitHandle`, `ControlStateHandle`
  (which never changes: `apply` returns the next state as a new handle),
  and the immutable handles `CustodyCheckedCopy`, `CheckedUnlockRequest`,
  `UnlockGrantRequest`, `UnlockCheckedGrant` and `UnlockHint`.
  Records are values.
- **No binding lock is held while the app's provider runs.** The calls
  that sign (`ClientConnection::on_accept`, `EntryPublisher::sign`,
  `KBackupWriter::sign`, `issue_browser_grant`, `PushHint::open`) do their
  work under the lock, release it, call the provider, then take the lock
  again to apply the result. So a provider waiting on an owner-auth prompt
  doesn't block a UI thread reading the log, the registry or a writer's
  step, and a provider may call any binding object. If the object moved
  meanwhile (another thread answered the same step), the call fails with
  `AtemError::State` ("… changed while the provider was signing") and
  nothing is applied.
- Provider callbacks run synchronously on the thread that called the
  binding. Call the binding off the main thread (a provider may block on a
  biometric prompt), or use the deferred handshake.
- One outstanding append per device (§R9.4 rule 5): within the process, a
  second `EntryPublisher` or `KBackupWriter` for the same account and
  signer is refused `Publish{code: outstanding}` while one holds a prepared
  body (the claim ends when the relay answered, at `Done`/`Failed`, or when
  the object is freed). Across restarts, use the saved state.
- One `ClientConnection` per virtual channel (§R9.7a); feed its frames
  in order. Several connections may share one network connection to the
  router; each has its own channel, keys and attachment.
- WASM is single-threaded; nothing blocks inside the binding.

## 6. Data conventions

- Hashes and genesis hashes: lowercase hex. Keys: raw bytes with their
  `alg`. Signed objects, entries, grants, hints, envelopes: JSON text
  (strict on input; canonical on output). Times: ms.
- Swift: `Data`, `UInt64`. Kotlin: `ByteArray`, `ULong`
  (`1793264001000uL`). JS: `Uint8Array`, numbers (all r9 times are below
  2^53), records as plain objects with camelCase fields, enums with data as
  `{type: "<snake_case>", …}`, unit enums as strings; an absent value is
  `null` inside an object and `undefined` as a plain return. JS takes
  records such as the clock as objects (`{wallMs, monoMs, bootId}`) and
  enum values as strings (`"p256"`, `"client"`, `"mobile"`).
- `ClientConnection.disconnect()` closes the channel: its keys are wiped
  and the app closes that virtual channel only (the router sends Atem the
  envelope's `close` for its handle); the shared link and other clients'
  channels stay, and Atem fences only that channel's attachment (Swift/Kotlin
  objects also have the generated `close()`/`destroy()` that free the
  Rust object).

## 7. Building and consuming

Feature flags of `atem-client-ffi`:

| feature | |
|---|---|
| `uniffi` (default) | the Swift/Kotlin scaffolding |
| `bindgen` | the `uniffi-bindgen` binary (library mode) |
| `wasm` | the wasm-bindgen surface (`--no-default-features --features wasm`) |
| `software-keys` | `SoftwareKeyStore` (bots, tests) |
| `test-vectors` | raw primitive verification and `framing_render_for_vectors`, for the vectors (implies `software-keys`) |
| `host` | host-role functions and types (`sign_seen`, `admit_carrier`, `AdmissionInfo`, and host mail: `seal_envelope`, `seal_result`, `open_envelope`, `accept_result` and their records), for the conformance and host-side tests |

Shipped artifacts use the defaults only (`wasm` alone for JS); the
conformance builds add `software-keys,test-vectors,host`.

- **Apple:** `scripts/package-atem-client-apple.sh <version> <out>` →
  `<out>/AtemClient` (SwiftPM: `Package.swift`, `Sources/AtemClient/atem_client_ffi.swift`,
  `atem_client_ffiFFI.xcframework`), `atem-client-<version>-apple-swiftpm.zip`,
  the C header and `SHA256SUMS`. Add the package (local path, or the
  unzipped release asset) and `import AtemClient`. Platforms: macOS 14,
  iOS 17 (CryptoKit HPKE).
- **Android:** `ANDROID_NDK_HOME=<ndk> scripts/package-atem-client-bindings.sh
  <version> <out> android` (Linux x86_64; `rustup target add
  aarch64-linux-android armv7-linux-androideabi x86_64-linux-android`)
  links the release cdylib for arm64-v8a, armeabi-v7a and x86_64 with the
  NDK's clang (`ANDROID_API`, default 24) and `-z max-page-size=16384`,
  checks each library's ELF class, machine and 16 KB LOAD alignment, and
  zips them with the generated Kotlin. In the app: the `.so` files under
  `src/main/jniLibs/<abi>/`, the Kotlin in its sources, and
  `net.java.dev.jna:jna:5.19.1@aar`.
- **JVM:** generate Kotlin with `cargo run -p atem-client-ffi --features
  bindgen --bin uniffi-bindgen -- generate --library <host lib> --language
  kotlin --out-dir <dir>` and use it with the JNA jar.
- **WASM:** `rustup target add wasm32-unknown-unknown`; `cargo build -p
  atem-client-ffi --target wasm32-unknown-unknown --release
  --no-default-features --features wasm`; `wasm-bindgen --target web` (or
  `nodejs`, `bundler`) with wasm-bindgen-cli 0.2.101 exactly.

### Getting the packages (CI artifacts)

Every run of `.github/workflows/atem-client-bindings.yml` (pushes to main
and pull requests touching atem-client, atem-client-ffi, the fixtures or
these scripts, and manual runs) uploads the production packages as
workflow artifacts. They are built with the default features only (`wasm`
alone for JS): no `software-keys`, `test-vectors` or `host` code is in
them. Nothing is published to a registry. Every package is built from the
commit under review: a pull request's **head** commit (the workflow checks
it out explicitly, never GitHub's synthetic merge of the PR into main), or
the pushed commit on main. `<version>` is the crate version and that
commit's first 12 hex digits (`0.1.0-5e14c29c8f6a`). CI fails unless every
package's pin names exactly that commit with `tree_dirty: false`.

| artifact | built on | files |
|---|---|---|
| `atem-client-apple-swiftpm-<version>` | macos-latest (`scripts/package-atem-client-apple.sh`) | `atem-client-<version>-apple-swiftpm.zip` (the SwiftPM package `AtemClient` with `atem_client_ffiFFI.xcframework`), `atem-client-<version>-atem_client_ffiFFI.h`, `-SOURCE.json`, `-SHA256SUMS.txt` |
| `atem-client-wasm-<version>` | ubuntu-latest (`scripts/package-atem-client-bindings.sh … wasm`) | `atem-client-<version>-wasm.tar.gz` (`atem-client-wasm/{web,nodejs,bundler}/`: `atem_client_ffi.js`, `atem_client_ffi_bg.wasm`, `.d.ts`), `-SOURCE.json`, `-SHA256SUMS.txt` |
| `atem-client-kotlin-jvm-linux-x86-64-<version>` | ubuntu-latest (`… kotlin`) | `atem-client-<version>-kotlin-jvm-linux-x86-64.tar.gz` (`src/uniffi/atem_client_ffi/atem_client_ffi.kt`, `linux-x86-64/libatem_client_ffi.so`, `atem-client-ffi-<version>.jar`: the compiled bindings with the library inside, for JNA on a Linux JVM), `-SOURCE.json`, `-SHA256SUMS.txt` |
| `atem-client-android-<version>` | ubuntu-latest, NDK r28c `28.2.13676358` (`… android`) | `atem-client-<version>-android.zip` (`atem-client-android/jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libatem_client_ffi.so`: minSdk 24, LOAD segments 16 KB aligned; `kotlin/uniffi/atem_client_ffi/atem_client_ffi.kt`, the same source as the JVM package; `README.txt`), `-SOURCE.json`, `-SHA256SUMS.txt` |

CI checks the Android libraries the way `scripts/check-atem-client-packages.sh`
does after a download: each ABI's ELF class and machine, every LOAD
segment aligned to 16 KB, the UniFFI exports present and no test-only or
host-role symbol. They are not run on a device or emulator in CI.

`atem-client-<version>-SOURCE.json` is the source pin: `commit` (full SHA)
and `tree_dirty`, `crates` (`atem-client`, `atem-client-ffi`, and
`uniffi`, `wasm-bindgen` from `Cargo.lock`), `features`, and `toolchain`
(`rustc`, `cargo`, and per package `wasm-bindgen-cli`, `kotlinc`, `jna`,
`android-ndk`, `xcodebuild`, `swift`).

To take one (`gh` with read access to the repository; artifacts expire
after GitHub's retention, 90 days). `<sha>` is the full commit you were
asked to integrate (a PR's head, e.g. `gh pr view 89 -R
Agora-Build/Atem --json headRefOid -q .headRefOid`):

```sh
gh run list -R Agora-Build/Atem -w atem-client-bindings -c <sha> -L 5   # runs of exactly that commit
gh run download <run-id> -R Agora-Build/Atem -n atem-client-wasm-<version> -D atem-client-wasm
cd atem-client-wasm
shasum -a 256 -c atem-client-<version>-SHA256SUMS.txt        # every file: OK
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); assert p["commit"] == sys.argv[2] and p["tree_dirty"] is False, p; print("pin ok")' \
  atem-client-<version>-SOURCE.json <sha>
```

Only then unpack (`unzip` / `tar xzf`) and use it. A mismatching sum, a
pin naming another commit (for instance a merge commit) or `tree_dirty:
true` means the download is not the build you asked for: don't use it.
`EXPECT_COMMIT=<sha> scripts/check-atem-client-packages.sh <version> <dir>`
is what CI runs on the Linux packages (sums, the pin's commit and clean
tree, every shipped vectors file and acknowledgment fixture listed in the
sums and the same bytes as the repository's, no test-only or
host-role export (the framing's vectors-only rendering included), the
packaged framing vectors through the Node build, and one call through the JVM
jar); it can be run on a download the same way.

## 8. Tests

`scripts/check-atem-client-bindings.sh [kotlin] [wasm] [swift] [e2e]`
(toolchains passed in: `KOTLINC`, `JNA_JAR`, `JAVA`, `NODE`,
`WASM_BINDGEN`); CI: `.github/workflows/atem-client-bindings.yml` (Linux:
Rust, Kotlin, WASM, end to end; macOS: Swift, the package dry run).

- **Conformance** (256 checks in JS, 258 in Kotlin and in Swift: the same 256
  in each language, plus two in Kotlin and Swift, whose provider sees the
  signing request and so the purposes of the three device-list actions and
  of control records; five of each language's are the verifier reports',
  five the signer reports': the challenges, the reports, the builder,
  the immutable request's finishes and the synchronous signer, and six the
  Station binding's: Astation's examples, the challenges, the proofs, the
  builder, the immutable request's finishes and the synchronous signer; over `designs/protocol/fixtures/r9-vectors-*.json`,
  the acknowledgment fixtures `r9-control-ack-*.json`, atem-client's own
  `crates/atem-client/vectors/r9-svc-fingerprint.json` and the framing vectors
  `designs/protocol/fixtures/host-work/{prompt-framing-v1,framing-size-v1,framing-host-result-v1}.json`
  and `requests-v1.json`'s `result_ids` and `answers` cases,
  five checks for the framing: the Unicode version, escape cases and marker check; the rendered
  prompts byte for byte and every tag of the vectors; the host-result header's prompts byte
  for byte, their first line from the input's own fields, the inputs never rendered and the
  size against the worst case; the size section; every
  size case with its complete inputs, and the shapes the preflight refuses):
  `bindings/kotlin/Conformance.kt`
  (with a Kotlin `AppKeyProvider` on the JDK's crypto: P-256 signing, HPKE
  open), `bindings/js/conformance.mjs`, `bindings/swift/Tests/AtemClientTests/ConformanceTests.swift`
  (with a CryptoKit `AppKeyProvider`).
- **Unlock custody** (`tests/custody.rs` and `tests/unlock_hints.rs` in
  the FFI, `tests/custody.rs`, `tests/custody_unlock.rs` and
  `tests/unlock_carrier.rs` in the core; thirteen conformance checks per
  language, of the 256 and 258 above): `custody/custody-v1.json`'s
  custodians at every head, objects (each derived value; the malformed
  ones refused), reads in the two phases (the JDK's and CryptoKit's HPKE
  open between them; JS hands the vector's key) and through the provider,
  bridges, Station sequences with the deletions, request checks with their
  denials, release logs, grants and grant checks, a custodian's grant
  (purpose `UnlockGrant`, `finish` after the prompt, the vector's grant from
  its `ikm_e`), the file's own `unlock_hints` (both verifiers at head 7,
  opened by their custodians, kept by a book); `r9-vectors-station-calls`'
  `custody` frames;
  `r9-vectors-push-hint`'s unlock hints (both verifiers, open, acks, the 33
  refusals with the book, sequences, other kinds) and ops (every message
  read or refused, the resend digests).
- **K rotation v2** (`tests/account_key.rs` in the FFI,
  `tests/account_key.rs` and `tests/key_carrier.rs` in the core; eight
  conformance checks per language, of the 256 and 258 above):
  `keys/keys-v1.json`'s order at each head; a manager's states (purpose
  `KeyState`, routine, the vectors' bytes) and grants (purpose `KeyGrant`, routine: a fresh
  one names this host and kid, the vectors' ephemeral gives the vectors'
  bytes; Kotlin signs a state with the JDK's provider
  and checks it with `key_check_state`, Swift and JS sign through the Rust
  software store, and each finishes with the vectors' signatures for the
  bytes; no suite opens a fresh grant, the FFI's Rust tests do); the
  builders' refusals before signing; every state judged at every head;
  the `host.keys` messages read or refused; the migration reports; and
  `r9-vectors-push-hint`'s `key_needed` hints (both verifiers, open, acks,
  the 31 refusals with the book, sequences, other kinds).
- **The field seal and repos documents** (`tests/group_repos.rs` in the
  core and the FFI; five conformance checks per language, of the 256 and 258
  above): `groups/group-repos-v1.json`'s field seals both ways, the
  fields that don't open, the remotes' keys, the documents built, read, hashed, sealed and
  opened, the ones the builder and the reader refuse, and the acceptance in
  its order.
- **Memory, skill and vault rows** (`tests/rows.rs` in the core and the FFI;
  five conformance checks per language, of the 256 and 258 above):
  `rows/rows-v1.json`'s scopes built, read and refused; a fact, a skill
  version (one file empty) and a vault, each
  listed text opened, and each freshly sealed one opened as the listed record
  and field; the keyed hashes; every refusal with its code; and 27 stored
  facts, skill versions and vaults sealed again under a new account key, each
  body compared member by member with its texts opened.
- **Files in chat** (`tests/session_files.rs` in the core, `tests/files.rs`
  in the FFI; one conformance check per language, of the 256 and 258 above):
  `session/files-v1.json`'s limits, described files with the field each breaks,
  and disk names with the name each is sent under; in the core, its messages
  too.
- **Questions and plans** (`tests/session_approvals.rs` in the core,
  `tests/approvals.rs` in the FFI; two conformance checks per language, of the 256
  and 258 above): `session/approvals-v1.json`'s cards, read or refused with the
  reason, and its answers to one question with what keeps each from being sent; in
  the core, its payloads and its answers to whole cards too.
- **The machine's numbers** (`tests/session_load.rs` in the core,
  `tests/load.rs` in the FFI; one conformance check per language, of the 256 and
  258 above): `session/load-v1.json`'s messages, read number by number or refused
  with the field that breaks its rule.
- **Commands of the owner** (`tests/commands.rs` in the core and the FFI; two
  conformance checks per language, of the 256 and 258 above):
  `session/commands-v1.json`'s 13 statements, read, built, signed with a fresh
  confirmation and finished, the 57 the reader refuses and the 18 the builder
  refuses before the person is asked; its 164 texts with their problem, or none;
  the 31 texts that are a `!` command or aren't;
  and the 17 messages of a host read, the 39 refused with the field that breaks
  its rule and those that aren't strict JSON; in the core, the 27 refusals of
  the host's check, the 15 `!` commands judged against their submits, the 8 ages
  and the app's messages too.
- **Account Credentials** (`tests/credentials.rs` in the core and the FFI;
  seventeen conformance checks per language, of the 256 and 258 above):
  `credentials/credentials-v1.json` with `credentials/device-list-v1.json`
  as the device list: the derivations, remotes and names; the four scopes
  (the 21 a scope refuses, 19 of them in Kotlin and Swift, whose scope kind
  is typed), the lookup's order and the references; a sealed value of each
  kind, written and read strictly, with its bound; the list of names (its
  48 refusals, the counts' bounds, what a service alone means); the agent
  tools (the built-in entries, what agents see of each row and of none, the
  limit, the 33 rows a rule refuses with its code and entry); the MCP servers
  (9 taken, 54 refused, the 12 addresses, the 24 pasted settings); the rows'
  `c1.` texts, associated data and statements; the manifests, the
  directory and the grants' seals; the 44 refusals with their class and
  reason and the 3 statements at the cap; the 15 whole reads and the floor;
  the base-URL and key rules over the `resolve_anthropic` cases; a
  manager's `CredStatementRequest` and synchronous signer; the 37 commits
  byte for byte through `CredCommit`, two of them a new index key, each with
  the confirmation it asks, its size and the purpose its signer is asked;
  the 48 commits a rule refuses and what the binding checks of the state
  itself; a commit at its size and one over it; a commit's keys granted to
  current hosts, a host scope's only to that host; and who holds which key
  (§2 "Account Credentials").
  The refusals check also freezes the list with the fixture's `fork`
  (`list_frozen` for a statement and the builder), names a host, a removed
  host and the recovery key as signers (`signer_not_manager`) and verifies a
  grant without its device (`mismatch`) and through
  `verify_cred_grant_any_device`.
- **The host lock statement** (`tests/host_lock.rs` in the core and the
  FFI; five conformance checks per language, of the 256 and 258 above):
  `credentials/host-lock-v1.json` over `credentials/device-list-v1.json`:
  the 10 statements read strictly and the 28 the reader refuses, by
  `host_lock_parse`, the three verifiers and the builder; a manager's
  `HostLockRequest` over the builder's 89 cases, each given the vectors'
  `previous` as it is, with its counter, the confirmation it asks, the
  purpose its signer is asked (`HostLockRoutine` or `HostLock`), the
  vectors' signature finished and verified by a Station's and a
  custodian's verifier, and the synchronous signer (41 refused before
  signing; a frozen list and forged previous statements among them; after
  a previous statement a custodian can't check, 14 fresh and 7 routine);
  the 40 cases of `verify_host_lock`, the 42 of
  `verify_host_lock_for_custodian` (11 accepted, two of them the highest
  seen again) and the 48 of `verify_host_lock_for_host` (13 accepted, three
  of them on a frozen list, where eight more are refused and none
  `list_frozen`), each refusal with its class and reason (§2 "The host lock
  statement").
- **Credential requests, lock states and automatic unlock**
  (`tests/cred_requests.rs` in the core and the FFI, `tests/session_creds.rs`,
  `tests/auto_unlock.rs` and `tests/cred_request_hint.rs` in the core; seven
  conformance checks per language, of the 256 and 258 above):
  `credentials/cred-requests-v1.json` over `credentials/device-list-v1.json`:
  the 48 access requests read, written again or refused; the 42 messages of
  `host.creds` and `unlock_pending`, each read or refused by its reader and
  written again by the host's builder; the 24 `ask`s, each in an
  `unlock_pending`; the 15 machine proofs, each accepted or refused with its
  code; the 35 automatic unlocks (all five conditions met, each failing alone,
  two failing with the first named, and a refusal of the request's checks
  before any condition), a released one's grant built and signed under
  `UnlockGrantRoutine` with no confirmation; and the 49 lock states read,
  written again or refused; and `r9-vectors-push-hint`'s `cred_requested`
  hints (both verifiers, open, acks, the 31 cases with the book, sequences,
  other kinds).
- **Host mail** (host role; four conformance checks per language, of the 256 and
  258 above): every entry of `r9-vectors-host-envelope` extends log L to its
  hash, the builders reproduce every `built` object byte for byte (a fresh seal
  opens, a builder refuses a plaintext with `null`, a dropped reply and a key
  that isn't the `enc_kid`'s, and seals a plaintext's canonical form only), and
  every check's verdict and reason through `open_envelope` and `accept_result`
  (with each receiver's `generated` key ids and each authenticated refusal's
  `sender`), with the plaintext an open gives (the largest by its length and
  SHA-256). Kotlin and Swift also open the request and the re-signed copy
  through their own platform providers (`JdkKeys`, `CryptoKitKeys`), whose
  failed open is `ProviderError.OpenFailed` (§3): the same verdicts.
- **Device-list actions** (`tests/host_actions.rs`, Rust; eight conformance
  checks in JS, nine in Kotlin and Swift, of the 256 and 258 above): every
  chained vector of `r9-vectors-membership-log` (its `P*`, `F*`,
  `H7_machine_*`, `SV7_*`, `U*` and `EK*` labels) through the queries
  (`expect`: the live groups, the removed ones, who may message whom, a
  host's machine proof), the refusals (`reason`) and the hold (`hold`: the
  carriage commits up to the unknown action and stops there,
  `unknown_action()` says where, the hold ends when the head moves, and an
  entry that doesn't hold is refused); the builders against the vectors'
  `jcs`, refusing the shapes the verifier refuses, and `check_change`'s
  advice (a new group beside 64 live ones, a reused key);
  `group_address_from_name` over the file's `addresses`; a service
  scope's group ids; the effects a host replays (a group set or
  removed, a host's key); `verify_host_enc_sig` on every `enc_sig` whose
  binding fields parse (and `false`, never a throw, for inputs that can't
  be a key, a generation or an algorithm); and (Rust, Kotlin and Swift) a
  manager signing each action through a recording provider under its own
  purpose and publishing it (the verifier takes the entry).
- **Control records** (`tests/control.rs`, Rust; five conformance checks
  in JS, six in Kotlin and Swift, of the 256 and 258 above): every record of
  `r9-vectors-host-work-control` parsed (or refused by the parse with its code)
  and verified on each of its chains as `checks` says, the builders reproducing
  it byte for byte (a software store, and the signing input plus the vector's
  signature; a body the parse refuses is refused, nothing signed), every
  sequence through a `ControlStateHandle` (from its `initial` state when it has
  one) with each step's per-effect results, the `standing` of its record's
  principal and the parts it `touched` (exactly the parts that changed), and the
  state it leaves (each step applied to the next state the step before
  returned), the state loading only for its own device list and exactly as
  written, whole and from its parts per principal (in any order; a principal
  given twice, a part that isn't strict JSON or not of its principal's kind
  refused), a failed commit losing no effect (the handle `apply` was called on
  unchanged, the record applied again giving the same results and actions, and a
  duplicate once the next state is adopted), and (Kotlin and Swift) the provider
  asked under `ServiceControl` (no confirmation) for the integration's own key
  and `ControlRecord` (a fresh confirmation of the body) for a native manager.
- **The copy check** (`tests/resigned_copy.rs`, Rust; three conformance
  checks per language): every record of `r9-vectors-resigned-copy`
  through `verify_control_record` on each of its chains as its `checks`
  say; every case through `check_resigned_copy` (on L, its chain and its
  `freeze` carriage), the copy or `Invalid` with its code and detail,
  every code among them and `resigned_copy_codes` in their order; and its
  `checker_passes`: each snapshot consistent through
  `check_control_snapshot_consistency` while its stop is refused as a
  copy.
- **The Station's side** (`tests/station.rs`, Rust; thirteen conformance
  checks per language, of the 256 and 258 above): every acknowledgment fixture
  (`r9-control-ack-*`, one check each, its `expect_counts` against the state's
  `done`) through `AckLedgerHandle` as a Station persists it (each call's next
  state committed before the reports go and adopted after, restarts from the
  committed state, two replicas from one state giving the same next state and
  reports and the one that lost the compare-and-swap making nothing, two inputs
  in either order giving the same next state, a branch from the committed state
  kept apart), with the Portal's answers through `report_answer`; a call never
  changing the handle it was called on, `learn_revoked_at`'s two refusals, and
  the state loading only as written; every fixture ack read and written back,
  feed pages, heads and device-list fetches round-tripping, the builders
  refusing what the readers refuse (a record the control parser refuses, a
  position above the head, a `mailbox` head where the reader takes none, another
  direction's message); the three refusals exactly and read strictly (unknown
  codes, fields, nulls, duplicate keys), and an ack refused for its stale
  association with nothing counted or disclosed; the Portal's statuses in their
  classes; and the byte goldens of `r9-vectors-station-calls`
  (`goldens_round_trip_through_the_bindings`): every message of the six calls
  and the three refusals built byte for byte from its fields (an ack written
  again from what it decoded to; a page with a record the control parser refuses
  is refused by the builder with that parse code), read back to its fields with
  each page record judged by `parse_control_record` as the file says, refused by
  the other side's reader as `wrong_message`, and every invalid text refused
  with its code; and every case of `r9-vectors-host-work-control`'s `snapshots`
  through `check_control_snapshot_consistency`, its input refused outside its
  grammar (`every_snapshot_case_through_the_binding`); and
  `r9-vectors-host-route`'s `host_features` through `relay_host_features` and
  `relay_decode_host_features` (`host_features_vectors_through_the_bindings`),
  and its `removed` section through `verify_removed_host_route`
  (`removed_host_route_vectors_through_the_bindings`; one conformance check per
  language, of the 256 and 258 above).
- **Task hints** (`tests/task_hint.rs` in the core, `tests/task_hints.rs`
  in the FFI; two conformance checks per language, of the 256 and 258
  above): `r9-vectors-push-hint`'s `task_status` hints through
  `verify_push_hint` by a client and by the relay, each opened by its
  sender only (JDK's and CryptoKit's HPKE open; JS the vector's key) to
  its task, state and detail, its `task()`, state and ack entry; the 30
  refused or taken cases at their clocks after their book; the sequences'
  verdicts (a later hint dominating); the facts refused at open; the
  unlock verifier refusing a task hint; the ack entries that don't read.
- **A phone's native mail** (`tests/native_mail.rs`, Rust; five
  conformance checks per language, of the 256 and 258 above): every entry
  of `r9-vectors-native-envelope` extends log L to its hash;
  `seal_native_envelope_with_ikm` reproduces every built object byte for
  byte (a task's pad included); every check's verdict through
  `open_native_envelope` (and a host's reader, `open_envelope`, refusing a
  native's object `wrong_kind`), with the plaintext an open gives (a task's
  pad dropped); the standings and recipients through `native_mail_standing`
  and `native_mail_recipient`; and the phone's builders: the body's
  account, pin, head and recipient from the list, the id minted, a task over
  4 KiB and a stop at most, opened by host-b as composed, P-256 and Ed25519,
  each signature a routine `NativeMail` request (Kotlin `JdkKeys`, Swift
  `CryptoKitKeys`, Rust and JS a software store), and what no host takes
  refused before anything is signed. Rust also: a native's put framed by
  `relay_mailbox_put` read back by `relay_mailbox_decode_to_station`, and
  no binding lock held while the provider signs
  (`tests/no_lock_during_signing.rs`).
- **Natives' mailbox** (two conformance checks per language, of the 256 and 258
  above): `r9-vectors-mailbox-calls`' `heads` read by each reader (`native_mail`
  and `both` take the native mailbox) and the scenarios' native heads, the
  natives' objects' `object_hash`, every native's put of the scenarios read as
  one (or, a host's object on the phone's carrier, `forbidden`; one the reader
  refuses, dropped) and answered, and a phone's put frame. Its `put_checks` are
  the Station's `native_put_check`, the crate's
  (`crates/atem-client/tests/mailbox_calls.rs`), not the bindings'.
- **Mailbox calls** (`tests/mailbox.rs`, Rust; the conformance suites run
  the natives' parts above): every golden of `r9-vectors-mailbox-calls` read
  back to its fields by its direction's reader (a put's body field by
  field, its `object_hash`, each object as its exact text in the message)
  and refused `wrong_message` by the other direction's and by Part I's
  readers; an object respaced kept as it came; every invalid text and
  bound with its code; its `heads` cases and the scenarios' through
  `relay_decode_to_host_with` (strictly, exactly `relay_decode_to_host`;
  the native mailbox where read); the known `object_hash` answers (the
  natives' objects too); every native's put of the scenarios read as one;
  and every answer of the scenarios
  against the call it answers through `relay_mailbox_answers`, each echoed
  field changed giving its verdict (the request id first), and an answer
  of another kind, a refusal, a text of the wrong direction or not JSON
  refused.
- **Durable log** (`tests/stored_log.rs`, Rust; two conformance checks per
  language, of the 256 and 258 above): a partly elapsed wait across a same-boot
  restart and a reboot, the wall clock set back after restore, a wait-ended
  decision at its chain position (with the entry that relies on it), pending,
  approved and vetoed recovery and key-replacement records, a frozen log,
  corrupted, oversize, extended, unversioned or newer and mismatched snapshots
  refused, clock readings above 2^53 − 1 refused, and a restored log driving a
  resumed `EntryPublisher`, a `KBackupWriter` and a `RestoreSession`'s log
  (including a read-through restore's `host_confirmed` decision; the host's
  reader still refuses it: `src/session_protocol/membership/tests.rs`).
- **Flows** (`bindings/js/flows.mjs`): the K-backup writer and its 409s,
  the restore's enrollment, the publisher's 409, host-role admission, the
  recovery wait, kits, push books, acks and seens, object state errors.
- **End to end** (`tests/e2e_bindings.rs`): a Kotlin phone and a
  Node/WASM browser (WebCrypto key, deferred handshake) use a test host
  over loopback TCP: hello and welcome, list, lease, prompt and receipts,
  a file sent in two pieces and named in a prompt, the other session requests, a browser grant, push hints (verified,
  opened, seen), a membership entry carried on the channel, the grant's
  revocation and the browser's fence; and a Node/WASM service bot
  (`bindings/js/bot.mjs`, `svc-discord`'s software key): admitted as a
  service within its scope (only the in-scope session listed; lease,
  prompt and interrupt complete), `forbidden` outside its ops (approval,
  stop, terminal input), `unknown_session` for an out-of-scope session,
  fenced at expiry and refused after it. The host is built from atem-client's
  responder role (`atem-client/tests/support/host.rs`). The real runtime
  host runs the shared r9 host fixtures in
  `src/session_protocol/membership/fixtures_tests.rs` (real engine, store
  and session host) and `tests/r9_*_binary.rs` (the `atem runtime`
  process).

## 9. For Station builders

A Station that hosts integrations signs control records with their service
keys, serves them in its control feed and accounts for the hosts'
acknowledgments (delegated host-work design I.5; `atem-host-work-v1.md`
§11; a control record is about a service, and a host reads one only from
its own Station's feed). The built-in
Station uses the `atem-client` crate directly (`atem_client::control`); a
Station written in another language uses these exports, which are the
same code and pass the same vectors and fixtures
(`r9-vectors-host-work-control`, `r9-control-ack-*`, run by the Rust core
and all three conformance suites). They are production exports, in the
default UniFFI build and in the `wasm`-only package. The
wire they read and write is host-work-v1 §11.4 ("Station calls and
acknowledgments").

### Control records

| call | what it does |
|---|---|
| `build_control_record(provider, key_id, body)` (Swift, Kotlin) | signs `body` (a `ControlRecordBody`) with `key_id` through the provider and returns the record's wire JSON (canonical). The body is checked first exactly as a host's parse checks it: one it refuses is `Invalid{code}` and nothing is signed. The provider sees purpose `ServiceControl` when `signer` is the principal itself (the integration's service key: no owner confirmation) and `ControlRecord` for `member:<device_id>` (a fresh confirmation, §3) |
| `control_record_signing_input(body)`, then `control_record_with_signature(body, signer_key, signature)` (all three; JS `controlRecordSigningInput(body)`, `controlRecordWithSignature(body, signerAlg, signerRaw, signature)`) | the same in two steps, for a key that signs elsewhere (a KMS, an HSM, WebCrypto): the bytes to sign, `enc(["atem-host-work-control-v1", jcs(body)])`, then the record. The signature (P-256 64-byte `r‖s`, either S, normalized to low S; Ed25519) is verified under `signer_key` before the record is returned (`bad_signature`; an X25519 key is `wrong_alg`) |
| `parse_control_record(record_json)` | the body, field by field (strict JSON, at most 16 KiB, exactly the body's fields); no signature check. For a record text over 16 KiB this call and the page reader (`FeedEntry::parse_record`, a `control_sync_result`'s records) give different codes (`not_strict_json` here, `malformed` there), though both refuse the same records: compare whether it parses, not the code |
| `control_why_codes()` | the shared vocabulary of reasons, every code once in a fixed order (JS `controlWhyCodes()`; O5): the codes `ControlApplied.why` and `ControlEffectResult.why` take. A well-formed reason outside it, read from a `control_ack`, is a later version's: treat it as unrecognized, information only. `r9-vectors-station-calls`'s `why_codes` pins it |
| `verify_control_record(log, record_json)` | against a verified `MembershipLog`: `Valid{signer, key_seq, head}` (`signer` `service:<id>` for the principal's own key, from the entry at `key_seq`; `member:<id>` for a current native manager), `Pending{reason}` (`principal_unknown`, `signer_unknown`: verify again after the list advances) or `Refused{reason}` (`wrong_account`, `bad_signature`, `key_mismatch`, `signer_not_allowed`, `removed_manager`, `not_a_service`: keep it as evidence). A record the parse refuses is `Invalid{code}` |
| `check_resigned_copy(log, original_json, copy_json, candidate_feed_id)` (JS `checkResignedCopy`), `resigned_copy_codes()` (JS `resignedCopyCodes`) | whether `copy_json`, a current native manager's stop, is a re-signed copy of `original_json`, a stop a removed or demoted manager signed, that discharges the original's obligation (host-work-v1 §11.1, condition (c); §9 "The copy check" below): `ResignedCopy{original_record_id, copy_record_id, signer, principal, action, feed}` (`feed` `original` or `candidate`), or `Invalid{code, detail}` with the copy check's code; the codes in their order |
| `ControlStateHandle::new(log)`, `from_json(log, state_json)`, `to_json()`, `apply(record_json, log, pos)` | the reference control state of one device list, as a host keeps it. A handle never changes: `apply` verifies the record against `log` (the device list at the head of this transaction) and returns `ControlTransition{applied, next, touched}`, `applied` being `ControlApplied{result, effects, actions, evidence, why}` (`why`: `Applied::why`'s code, host-work-v1 §11.1, set exactly when the record is pending or refused or kept as evidence, else `None`; JS `null`; and each effect's `ControlEffectResult.why`, O5, the record's `why` exactly on an effect `pending` or `refused`, what a host writes in its `control_ack`), `next` the state after the record, a new handle, and `touched` the principals whose part it changed (the record's, or none). `pos` is `ControlFeedPos{origin, feed_id, feed_seq}`, where the record was read: its `origin` is always the Station origin you sync the feed from (a host's own configured Station), never one taken from a page or the record, which is what bounds a part's `order`; a record whose body names another `origin` or `feed_id` counts as read at no position (its hold still applies, its cover and release don't). |
| `principals()`, `part(principal)`, `control_state_from_parts(log, parts)` | the state one part per principal, for a store that keeps a row per principal: `part` is a principal's canonical JSON (`None` when the state has none); `control_state_from_parts` (JS `controlStateFromParts`) loads `ControlStatePart{principal, part_json}`s in any order, read as strictly as `from_json`, and returns `ControlLoadedParts{state, foreign}`. Every part names its device list (`account_id`, `genesis_hash`): one of another list (an earlier pairing's leftover) is skipped, never loaded, and its principal listed in `foreign`: delete those rows. The list loaded is always `log`, never inferred from the parts. Write the parts a transition `touched` (a touched principal always has a part in `next`); no other part changed |
| `standing(principal)` | what is in force for `service:<id>`: `ControlStanding{revoked, interrupted, held, coverage}`: the revoking record's `record_id`, whether that revocation's interrupt is in force (a bool), the hold, and `ControlCoverage{origin, feed_id}`, the covering feed. A principal the state holds nothing for has nothing in force |

JS takes a body as a plain object with `ControlRecordBody`'s fields in
camelCase (`accountId`, `genesisHash`, `origin`, `feedId`, `principal`,
`principalKey`, `signer`, `action`, `interruptRunning`, `recordId`,
`issuedAt`, `integrationId`, `by`), `interruptRunning` omitted, `null` or
`undefined` when absent; any other key is refused (`malformed`), never
dropped.
`apply`'s `pos` is `{origin, feedId, feedSeq}` or `null`, and it returns a
`ControlTransition` with the getters `applied` (a plain object), `next`
(a `ControlStateHandle`) and `touched` (an array of principals). JS's
`controlStateFromParts(log, parts)` takes `[{principal, partJson}]` (any
other key is refused) and returns a `ControlLoadedParts` with the getters
`state` and `foreign`; `part` returns `undefined` for a principal with none, and
`standing` a plain object whose `revoked` and `coverage` (`{origin,
feedId}`) are `null` when there are none. Only bots and tests get
`buildControlRecord(store, keyId, body)` (feature `software-keys`).

**The body** (`atem-host-work-control`, host-work-v1 §11.1). A service's
record names `origin` (the Station's exact origin), `feed_id` (the feed's
UUID v4: minted with the feed, never reused, not after a restore or a
migration either), `principal_key` (the integration's `r9Svc`, the
lowercase hex SHA-256 of its `auth_key`'s raw bytes,
`service_key_fingerprint`: cross-check it against the Portal feed's value)
and `integration_id` (Auth's client id). `by` is the Portal feed's
least-disclosure reason (`owner`, `station`, `agora_build`,
`member_removed`, `station_removed`, `reconciled`, `account_deleted`); any 1 to
32 characters of `[a-z_]` are accepted for display, and nothing is decided by
it. `record_id` is a fresh UUID v4 per record, a re-signed record included.
`issued_at` comes from the Station's synchronized clock: it orders covers
(below).

**Persistence and the order of calls** (each step durable before the next):

1. Build the record and store it in the feed at its position (`feed_seq`)
   in one transaction, before you announce the head or report the change
   to the Portal as propagating (I.5.8, "durable before announced").
2. If you keep a control state (to predict what hosts report, or to know
   what a reset's snapshot must re-issue), `apply` the record at its
   position (`{origin, feed_id, feed_seq}` in your own feed) and store the
   transition's `next.to_json()` (or `next.part(p)` for each principal it
   `touched`, one row per principal) in the same transaction as the feed row.
   Use `next` from then on only once that transaction committed. If it fails,
   keep the handle you applied on: `apply` didn't change it, and applying the
   record again gives the same results and actions, so no effect is lost. Never
   rebuild a state by re-applying stored records: a record that verified then
   may not verify against today's list, and idempotency is by the records the
   state keeps.
3. At start, load it with `from_json(log, state_json)` (or
   `control_state_from_parts(log, parts)`), the log being your pinned
   device list. A whole state that doesn't load is `Stored{code}`
   (`too_large`, `malformed`, `unsupported_version`, `account_mismatch`,
   `genesis_mismatch`, `stored_invalid`). `account_mismatch` or
   `genesis_mismatch` (a well-formed header naming another device list)
   means the stored state is another device list's, after a re-pair to
   this account or another: delete it and start with `new`, as for
   foreign parts. Start with `new` only when your own pairing changed;
   otherwise treat a mismatch as damage and keep the work stopped (a
   well-formed but damaged header reads like another list's). A header
   that can't be read is `malformed`: it names no list, so nothing may
   start empty. Parts name their device list, so a store of parts
   loads the current list's parts and skips the others, reporting them
   in `foreign` (delete those rows only when your own pairing changed;
   under the same pairing they are damage: stop the work): an old list's
   leftovers never load, so a service id that recurs in the new list inherits no
   revoke, hold or coverage, and the current list's stops beside them stay in
   force. At a live re-pair, delete the old list's rows in the transaction that
   adopts `new`. Parts never give `account_mismatch` or `genesis_mismatch`: a
   part of the current list that fails, or one whose device list can't be read,
   is `stored_invalid`, a part that isn't strict JSON `malformed`, and parts
   over 64 MiB in all `too_large`. Store each `part_json` byte for byte:
   anything but `part()`'s exact form is `stored_invalid`. On any code but a
   whole state's `account_mismatch` or `genesis_mismatch`, stop the work it
   guards and never start again from an empty state. A `v` other than 2 is
   `unsupported_version`. Only a pairing change you established yourself permits
   a fresh state or deleting another list's rows; an unexpected mismatch under
   the same pairing is damage: stop the work.

**Its size.** Each principal keeps at most 256 counted record ids (about
125 bytes each, `MAX_RECORD_IDS`), the next evicting its oldest but never
its revocation's record or the coverage's cover, and the order a release
follows keeps one feed per Station origin: a part is about 32 KB at most,
plus one order entry per origin (stops are never blocked by the bound, and the
floor complements O1, never replaces it; host-work-v1 §11.1 rule 1 and "The
state, per principal"). **An evicted record that comes back grants nothing:**
`feed_seq` isn't signed, so whoever serves a host the covering feed (you, or a
carrier that rewrites your pages) could otherwise re-serve an evicted release at
a fresh position and lift a hold. So the floor guards only what can grant or
lift: a `cover` or `release` of a principal that isn't revoked, under an id the
state no longer counts and issued no later than the newest record evicted (the
part's `evicted_floor`), is `refused` as a possible replay and kept as evidence.
A cover or release applies when it was issued after every evicted record of that
principal, which you meet for every record you signed yourself when each record
you sign for a principal, holds included, is issued after every record you
signed for it before (your signing duty below). A stop never meets the floor: a
hold applies as any hold (an evicted one replayed holds again, which grants
nothing), and revokes and interrupts replayed are duplicates. The residual: a
Station whose clock lags the floor (after a host switches to it, or after
another Station's record issued ahead of its clock was evicted) has its covers
and releases refused as possible replays until its `issued_at` passes the floor;
it fails safe (holds stay, nothing new starts).

**A release lifts only holds issued before it** (O1; host-work-v1 §11.1 rule 6).
Each service part keeps `hold_issued_at`, the newest `issued_at` of every hold
the state verified for it (one that found it held, read out of order, from
another feed or none, or under a counted id included), and a release taken in
feed order while held lifts the hold only when issued strictly after it; one
issued no later, the same millisecond included, is `refused` with `why`
`not_after_hold`, no evidence, and takes no position in the feed's order. No
eviction, reset, coverage change or restart erases it. A stored `v` 2 part
without `hold_issued_at` loads only while it holds nothing; a held one without
it is `stored_invalid`. Only principals of the device list count records, so a
state stays far under the 64 MiB that `from_json` and `control_state_from_parts`
read (a larger one is `too_large`). The acknowledgment ledger doesn't prune.

**Reading results.** `apply` gives the record's `result` and one result per
effect it carries (`revocation`, `interrupt`, `hold`, `release`, `cover`).
Read `effects`, not only `result`: a revoke that adds `interrupt_running:
true` to one already applied is `applied` for its interrupt and
`duplicate` for its revocation. For the revocation, `duplicate` means
"already in force on this host" and counts as done. `pending` waits (apply the
record again once the device list or the principal's revocation advanced);
`refused` never applies from this record; `evidence` means keep the record and
alert: it failed verification, or it reuses a `record_id` of the same principal
with another body (a stop, `hold`, `revoke` or `interrupt_running`, still
applies its effects then; a `cover` or `release` is refused). Record ids are per
principal: one principal's record never blocks another's with the same id.
`actions` is what the host does in the same transaction (`Revoke`, `Interrupt`,
`Hold`, `Release`, `Cover`).

**The Station's duties** (host-work-v1 §11.1, "Resets" and "Stations: the
trust model"):

- Covers are ordered by `(issued_at, record_id)`: another Station's cover
  takes coverage only when strictly newer, and a cover never releases a
  hold.
- **Your signing duty** (host-work-v1 §11.1, "Stations: the trust model"): every
  record you sign for a principal, **holds included**, is issued strictly after
  every record you signed for it before. Serialize signing per account, genesis
  and principal; keep the greatest `issued_at` you signed durably **before**
  publishing any signed output; carry it at handover and keep it across a
  restart and a snapshot's generation (a snapshot's records signed anew are
  issued now); and when your clock can't safely give a later time, wait: never
  sign at or below the mark, never bypass it. Why: a `cover` or `release` issued
  no later than a record a host evicted is refused there as a possible replay
  (rule 1), and a release lifts only holds issued before it (O1, rule 6), so a
  hold you sign with an older time than a release you already signed could be
  lifted by that release served late. What it can't close: a hold another holder
  of the service's key (such as another Station) issued with a clock behind your
  release can still be lifted by it, within that clock skew; and your release is
  refused `not_after_hold` while your clock is behind that hold, until it passes
  it (fails safe; the ack's reason says so). Only the service's own key signs a
  hold or a release; a native manager signs `revoke` and `interrupt_running`
  only.
- Your covers' `issued_at` only
  rises: each cover you sign for a
  principal is newer than any cover issued for it before, a handed-over
  integration's included (the handover carries the last cover's
  `issued_at`). A cover that isn't newer than the coverage's takes
  nothing: yours is a `duplicate` that leaves the coverage on its feed,
  another Station's is `refused`; your holds still apply, but your
  releases from a feed the coverage isn't on are refused until a newer
  cover.
- A stop always wins: a hold applies from any feed, yours or not, covering
  or not. Only a release needs the coverage's current feed, after its
  cover and after that feed's last hold or release.
- A reset (a new `feed_id` for your origin) starts with a snapshot taken
  from your current effective state (the Portal's Station feed), never
  from a restored backup's view: for each principal you **currently**
  cover, its `cover` first, signed anew (so newer), then its current hold
  or release, signed anew; revoke and interrupt records as they are, or
  signed anew. Never re-issue a cover for a principal you no longer cover.
- Never sign another body under a `record_id` you used for the same
  principal (a re-signed record gets a fresh id).
- The principal's own key may sign every action, so whoever holds it
  controls coverage. An integration handed to another Station: stop
  signing for it, and the key leaves with it (or the integration is created
  again as a new principal). A revoke is final whoever holds the key.
- A Station learns of its own removal only through the Portal's two-phase
  removal (its integrations go `revoking` with reason `station_removed`, it
  issues and serves their records, then the removal completes), never
  another way.

### Station calls

A host calls its Station over its one link (`{"type":"relay","op":…}`,
host-work-v1 §11.4). Every message is read and written by the shared code.
Keep one control feed per (Station, account), with its own `feed_id`, and
answer `control_sync`, `heads` and `membership_fetch` only for the account
of the calling link's verified association: `heads` names only that
account's feeds, `control_sync` serves only them, `membership_fetch` only
its device list, and a request naming another account's feed is refused
with `relay_control_sync_refused` or `relay_membership_fetch_refused`.

**Refusals.** A Station refuses a host's call on the link with exactly
`{"type":"relay","op":"control_sync_refused","code":"forbidden"}`,
`{"type":"relay","op":"membership_fetch_refused","code":"forbidden"}` or
`{"type":"relay","op":"control_ack_refused","code":"forbidden"}`: `code` is
exactly `forbidden`, and nothing else is carried (no account, feed, host,
cursor, principal, integration or record), so a refusal never discloses another
account. `control_ack_refused` is also the reply to an ack `ack` refuses for its
association on the link (`not_the_link`, `other_account`, `other_station`); no
other refusal of an ack gets a reply. A refusal is an authorization failure on
that link, never an empty successful page or an application acknowledgment: it
advances no cursor, membership head, clock floor or ledger evidence, opens no
gate, carries no request id or cursor (correlation leaves the three unchanged: a
refusal names a call kind, never a request) and must not complete or correlate a
request. The host keeps that link's synchronization gates closed while it
repairs the association and resynchronizes; the transport may still fence or
close an invalid or superseded link.

**Correlation.** A `control_sync` carries `request_id`, a lowercase UUID v4 that
the host makes fresh for every call (a retry after a timeout and a call on a new
link generation included, even at the same cursor); answer it with the same
`request_id` and its `after` echoed, on the feed it named (a call that names no
feed asks from 0 for the account's current feed), with records strictly after
that `after`. A named feed that is stale (pre-reset) is refused
`control_sync_refused`, never answered on the new feed. The host, and an app
that reads a feed over HTTPS, decide whether a result answers a call with the
one shared helper, `relay_control_sync_answers` (below): the same `request_id`,
origin, feed (when the call named one) and `after`. The link generation, the
account and the genesis captured with the call are the caller's to compare, and
an id is a correlation value, never authorization: a result for a retired,
timed-out or old-generation call, or for no call, advances nothing and opens no
gate.

| call | what it does |
|---|---|
| `relay_decode_to_station(message)` | reads a host's call strictly (at most 256 KiB as received, one strict I-JSON parse, exact fields, never `null`): `ControlSync{request_id, origin, feed_id?, after}` (answer with its `request_id` and `after`), `ControlAck{ack}` or `MembershipFetch{after}`. Another relay message on the link (`push_hint`, `push_seen`, …) is `Invalid{wrong_message}`: dispatch it elsewhere. The calling host is never a field: take it from the link's verified association (below). An ack's `ControlEffectResult.why` (O5; host-work-v1 §11.4 wire rule 10; the vocabulary is `control_why_codes()`, JS `controlWhyCodes()`) is why an effect `pending` or `refused` isn't in force, as the host wrote it, or `None` (JS `null`): read it as information only, never as a count or a request to re-sign, and treat a code you don't know as unrecognized (the result stands). A reason that is `null`, not a text, empty, over 64 bytes, outside `[a-z0-9_]` or beside `applied` or `duplicate` refuses the whole ack, `Invalid{malformed}` |
| `relay_control_sync_result(request_id, origin, feed_id, after, head, station_time, records)` | the answer to the call `request_id` names, its `after` echoed, on the feed it named (or, for a call that named none, the account's current feed): at most 64 `RelayFeedRecord{feed_seq, record_json}`, ascending, each `feed_seq` strictly after `after` and at most `head` (gaps are legal; a `head` below `after`, a feed that went back under the same id, takes no record: the host rescans), 256 KiB in all. Never leave out earlier stored records to fill a page with later ones. Each record goes through the control parser first: one it refuses is `Invalid{code}` with its parse code, and the page isn't written. Serve only records you validated at intake and stored |
| `relay_control_sync_answers(call, result)` | whether the `control_sync_result` text `result` answers the `control_sync` text `call` (each read strictly; `Invalid{code}` if either isn't one): `RelaySyncVerdict::Answers`, else the first field that differs, `RequestId`, `Origin`, `FeedId` or `After`. The shared matching decision of the host and an app; the caller compares the link generation, account and genesis it captured with the call |
| `relay_heads(feeds, membership)` | each covering feed's `RelayFeedHead{origin, feed_id, head, station_time}` (at most 64, a feed once) and the device list's `LogHead`. Send it on every (re)connection, every 30 seconds and at once when a record is stored. `membership` is the stored log's `LogHead` exactly: the host compares `seq` and hash (host-work-v1 §11.4, "The gate") |
| `relay_membership_fetch_result(head, entries)` | the device list's head and the entries after the host's `after` (signed objects' JSON), at most 64: an R9.3 carriage |
| `relay_control_sync_refused(code)`, `relay_membership_fetch_refused(code)`, `relay_control_ack_refused(code)` | a refusal of that call on this link (`code`: `RelayRefusalCode::Forbidden`, the only one); never send an empty page or an ack instead. `relay_decode_to_host` reads them as `ControlSyncRefused{code}`, `MembershipFetchRefused{code}`, `ControlAckRefused{code}` |
| `verify_removed_host_route(log, proof_json, nonce, room, atem_id)` (WASM `verifyRemovedHostRoute`) | a route proof (`{"body","sig"}`, the `proof` of a `host_route` message as received) checked as a **removed** host's, against your own list, your challenge (`nonce`, its 32 bytes: Swift `Data`, Kotlin `ByteArray`, JS `Uint8Array`; `room`) and the connection's `atem_id`: `RemovedHostRoute{host_id, host_trust_gen, removed_at_seq}` (JS `{hostId, hostTrustGen, removedAtSeq}`), the host, the trust generation of its newest `add_host` before the removal, whose key signed, and the `seq` of the `remove_host` that removed it. For the Station that refused the route `unknown_host` and still answers that host's `membership_fetch` for 60 seconds, up to and including that entry (`designs/groups.md` §10); it gives no route. Every check of the route proof (session-v1 R9.7b) in its order with its codes, as `Invalid{code}`: `malformed`, `frozen`, `wrong_account`, `unknown_host` (no removed host at your head: a current host, one added again, or one never added), `bad_signature`, `stale_log`, `fork`, `nonce_mismatch`, `room_mismatch`, `atem_id_mismatch`; a `nonce` that isn't 32 bytes is `Invalid{malformed}` before the proof is read. Vectors: `r9-vectors-host-route`'s `removed` |
| `relay_control_sync(request_id, origin, feed_id, after)`, `relay_control_ack(ack)`, `relay_membership_fetch(after)`, `relay_decode_to_host(message)` | the host's side, for tests and other hosts (`request_id`: the caller's, a fresh lowercase UUID v4 for every call; `relay_decode_to_host` reads a page as `ControlSyncResult{request_id, origin, feed_id, after, head, station_time, records}`) |
| `relay_decode_to_host_with(message, accept)` | `relay_decode_to_host` with the fields `RelayAccept{mailbox}` turns on: `RelayToHostWithMailbox{message, mailbox}`, `message` as `relay_decode_to_host` reads it and, beside a `heads` read with `mailbox: true` on a connection whose host announced `host.senders` (`host_features`), the host's own `RelayMailboxHead{mailbox_id, head}` when the Station announces one (`None` otherwise; host-work-v1 §11.5 rule 6, the core's `Heads::decode_with`). With `mailbox: false` it is `relay_decode_to_host` exactly (a `heads` carrying `mailbox` is `Invalid{unknown_field}`). The mailbox calls are `relay_mailbox_decode_to_host`'s (below) |
| `relay_host_features(features)`, `relay_decode_host_features(message)` | a host's `host_features{features}`, sent once after each verified route proof on its connection (`host.senders` and `host.native_mail` are the defined names): the builder (each name 1 to 64 bytes of `[a-z0-9._-]`, at most 8, distinct) and the Station's strict reader (at most 1 KiB, exactly its four keys), which gives the listed names this build defines and ignores the others; `Invalid{code}` (`too_large`, `not_strict_json`, `malformed`) for anything else, which a Station ignores and logs. Accept it only on a link whose latest route proof verified, and keep it only for that connection: a new proof, a refusal, a suspension or the connection's end retires it |

**Known answers.** `fixtures/r9-vectors-station-calls.json` holds every
message of the six calls and the three refusals as the exact text these
builders write (compact, keys in RFC 8785 order), with its decoded fields,
the control parser's verdict on each page record, and the invalid texts each
reader refuses with its code (an unknown field, a `null`, a duplicate key,
an unknown refusal code, a count of 65, and each refused form of a
typed reason: `null`, not a text, empty, over 64 bytes, outside
`[a-z0-9_]`, beside `applied` or `duplicate`, a duplicate `why` key; and
each refused form of correlation: a call's or a result's `request_id`
missing, `null`, upper case or not a v4 UUID, a result without its `after`,
a record at or below `after`, and a `head` below `after` with records),
the `matching` cases (a result read against one or more calls by
`relay_control_sync_answers`: a match, a discovery answered on the current
feed, a named feed read from 0 answered on that feed only, a feed gone
back, mismatches on the id, the origin, the feed and the
`after`, two calls at the same cursor that differ only by their ids, and a
retired call's late reply, each with its verdict),
and the byte bound for each call
that can carry a large page (a text of exactly 262,144 bytes read, one of
262,145 and one of 300,000 refused, for `control_sync_result` and
`membership_fetch_result` alike): a Station that writes or reads the same
bytes and gives the same codes agrees with Atem's host, and `scripts/check-r9-vectors.py` confirms them with a
reader written from host-work-v1 §11.4. A page whose records the control
parser refuses is a builder's page with those values put in their slots
(`hand_assembled: true` in its case): a Station serves only what it
validated at intake, so its builder refuses them, and a `null` or a string
record is kept as evidence and the page stands ("any JSON type"): keep such
records' evidence, apply none of them, and never take their delivery for
application evidence; a page that isn't strict JSON keeps the gate closed.

Each builder checks what the reader checks, so what it writes the reader
accepts; a value out of its grammar is `Invalid{code}` (`too_large`,
`malformed`). `relay_decode_to_host` gives each record's JSON as the
Station sent it, of any JSON type: a record the control parser refuses
costs only itself, never the page. JS: `relayDecodeToStation(message)`,
`relayDecodeToHost(message)` (plain objects, `{type: "control_sync" | "control_ack" | …, …}`, camelCase),
`relayControlSync(requestId, origin, feedId?, after)`,
`relayControlSyncResult(requestId, origin, feedId, after, head, stationTime, [{feedSeq, recordJson}])`,
`relayControlSyncAnswers(call, result)` (`"answers"`, `"request_id"`, `"origin"`, `"feed_id"` or `"after"`),
`relayHeads([{origin, feedId, head, stationTime}], {seq, hash})`,
`relayControlAck({accountId, genesisHash, hostId, hostTrustGen, origin, feedId, cursor, results})`
(each result `{type: "record", recordId, effects}` or `{type: "entry", seq,
entryHash, appliedSeq, effects}`, each effect `{effect, result}`),
`relayMembershipFetch(after)`, `relayMembershipFetchResult({seq, hash}, entries)`,
`relayControlSyncRefused("forbidden")`, `relayMembershipFetchRefused("forbidden")`,
`relayControlAckRefused("forbidden")` (read back as `{type: "control_sync_refused", code: "forbidden"}` and so on),
`relayDecodeToHostWith(message, {mailbox})` (`{message, mailbox}`, `mailbox` `{mailboxId, head}` or `null`),
`relayHostFeatures(features)`, `relayDecodeHostFeatures(message)`;
an object with a key outside these is refused (`malformed`).

### Mailbox calls

A host sender's mailbox calls (host-work-v1 §11.5, "The mailbox calls") go over the same
link: a host puts a sealed object into another host's mailbox
(`mailbox_put`), reads its own (`mailbox_sync`) and marks each object done
(`mailbox_done`); the Station answers each, echoing its `request_id`. The
readers take the bytes as received (at most 512 KiB, checked before any
parse; one strict I-JSON parse; exactly each message's fields, never
`null`) and give every field correlation needs. Forward the original
bytes: an object is given as its exact text as received (`object_json`),
never a value serialized again.

| call | what it does |
|---|---|
| `relay_mailbox_decode_to_station(message)` | a host's call: `MailboxPut{request_id, object_json, object_hash, body}`, `MailboxSync{request_id, mailbox_id, after}` (`after` the host's cursor) or `MailboxDone{request_id, mailbox_id, position}`. A put's object is read as the Station reads it (rule 3): an `atem-envelope` or `atem-result` whose body reads, with a sealed part of the right shape, at most 524,013 bytes as received (`too_large`); otherwise the put is `malformed` and the Station drops it unanswered. `body` (`MailBodyData{kind, account_id, genesis_hash, sender, recipient, enc_kid, id, created_at, expires_at, signed_at_head, sealed_hash}`, hosts as `MailHostData{host_id, host_trust_gen}`) is what the Station routes, checks against the calling host and charges, never authority; `object_hash` the put's idempotency key under the calling host and `body.id`. Nothing is verified or opened. Another relay message is `Invalid{wrong_message}` |
| `relay_mailbox_decode_to_host(message)` | a Station's answer: `MailboxStored{request_id, id, online}` (`online`: the target host has a link to Station then), `MailboxPutRefused{request_id, id, code}` (`RelayPutRefusal`: `Quota`, `IdReused`, `Expired`, `Forbidden`), `MailboxSyncResult{request_id, mailbox_id, after, head, through, objects}` (at most one `RelayMailboxEntry{position, object_json}` in `after + 1 ..= through`, `through` the page's scan boundary, each object of any JSON type, judged by the receiving host alone; a `head` below `after` is a reset, with no objects and `through` equal to `head`), `MailboxDoneResult{request_id, mailbox_id, position}`; or a refusal, `MailboxSyncRefused{code, mailbox_id}` or `MailboxDoneRefused{code, mailbox_id}` (exactly `forbidden`, naming no request: a sync refusal retires the live sync, a done refusal every live done on the link; `mailbox_id`, optional, the refused call's mailbox when the Station echoes it, a lowercase UUID v4: echoed only toward a host that announced `host.native_mail`). Another relay message (`heads` included: `relay_decode_to_host_with`) is `Invalid{wrong_message}` |
| `relay_mailbox_answers(call, answer)` | whether the Station's `answer` text answers the host's `call` text (each read strictly by its reader, the call first): `RelayMailboxVerdict::Answers`, else the first echoed field that differs (rule 8): `RequestId`, then `Id` for a `mailbox_stored` or `mailbox_put_refused` against a `mailbox_put`, `MailboxId` then `After` for a `mailbox_sync_result` against a `mailbox_sync`, `MailboxId` then `Position` for a `mailbox_done_result` against a `mailbox_done`. An answer of another call's kind, and a refusal, is `Invalid{wrong_message}`: it answers no call. The caller compares the link generation, account and genesis it captured with the call and keeps which calls are live; an id is a correlation value, never authorization |
| `mailbox_object_hash(object_json)` | an object's identity in its mailbox, lowercase hex: `SHA-256(enc([jcs(body), sig, enc, ct]))` of the parsed object (a copy serialized again is the same object), read as a mailbox object (`Invalid{code}` otherwise). The function the Station and the hosts share |

**Known answers.** `fixtures/r9-vectors-mailbox-calls.json` holds every
message of the calls, answers and refusals as the exact text the shared
core's builders write, with its decoded fields; the invalid texts and the
bounds each reader refuses with its code; `heads` with and without the
mailbox; `object_hash`'s known answers; and scenarios against the
Station's reference mailbox, whose answers each answer the call they
were given for. A reader that gives the same fields and codes agrees with
Atem's host. JS: `relayMailboxDecodeToStation(message)` (`{type:
"mailbox_put", requestId, objectJson, objectHash, body: {kind:
"atem_envelope" | "atem_result", accountId, genesisHash, sender: {hostId,
hostTrustGen}, recipient, encKid, id, createdAt, expiresAt, signedAtHead:
{seq, hash}, sealedHash}}`, `{type: "mailbox_sync", …}`, `{type:
"mailbox_done", …}`), `relayMailboxDecodeToHost(message)` (`{type:
"mailbox_stored" | "mailbox_put_refused" | "mailbox_sync_result" |
"mailbox_done_result" | "mailbox_sync_refused" | "mailbox_done_refused",
…}`, a put refusal's `code` `"quota"`, `"id_reused"`, `"expired"` or
`"forbidden"`, a page's `objects` `[{position, objectJson}]`, a sync or
done refusal's `mailboxId` the echoed mailbox or `null`),
`relayMailboxAnswers(call, answer)` (`"answers"`, `"request_id"`, `"id"`,
`"mailbox_id"`, `"after"` or `"position"`), `mailboxObjectHash(objectJson)`.

### The acknowledgment ledger

`AckLedgerHandle` is the reference Station side of the hosts'
acknowledgments for one device list (an account and its root) at one
Station (its exact origin): which covered hosts have each revocation in
force, the reports owed to the Portal, and the native-signed records still
to re-sign. Keep one per device list your Station serves.

| call | what it does |
|---|---|
| `AckLedgerHandle::new(origin, account_id, genesis_hash)`, `from_json(state_json)`, `to_json()` | an empty ledger (`origin` exact, as hosts compare it: `https://` and a lowercase host, a port only when not the default, no path; `http://` on a loopback address for development; else `Invalid{malformed}`); the stored one (`Stored{code}`: `too_large` over 64 MiB, `malformed`, `unsupported_version`, `stored_invalid`, also for a `pending` list not in the order the reports were made: it would stall a principal); its durable state, canonical JSON (`"v": 1`) |
| `origin()`, `account_id()`, `genesis_hash()` | the Station and the device list the ledger is for (`genesis_hash` in lowercase hex): check them against the device list a stored state is loaded for |
| `record(record_json, revoked_at_ms, covered_hosts, now_ms)` | a record you stored in your feed, before you serve it. Your own `revoke` (signed with the integration's service key) starts the revocation: `revoked_at_ms` is when the Portal revoked the integration, an authenticated original time (the deadline's start, but the ledger keeps `min(revoked_at_ms, the record's issued_at + 1 hour)`, so the deadline is at most `issued_at` plus 25 hours, where a host stops resending the revoke's result: host-work-v1 §11.4), or none (`Option<u64>`: Swift `UInt64?`, Kotlin `ULong?`, JS `undefined`) when you have none: the start is then the record's `issued_at`, at or after the revocation (late, never early: never pass `now`, 0 or a guess), and `learn_revoked_at` lowers it later. Pass, in this order: the integration's `revokedAt`; when that is `null` (revoked before Portal migration 004), the `at` of its first `integration_revoked` change; when you have neither (for example, a late start that read only a cursor-0 snapshot), none: each is at or after the true revocation. `covered_hosts` the hosts its grant covered. For any other record `revoked_at_ms` is unused and `covered_hosts` are the hosts its re-sign alert waits for. Refused (`Invalid{code}`): `other_account`, `other_station`, `record_id_reused` (another body under a `record_id` the ledger tracks), `malformed`, or the record's parse code |
| `learn_revoked_at(principal, revoked_at_ms, now_ms)` | an authenticated original time of the revocation of `principal` (`service:<id>`) you learned after you recorded its own revoke (the integration's `revokedAt`, from a checkpoint or the feed): it only lowers the start, to `min(start, revoked_at_ms)` (an equal or later time changes nothing; at the same `now_ms`, two learns give the same state in either order, byte for byte, on any replica). Like `record`, it first passes the deadlines at `now_ms`; a date that ends the window makes the final at once, after the per-host reports already made. After the final it still lowers the stored start, but makes no report and changes no report or the final: after the final, no report changes and none is sent twice. A learn and an ack don't commute when the date ends the window and the ack completes the covered hosts (`all_applied`, or `deadline_passed` and then the host's late `revocation_applied`): either order gives true reports. On `unknown_revocation`, keep the date: pass it to `record`, or learn it again once the own revoke is committed (another replica may have just recorded it, as with any lost compare-and-swap). The reports and their `report_id`s don't change: only the final's time moves, and only earlier. Refused (`Invalid{code}`): `unknown_revocation` (no own revoke of `principal` recorded), `malformed` (above 2^53 − 1, checked first) |
| `ack(link, ack_json, now_ms)` | a host's `control_ack` as received, on the link whose verified association is `link` (`LinkAssociationInfo{account_id, genesis_hash, host_id, host_trust_gen, connection_id}`). Refused whole, nothing counted: `incomplete_link`, `not_the_link` (the ack's account, root, host or trust generation isn't the link's), `other_account`, `other_station`, `not_the_record` (a result whose effects aren't the record's), or the reader's code. Answer `not_the_link`, `other_account` and `other_station` with `relay_control_ack_refused` on the link; the others get no reply |
| `tick(now_ms)` | your timer: a revocation 24 hours past its start (`record`'s `min(revoked_at_ms, issued_at + 1 hour)`, or `issued_at` with no `revoked_at_ms`, lowered by `learn_revoked_at`) gets its `revoked{deadline_passed}` report |
| `pending_reports()` | what to send now, in order: `ReportIntentInfo{report_id, report, not_before}`, `report` being `RevocationApplied{integration_id, host, record_id}` or `Revoked{integration_id, outcome, pending_hosts}` |
| `report_answer(status)` | the class of the Portal's HTTP status: `Confirm`, `Retry`, `Refuse`, `StopReporting` (below) |
| `confirm(report_id)`, `refuse(report_id)` | the Portal accepted the report; refused it for good (settled, never sent again, a `ReportRefused` alert) |
| `stop_reporting(client_id)`, `resume_reporting(client_id)` | the Portal answered `403` to your report client `client_id` (your `station.report` client at Auth): the ledger records the ID and holds every report, none sent, until a resume (one `ReportingStopped` alert; refused `Invalid{malformed}` for an ID that isn't 1 to 128 characters of `[A-Za-z0-9._:-]`); you report again as `client_id`: the stop's own ID clears the stop and keeps every report, another ID drops the reports pending then (below); a ledger not stopped changes nothing, whatever the ID |
| `resign_alerts()`, `refused_reports()`, `dropped_reports()`, `dropped_client_ids()`, `reporting_stopped()`, `stopped_client_id()` | the native-signed records not yet in force on every host they cover, for every effect they carry (`record_id`s: Astation alerts the owner to re-sign those whose signer was removed); the reports refused for good; the reports a resume under another ID dropped, and the report client ID each was dropped under (the stopped one; the same order); whether reporting is stopped, and under which report client ID |

Every call that moves the ledger returns `AckTransition{next, made,
alerts}` and never changes the handle it was called on. `made` lists what
the call made; never send it: send the committed state's
`pending_reports()`. JS: `new
AckLedgerHandle(origin, accountId, genesisHash)`,
`AckLedgerHandle.fromJson(text)`, `toJson()`, `origin()`, `accountId()`,
`genesisHash()`, `record(recordJson,
revokedAtMs, coveredHosts, nowMs)` (`revokedAtMs` a number or `undefined`),
`learnRevokedAt(principal, revokedAtMs, nowMs)`, `ack({accountId, genesisHash, hostId,
hostTrustGen, connectionId}, ackJson, nowMs)`, `tick(nowMs)`,
`confirm(id)`, `refuse(id)`, `stopReporting(clientId)`,
`resumeReporting(clientId)`, `pendingReports()` (plain objects:
`{reportId, report: {type: "revocation_applied" | "revoked", …},
notBefore}`), `resignAlerts()`, `refusedReports()`, `droppedReports()`,
`droppedClientIds()`,
`reportingStopped()`, `stoppedClientId()` (a string, or `undefined`); `AckTransition` has the
getters `next`, `made` and `alerts` (`{type: "report_refused",
reportId}`, `{type: "reporting_stopped", clientId}`, `{type:
"reports_dropped", clientId, dropped}`);
`reportAnswer(status)` gives `"confirm"`, `"retry"`, `"refuse"` or
`"stop_reporting"`.

**Which host is calling.** `link` is the complete association of the link
the ack arrived on, as your transport authenticated it: the account and its
root, the host and its trust generation, and the connection. Take it from
the link: a routed link's verified root, host and connection binding; for
a link the paired Astation authenticated (carrier A), the authenticated
transport's host association, or a fresh host-key challenge proof where that
can't be verified (session-v1 R9.7b's `host_challenge`/`host_route`;
host-work-v1 §11.4). Never from a field of the ack: the ledger refuses an ack
whose claim differs from `link`. **Fence connections at your transport**: an ack
from a connection of the host that isn't its current authenticated connection (a
superseded one) never reaches `ack`. The ledger compares the account, root, host
and trust generation and requires a connection id, but it can't tell a
superseded connection from the current one.

**Persistence and the order of calls** (each step durable before the next):

1. **A record.** Store it in your feed and call `record` at that time; in
   one transaction, store the feed row and `next.to_json()`. Then announce
   the head (`relay_heads`). Mint every `record_id` as a fresh UUID v4,
   unique in your Station (a re-signed record gets a new one).
2. **An ack.** Read it with `relay_decode_to_station`, take `link` from
   the connection, call `ack`, and store `next.to_json()` in one
   transaction **before any HTTP**: `next` holds every report not yet
   settled, so the reports are persisted with the state. Adopt `next` only
   once that committed. If the commit failed, keep the handle you called
   on: the host sends its ack again, and the same call on the same state
   gives the same next state and the same `report_id`s.
3. **Serialize the transitions of one ledger**, by compare-and-swap on the
   stored state. Two replicas that load the same state and process the
   same ack at the same `now_ms` give the same next state and the same
   reports, byte for byte, so the Portal would deduplicate them; but only
   serialized transitions keep it so (an ack processed at another time can
   pass a deadline). The replica whose compare-and-swap failed loads the
   new state and calls again: it makes nothing new.
4. **Your timer** calls `tick(now_ms)` at least once a minute, so a
   revocation's deadline is reported when no ack arrives (`ack` and
   `record` apply passed deadlines too).
5. **Delivery.** After each commit, POST `pending_reports()` in order to
   the Portal (`POST /api/v1/stations/reports`, the `report_id` as
   `reportId`; the HTTP body is Auth/Portal's, `platform.md`), and act on
   each answer by `report_answer(status)`. `confirm`, `refuse` and
   `stop_reporting` are transitions: commit each, and raise its `alerts`
   once it committed. A `403` is for your report client, not one ledger:
   call `stop_reporting` on every ledger you keep, in one transaction
   (raise one operator alert for the Station). If your store can't, then
   at start, before any resume, first stop every ledger not yet stopped
   under the report client ID a stopped ledger names.
6. **At start**, load the state with `from_json`, call
   `resume_reporting` with your current report client ID (commit it like
   any transition), raise again the alerts the state still holds (a
   crash between a commit and its alert loses the alert, never its cause:
   `refused_reports()`, `dropped_reports()` with `dropped_client_ids()`,
   `stopped_client_id()`), and
   send
   `pending_reports()` again. On any `Stored` error, keep reporting
   stopped for that device list and never start again from an empty
   ledger: it would lose the deadlines and the per-host counts.

**The 403 stop and its resume** (Astation's built-in Station takes its report
client ID from its configuration and always resumes). A `403` stops reporting
under the report client ID that got it: the ledger records the ID, holds every
report (none is sent, none is dropped) and goes on counting and making reports.
`pending_reports()` is empty while stopped; `made` still lists what each call
made, and those reports are held. When the Station reports again (after a
restart, say once an operator fixed a misconfigured token) it resumes with its
report client ID. The ID is compared only there, at a resume after a `403` stop:
a ledger that isn't stopped changes nothing, whatever the ID, so a report client
that changes without a stop changes nothing in the ledger.

- **The stop's own ID** clears the stop: every held report goes, in order.
- **Another ID than the stop's** is another Station at Auth (a removed
  Station registered again, with new integrations); Auth/Portal's rule is "start
  fresh, drop the old pending reports": the reports pending at that moment are
  dropped (settled unsent, kept in `dropped_reports()`, a `ReportsDropped` alert
  naming each), and nothing else changes: every revocation reports on as usual
  under the new ID (a host that applies it later, its final `revoked`), and the
  Portal's answers decide what becomes of them (a refusal is final, with an
  alert). No revocation is ever silenced. A final made after such a drop goes
  without the dropped per-host reports (they are settled unsent), and may be
  `all_applied`.

**`report_id` and the Portal's idempotency.** A report's id comes from its
identity only, never from time, order or a counter: `<kind>:` + lowercase
hex SHA-256 of `enc(["atem-station-report-id-v1", kind, account_id,
genesis_hash (32 raw bytes), principal, integration_id, host])`, without
the host for `revoked`; `enc` puts a 4-byte big-endian length before every
field (R9.1). The derivation is host-work-v1 §11.4, "Reports", with known
answers in `r9-control-ack-*` (recomputed independently by
`scripts/check-r9-vectors.py`). An id is 72 or 83 characters of
`[a-z0-9_:]`, within the Portal's 1 to 128 characters of
`[A-Za-z0-9._:-]`. A retry, a restart or a replica sends the same id with
the same body; the Portal answers a repeated id with the same body with its
recorded answer and counts nothing again, and a repeated id with another
body with `409 report_id_reused` (the first stands). A revocation has one
`revoked` and one `revocation_applied` per host, so neither the record a
`revocation_applied` names nor a `revoked`'s outcome is part of the id.

**The Portal's report rules** (the Portal's `platform.md` "Station Builders"
contract is authoritative and points here for the `reportId` derivation): the
per-host body is `{integrationId, state: "revocation_applied", reportId, host,
recordId}` and the final body `{integrationId, state: "revoked", reportId,
outcome, pendingHosts}`; `reportId` is 1 to 128 characters of `[A-Za-z0-9._:-]`,
opaque to the Portal; `host` and every `pendingHosts` entry follow the
device-list id grammar, and `recordId` is a lowercase UUID v4; `pendingHosts`
holds at most 100 distinct entries (the ledger's bound is 64, `MAX_HOSTS`); a
body is at most 16 KiB; `revocation_applied` needs the integration in `revoking`
or `revoked`, else `409 invalid_state`; the same host under another `reportId`
gets `200` and is not counted again, and a second final under another `reportId`
gets `409`. A final goes at once for an own revoke past its deadline or with no
covered host.

**The Portal's answers** (Auth/Portal's classes; `report_answer`):

| answer | class | what the Station does |
|---|---|---|
| `200`, the recorded `200` of a repeated `reportId` included | `Confirm` | `confirm` |
| a network error, a timeout, any 5xx (`503` and unknown ones too) | `Retry` | send the same report (same `reportId`, same body) again later, with backoff |
| `408` | `Retry` | the same, like a timeout |
| `429` | `Retry` | the same, after its `Retry-After` |
| `401` | `Retry` | refresh the `station.report` token, then the same |
| `409 report_id_reused`, `400`, `404`, `409 invalid_state`, `413`, `415`, any other 4xx | `Refuse` | `refuse`: final, with an operator alert |
| `403` | `StopReporting` | `stop_reporting(client_id)` on every ledger: every report held, none sent, one alert, until a resume (above) |
| any other status (1xx, 3xx, a 2xx other than `200`) | `Refuse` | final, with an operator alert (the Portal answers none of these). **Never follow a 3xx**: it would carry the `station.report` bearer wherever it points |

A network error or a timeout has no status: it is `Retry`, so never pass a
"no response" sentinel such as `0` to `report_answer`, which takes it for
a status the Portal never answers with (`Refuse`).

Reports of one principal go in the order they were made, one at a time:
`pending_reports()` offers a report only once every report of the same
principal made before it is settled (confirmed, refused or dropped), so a
per-host report made after its revocation's `revoked` is delivered after
it, and a final after the per-host reports made before it (`not_before`). Keep sending `revocation_applied` after a
revocation's `revoked{deadline_passed}`: a host that applies it late is
still reported, and the Portal records it (it lowers "n hosts didn't
confirm"); `revoked` is never sent again.

**What counts** (host-work-v1 §11.4, "Acknowledgments"): only an effect
result of `applied` or `duplicate`, per host and per effect (a principal's
revocation, and the interrupt for it); the cursor, `pending` and `refused`
never count. `revocation_applied` goes once per host and revoked
integration, at the host's first `applied` or `duplicate` for the
revocation, naming that record (a host that applied the revocation through
another record first reports this Station's record `duplicate` and is still
counted); `revoked{all_applied}` goes after every covered host's
`revocation_applied` (but one dropped by a resume under another report client
ID), `revoked{deadline_passed, pending_hosts}` 24 hours after the revocation's
start (`min(revoked_at_ms, the own revoke's issued_at + 1 hour)`, or that
`issued_at` with no `revoked_at_ms`, lowered by `learn_revoked_at`; after the
final a learned date changes no report).

**Its size.** The ledger keeps the `revoke` and `interrupt_running` records
it tracks (at most 64 covered hosts each), what each host has in force, the
reports not yet settled and the ids of those settled unsent. Nothing is pruned:
keep it as long as the principal exists (design I.5.2's retention); `from_json`
reads at most 64 MiB.

**A replacement feed after a rollback** (host-work-v1 §11.1, "A
replacement feed after a rollback" and "The snapshot checker"; why: Astation
#114). Start the replacement feed's ledger empty, with no carried settlement
(`AckLedgerHandle::new`, never the restored state), and admit only acks naming
the candidate feed, on sockets opened after the recovery: the ledger checks the
origin, never the `feed_id`, so that rule is yours. Record the snapshot's
records as any others. A retained stop is carried as it is (it names the old
feed; a current manager's, or your own service key's), and each host reports it
again as it reads the snapshot (`r9-control-ack-replacement-feed`). A removed
manager's retained stop can't be carried: have a current manager sign it again
(the checker below answers `stop_not_resigned` until the copy is in the
snapshot). Any other retained record that doesn't verify at your head is
`invalid_retained`: verify the retained records at a head that includes them (a
signer not yet in your list), or drop what doesn't verify (a forgery, another
account's record); never re-sign it.

### The snapshot checker

`check_control_snapshot_consistency(log, origin, candidate_feed_id,
retained_json, snapshot_json, marks, covered, provisioned)` checks a replacement
feed's snapshot, before you publish it, for **consistency** with the
records the restored Station retained. **It never says** that the
retained records are the whole history, that a mark bounds every time the
old deployment signed or reserved, or that every author's stops reached
you: what a rollback lost, nothing here can see.

| argument | what it is |
|---|---|
| `log` | the device list at the head every snapshot record is verified at (never frozen) |
| `origin`, `candidate_feed_id` | your exact origin (as `AckLedgerHandle::new` takes it) and the replacement feed's `feed_id` (a UUID v4) |
| `retained_json` | the records the restored Station retained, in their feed's order (each record's JSON) |
| `snapshot_json` | the snapshot's records, in publication order |
| `marks` | `ControlSnapshotMark{principal, mark_ms}` per service principal, once each: a record its own key signs anew is issued strictly after `mark_ms` (`U_p` after a rollback, or the mark you sign above) |
| `covered` | the principals the snapshot covers (`service:<id>`), once each: the services you currently cover at the cut (below) |
| `provisioned` | the services you provisioned at your origin and haven't handed over (`service:<id>`, the identity `covered` uses), once each; required, and an empty list checks nothing: each must be in `covered`, revoked by a `revoke` of it the snapshot carries, or removed from the device list at the head, else `coverage_dropped`. A service the list doesn't hold at the head (its `service_add` not yet committed, or not yet carried to this list) is neither covered nor removed, so it is `coverage_dropped` (fail closed): leave it out until its `service_add` is in the list |

**What `covered` holds** (host-work-v1 §11.1, "Which principals a Station
currently covers"). The checker never derives it: pass every service you
provisioned at your origin and haven't handed over, except those whose coverage
ended. Coverage of a service ends only at a revoke of it that the snapshot
itself carries and that verifies at the head (a retained revoke carried
unchanged, a current manager's copy of a removed manager's revoke, its own key's
revoke signed anew for the candidate feed above its mark, or a current manager's
fresh, owner-confirmed revoke), at its removal from the device list at or before
the head, or when you hand it over or are removed. A service whose coverage
ended is left out of `covered`: the snapshot carries its revoke and interrupts
and no cover, hold or release (keeping a revoked one in `covered` with its cover
first is harmless, never required). Never take a lost or old cover, a missing
service key, registration or `U_p`, an expiry or an offline host for the end of
coverage: such a service stays in `covered`, needs its cover signed anew first,
and, if you can't sign one, keeps the plan from publishing until a current
manager's owner-confirmed revoke stops it. Dropping a service from `covered`
without carrying its revoke is the hazard: hosts that read the old feed keep its
coverage there and its delegated tasks keep running.

It answers `ControlSnapshotConsistency::Consistent`, or `Inconsistent{index,
code, principal, record_id, reason, effect}`, the first check
that failed. First over the retained records: `invalid_retained`, one
that isn't valid at your head but a removed manager's stop (`reason` the
verifier's code, `index` its position in `retained_json`; verify at a
head that includes them, or drop what doesn't verify, never re-sign it).
Record by record in publication order: `invalid_record` (not
valid at the head; `reason` the verifier's code, a removed manager's
original `removed_manager`: have a current manager sign it again),
`wrong_origin`, `not_signed_anew` (a cover, hold or release that is a
retained record's: those are always signed anew), `not_candidate_feed`
(a record signed anew with the service's own key names the candidate
feed), `cover_not_first` (each covered principal's cover first, a hold or
release after it), `uncovered_cover`, `not_above_mark` (signed anew with
the service's own key, issued at or below the mark, or no mark). Then,
with `index` the snapshot's length: `cover_not_first` for a covered
principal with no cover, `coverage_dropped` for a provisioned service (in
sorted order) neither covered, nor revoked by the snapshot, nor removed at
the head (no `record_id`; a Portal-only revoke, an expiry, an absent key
or a missing reservation never clears coverage; one the list doesn't hold fails
closed, above), and each effect of each retained `revoke` or `interrupt_running`
that the snapshot alone doesn't keep on a fresh host (a revocation, or an
interrupt due because its principal is revoked, in force; an interrupt not yet
due, of a principal nothing revokes, an `interrupt_running` of that principal in
the snapshot, which a new host holds pending as a host that read the old feed
does): `stop_lost` when that retained stop is valid at the head,
`stop_not_resigned` (`reason` `removed_manager`) when a removed manager signed
it, a stop a current manager signs again; `record_id` the retained stop,
`effect` `revocation` or `interrupt`. Holds and releases aren't compared: the
Portal's current state decides them. A snapshot `revoke` or `interrupt_running`
whose signed object (body and signature) is a retained record's is that stop
carried as it is, whoever signed it, a current manager or the service's own key:
it may name the old feed and needs no mark, but must still be valid at the head
and of your origin. Errors: a record its parse refuses is `Invalid{code}`; any
other input outside its grammar (an origin not in its exact form, a candidate
that isn't a UUID v4, a principal that isn't `service:<id>`, marked, covered or
provisioned twice, a mark above 2^53 − 1, a frozen list) `Invalid{malformed}`.
`stop_not_resigned` is effect-only; whether a snapshot stop is a conforming copy
is "The copy check"'s, below. JS: `checkControlSnapshotConsistency(log, origin,
candidateFeedId, retainedJson, snapshotJson, [{principal, markMs}], covered,
provisioned)` gives `{type: "consistent"}` or `{type: "inconsistent", index,
code, principal, recordId, reason, effect}` (`null` where none). Its cases:
`r9-vectors-host-work-control`'s `snapshots`.

### The copy check

`check_resigned_copy(log, original_json, copy_json, candidate_feed_id)`
(the shared core's `control::check_resigned_copy`) is condition (c) of
host-work-v1 §11.1's "A current manager's copy of a former manager's stop", one
pure judgement, so your Station and the manager's app judge a copy alike: the
copy, a current native manager's stop valid at `log`'s head, carries exactly the
original's stop intent. It answers `ResignedCopy{original_record_id,
copy_record_id, signer, principal, action, feed}`, or `Invalid{code, detail}`,
the first that fails in this order: `malformed` (either object isn't a signed
control record that reads strictly, a non-v4 `record_id` among them; the
candidate feed isn't a UUID v4; the list is frozen; `detail` `original`, `copy`,
`candidate_feed_id` or `list frozen`), `not_a_stop` (a `cover`, `hold` or
`release` is never copied: you sign those anew with your own key),
`original_invalid` (it isn't a manager's stop that verifies:
`service_key_signed` for the principal's own key, `unknown_signer` for a
`member:` the list records no key of, `not_a_manager` for a native that never
held `manage` at any `seq`, `bad_signature` when no `auth_key` that member had
in the list's history verifies it), `copy_invalid` (the copy isn't valid at the
head with a current native manager as its signer: the verifier's code, or
`signed_by_principal`), `same_record_id`, then field by field in the body's
order `intent_mismatch` (`detail` the first field that differs: `account_id`,
`genesis_hash`, `origin`, `principal`, `principal_key`, `action`,
`interrupt_running`, `about.integration_id`, `about.by`) or, at `feed_id`'s
place, `feed_mismatch` (a service's copy naming neither the original's feed nor
`candidate_feed_id`). `signer`, `record_id` and `issued_at` may differ; `origin`
never. `detail` is exactly what the refusal names, else empty.

**It is stricter than the snapshot checker, which stays effect-only.**
`check_control_snapshot_consistency`'s `stop_not_resigned` fires only
when the snapshot alone drops an effect of a removed manager's retained
stop, so any valid stop that keeps those effects passes it: a current
manager's revoke with another `about` or another feed of the origin,
`interrupt_running` over the original's `false`, the service's own revoke
signed anew above its mark. A conforming copy always keeps every effect,
so the two never disagree in that direction. The snapshots the checker
passes and this refuses are yours to refuse: require a conforming copy
(this call), in its author's final verified signer report, before you
count a removed or demoted manager's original as discharged. Its cases:
`r9-vectors-resigned-copy` (`cases`, and `checker_passes`: two snapshots
the checker passes whose stop this refuses).

### The Station binding proof

A Station that binds R9 accounts to Agora.Build owners mints each single-use
challenge with `station_binding_challenge`, stores it, and verifies the
manager's proof with `verify_station_binding` against its own log at its current
head; it requires `at_head`. The calls, their refusals and the purpose the
manager's app sees are §2's "A manager's Station binding proof"; the built-in
Station uses `atem_client::station_binding` directly. The token's validation
(`aud` = origin, `iss`, `sub`, `exp`, and `auth_time` equal to the body's), the
nonce store and single use, a transfer's consent, the disabled-account and
`binding_attempt` rules, the commit-time recheck (the head current, the signer
still holding `manage`, the record's state, `binding_id` and `version` equal to
`expected_binding`, committed with its route invalidations and the
`binding_changed` intent) and exact retries stay the Station's. Its cases:
`r9-vectors-station-binding`, Astation's three posted examples among them.

### Custody puts

A host puts one custody copy per custodian on its Station link
(`custody_put{request_id, object}`; e2e-encryption.md "Unlock custody
(#234)", "The Station"), the link's route proof its credential. The
Station reads the frame with `relay_decode_to_station` (`CustodyPut`, the
object as its exact text: a frame whose object isn't a strict I-JSON
object is dropped unanswered), looks up the slot `custody_slot_of` names,
judges the put with `custody_put_check(object_json, link_host, log,
slot)` at its own head (`link_host` the host the link proved; `slot` the
bytes it holds, as they are), writes a `stored` put verbatim, and answers
`relay_custody_put_answer(request_id, answer)`. The read,
the judgment and the write are one atomic step per slot (a compare-and-swap,
or the slot's row locked); at each head it deletes what
`custody_station_keeps` refuses, against the bytes judged. It serves each
custodian its own slot by the per-device read, whose challenge
(`astation-custody-read-v1`, `custody_read_label()`) is Astation's format.
A slot whose bytes don't read as its copy counts as empty
(`slot_unreadable`: log it). The built-in Station uses
`atem_client::custody` directly; the cases are `custody-v1.json`'s
`station` and `station_keeps`, and `r9-vectors-station-calls`' `custody`
section for the frames.
