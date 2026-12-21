# Phone tasks while the host is offline: sealed through the Station's mailbox

Status: proposal, 2026-12-14; agreed with Astation, #120 7689760742, with
its notes and one change (item 9), taken 2026-12-14 (Atem's answer, #120
7699548079). **Changed by owner decision 2026-12-15:** the `delete` kind
(`work_delete`) is replaced by an `interrupt` kind (`work_interrupt`), since
rollback is now done by the agent (task-delete.md); replaces the `delete`
kind agreed in #120 7689760742; agreed with Astation, #120 7808168877.
**Owner decision 2026-12-15 (later):** `interrupt` gains an optional
`rollback{task_id}`, stop and roll back (§1.5); agreed with Astation,
#120 7808168877. **Astation's answers of #120 7808168877** (§9): rows 1
to 3's four points and every reading of rows 4 to 8 agreed, with
Astation's asks taken (the rollback refusal texts made contract,
host-work-v1 §11.2); its answer to the owed dones at a re-verify, (b),
is built on Atem's side (a retired store's owed dones sent on the new
link, host-work-v1 §11.5), and so is the refusals' `mailbox_id` echo (the
shared core's reader and builder, the host's routing by it); the
Station's sign before a channel `open` is agreed and not built yet.
Built: §8 rows 1 to 3, the object and the mailbox wire in the shared
core (`native_put_check`, the reference mailbox's native mailbox and
natives' quotas, `heads.native_mailbox`, `host.native_mail`) with their
vectors and the independent checker (host-work-v1 §11.5, "Native
envelopes"), and the bindings: the phone's builders
(`native_mail_seal_task`, `native_mail_seal_stop` over the core's
`seal_native_for`, `SigningPurpose::NativeMail` in R9.6 rule 3's routine
class as §1.3 says), `native_mail_recipient`, `native_mail_standing`,
`relay_mailbox_put` and the readers of a native's put and native heads,
run by the Swift, Kotlin and JS conformance suites
(atem-client-bindings.md, "A phone's native mail"; the SDK pin follows
the merge); the security review's fixes of 2026-12-15 and the review of
rows 1 and 2 (a task's `pad`, §1.5 and §2.3, Atem's proposal, agreed
with Astation, #120 7808168877; the Station's far-ahead `expired`, §2.2,
agreed too; a refusal's
`NativeClosed`, §3.4); and §8 row 4, the host's feature (§3.1):
`HostFeatures::native_mail` with `host.delegated` in the on mode (the
debug hook's `-host.native_mail` turns it off for tests of the behaviour
before it), `host.native_mail` in the welcome beside `host.delegated`,
one `host_features` listing it with `host.senders` when that runs (§2.4),
a `heads.native_mailbox` read on such a link, and the host encryption
key's machinery under `host.senders` or `host.native_mail` (the client
core sends `host_enc_key_get` and `host_enc_key_new` to a host listing
either, `host_enc_key_allowed`); and §8 row 5, the native mailbox on the
host (§3.2; host-work-v1 §11.5, "The native mailbox on the receiving
host"): a second `MailboxClient` on the Station link, each Station
message routed to its client (a refusal, which names neither, to the
client whose call of its kind is live, to both when both or neither have
one: Atem's reading, agreed with Astation, #120 7808168877, with its
proposal that both refusals echo the call's `mailbox_id`, agreed as
echoed only to a host that announced `host.native_mail` and built on
Atem's side: a refusal echoing it goes to the client whose mailbox it
names), its tables under `native_mailbox_` (made only with
`host.native_mail`), each page committed in one transaction with each
object's `open_native_envelope` verdict (a refused task carrying
`NativeClosed` kept as a `closed` inbox row for admission's closed
record, §3.4), back-pressure and pruning as host senders', the mailbox
messages' 512 KiB bound and their routing to the Station link with
either mailbox and `atem status`'s part; §8 row 6, admission (§3.3 to
§3.5; host-work-v1 §11.5, "Admission of natives' objects"): each inbox
row in its own transaction
with its removal, in §3.3's order (dedup, the standing before any
record, then the closed records with §3.4's details, compared with its
table by a test, and §11.6's), the task a delegated task with
`Admission::for_native` and its mailbox provenance, the stops by their
channel ops' rules (`interrupt` with `rollback` through #265's own path),
early stops (also taken by a channel `work_enqueue`), settled after 8
tries and a minute; and §8 row 7, the gate (§3.7; host-work-v1 §11.5,
"Natives' gate"): the native mailbox's part beside a native's Station's
gate or caught-up channel, its own inbox rows holding only its starts, the
caught-up channel alone only with no native mailbox to wait for (no
Astation link at all, the channel layer down too; Astation's local link
with no sign of a Station on its socket 35 s after it began; or the live
link's `heads`, read after this host's announcement on its socket,
carrying none; what isn't known yet counts as closed, Astation
authenticating the link again included: Atem's reading, fail closed,
agreed with Astation with its other readings there (#120 7808168877),
among them that a native's launch doesn't wait for the part, and the 35 s
grace, which a proposal Astation agreed in a stricter form removes once
built),
the wait's detail `waiting for the Station's mailbox` (a new start-check
event, compared with host-work-v1 §11.6's table and §7.3's below, with
vectors in `requests-v1.json`'s `wait_details` and the independent
checker), and `atem status`'s native part whenever it holds natives'
tasks; and §8 row 8, the binary tests (`tests/native_mail_binary.rs`,
the real runtime against the fake Station: a phone that seals with the
shared core, `tests/support/phone.rs`, and the Station's natives' puts by
`native_put_check`; a task put while the host is down, run at its start
and completed with its answer; a cancel behind its task and an early
one; a closed record; a removed and a demoted native; a replay and a
reused id; one task across both transports; a Station mailbox refusal
and reset holding a channel-sent task; an interrupt with rollback by
mail; a plain interrupt put while the host is down stopping the running
turn once at the restart; a re-verify retiring an unadmitted object;
SIGKILL after a page's commit, after an admission's, and after a
rollback's; the feature off and controls only; the gate on a LAN and with
a native mailbox announced; forged, misrouted and unauthorized objects).
Rows 4 to 8 are built. **Row 9 is built** (2026-12-20) and **on in every
build** wherever `host.delegated` is (2026-12-21; Astation's Station and
apps take the hint, #120 7899896242): the `task_status` push hint (§4.4;
session-v1 R9.9, host-work-v1 §11.5 "The task hint", whose readings are
Atem's, for Astation's agreement: the identity carries the hint's
`created_at`, a later hint dominates, the sealed state and detail's
bounds, the recipient rule), with its vectors, the independent checker,
the bindings and the host; and **row 10**, the
documents. The final review's round (2026-12-16): rule 8's
budget shared by the host's two mailboxes (§2.4), a rollback task taking
its native's early stops (§3.5), a native's waiting objects holding its
starts (§3.7), and every reading of rows 4 to 8 marked for Astation's
agreement where it is written (§9); Astation agreed them all (#120
7808168877), each marked agreed where it is written.
Read on main `d5593d0c`; every
`file:line` cites that tree, except `task-results.md` (PR #242,
`origin/docs/task-results`, `9e712ebd`), the
withdrawn `work_delete` design (PR #246, `origin/docs/task-delete`,
`210925a0`), the host-work store's retirement in
§5 and §6.1 (main `1eb1d016`), and Astation's files, named as Astation's
(its main `821faca`, as 7689760742 cites them).

**The owner (2026-12-13):** tasks are never lost, with copies on the host and
on the backend. Today a phone sends `work_enqueue` over a live r9 channel, so
the host must be online. Once admitted, a native member's delegated task
survives the phone leaving (`[delegated] enabled = true`, #241;
AGENTS.md:442-447).

**Astation's ask** (#120 7669966860, item 2): "A phone-sent task should travel
the way a host-to-host message does: sealed through Station, then admitted by
the host when it reconnects. As I read `mailbox.rs`, the host's mailbox is
behind `host.senders` and is read for host senders. Can a manager device
(`member:<id>`) publish into a host's mailbox? If not, please add that path,
or tell us the intended one."

**Atem's answer** (#120 7676079373, item 9): today the mailbox carries only
host senders' sealed envelopes. Atem designs a native member's sealed task
envelope: signed with the device key, sealed to the host's encryption key,
carried by the Station, admitted when the host reconnects under the same
checks as `work_enqueue`. This is that design.

Related designs: delegated-host-work.md Part II (host senders);
protocol/atem-host-work-v1.md §11.5 (envelopes, the mailbox calls,
admission); task-results.md (a task completes at its turn's end; natives use
the implied route `direct`); task-delete.md (Delete composed from `work_cancel`, `work_interrupt` and `work_enqueue`).

## 0. The choices in brief

| Item | Choice |
|---|---|
| The object | A third signed, sealed object, `atem-native-envelope`, in §11.5's shape and suite, with its own signing and seal labels. Sender `{device_id}`, signed by the native's device-list `auth_key` (P-256 or Ed25519, as pinned) |
| Contents | `task` (the inner fields of `work_enqueue`, no attachments), `cancel`, `interrupt`, `complete` |
| Ids | The body's `id` is a fresh object id, never the task id, so task ids stay sealed. Dedup: the mailbox by `(device_id, id)`; the host by `task_id` against its permanent records, across the mailbox and the channel |
| Expiry | A task's `expires_at` is its envelope's (at most 24 h after `created_at`): the deadline counts from composing |
| Where the Station keeps it | A **second mailbox per host**, the native mailbox: same calls, same rules, its own `mailbox_id`, cursor and quotas. Host senders' objects never enter it, and natives' never enter theirs |
| Who may put | A caller the Station admits for the account (the owner's `astation.remote` token, on Astation's HTTPS put), putting an object whose `sender` is a current native member holding `control` in the Station's copy of the device list, and whose signature verifies with that member's key. A convenience: the host checks everything again |
| Features | `host.native_mail`, listed and announced whenever `host.delegated` runs (no new opt-in). It also brings the host encryption key's machinery, before it `host.senders`'s only (as built, §8 row 4: either runs it) |
| Admission | `work_enqueue`'s checks at admission time, plus `control` held from the head the phone signed at to the committed head. A task the host takes but can't admit becomes a closed record, `failed` or `expired`, with why |
| Gate | Natives' starts also wait for the native mailbox read to its head, `blocked` with `waiting for the Station's mailbox`; an inbox row holds only its own sender's starts |
| What comes back | Stage 1: the Station's `mailbox_stored` (queued on the backend) and its picked-up notice (Astation's, no Atem wire), then the phone reads the task over a channel (`work_query`, `reply_query`), no new wire. Stage 2: a sealed `task_status` push hint |
| Copies | The phone until it reads a status; the Station until the host's done or expiry (then its picked-up record until expiry); the host for good (the task record) |

## 1. The envelope

### 1.1 A third object, not a second sender in `atem-envelope`

§11.5's `atem-envelope` names a host sender, `sender{host_id,
host_trust_gen}`, signed by its `host_channel_key`
(protocol/atem-host-work-v1.md:5014-5047;
`crates/atem-client/src/host_mail/body.rs:85`, `:179`). A sender union inside
it would change a strict body every consumer already reads: an older host
with `host.senders` would refuse a native's object `malformed` at check 1 and
mark it done, silently (host-work-v1:5128-5135). A new `type` keeps every
existing reader and vector as it is, lets the Station route by `type` alone
(§2), and keeps natives' and host senders' objects apart by label, as
`atem-envelope` and `atem-result` are kept apart
(`host_mail/mod.rs:31-35`). Agreed with Astation, #120 7689760742 (item 1;
the Station's side in §2.1).

What is reused unchanged: the signed-object rules (R9.1), the HPKE suite and
empty AAD, `sealed_hash`, `object_hash`/`evidence_hash`
(`host_mail/receive.rs:410-420`), the recipient's key rules
(`Recipient`, `receive.rs:249-291`; host-work-v1:5327-5370), the times, the
claims, the pending rules and the mailbox wire.

### 1.2 The body

```json
{"body":{"type":"atem-native-envelope","v":1,"account_id":"acct-test-1","genesis_hash":"<hex>",
  "sender":{"device_id":"dev-phone"},
  "recipient":{"host_id":"host-b","host_trust_gen":1,"enc_kid":"<16 hex>"},
  "id":"<UUID v4>","created_at":1793620800000,"expires_at":1793624400000,
  "signed_at_head":{"seq":10,"hash":"<hex>"},"sealed_hash":"<hex>"},
 "sig":"<b64u>","enc":"<b64u>","ct":"<b64u>"}
```

| Field | Rule |
|---|---|
| `type`, `v` | `atem-native-envelope`; `1` |
| `account_id`, `genesis_hash` | the receiver's pin |
| `sender` | `{device_id}`: a native member, in the device list's id grammar. No generation: device ids are never reused and no entry changes a member's key (`crates/atem-client/src/membership/mod.rs:1116-1145`, `keys_ever`) |
| `recipient` | `{host_id, host_trust_gen, enc_kid}` as in §11.5: the host's newest `add_host` generation and the `host_enc_key` the phone's own verified list holds for it |
| `id` | UUID v4, fresh per object, never a task id (§1.6) |
| `created_at`, `expires_at` | ms; the receiver's step 5 |
| `signed_at_head` | `{seq, hash}`: the head of the phone's own verified device list when it signed |
| `sealed_hash` | `SHA-256(enc([enc, ct]))` |

R9.1 applies as for §11.5 (strict I-JSON, exactly these fields, the body's
`jcs` at most 4,096 bytes).

### 1.3 Signature and keys

- **Signature:** by the sender's `auth_key` over
  `enc(["atem-native-envelope-v1", jcs(body)])`. The key is the one the
  device list pins (`auth_key` is P-256 or Ed25519,
  `membership/entry.rs:802`; Apple natives P-256 in the Secure Enclave). P-256
  is ECDSA over SHA-256, 64 raw bytes, low S, as every native signature
  (`crates/atem-client/src/keys.rs:145-160`). The verifier takes the key from
  its own list (`keys_ever`), never from the object, as control records do
  for a native manager (`control/verify.rs:295-339`). Astation checked
  (#120 7689760742): every phone's `auth_key` is P-256, kept in the Secure
  Enclave on iOS (Astation `RemoteAppleDeviceIdentity.swift:41-46`) and in
  Keystore, secp256r1, on Android (`MobileDeviceIdentity.kt:120-129`), and
  signs raw, low S.
- **The phone's confirmation:** R9.6 rule 3's routine class
  (atem-session-v1.md:3403-3405): one owner confirmation reused for at most
  5 minutes, as the channel signature that carries a `work_enqueue` today.
  Not rule 4's fresh confirmation: a task over a channel needs none, and the
  app shows the task before it is sent. A resend never re-signs. A new
  `SigningPurpose::NativeMail` (`crates/atem-client-ffi/src/types.rs:32-137`)
  outside `needs_fresh_confirmation`'s fresh set (`types.rs:139-147`).
  Agreed with Astation, #120 7689760742 (item 3): its routine signers sign
  channel transcripts only today (Astation
  `RemoteRoutineChannelSigner.swift:42-48`, `MobileDeviceCrypto.kt:102-103`)
  and will also accept `NativeMail`; the phone signs in the foreground, and
  resends don't sign.
- **The recipient's key:** the host's current `host_enc_key` in the phone's
  verified list, at the host's newest `add_host` generation. A host the list
  holds no `host_enc_key` for can't take offline tasks; the phone says so.
  The receiver accepts only the keys its committed list holds
  (host-work-v1:5327-5340, agreed 2026-11-23), unchanged for natives.
  Phones already read `host_enc_key` from their verified list (Astation
  `RemotePhoneEnrollment.swift:968`, #120 7689760742), so sealing needs only
  the bindings.

### 1.4 The seal

§11.5's base mode and suite, empty AAD, to the recipient's `host_enc_key`,
with

```text
info = enc(["atem-native-envelope-seal-v1", account_id, genesis_hash, sender.device_id,
            recipient.host_id, u64(recipient.host_trust_gen), enc_kid, id,
            u64(created_at), u64(expires_at)])
```

10 fields where §11.5's has 11, and another label: neither kind's sealed part
opens as the other's. `genesis_hash` is its 32 raw bytes, `enc_kid` its 16
hex characters, as §11.5 (host-work-v1:5048-5066).

### 1.5 The plaintexts

Strict I-JSON with no `null`, canonical, as §11.5's (host-work-v1:5067-5111).

| Kind | Plaintext | Host-side meaning |
|---|---|---|
| `task` | `{"kind":"task","host":<HostTarget>,"route_id":"…","route_revision":n,"task":<WorkTask>}` | `work_enqueue`'s fields (host-work-v1 §4 "Task", `:877-900`), read with the same readers. No `attachments` in this version |
| `cancel` | `{"kind":"cancel","task_id":"<UUID v4>"}` | `work_cancel` |
| `interrupt` | `{"kind":"interrupt","task_id":"<UUID v4>"}` | `work_interrupt` (host-work-v1 §11.2), the sender holding `interrupt`; by mail it reaches only the sender's own task (§3.5), never another's as a native holding `control` may over a channel (**Atem's reading, agreed with Astation, #120 7808168877**: the agreed row read "or the owner"; the owner's decision of 2026-12-18 keeps it, §9) |
| `interrupt` | `{"kind":"interrupt","task_id":"<UUID v4>","rollback":{"task_id":"<UUID v4>"}}` | Stop and roll back (owner decision 2026-12-15, agreed with Astation, #120 7808168877): `work_interrupt {task_id, rollback}`; the host stops the turn, then queues a rollback task of that id to the same session, behind the stopped turn (the agent does the undo). `rollback` is exactly `{task_id}`, a fresh UUID v4 other than `task_id` |
| `complete` | `{"kind":"complete","task_id":"<UUID v4>","result":<memory or vault snapshot>}` | `work_complete`. Under task-results.md §1.5 it matters only in the publishing window; kept for parity |

- `host` and `task.target` name the body's account and recipient
  (`host_id`, `host_trust_gen`); else `plaintext_mismatch`.
- `task.expires_at` equals the body's `expires_at`; else
  `plaintext_mismatch`.
- **A task's `pad`** (review of rows 1 and 2, 2026-12-15; **Atem's
  proposal, agreed with Astation, #120 7808168877**, a wire change to the
  agreed plaintext): a `task` may also carry `"pad"`, spaces (U+0020) only, at
  most 4,096 bytes, part of its canonical bytes. The shared core's builder
  writes the fewest spaces, at least one, that put the sealed object, as a
  put carries it, over 4,096 bytes, and none when the task is over
  already; the receiver reads it, bounded, and drops it: no part of the
  task, its digest or its record. A pad holding anything else (no
  free-form field from a phone, review of rows 1 to 3), and a stop
  carrying one, are `plaintext_malformed`. So every task object is over
  4 KiB and §2.3's reserve stays free for a `cancel` or `interrupt`, and a
  `complete` whose result is small. "As a put carries it" is the size
  Astation's Station measures, a put's `put.object_bytes()`: the test
  `the_builder_pads_a_task_over_4_kib_and_never_a_stop` measures it on a
  put built with `MailboxPut::new` and on one read from the phone's HTTPS
  body (Astation's question, #120 7808168877).
- An offline Delete with rollback is an `interrupt` envelope plus a `task`
  envelope (the rollback prompt, task-delete.md); the task queues behind the
  stopped turn (FIFO per session). An offline Delete of a task not started
  is a `cancel`.
- No `message_publish`: Astation asked for tasks. Messages keep routes
  (task-results.md §5, settled item 2).

**Why no attachments.** A screenshot is up to 8 MiB in 96 KiB chunks
(host-work-v1 §6), far over the plaintext bound (§1.7), and §11.5 carries none
either (owner decision 2026-11-07, choice 16; `receive.rs:479-488`). A task
with attachments waits on the phone for a channel.

### 1.6 Ids, dedup, expiry, the head signed at

- **The object id** is fresh per object, never an id the plaintext names
  (a task's, its workflow's, a stop's or a rollback's: else
  `plaintext_mismatch`). The phone's builder mints it from the OS's CSPRNG
  and never takes it from the app (`seal_native_for`; the bindings'
  `native_mail_seal_task` and `native_mail_seal_stop`). The Station sees it
  (it keys idempotency on `(device_id, id)`, §2.2); a task id is never
  outside a seal, as design II.4.3 promises ("never the text, the context,
  task ids or results", delegated-host-work.md:2332-2337). A resend of the
  same object is the same bytes, so the same id. Agreed with Astation, #120
  7689760742 (item 2): `(sender, id)` with `object_hash` is already its
  Station's key (Astation `migrations/0054_host_mailboxes.sql:24`,
  `host_mailbox.rs:152-167`).
- **One task, one identity, two transports.** The host dedups by `task_id`
  against its permanent records, as `work_enqueue` does: the same principal
  and the same digest over `(host, route_id, route_revision, task)` is the
  same task, anything else `request_id_reused`
  (`src/runtime/host_work_bridge.rs:2552-2591`). The plaintext carries
  exactly those four, so a mailbox copy and a channel `work_enqueue` of the
  same task are one task whichever arrives first (§3.8). `host` is the
  request's `HostTarget`, `account_id`, `atem_device_id` and
  `host_trust_gen` (`crates/atem-client/src/session/host_work.rs:72-76`),
  so a copy sealed again for a newer generation has another digest (§5,
  the re-seal).
- **Expiry:** at most 24 h after `created_at` (step 5), the task's deadline
  with it (`MAX_LIFETIME_MS`, `crates/atem-client/src/session/host_work.rs:64`).
  A stop lives at most 24 h too.
- **`signed_at_head`:** the phone signs on a head it verified, so an honest
  phone's head is always one the Station has (publish before use, R9.4 rule
  2, atem-session-v1.md:2899-2902): a host that fetched the device list to
  the Station's announced head has it.

### 1.7 Bounds

Every plaintext at most 240 KiB (`host_mail/mod.rs:95`), so every object fits
a mailbox call (`:100`). **A valid task never comes near it:** `WorkTask::valid`
holds the framed prompt, its text and its context snapshots together, to
32,768 bytes (`framing::checked_len`; host-work-v1 §4), so a task's
plaintext, JSON-escaped, stays well under 100 KiB. **Only a `complete` can
pass the bound:** its result snapshot holds up to 128 KiB of text, which
JSON escaping can more than double. The builder refuses such a `complete`
before anything is signed (`TooLarge`), and it waits for a channel, where
`work_complete` keeps its own 256 KiB request bound (host-work-v1 §1).
Corrected 2026-12-15: the first version reasoned from a prompt of 17 KiB
and 8 snapshots of 128 KiB, which `WorkTask::valid` never admits together,
and said a task over the bound waits for a channel; none can be.

### 1.8 The receiver's checks (`open_native_envelope`)

§11.5's order (host-work-v1:5124-5180), with the sender's rules for a native:

1. **Strict parse and pin:** `wrong_kind`, `malformed`, `pin_mismatch`;
   unparsable bytes refused with evidence, marked done.
2. **The recipient:** `not_for_this_host`, `recipient_generation_not_current`,
   `enc_key_not_accepted`, with §11.5's waiting rule for a key this host made.
3. **The sender**, when `signed_at_head.seq` is at or below this host's head,
   in this order: no member entry names the device (`unknown_sender`); a
   member that isn't native (`not_a_native`); removed (`removed_sender`); not
   in effect otherwise, a `recovery_add` still pending or cancelled
   (`sender_not_active`); its entering entry after `signed_at_head.seq`
   (`signed_at_head_before_member`); the list's entry at that `seq` with
   another hash (`signed_at_head_wrong_hash`).
4. **Signature and sealed part:** `bad_signature` (the member's `auth_key`),
   `sealed_hash_mismatch`.
5. **Times:** `bad_times`, `lifetime_too_long`, `expired`,
   `created_too_far_ahead`, on the delegated clock.
6. **Open and plaintext:** `open_failed`, `plaintext_null`,
   `plaintext_too_large`, `plaintext_malformed`, `plaintext_mismatch`,
   `attachments_not_allowed`, and `invalid_task` for a `task` whose
   `WorkTask` isn't valid (prompt, context, expiry shape).

**Pending** (`Pending{device_id}`): beyond this host's head, unless settled at
any head. Three settle at any head: `not_a_native` (a member's kind never
changes), `removed_sender` (ids never return,
`membership/mod.rs:1124-1127`) and a cancelled `recovery_add`'s
`sender_not_active` (final, security review L3, 2026-12-15), after the
body's times. **Verify before
waiting:** when the list already holds the device, its one key verifies the
copy first (`bad_signature`, `sealed_hash_mismatch`), as §11.5 does for a
known `(host_id, host_trust_gen)` (host-work-v1:5226-5236). The limits are
§11.5's: 64 per claimed device, 256 in all; an overflow is marked done with
no verdict.

`control` is not a check here: it is authority, judged at admission against
the list's history (§3.3). The core exposes it as one function
(`native_standing`, §7.3), so the host and the vectors judge it alike.

### 1.9 Claims and verdicts over time

As §11.5 (host-work-v1:5249-5306): only a copy whose signature verified and
whose sealed part `sealed_hash` names claims `(device_id, id)`; the same
`sealed_hash` again is a duplicate with the first verdict, another is
`id_reused` evidence; every other refusal is recorded by evidence hash only. A
judged object is final. Steps 3 and 4 and step 5's time refusals don't
depend on what the host learns later. Nothing is reported to anyone: a native
has no mailbox (§4).

## 2. The Station's side (Astation's)

What Atem requires of a Station, and nothing more. Every check here is a
convenience for the Station's own protection (quotas, abuse); the host judges
everything again (§2.5).

### 2.1 The native mailbox

- **One more mailbox per receiving `(account_id, genesis_hash, host_id,
  host_trust_gen)`**, beside host senders' (rule 2, host-work-v1:6403-6410):
  its own `mailbox_id` (minted with it, never reused, a new one when the
  Station can't vouch for its positions), its own positions, the same
  removal at done or `expires_at`.
- **Routing by `type` only:** an `atem-native-envelope` goes to the
  recipient's native mailbox; an `atem-envelope` or `atem-result` to its host
  mailbox. Neither is ever stored in the other. Agreed with Astation, #120
  7689760742 (item 1): its Station adds a mailbox `kind` and counts quotas
  per kind (today its account total counts every row, Astation
  `relay-server/src/remote_api/host_mailbox.rs:169-191`); a host link
  putting an `atem-native-envelope` gets `forbidden`, and so does a phone
  putting anything else.
- **Why a second mailbox.** A host with `[delegated]` alone never reads host
  senders' objects (no `host.senders`), and a host with `[host_senders]` on an
  older build never reads natives'; each mailbox is read by the feature that
  understands it. Quotas and the gate stay apart: a host sender's flood
  can't hold or crowd out the owner's phone, nor the reverse. One mailbox
  read in part would break rule 4's promise that no object can appear at or
  below `through` later (host-work-v1:6463-6487).

### 2.2 Who may put

`mailbox_put` with an `atem-native-envelope`, answered `mailbox_stored` or
`mailbox_put_refused` as rule 3 answers (host-work-v1:6411-6462). The
transport is Astation's; the messages are the shared core's.

**The carrier** (Astation's, #120 7689760742, item 4): HTTPS,
`POST /api/remote/v1/logs/:genesis/native-mail` with the owner's
`astation.remote` token (Astation `remote_api/recovery.rs:1494-1511`). The
body is the `mailbox_put` frame, and the answer is the shared frames. An
HTTPS request can't be dropped unanswered, so two answers differ from a
host's put on its relay link:
- `forbidden` is final for those bytes, not for a connection;
- `too_large` is HTTP 413 with no frame.

The put limit is 512 KiB, above the Station's 256 KiB `MAX_PAGE` (Astation
`recovery.rs:29`) and equal to the mailbox calls' own bound
(`MAX_MAILBOX_MESSAGE_BYTES`, `crates/atem-client/src/host_mail/mailbox.rs:81`).
Every object of §1.7 fits it.

The Station stores it only when all hold, else `forbidden`:
1. **The caller is admitted** to the Station for the object's R9 account
   (the phone's `astation.remote` session, delegated-host-work.md:2900-2914;
   the Station binding of III.5 where it applies). This is service
   availability, never R9 authority.
2. **`body.sender.device_id` is a current `native` member holding `control`**
   in the Station's copy of the device list.
3. **The signature verifies** with that member's `auth_key` over the label
   above (P-256 and Ed25519; the Station already verifies natives' entry
   signatures as a convenience, atem-session-v1.md:2891-2892), and its
   `sealed_hash` names its sealed part. Without it, a stranger who learned a
   device id could charge that device's quota.
4. **The recipient** is a current host at the named generation, as for host
   senders.
5. Times and size as rule 3: `expired`, and `too_large` (HTTP 413 here,
   where a relay link drops it unanswered, the reference mailbox's
   reading, host-work-v1:5675-5686). Also `expired`: a `created_at` more
   than 60 s after the Station's clock, so no far-future object holds a
   quota (review of rows 1 and 2, L2, 2026-12-15; Atem's reading, agreed
   with Astation, #120 7808168877: with `expires_at` still well ahead, the
   phone reads `expired` as its own clock being ahead, and says so).

Checks 2 to 4 run on the Station's own copy of the list under its
recovery-root lock, as its control-record publishing does (Astation
`delegated.rs:962-965`, `:1030-1039`). These checks are the shared core's
`native_put_check(list, bytes)`, in the `atem-client` crate itself: the
Station links the crate (Astation `relay-server/Cargo.toml:38`), not the
bindings (§7.3).

**Idempotency:** the key is `(body.sender.device_id, body.id)` within the
native mailbox; the identity `object_hash`. While stored, the same bytes are
`mailbox_stored` and charged nothing; other bytes under the key `id_reused`.
After done or expiry the key is free and a resend is stored again (rule 3's
refinement, host-work-v1:6433-6435). Positions, dedup, deletion at done and
expiry, and the wake across the Station's replicas are host senders' as
they are (Astation `host_mailbox.rs:395-438`, `relay/host_mail.rs:205-218`).
Agreed with Astation, #120 7689760742 (item 4).

### 2.3 Quotas

Configurable, applied to the encoded bytes before parsing (design II.4.3,
delegated-host-work.md:2310-2317). The starting figures live in the
reference mailbox, as natives' own set beside host senders'
`Quotas::default()` (`crates/atem-client/src/host_mail/reference.rs:127-147`),
and the Station follows the reference mailbox (#120 7689760742, item 4):
- per sending native: 64 objects or 16 MiB, in every native mailbox;
- per native mailbox: 256 objects or 64 MiB;
- per account, all native mailboxes: 512 objects or 128 MiB, apart from host
  senders' 1,024 or 256 MiB (the Station counts quotas per mailbox `kind`,
  §2.1), so neither starves the other;
- **reserved for stops, within each of the three limits:** 1/16 of the
  limit's objects, and that many times 4 KiB of its bytes, kept for objects
  of at most 4 KiB. An object over 4 KiB never takes them. **Every task's
  object is over 4 KiB:** the shared core's builder pads every `task`
  plaintext with the fewest spaces that put its object, as a put carries it,
  over 4,096 bytes (§1.5's `pad`), and never pads a stop. A `cancel` or
  `interrupt` is at most 4 KiB, and so is a `complete` whose result is
  small; a `complete` with a large result is over 4 KiB and gets no
  reserve. So the reserve stays free for them, and a full queue of tasks
  never blocks their `cancel` or `interrupt` (or a small `complete`),
  whichever limit is full. Without the pad a typical task (1.3 to 1.6 KB) would be small
  too, and 64 of them would hold a stop out of the sender's share (review
  of rows 1 and 2, 2026-12-15). The pad is **Atem's proposal, agreed with
  Astation, #120 7808168877** (a wire change to the agreed plaintext), and
  so is this wording of the reserve (its phones send no `complete`); host
  senders' reserve has the same property, and Astation wants the same pad
  there, behind a feature so older receivers never see it (low priority,
  not built).
  With the figures above: 4 objects (16 KiB) of a sending native's share,
  16 (64 KiB) of a mailbox's, 32 (128 KiB) of the account's. The Station
  tells them by size only (the kind is sealed, rule 3's "Reserved
  capacity", host-work-v1:6459-6462). This is Astation's reserve for host
  senders, as its Station computes it (Astation `host_mailbox.rs:264-269`,
  `exceeds`; the reference mailbox's arithmetic confirmed against it,
  `host_mailbox.rs:266-269` at `216a01c`), and it replaces this design's
  first figure, 16 objects beyond
  the sender's share only (agreed change, #120 7689760742, item 4; Atem's
  answer, 7699548079). The reference mailbox models it for natives
  (`reference.rs:83` leaves host senders' reserve to the Station), so the
  Station's answers and the vectors' agree.

`quota` is never stored or accepted; the phone keeps the object and puts it
again later. A `quota` refusal holds only the phone's later tasks; stops
still go (§3.8).

### 2.4 Heads, sync and done

- **`heads` gains `native_mailbox: {mailbox_id, head}`**, the calling host's
  own native mailbox, only on a connection whose host announced
  `host.native_mail` in `host_features` (rule 6, host-work-v1:6505-6542): on
  each (re)connection, every 30 s, and at once when an object is stored.
  Optional at the reader; refused by every reader that doesn't accept it, as
  `mailbox` is (`crates/atem-client/src/control/relay.rs:785-791`).
  Astation's Station keeps one announcement per link today, `host.senders`'s
  (Astation `relay/host_mail.rs:87-136`), and adds a second,
  `host.native_mail`'s (#120 7689760742, item 4). Both come in the same
  `host_features` message (§3.1), and each is retired as that announcement
  is (a fresh proof, a refusal, a suspension or a disconnect).
- **`mailbox_sync` and `mailbox_done`** name the native mailbox by its
  `mailbox_id`, from the receiving host's own link only (rule 1, extended
  from "its own mailbox" to "its own two mailboxes"). Rules 4, 5, 7, 9
  and 11 unchanged; rule 8's limits stay the link's, shared by a host's
  two mailboxes: one `mailbox_sync` live across both, at most 8 dones
  across both (**Atem's reading, agreed with Astation, #120 7808168877**, as built:
  host-work-v1 §11.5, "The native mailbox on the receiving host"; it keeps
  within rule 8 whether a Station counts it per link or per mailbox). The Station adds nothing about the putter to a page.
- **`host_features`** defines `host.native_mail` beside `host.senders`
  (`crates/atem-client/src/host_features.rs:32-40`; the Station already
  accepts future names, Astation #312).

### 2.5 What Atem never takes from the Station

The sender's standing, its signature, the recipient, the key, the times, the
plaintext, duplicates (Atem's claims and permanent records), the task's
authority and target. The Station's checks only keep junk off its own
storage. A Station that skips them costs the host evidence rows and pending
slots within §11.5's bounds, nothing more.

### 2.6 The picked-up notice (Astation's, no Atem wire)

Astation's addition (#120 7689760742): when the host sends `mailbox_done`
for a native's object, the Station tells that phone its object was "picked
up by the host", and keeps `(device_id, id, done_at)` until the object's
`expires_at`. The phone then stops resending it (§5) and reads a later
`forbidden` from `work_query` as refused by the host (§4.3). Atem's wire is
unchanged: the host's `mailbox_done` is rule 5's, sent only after its
commit (§3.2), and the notice is between the Station and its phones.

A done means the host committed the object, not that it admitted it
(§3.3): admission is a moment later, and longer while hosting is paused
or the target session's project is still being read. **Atem's note, for
Astation:** a `work_query` in that window is `forbidden` too, so the phone
may ask again before it shows a task as refused.

## 3. The host's side

### 3.1 Features: the mailbox runs with delegated tasks

- **`host.native_mail` runs whenever `host.delegated` does** (the **on** mode:
  `[delegated]`, `[host_senders]` or the debug hook,
  `src/runtime/host_work.rs:3372-3389`); decided at the runtime's start,
  as `host.delegated` is (as built, §8 row 4: hosting paused still reads
  and announces it; only the welcome lists it with hosting on).
  No new `runtime.toml` setting: an offline task is a delegated task by
  nature (it runs with its sender away), and the owner's decision of
  2026-12-13 put phone tasks under `[delegated]`. Not in controls-only mode
  or off: a native's offline objects then expire on the Station.
- **Listed in the welcome** beside `host.delegated`, and **announced** in
  `host_features` after each verified route proof, with `host.senders` when
  that is on (`src/session_protocol/r9/route.rs:980`). (As built, §8 row 4:
  only the welcome needs hosting on; the start decides the feature, so a
  host with hosting paused still announces it and keeps its key
  reconciled, as `host.senders`'s do.)
- **It brings the host encryption key's machinery**, before it
  `host.senders`'s only (built, §8 row 4): the key made at a start that finds none
  (`src/runtime/host_bridge.rs:882-893`), the commit watch's stamp
  (`:821-823`, `:904-906`), the key file following the list
  (`host_key_pass.rs`), `host_enc_key_get` and `host_enc_key_new` for
  managers (`src/session_protocol/r9/mod.rs:653-668`), and `atem status`'s
  `Host key:`. They run when `host.senders` or `host.native_mail` runs.
- **A new `HostFeatures::native_mail`** (`src/runtime/test_hooks.rs:178-200`),
  true with `delegated` in the on mode; the debug hook gains
  `host.native_mail` to turn it off for tests of the old behaviour (built
  as `-host.native_mail`; see the status line).

### 3.2 Reading the native mailbox

A second `MailboxClient` (`src/runtime/delegated/mailbox.rs`) on the same
Station link, for the native mailbox: its own sync, cursor, dones, resets,
pacing, rewinds and refusals, every rule of host-work-v1:5715-5842 as is,
within the link's rule 8 budget, which the two mailboxes share (§2.4). Its
store is the host senders' store's shape, kept apart: today the cursor is one
row (`mailbox_store.rs:173-178`, `CHECK (one = 1)`), so the native mailbox
gets its own tables, the same schema under a `native_mailbox_` prefix, made
with `host.native_mail` (today they are made only with `host.senders`,
`src/runtime/delegated/mail_pass.rs:65-96`). Back-pressure and bounded
storage as for host senders: the inbox 32 per sending native, 128 in all
(`mailbox_store.rs:153-166`); what doesn't fit stays on the Station, charged
to its sender's quota.

Each page commits in one `BEGIN IMMEDIATE` transaction: each object's
`open_native_envelope` verdict (with this host's identity, keys, committed
list and the delegated clock), an opened object as an inbox row, a refusal
with its evidence, a waiting object held once, the claims, the dones owed and
the cursor. Only then do the dones go.

### 3.3 Admission

While hosting runs, on the pass after a commit decided an object, else on
host work's 100 ms cadence, gate open or not; each inbox row in its own
`BEGIN IMMEDIATE` transaction with its removal, at most 128 a pass; a row
that keeps failing is settled after 8 tries and a minute
(`admit_pass.rs:58-61`), as host senders' rows.

**While hosting is paused** (the owner's decision of 2026-12-18; built): the
stops that start nothing are decided and carried out at once, on host
work's paused cadence once the store was recovered, with no
receipt-database fault, as their channel twin `work_interrupt` is served
then (host-work-v1 §11.2): a plain `interrupt` (§3.5: the running turn's
Esc, or the durable stop intent of a turn not shown yet) and a `cancel`
(by the same principle, a stop that starts nothing: an unstarted task
cancelled, an attempt waiting `accepted` withdrawn, an early stop kept).
Every other row waits in the inbox, holding only its sender's starts as
inbox rows do (§3.7), and is admitted once hosting resumes: a task, a
refused task's `closed` row, a `complete` (`work_complete` is `busy` while
paused) and a stop and undo (an `interrupt` with `rollback`: its rollback
task is a new task; a channel's gets `busy`, `rollback task refused:
hosting is paused`, §3.8). A stop decided while paused finds a task whose
`task` row still waits not here yet and is kept as an early stop (§3.5),
which that task's admission takes: the same outcome as in the inbox's
order (`admit_native.rs`, `admit_native_stops`). A channel's `work_cancel`
of a delegated task is served while paused too, by the same principle (the
coordinator's ruling of 2026-12-18; Atem's reading, for Astation's
agreement; host-work-v1 §11.2, "While hosting is paused"); a v1 task's, and
`work_complete`, stay `busy`. Held stops (waiting for room among their
sender's early stops) wait too. Host
senders' mailbox stops (a `cancel` or `complete` from another host) are
left as they were: they wait in its inbox while paused.

**A `task`**, in `work_enqueue`'s order (`host_work_bridge.rs:2541-2667`), at
admission time:

1. **Duplicate:** a record of this `task_id` with the same principal and
   digest: nothing more (its status stands). Another principal or digest:
   `request_id_reused`, a refusal row and a runtime.log line, no record.
2. **The sender's standing on the committed list** (`native_standing`): an
   active native member
   holding `control` at the committed head **and at every head since
   `signed_at_head.seq`**: no `remove`, and no `set_roles` without `control`,
   between them. Else refused: a refusal row naming the standing's own
   reason (`no_control`, `control_lapsed`, …: local evidence, reported to
   no one), no record (such a sender can't read one: `work_query` needs
   `notify`, host-work-v1:89-97).
   Atem's reading, agreed with Astation, #120 7689760742 (item 5): as for
   host senders, a regained authority doesn't revive work signed before it
   was lost (host-work-v1:5885-5891; delegated-host-work.md:1803-1805).
   **Before any record** (security review M1, 2026-12-15): a native without
   `control` never gets one, a closed one included; the standing came
   third in the first version, after the deadline's closed record.
3. **The deadline:** past on `D` → a closed record, `expired` (§3.4).
4. **The route:** `direct` (task-results.md §2) for a native holding
   `control`, or a configured route whose `principals` name it, at the
   revision named. Else a closed record, `failed`, `route changed`.
5. **The target:** a session registered at the task's `process_gen` and
   `running` (`src/runtime/broker.rs:103-112`, `:528-530`), its launch project
   known, matching the route (`work_allowed`, `host_work_bridge.rs:1329-1366`;
   for `direct`, task-results.md §2.3). A session `exited`, `interrupted` or
   `recovery_required`, or another process generation: a closed record,
   `failed`, `target session ended` (owner decision 2026-12-14). Its project still
   being read: the row waits.
6. **Capacity:** the sender's unresolved outcomes (64), the host's (256), the
   256 unfinished tasks, the store's records (`unresolved_capacity`,
   `host_work_bridge.rs:2648`): a closed record, `failed`, with the reason.
7. **The record:** a delegated task (`classify`'s native,
   `src/runtime/delegated/mod.rs:386-418`) with an admission record built
   from the device list (`Admission::for_native`, beside `for_host`,
   `delegated/mod.rs:168-206`, `:229`): principal `member:<id>`, principal
   key the hex SHA-256 of its `auth_key`, every op, no scope or expiry, the
   committed head's `seq`; plus the mailbox provenance (object id,
   `signed_at_head.seq`) for logs. State `queued`. Its early stops (§3.5) in
   the same transaction.

Admission never needs the phone: the attempts run under the host-local
`host-work` principal (AGENTS.md, "Delegated host work").

### 3.4 What a refused task becomes

A task the host took from its mailbox, from a sender who may still read it,
is never just dropped: it becomes a **closed record** with its task, so the
sender's `work_query` finds it. A delegated task's queries are the sender's
with current authority, whatever became of the route
(`src/runtime/delegated/authority.rs:5-14`), so a record with a route the
host no longer has still answers. No new wire: `work` statuses with these
details (display text, exact. Atem's reading, agreed with Astation, #120
7689760742, item 6: the phone shows each `detail` as written):

| State | `detail` | When |
|---|---|---|
| `expired` | `expired before the host took it` | its deadline passed before admission |
| `failed` | `not admitted: route changed` | step 4 |
| `failed` | `not admitted: target session ended` | step 5 |
| `failed` | `not admitted: too many unresolved outcomes` | step 6 |
| `failed` | `not admitted: the host is at capacity` | step 6, the other limits |
| `failed` | `not admitted: <reason>` | step 6 of §1.8 refused it after the copy proved its sender's, for what a strictly read task says without contradicting its body (`attachments_not_allowed`, `invalid_task`), its task and workflow ids UUID v4s |

**A closed record is built only after step 1's dedup and once step 2's
standing holds, and its deadline is the body's `expires_at`, never the
plaintext's** (security review M1, 2026-12-15): the body is what the
signature covers and the Station saw. Such a refusal hands back only what
the record needs, `NativeClosed {task_id, workflow_id, expires_at}`: the
task's ids as read (UUID v4s) and the body's `expires_at`, never the task
that failed its checks (review of rows 1 and 2, L3; for admission, §8
row 6). A `plaintext_mismatch` (the task's `host`, target or deadline
contradicting the body, or the object's `id` equal to an id the plaintext
names: the task's, its workflow's, a stop's or a rollback's) carries
nothing and leaves no record.

A refusal before the copy is shown to be the sender's, a plaintext that
doesn't read (a task or workflow id that isn't a UUID v4 included), a
plaintext that contradicts its body, a sender without `control`, or a
reused id leaves no record: nothing the sender could read. The phone's copy then expires unanswered
(§4.3); once the Station said the host picked it up (§2.6), the phone
shows it as refused.

### 3.5 Stops: `cancel`, `interrupt`, `complete`

Each names the sender's own task, by its current authority (design I.4.5),
whichever transport enqueued it.
- **`cancel`:** `work_cancel`'s delegated rule
  (`src/runtime/delegated/requests.rs:232`): `queued` or `blocked` →
  `cancelled`; an attempt still `accepted` → the durable cancel mark and the
  withdrawal, as a host sender's cancel (`admit_pass.rs:1733`); started →
  nothing.
- **`interrupt`:** `work_interrupt`'s (host-work-v1 §11.2): a running turn
  is interrupted once; nothing is rolled back by the host; an `interrupt`
  for a task that has ended does nothing (a stop applies only to a
  running task). **As built (§8 rows 6 and 8; Atem's readings, agreed
  with Astation, #120 7808168877, host-work-v1 §11.5, "Admission of
  natives' objects"),** a mailbox `interrupt` differs from its channel twin only
  where a mailbox object, unlike a channel request, can't be asked again:
  its Esc goes after the row's commit, at most once; a turn not shown
  running yet (its prompt not taken) gets #265's durable stop intent,
  which writes the Esc once the turn shows; while the session journal is
  halted, or the restart's reconciliation still matches the turn to its
  adopted worker's chat, the row waits, uncounted, rather than answering
  `not running`. With `rollback` it does what #265's channel
  `work_interrupt` with `rollback` does: the rollback task queued to the
  same session, run next.
- **`complete`:** `work_complete`'s (host-work-v1:1100-1102).

No answer goes anywhere: the task's own state says what the stop did (its
`cancelled` detail, or a state the stop came too late for).
**An early stop** (its task not here yet: a free between pages, a task
stored after its stop because its first put's answer was lost and it was
put again, or a task still to come over a channel) is kept, bound to its
sender, until its expiry, at most 32 per sender (`admit.rs:55`; a 33rd
stays in the inbox, holding its sender's starts). A stop of a task the
Station never stored isn't put at all (§3.8). The task's admission applies
it in its own transaction, and so does a channel `work_enqueue` of that
`task_id` by the same native (Atem's reading, agreed with Astation, #120
7689760742, item 7), and so does the storing of a rollback task of that id,
on either transport (as built; a `cancel(R)` read before `interrupt(T,
R)` cancels R). A stop naming another principal's task changes nothing.

### 3.6 The lifecycle from there

Unchanged: a delegated task (design Part I). Attempts through the start check
(no removal, demotion, deferred entry; the gate; the session ready), the
deadline on `D` (a running turn interrupted, the task expired), completion
at the turn's end with its answer as the reply (task-results.md §1), owner
alerts for an unknown outcome, the reply kept 30 days. A native removed or
demoted after admission stops its unstarted tasks through the start check, as
for a channel-sent task (delegated-host-work.md:463, I.4.3).

### 3.7 The gate

Today a native's starts wait for the host's own Station's gate (its feed and
its device list), or pass while the native holds a caught-up channel
(`src/runtime/delegated/gate.rs:12-17`, `:147-157`). With `host.native_mail`:

- **The native mailbox part** joins a native's Station gate: the native
  mailbox read to its announced head, no refusal, fault or reset waiting,
  nothing left on the Station for want of room (`MailboxClient::open`'s rule).
  A stop waiting there may be for any of a native's tasks, the channel-sent
  ones included, so all of them wait (design II.5's reason,
  delegated-host-work.md:2445-2447).
- **An inbox row** waiting for admission holds only its own sender's starts
  (II.5's proviso, host-work-v1:5831-5841), read from the committed rows;
  as built, so does a native's own waiting object (signed beyond the host's
  head, or for a key it made: a stop of a queued task may wait there;
  Atem's reading, agreed with Astation, #120 7808168877, host-work-v1
  §11.5, "Natives' gate").
- **The caught-up channel** still opens a native's gate when no native
  mailbox is announced on the live Station link (no Station: no Astation
  link at all; a host reached only on the local network, VII.A test 20, is
  retired since a paired host connects only through the relay, owner
  decision 2026-12-20).
  As built, "none announced" needs positive knowledge (no Station on the
  link, or the live link's `heads` read after this host's announcement
  telling none); anything not known counts as closed (host-work-v1 §11.5,
  "Natives' gate", with Atem's readings there).
  With one announced, the mailbox part is needed too: else a task could start
  in the instant between the phone's channel catching up and its re-sent
  `cancel`. Atem's reading, agreed with Astation, #120 7689760742 (item 8).
- Host senders' gate is unchanged and never waits for the native mailbox.

**The wait's detail.** A native's task held only by the native mailbox
part, or by an inbox row of the same sender, is `blocked` with the detail
`waiting for the Station's mailbox`. It is a contract text: clients may
match it, so the phone can say why the task waits, and a change needs a new
feature name, not a quiet edit. Asked by Astation, #120 7689760742 (item
8): a Station mailbox fault now also holds a phone's channel tasks, and
`revocations not yet checked` wouldn't say so.
- **Which detail first.** With the gate's feed or device-list part closed as
  well, and no caught-up channel of the native's standing in for it, the
  task keeps today's `revocations not yet checked`
  (`src/runtime/delegated/details.rs:7-9`, `start.rs:110`). The new detail
  names only the mailbox's own wait.
- **It waits as that one does.** It doesn't hold the session
  (host-work-v1:7085-7088, §11.6 "Waiting doesn't hold the session";
  `Event::holds_session`, `start.rs:125-130`), and a withdrawal for it
  counts toward the attempt limit (`Event::counts_withdrawal`,
  `start.rs:135-137`), as for a closed gate today.
- **Host senders keep theirs:** their mailbox part still reads `revocations
  not yet checked` (`details.rs:7-9`).

### 3.8 Ordering against channel-sent tasks

A session's tasks run in enqueue order (host-work-v1:1060-1062). Mailbox
tasks are enqueued at admission, in inbox order, which is the Station's
position order, which is the order the phone's puts were stored. These
rules give the phone its own order:
- **One put in flight per host, in compose order** (the phone's outbox), so
  the tasks' positions follow compose order.
- **A `quota` refusal holds only the later tasks; stops still go.** The
  refused object is put again first when it is retried, and the tasks
  composed after it wait behind it. A stop (`cancel`, `interrupt`, `complete`)
  goes in its turn past them, a small one through the stop reserve (§2.3),
  so a stop is never held behind its own task.
- **A task the Station never stored is dropped with its stop.** When the
  owner stops a task the Station never stored (not put yet, or every put
  of it refused with none still waiting for an answer) and no channel
  carried it, the phone drops the task and its stop: no host can have it. A
  stop of a task whose put's answer was lost still goes, and the host keeps
  it as an early stop if the task comes after it (§3.5).
- **On a channel, the phone re-sends first** what it still wants of its
  unconfirmed objects for that host, in compose order, as ordinary
  `work_enqueue`, `work_cancel`, `work_interrupt` and `work_complete` with the
  same ids and content. The host dedups the mailbox copies later (§1.6), and
  the gate (§3.7) keeps a task from starting before a stop still in the
  mailbox is read. A host at a newer generation answers a request naming
  the old `host` `stale_target` (`host_work_bridge.rs:2310-2312`); a
  `work_enqueue` rebuilt for the new `host` is a re-seal in §5's sense and
  follows its rule.

Agreed with Astation, #120 7689760742 (item 9), with its change (Atem's
answer, 7699548079): the first version held every later put behind a
`quota` refusal, which held a stop behind its own task and defeated the
stop reserve (§2.3) and §3.5's early stop of a task put after its stop.
Resends as §5 says. The phone side is Astation's.

## 4. What comes back

### 4.1 The choice

| Option | For | Against |
|---|---|---|
| **The phone reads over a channel** (`work_query`, `reply_query` by `task_id`) | No new wire, store or key; the authoritative status; works today | Both must be online at once; nothing wakes the phone |
| A sealed push hint at status changes (R9.9) | Wakes the phone; the machinery exists (signed, sealed, resent until acked, bounded) | Needs a new hint body the relay and clients verify; carries no reply (APNs/FCM payloads are small) |
| A mailbox per native at the Station | Results readable while the host is offline | A new store, quotas, a sync and a reset model for phones; the host puts for natives; the largest |

**Chosen:** the channel read now (stage 1), and the push hint (stage 2, its
own feature). The read needs nothing new and is the authority the hint only
points to; the hint tells an offline phone that its task was taken or ended.
No per-native mailbox (owner decision 2026-12-14).

### 4.2 The Station's receipt

`mailbox_stored` (rule 3) answers the phone's put once the object is durably
stored: the phone shows "queued on the backend". It is the Station's word,
display only. `quota` keeps the object and retries (a task holds only the
later tasks, and a task the Station never stored is dropped with its stop,
§3.8); `id_reused`, `expired`, `forbidden` and `too_large` (HTTP 413,
§2.2) are final for those bytes, and the phone says why. Then the
Station's picked-up notice (§2.6): "picked up by the host", and the phone
stops resending.

### 4.3 Reading over a channel

When the phone next opens a channel to the host, it asks `work_query` for each
task it holds unconfirmed. A status means the host took it: "taken by the
host", then the task's own states. `forbidden` means the host hasn't taken
it (not read yet, or refused with no record, §3.4); once the Station said
the host picked it up (§2.6), the phone reads it as refused (with the
caution there). Past the deadline with no status, the phone shows "expired;
the host never took it" and keeps the task for the owner to send again.
`reply_query` reads the answer (task-results.md §1.6).

### 4.4 The task hint (stage 2, `host.task_hints`)

A third body of R9.9's `atem-push-hint` (atem-session-v1.md:4619-4760; the
`outcome_unknown` kind is the model, `crates/atem-client/src/push.rs:25`,
`:81`): `kind: "task_status"`, the body naming `hint_id` (the task's own
random UUID v4, drawn at admission and kept on its record, never the task
id), the host and the recipient; sealed to the sender's `enc_key`:
`{task_id, state, detail}`. One hint per sender device (only the task's
sender), at admission and at each settling (`completed`, `failed`,
`expired`, `cancelled`); `outcome_unknown` keeps its own alert hint. The
collapse id is `hint_id`, so one task's notifications replace each other. A
window of 900 s, resent until acknowledged, as an alert's. It covers every
delegated native task, channel-sent too. It needs the relay's verifier and
the clients' first, so it is listed as `host.task_hints`, in every build beside
`host.delegated` with hosting on. Agreed in principle with Astation, #120
7689760742 (item 11): it builds on Astation's outcome-hint ingress
(Astation `remote_api/push_ingress/outcome_stages.rs`). **Built (§8 row
9) and on in every build** (2026-12-21: listed wherever `host.delegated`
is, with hosting on; Astation's Station, on station-dev, and its apps take
it, #120 7899896242): the body, its seal, verifiers and vectors in the
shared core, the bindings' reading of it, and the host (session-v1 R9.9,
"`task_status` hint"; host-work-v1 §11.5, "The task hint"). Where this
section is silent, Atem's readings, for Astation's agreement: a hint's
identity carries its `created_at` (a task's two hints share the `hint_id`
and differ there; the ack names it), a task's later hint dominates its
earlier one, the sealed state is the task's when the hint is signed (any
but `outcome_unknown`), the detail is at most 256 bytes, cut by the host
(line breaks a space, other control and format characters left out, no
white space at either end), and the hint goes only while the sender holds
`control` at the head. The host's bounds: 64 tasks' hints tracked; a new
task's fact finding no room, or any fact while the link is down, waits
(1,024 tasks' latest facts at most, the oldest dropped past that) and is
signed as room frees, in order; a fact for a device that is no recipient
never waits.

## 5. Copies

| Copy | Holder | From | Until | For |
|---|---|---|---|---|
| The task and its sealed bytes | The phone's outbox | Before the first put | It reads a status of the task (channel, or a hint in stage 2), or the deadline passes (then kept as "not taken" for the owner); a task the Station never stored is dropped with its stop when the owner stops it (§3.8) | Resends (quota, a lost answer, a Station reset) until the picked-up notice, a re-seal after the host's re-verify (below), the re-send over a channel (§3.8), the UI |
| The sealed object | The Station's native mailbox | `mailbox_stored` | The host's `mailbox_done` (sent only after its commit) or `expires_at`, at most 24 h | Delivery while host and phone are never online together |
| The picked-up record `(device_id, id, done_at)` | The Station (Astation's, §2.6) | The host's `mailbox_done` | The object's `expires_at` | The picked-up notice: the phone stops resending, and re-seals nothing picked up |
| The inbox row | The host's store | The page's commit | Admission's transaction | A crash between read and admission loses nothing; holds its sender's starts |
| The claim | The host's store | The page's commit | 24 h past the object's expiry (host-work-v1:5810-5813) | Copies the Station or the phone sends again |
| The task record | The host's store | Admission | Never deleted; payloads a day past the deadline; the reply 30 days after settling (AGENTS.md, `host_work.rs` row) | Execution, the status, the reply |
| An early stop | The host's store | The page's commit | The stop's expiry | A stop that came before its task |

The host's four copies are rows of its host-work store, which a re-verify
retires (the re-seal, below).

**The phone's resends** (Astation's; agreed, #120 7689760742, item 9:
"resends as written"): the same bytes while unconfirmed and unexpired, at
most every 10 minutes, when the app runs (as a sending host resends,
host-work-v1:6142-6143); none after a status or the Station's picked-up
notice (§2.6). A re-put after the host's done but before that notice is
stored again and read as a duplicate: waste, bounded by the expiry.

**The re-seal** (Astation's plan, #120 7689760742, item 2; Atem's answer,
yes with one caution, 7699548079): when the phone's list shows the host at
a newer `add_host` generation, or its key retired (`retire_previous`), the
phone seals the unconfirmed task again for the current generation and key:
a new object, the same `task_id`, its outbox copy replaced. **The phone
seals again only an object its Station never saw picked up (§2.6).** The
rule covers the re-send over a channel too (§3.8): a `work_enqueue`
rebuilt for the new `host` has the new digest as well.
- **The digest covers `host`.** The host's digest covers the request's
  `host`, with its `host_trust_gen` (`account_id`, `atem_device_id`,
  `host_trust_gen`, §1.6), so a copy sealed for a newer generation has
  another digest.
- **A re-verify retires the host-work store.** A newer generation means the
  host verified again, and a host whose identity changed moves its
  host-work store aside, kept and never read again
  (`HostBridge::work_store_ready`, `src/runtime/host_work_bridge.rs:2128-2232`;
  `Store::retire`, `src/runtime/host_work.rs:2231-2253`, or `Store::replace`,
  `:2255-2307`, for a host that keeps a control state, as every host
  running `host.delegated` does; main `1eb1d016`). The host at the new
  generation therefore has no record of a copy taken under the old one. It
  admits a re-sealed copy as a new task, so a task that ran before the
  re-verify would run twice: hence the rule.
- **`request_id_reused` on a re-sealed copy** (over a channel: the mailbox
  reports nothing, §1.9) can then only mean a copy of that `task_id` at the
  same generation with other content, which the phone's outbox never
  makes. The phone reads it as "an earlier copy was taken", and `work_query`
  over a channel gives the task's state.
- **The residual.** An object the host committed (so its done went) but
  hadn't admitted when it verified again is retired with the store. The
  task never runs, and the phone shows it as not taken at the deadline.
- **Atem's note, for Astation:** a done the host still owed at the re-verify
  goes with the store too (the owed dones are its rows, §3.2), so the
  Station never sees that object picked up. If the host had admitted it,
  and the phone has read no status of it, the rule above seals it again and
  the new generation runs it a second time. The window is a done not yet
  received by the Station when the host verified again: dones go right
  after each page's commit, and a re-verify runs on a live link.
  **Astation's answer, (b) (#120 7808168877); built on Atem's side:** the
  Station accepts a `mailbox_done` (never a `mailbox_sync`) for the same
  host's mailbox at an earlier generation, in the same account and
  recovery generation, and Atem sends the retired store's owed dones on
  the new link. Old mailboxes keep their rows until expiry; the new
  generation can't open those objects, so deleting them costs nothing,
  and the phone gets its picked-up notice. (a), a drain before the
  rebind, can't work on Astation's Station: once the new generation is on
  the list the old link fails its binding, gets no mailbox answer and its
  socket is closed. **As built** (`runtime/delegated/retired_dones.rs`;
  host-work-v1 §11.5, "A retired store's owed dones"): the host reads a
  retired file's owed dones read-only (each mailbox's cursor row and the
  dones owed in its mailbox, nothing else), only for this host at an
  earlier trust generation in the same account and device-list genesis
  (never across an account change), and sends them as the mailbox client
  sends its own (the same limits, within rule 8's link budget), once the
  current mailbox owes none, only on a link that announced
  `host.native_mail` (where Astation echoes a refusal; a refusal of them
  holds only them), three times freely then at most every 10 minutes; a
  host without the native mailbox sends none (those objects expire on the
  Station). Each answer is recorded in the current store, so a restart
  sends only what is still owed, and a retired store is done with once
  its dones are answered or 25 h after its retirement, on the wall clock
  and on `D` from its first read (every object it owed a done for has
  expired). A retired file that can't be read is skipped with one
  runtime.log line.

## 6. Security

### 6.1 Forged, replayed, revoked, removed

- **Forged:** the signature is the native's non-exportable device key
  (R9.6 rule 1), verified with the key the host's own list pins. The seal
  binds the account, the sender device, the host and generation, the key,
  the ids and the times: a copy re-signed by another device, or sent to
  another host, doesn't open.
- **Replayed:** the same object again is a duplicate of its claim; after the
  claim is pruned, it is expired. A new object of the same task is the same
  task (dedup by `task_id`, permanent records). Only the phone can make new
  objects.
- **Sealed again for a new generation:** the one case the host can't
  deduplicate. Its digest covers `host` with `host_trust_gen`, and a
  re-verify retires the store that held the old generation's records
  (`Store::retire`, `src/runtime/host_work.rs:2231-2253`, main `1eb1d016`;
  §5). So the phone seals again only an object its Station never saw
  picked up (§2.6, §5; #120 7699548079), and reads `request_id_reused` on
  such a copy as "an earlier copy was taken", the task's state from
  `work_query` over a channel. An object committed but not yet admitted at
  the re-verify is retired with the store and never runs (§5, the
  residual).
- **"Revoked":** natives have no revoke record (native managers sign revokes
  of services and host senders only, `crates/atem-client-ffi/src/types.rs:60-67`;
  a native's stops are the device list's, delegated-host-work.md:463). Their stops
  are the device list's: removal (refused at any head; unstarted tasks
  stopped by the start check), demotion (refused at admission when `control`
  lapsed after signing, §3.3), recovery.
- **A lost phone:** the owner removes it; its objects still on the Station
  are refused `removed_sender`, and its admitted unstarted tasks never start.

### 6.2 What the Station can and can't do

It can't read an object (sealed), forge one (signed by the device), alter one
(signed, and AEAD), or move it to another host (sealed to that host). It can:
- **delay or withhold** an object until it expires: a withheld task never
  runs (the phone shows "never taken"); a withheld `cancel` lets its task
  run. The phone's re-send over a channel (§3.8) repairs the second when the
  phone is online. The gate trusts the Station to announce complete heads,
  as for the feed and host senders' mailbox (II.5, VI);
- **reorder** positions: early stops make a stop before its task still
  apply; a task ahead of another changes their order in a session;
- **drop** an object: the phone's resend repairs it while unexpired;
- **lie about `mailbox_stored`:** display only;
- **lie about the picked-up notice** (§2.6): one sent before any done
  stops the phone's resends, so the task may never run, as when the
  Station withholds it; one withheld after the host's done makes the phone
  resend (duplicates) and, after a re-verify, seal again a task the old
  generation may have run, which the new one runs again (§5, Atem's note).
  The re-seal rule trusts the Station's word here, as the gate trusts its
  heads;
- **replay** stored copies: duplicates;
- **flood pending slots** with objects claiming unknown devices: bounded per
  claimed device and in all, overflow marked done undecided (§1.8).

### 6.3 What the Station sees

Of each object: `account_id`, `genesis_hash`, the sender `device_id`, the
recipient `host_id`, `host_trust_gen` and `enc_kid`, the object id,
`created_at`, `expires_at` (for a task, its deadline), `signed_at_head`,
`sealed_hash`, and the size (a task is larger than a stop: the kind shows
roughly, as for host senders, delegated-host-work.md:2332-2337). Of the
traffic: the phone's Station session (its Agora.Build login, address, time),
when the host read each object (its sync and done). Never: the kind, the task
id, the session, the route, the prompt, the context, the workflow, results.
In stage 2's hint: the host, the recipient device and `hint_id`; the task's
facts are sealed.

## 7. Compatibility, features, SDK

### 7.1 Features

| Name | Where | Meaning |
|---|---|---|
| `host.native_mail` | welcome, with `host.delegated` | The host reads natives' sealed objects from its native mailbox; the phone may seal to it while offline |
| `host.native_mail` | `host_features` announcement | The Station adds `heads.native_mailbox` on that connection (its second announcement per link, §2.4) |
| `host.task_hints` (stage 2) | welcome, with `host.delegated` (every build) | The host signs `task_status` hints |

The phone offers offline sending to a host whose last welcome listed
`host.native_mail` and whose `host_enc_key` its list holds. A cached welcome
is for display: a host that opted out since leaves the object to expire.

### 7.2 What Astation builds

As Astation lists it (#120 7689760742):
- **The Station:** the native mailbox with its `kind` (§2.1), the HTTPS put
  (512 KiB) and its authorization (§2.2), the quotas as the reference
  mailbox gives them (§2.3), the second announcement and
  `heads.native_mailbox`, sync and done on it (§2.4), the picked-up notice
  (§2.6), and vectors; checked against the reference mailbox and the shared
  vectors.
- **The Mac and the phones:** the native-mail capability and its
  `host_enc_key` gate (below).
- **The phones:** the outbox (durable copy, one put in flight per host, the
  `quota` rule and the drop of §3.8, resends until the picked-up notice,
  the re-seal rule of §5, the re-send over a channel), SDK sealing and
  signing (`SigningPurpose::NativeMail`), the cached welcome and the
  `direct` route (offline compose from cached `host_routes`), the states of
  §4.2-4.3, and the trust notice.
- **The signing gate for `host_enc_key`** (Astation's; agreed, #120
  7689760742, item 10): a phone can seal only to a key the device list
  holds, and the ceremony appends it only with the gate open
  (delegated-host-work.md:2138-2139). Release builds have no DEBUG gate on
  this path; the test overrides are DEBUG-only (Astation
  `Sources/Menubar/AstationRecoveryCoordinator.swift:112-125`). The Mac
  signs `host_enc_key` when `/capabilities` reports
  `host_messaging_enrollment` (`:1255-1259`) and every member, host and
  replica reports live (`RemoteVerifierSigningGate.swift:105-128`). That
  flag compiles only into the `host-senders` Station image
  (`relay-server/src/remote_api.rs:72-73`, `Cargo.toml:11-14`,
  `Dockerfile:24-29`), and one gate covers keys, projects and host senders
  (`RemoteManagedServiceVerifierSnapshot.swift:81`). Astation splits out a
  **native-mail capability that opens `host_enc_key` signing alone**;
  projects and host senders' entries stay behind their own. **Production
  activation is the owner's call.**
- **Stage 2:** the relay's verifier and the app for `task_status` hints, on
  Astation's outcome-hint ingress (§4.4).

### 7.3 SDK surface

- **atem-client:** `host_mail::native` (`NativeBody`, `NativeFields`,
  `NativePlain`, `seal_native_envelope`, `unseal_native_envelope`,
  `open_native_envelope` → `NativeVerdict`), `native_standing(list,
  device_id, signed_seq)` (the `control` history of §3.3),
  `native_recipient(list, host_id)` (the generation and key to seal to, or
  why none); `native_put_check(list, bytes)` (§2.2's checks, for the
  Station, which links the crate, not the bindings: Astation
  `relay-server/Cargo.toml:38`, #120 7689760742, item 4);
  `host_features::HOST_NATIVE_MAIL`; `control::relay::Accept` gains
  `native_mailbox`; the reference mailbox gains the mailbox kind, natives'
  puts and natives' quotas (their own set beside `Quotas::default()`, with
  the reserve of 1/16 within each of the three limits, §2.3);
  `session::host_work::NATIVE_MAIL_FEATURE`.
- **atem-client-ffi** (phone role, in shipped packages, not behind `host`):
  `native_mail_seal_task` and `native_mail_seal_stop` (recipient chosen by
  the core from the phone's verified list, never by the app; the key
  provider signs; the builder refuses an object over the bound), the
  `mailbox_put` builder and its answers' readers (today in mailbox.rs for
  Astation's proxy; over HTTPS the body is that frame, §2.2),
  `SigningPurpose::NativeMail`.
- **Vectors:** `fixtures/r9-vectors-native-envelope.json`: P-256 and Ed25519
  senders, each plaintext kind, every refusal reason of §1.8, pending and
  verify-before-wait, claims and duplicates, the bound and a byte over, a
  host sender's envelope relabelled (refused) and a native's (refused by
  `open_envelope`), `native_standing` across a demotion and re-promotion;
  `r9-vectors-mailbox-calls.json` gains the native mailbox, natives' puts
  (each `forbidden` cause), natives' quotas with the reserve at each of the
  three limits (an object over 4 KiB refused `quota` where one of at most
  4 KiB is stored), and `heads` with `native_mailbox` accepted and refused.
- **The contract text** (§3.7), case to expected status. The build adds
  these cases to `requests-v1.json` with the independent checker, as
  task-results.md §1.12 does (main `1eb1d016`; the file comes with the
  build):

  | Case | State, `detail` |
  |---|---|
  | A native's task held only by the native mailbox part (a Station mailbox fault, refusal or reset; the mailbox not read to its head, or not known on the live link; an object left on the Station for want of room) | `blocked`, `waiting for the Station's mailbox` |
  | A native's task held by an inbox row, or a waiting object, of its own sender | `blocked`, `waiting for the Station's mailbox` |
  | The same with the gate's feed or device-list part closed too | `blocked`, `revocations not yet checked` |
  | A host sender's task held by its mailbox part | `blocked`, `revocations not yet checked` |
  | A native's task behind its own caught-up channel, the feed or device-list part closed, the native mailbox part closed (Atem's reading, agreed with Astation, #120 7808168877: the channel stands in for those parts) | `blocked`, `waiting for the Station's mailbox` |
- **The independent checker** (`scripts/check-r9-vectors.py`): a native
  envelope checker (P-256 with Python `cryptography`) and the second mailbox
  in its model. Swift, Kotlin and JS conformance suites.

### 7.4 Combinations

| Phone / Station / host | Effect |
|---|---|
| New phone, host without `host.native_mail` | The phone doesn't offer offline sending |
| New phone and host, Station before the native mailbox | The Station has no `…/native-mail` endpoint: the put fails and nothing is stored; Astation ships the Station first |
| New Station, older host | No announcement, so no `native_mailbox` in `heads`; objects expire; the phone didn't send (no feature) |
| Host with `[host_senders]`, older build | Never reads the native mailbox; host senders unaffected |
| A downgrade of the host | An older build doesn't read the new tables: move `runtime/host-work.sqlite` aside, as for every downgrade |

## 8. Order of implementation (TDD)

| # | Task | Files | Size |
|---|---|---|---|
| 1 | The object: body, seal, open, checks 1-6, `native_standing`, `native_recipient`; vectors; the independent checker | `crates/atem-client/src/host_mail/native.rs` (new), `body.rs`, `seal.rs`, `receive.rs`, `verified.rs`, `designs/protocol/fixtures/r9-vectors-native-envelope.json`, `scripts/check-r9-vectors.py` | L |
| 2 | The wire: `heads.native_mailbox`, `host.native_mail`, the reference mailbox's second mailbox, natives' puts and natives' quotas with the 1/16 reserve within each limit; `native_put_check` in the crate, for the Station; vectors | `control/relay.rs`, `host_features.rs`, `host_mail/reference.rs`, `host_mail/native.rs`, `reference_tests.rs`, `r9-vectors-mailbox-calls.json`, the checker | M |
| 3 | Bindings: the phone's builders, `SigningPurpose::NativeMail`; conformance; publish the SDK pin | `crates/atem-client-ffi/src/native_mail.rs` (new), `types.rs`, `bindings/{swift,kotlin,js}` | M |
| 4 | The feature: `HostFeatures::native_mail`, the welcome, the announcement, the key machinery under `senders \|\| native_mail` | `src/runtime/test_hooks.rs`, `host_work.rs`, `host_bridge.rs`, `session_protocol/r9/mod.rs`, `r9/route.rs`, `delegated/host_key_pass.rs` | M |
| 5 | The native mailbox on the host: a second client, its tables, the page commit with `open_native_envelope` | `delegated/mailbox.rs`, `mailbox_store.rs`, `mail_pass.rs`, `mailbox_tests.rs`, `mailbox_store_tests.rs` | L |
| 6 | Admission: tasks, closed records, stops and early stops, `Admission::for_native`, the channel enqueue applying early stops | `delegated/admit_native.rs` (new), `delegated/mod.rs`, `host_work_bridge.rs`, `admit_native_tests.rs` | L |
| 7 | The gate: the native mailbox part, natives' undecided rows, the caught-up channel rule; the wait's detail, `waiting for the Station's mailbox` (a new start-check event beside `GateClosed`), and its vector cases; `atem status`'s `Control feeds:` | `delegated/gate.rs`, `delegated/start.rs`, `delegated/details.rs`, `delegated/feed_pass.rs`, `delegated/mail_pass.rs`, `designs/protocol/fixtures/host-work/requests-v1.json` | S |
| 8 | Binary tests against the fake Station: a task put while the host is down, admitted at start, completed with its answer; a cancel before admission; the target session ended; a removed and a demoted native; a replayed object; the channel first, then the mailbox copy (one task); a Station mailbox fault holding a native's channel task, `waiting for the Station's mailbox`; a re-verify with an object committed but not admitted (retired with the store, never run); SIGKILL after the page commit and after admission's; the feature off | `tests/native_mail_binary.rs` (new), `tests/support/station.rs`, `tests/support/r9.rs`, `tests/support/delegated.rs` | L |
| 9 | Stage 2: the `task_status` hint and `host.task_hints` | `crates/atem-client/src/push.rs`, `src/session_protocol/r9/push.rs`, `delegated/hints.rs`, R9.9 vectors | M |
| 10 | Documents | host-work-v1 §1, §11.5 (the native mailbox, natives' quotas, the HTTPS put's answers), §11.6 (the details table gains `waiting for the Station's mailbox`); session-v1 R9.6, R9.9, R9.14; delegated-host-work.md Part II note; atem-client-bindings.md; AGENTS.md | M |

Tasks 1 to 3 land first, as their own PR, so the SDK pin and the Station can
precede a host that announces `host.native_mail`. Task 9 is independent of
5 to 8.

## 9. Readings and questions

**Answered by Astation, #120 7689760742** (read at `0cef1b92`; Atem's
answer, #120 7699548079):
1. A third object, `atem-native-envelope`, and a second mailbox per host,
   routed by `type` (§1.1, §2.1): **agreed**. The Station adds a mailbox
   `kind` and counts quotas per kind.
2. The object id is fresh, never the task id; dedup by `task_id` across both
   transports (§1.6): **agreed**. Astation's question about the re-seal is
   answered in §5: yes, with the rule that only an object the Station never
   saw picked up is sealed again, and the residual.
3. The envelope's signature is R9.6 rule 3's routine class (§1.3):
   **agreed**. Astation checked that every phone's `auth_key` is P-256 and
   that phones already read `host_enc_key` from their verified list.
4. The Station's put authorization, its quotas, the stop reserve, and
   `heads.native_mailbox` only after the announcement (§2.2-2.4):
   **agreed, with notes**, all taken: the HTTPS carrier (§2.2),
   `native_put_check` in `atem-client` (§2.2, §7.3), natives' figures in
   the reference mailbox with a reserve of 1/16 within each of the three
   limits (§2.3), the second announcement (§2.4).
5. `control` held from the head signed at to the committed head (§3.3):
   **agreed**.
6. Admission refusals with a known task id become closed records, with the
   details of §3.4 (no new wire): **agreed**; the phone shows each `detail`
   as written.
7. Early stops also apply to a channel `work_enqueue` (§3.5): **agreed**.
8. The gate: the native mailbox part for every native task; the caught-up
   channel alone only with no native mailbox announced (§3.7): **agreed,
   with one ask**, taken: its own `blocked` detail, `waiting for the
   Station's mailbox`, a contract text (§3.7, §7.3).
9. The phone's outbox: one put in flight per host, resends, re-seal, the
   re-send over a channel on connect (§3.8, §5): **changed as Astation
   asked**: a `quota` refusal holds only later tasks, stops still go, and a
   task the Station never stored is dropped with its stop (§3.8). Resends
   as written.
10. The `host_enc_key` signing gate opens before offline tasks activate
    (§7.2): **agreed; Astation's.** A native-mail capability opens
    `host_enc_key` signing alone. Production activation is the owner's
    call.
11. Stage 2's `task_status` hint shape (§4.4): **agreed in principle**, on
    Astation's outcome-hint ingress. Built (§8 row 9), listed in every
    build beside `host.delegated`; its readings, for Astation's agreement, are host-work-v1 §11.5,
    "The task hint".

**Astation's addition** (no Atem wire): the picked-up notice (§2.6).

**Atem's notes, for Astation** (no change to what was agreed):
1. A `work_query` between the host's done and the row's admission is
   `forbidden` too (§2.6), so the phone may ask again before it shows a
   task as refused.
2. A done the host still owed at a re-verify goes with its store, so the
   Station never sees that object picked up, and the re-seal rule could run
   a task twice (§5). The window is a done not yet received by the Station
   when the host verified again. **Answered (b)** (#120 7808168877, §5's
   note); built on Atem's side (host-work-v1 §11.5, "A retired store's
   owed dones").

**Rows 1 to 3, Atem's four points of #120 7739830141: agreed** (#120
7808168877): a task's `pad` (§1.5, §2.3; Astation's Station measures a
put's `object_bytes()`, the bytes the builder pads against), `interrupt`'s
`rollback` (§1.5), a `created_at` more than 60 s ahead refused `expired`
at the put (§2.2), and the reserve's wording (§2.3).

**For the owner** (open):
1. The production activation of the native-mail capability (§7.2).

**Owner decisions (2026-12-18), as Astation recommended; built:**
1. **Mailbox stops while hosting is paused** (question 4 below): a plain
   mailbox `interrupt` is decided and carried out at once, as its channel
   twin is served; a stop and undo waits for hosting to resume, as a
   channel request is refused `busy` (§3.3, "While hosting is paused"). A
   `cancel` is served at once by the same principle: a stop that starts
   nothing.
2. **By mail, only the sending phone stops its offline tasks** (reading
   4's first item below; already the host's rule, §3.5): any manager can
   still stop them over a channel.

**Rows 4 to 8, the host's side: Atem's readings and proposals, agreed
with Astation (#120 7808168877)** (each marked where it is written; the list is
host-work-v1 §11.5's readings in "The native mailbox on the receiving
host", "Natives' gate" and "Admission of natives' objects", and its
"Proposals and questions for Astation"):
1. Rule 8's limits are the link's, shared by a host's two mailboxes
   (§2.4).
2. A mailbox refusal, which names no mailbox, goes to the client whose
   call of its kind is live (both when both or neither have one); the
   proposal: both refusals echo the call's `mailbox_id`.
3. Natives' gate: what isn't known on the live link counts as closed; the
   first `heads` after an announcement doesn't tell; a fresh local link
   waits 35 s for a sign of a Station; a native's launch doesn't wait for
   the native mailbox; its waiting objects hold its starts (§3.7); the
   proposals: `heads` at once after an announcement, and a Station sign
   before any channel `open` on a local link.
4. Admission: a mailbox stop reaches only its sender's own tasks (§1.5);
   a plain mailbox `interrupt` is at most once, keeps a durable stop for
   a turn not shown yet, and waits while the journal is halted or the
   turn is reconciled (§3.5); one with `rollback` does what #265's
   `work_interrupt` with `rollback` does; early stops apply only under
   their own standing and before their expiry, an early `interrupt` or
   `complete` changes nothing, a channel enqueue that can't judge kept
   stops is `busy`; closed records are stored past the open records'
   bound, a refused task's ignores the deadline, and a running session the
   route doesn't reach is `target session ended`.
5. Questions: the owed dones at a re-verify (§5's note), the phone sending
   `cancel` (never `interrupt`) for a task it hasn't seen start, the
   refused rollback part's silence by mail, and mailbox stops while
   hosting is paused.

Astation's answers (#120 7808168877): readings 1 to 4 agreed, the gate
fail closed as written. The refusals' `mailbox_id` echo is agreed, echoed
only to a host that announced `host.native_mail` (built on Atem's side: the
shared core's reader and builder take the optional field, and the host
routes a refusal to the mailbox it names, host-work-v1 §11.5). `heads`
at once after an announcement: Astation's Station already sends it, for
either name, so once its `heads` carries `native_mailbox` it counts at
once and no echo is needed. The Station's sign before a channel `open` on
a local link was agreed later in a stricter form, and is moot since the
owner's decision of 2026-12-20: a paired host connects only through the
relay (Astation dropped its local Station proxy, #234 7879564098), and
Atem removed the local link's 35 s grace. The questions: (b) for the owed dones (§5's
note, built on Atem's side); confirmed, the phone sends `cancel` for a task it
hasn't seen start, as Delete does, and offers Stop, or Stop and undo,
once it learns the task started; agreed, the phone resends an
unconfirmed `work_interrupt` with `rollback` with the same ids on its
next channel (§3.8), reads the refusal's contract detail and offers the
stop alone; mailbox stops while paused: the owner decided (above, built).

**Owner decisions (2026-12-14):**
1. **The target session ended while the host was offline:** the task fails, `not admitted: target session ended`, and the phone offers to send it again. No fallback launch.
2. **The host stays offline past the task's deadline** (at most 24 h): the task expires, and the phone keeps it as "never taken" for the owner to send again. The phone doesn't renew it.
3. **Results while the host is offline:** the reply stays on the host (30 days). The phone reads it when the host is back, and stage 2's hint says the task ended. No per-phone results mailbox.
