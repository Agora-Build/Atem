# Atem protocols

Status: current (Atem v0.8.3, 2026-11-04).

This page lists the protocols Atem speaks, says how the remote protocol
(atem-session) evolved, and where the shared fixtures run. It gives no wire
details: follow the links. [atem-session-v1.md](atem-session-v1.md) is the
contract for everything remote. [AGENTS.md](../../AGENTS.md) describes the
current behavior in detail.

## The protocols

Everything remote travels on Atem's one outbound WebSocket link, either to
Astation on the same machine (`:8080`) or to the relay. Atem opens no port.
The local protocols run over same-user Unix sockets.

| Protocol | Between | Version today | Specified in |
|---|---|---|---|
| atem-session (`session` messages) | Astation, phones, bots (services) and browsers ↔ the Atem host (`atem runtime`): session list, control leases, prompts, receipts, approvals | v1, revision **r9**; r8's rules are the inner protocol of `atem-ch1` (no host admits r8 on the Astation link since v0.9.0, #128) | [atem-session-v1.md](atem-session-v1.md) |
| chat-v1 (`agentChat` messages) | the same clients ↔ an agent's chat; bound to atem-session sessions and leases | v1 | atem-session-v1.md, [../agent-chat-host.md](../agent-chat-host.md) |
| terminal-v1 (`terminal` messages) | the same clients ↔ an agent's shared terminal: screen frames, input, resize | v1 | atem-session-v1.md, [../shared-terminal.md](../shared-terminal.md) |
| atem-ch1 | one remote client ↔ the host: r9's end-to-end encrypted channel; atem-session runs inside it. The router (the relay or Astation's `:8080`) carries its frames in a `channel` envelope | 1 (in the name) | atem-session-v1.md §R9.7, §R9.7a; clients use atem-client ([atem-client-bindings.md](atem-client-bindings.md)) |
| Host work (`host.launch`, `host.work`, `host.messages`, `host.attachments`; stage 1, v0.8.5: `host.reply`) | the same clients ↔ the host, inside r9 channels: remote launch from approved profiles, directed work, messages and notices, PNG screenshots and Chisel/mark | features of r9 (v0.8.2) | [atem-host-work-v1.md](atem-host-work-v1.md); [../agent-hosting.md](../agent-hosting.md) |
| Selected Station (`stationRoute` messages) | Astation ↔ Atem on the paired link: which Station (relay) Atem connects to | v1 (v0.8.2) | [station-route-v1.md](station-route-v1.md); [../astation-connection.md](../astation-connection.md#station-selection) |
| Relay messages (`relay`) | the host ↔ the relay: host route proof (`host_challenge`, `host_route`), sealed push hints and seen (`push_hint`, `push_seen`, `push_ack`); with delegated host work on (a release opt-in, `[host_senders] enabled = true`, or a debug build's hook; the control feeds also in host-work-v1 §11's controls-only mode): the host ↔ its Station's calls (`heads`, the control feed, acknowledgments, the device-list fetch) and host senders' mailbox calls | part of r9 | atem-session-v1.md §R9.7b, §R9.9; [atem-host-work-v1.md](atem-host-work-v1.md) §11.4, §11.5 |
| Pairing v1 (`pairing`) | Atem ↔ Astation during `atem pair`: the token-free pairing bootstrap (`hello`, `introduction`, `error`) | v1 | Astation's `designs/protocol/pairing-and-service-authorization.md`; Atem's strict reader is `src/pairing_wire.rs` |
| Local protocol ("local v1") | `atem` commands and the terminal frontend ↔ the background `atem runtime` | v1 | [../agent-runtime.md](../agent-runtime.md) "Local protocol (v1)"; `src/runtime/protocol.rs` |
| Worker protocol | the runtime (the broker) ↔ each `atem worker` (one per agent session) | v1 | `src/runtime/worker_protocol.rs`; ../agent-runtime.md |
| Cred agent socket | `atem` commands ↔ `atem cred-agent`, which holds the unlocked keys | v2 | [../e2e-encryption.md](../e2e-encryption.md) "Keys on disk (atem)"; `src/memory/agent_socket.rs` |

The clear `push_approval` and `push_resolved` relay messages an r8 host sent
were removed in v0.9.0 (#128); a phone is told only by sealed hints.
The other
messages on the Astation link (authentication, device verification, key
grants, unlock) carry no version number; they
are listed in AGENTS.md ("WebSocket messages") and ../e2e-encryption.md.

## What "v1" means

- **atem-session v1, chat-v1, terminal-v1.** v1 is the message format:
  every message carries `"v": 1` inside its `data`. It has not changed.
  "atem-session v1" is the name of the protocol, not its current version.
- **rN** is the revision of the atem-session contract: its rules and the
  messages it allows. r1 to r7 were revisions of the document only. Since
  r8 the client names the revision in `hello.revision`, and the host
  refuses any other.
- **local v1** is the local protocol's own number. A client and the runtime
  exchange it in `hello`/`welcome`. `atem agent list` shows it as
  `protocol 1`, and `atem --version` showed it as `local v1`. A runtime
  that speaks another local protocol and has no live sessions is restarted
  for the client.
- The **worker protocol** has its own number too (`welcome.worker_protocol`).
  A new build replaces a running runtime only when their worker protocols
  match, so live sessions are never left without a broker that can adopt
  them.
- Pairing v1 and the cred agent's v2 are numbered separately again. Each of
  these numbers changes on its own; none follows the atem-session revision.

## How atem-session evolved

The contract is one document, revised in place. Its base text is r7.3;
appendix "r8" and appendix "r9" replace it where they differ. Older texts
are in git history.

- **r1 to r5 (to 2026-10-15).** The contract was drafted with Astation for
  the session multiplexing design: identities and the binding of a message
  to a session, the session registry, control leases, submissions with
  durable receipts, terminal-v1 and chat-v1 bound to sessions, and the
  shared fixtures. Astation reviewed each draft and accepted r5 on
  2026-10-15. It ran in "compatibility mode" (removed in v0.9.0, #128): inside the
  authenticated socket of the one paired Astation, with no resume, no browsers and no
  end-to-end encryption (all left to the contract's §9 gate).
- **r6 (2026-10-16).** One session authority, no legacy paths. Every
  remote change to a session is an atem-session message with a binding and
  the lease. The old ops (`agentInput`, `agentPrompt`, voice commands,
  `userCommand`, terminal-v1 `control` and `list`) were removed; they are
  answered `unsupported_version` with no effect. Atem's runtime (the
  `atem runtime` broker, one `atem worker` per session, a durable journal)
  became the host.
- **r7 (2026-10-16 to 2026-10-17).** Approvals: an agent's permission
  prompts reach devices with `control`, which answer them remotely, bound
  to the exact prompt. r7.1: a second `hello` replaces the attachment (a
  client reset after sleep). r7.2: Atem session rules, "always allow this
  command" for Codex, kept by the worker. r7.3: revoking a rule needs
  `control`, not the lease.
- **r8 (drafted 2026-10-17, implemented 2026-10-18).** Revision admission
  (`hello.revision: 8` and `welcome.features`; r7 peers are refused). Chat
  history pages in the conversation's ordered stream, with coverage and
  holes. `receipt.result` (a prompt's turn and reply ids). Chat Send that
  takes the lease with the prompt. Lease-free approval answers (`control`
  is enough; the first answer wins). Submitter principals with a durable
  control fence. One persistence rule: a request is accepted only once its
  record is durable. First released in v0.7.0 (2026-10-19).
- **r9 (signed off 2026-10-19, implemented 2026-10-20, released in v0.8.0
  on 2026-10-31).** Remote clients that reach Atem without the Mac: a
  signed device list pinned at pairing (see
  [../account-trust.md](../account-trust.md)); the end-to-end channel
  `atem-ch1`, routed by the relay or Astation's `:8080`; native members
  (Mac, iPhone, iPad, Android), scoped services (bots) and short browser
  grants; sealed push hints and `seen`; recovery with a 24 h wait. Added
  within r9: the host route proof (the relay holds a proved host's route
  with no Mac online), "relay only" (feature `host.policy`, since removed:
  a paired host is relay only anyway, the owner's decision of 2026-12-20)
  and, in v0.8.2,
  host work (features `host.launch`, `host.work`, `host.messages`,
  `host.attachments`). r8's
  operations run unchanged inside the channel. Atem and Astation passed joint
  live tests before the release.
- **v0.9.0 (2026-12-04, #128, PR #221).** No r8 admission: every host refuses
  an r8 `hello` on the Astation link, so Atem serves remote sessions only over
  r9; a host without a pinned device list serves none until `atem pair`
  pins one. The clear `push_approval`/`push_resolved` relay messages
  are gone. r8's wire rules stay as the inner protocol of the channel.

Rules:

- A new revision changes the wire contract. Atem, Astation and Astation's
  apps update together.
- No backward compatibility. A host answers a `hello` of any other
  revision with `unsupported_version` and does nothing else. A client
  refuses a host whose `welcome` doesn't carry its revision.
- An addition that changes nothing else is a feature, not a revision. The
  host lists its features in `welcome.features` (r8's nine; r9 adds five). A
  client uses only features the host offered, and a host offers one only
  once its fixtures pass. `host.policy` was added to r9 this way, and
  removed the same way (no compatibility: a host stops listing it, and its
  ops are unknown ops).
- From r8 on, Astation signs off each revision and its fixtures before
  Atem implements it. A correction that changes no wire, fixture or
  behavior is noted in the contract's header, without a new revision.

## Shared fixtures and tests

The shared fixtures are in [fixtures/](fixtures/), one scenario per JSON
file; the format is in [fixtures/schema.md](fixtures/schema.md). Files
without a prefix are the base (r7.x) scenarios, `r8-*` files carry
`"requires": "r8"`, and `r9-*` files carry `"requires": "r9"` (known-answer
vectors, and host, client and relay scenarios). `digest-vectors.json` holds
the canonical-digest vectors. `credentials/credentials-v1.json` holds the
account Credentials vectors (e2e-encryption.md, "Test vectors (build step
5)"), written by `scripts/gen-cred-vectors.py`; atem-client's
`tests/credentials.rs` runs them, and the host's read runs its reads
(`src/creds/tests.rs`).
`credentials/host-lock-v1.json` holds the host lock statement's vectors
(designs/credentials.md, "Lock by hand, and the off switch"), over the
credentials vectors' device list, written by
`scripts/gen-host-lock-vectors.py`; atem-client's `tests/host_lock.rs` runs
them.
`credentials/cred-requests-v1.json` holds the vectors of credential
requests, an unlock's `ask` and machine proof, automatic unlock and lock
states (designs/credentials.md, "Requests", "Lock states", "Unlock"), over
the same device list, written by `scripts/gen-cred-request-vectors.py`;
atem-client's and atem-client-ffi's `tests/cred_requests.rs` run them. The
`cred_requested` hints (session-v1 R9.9) are `r9-vectors-push-hint.json`'s
`cred_*`, run by atem-client's `tests/cred_request_hint.rs`.
`custody/custody-v1.json` holds the unlock custody vectors
(e2e-encryption.md, "Unlock custody (#234)"), written by
`scripts/gen-custody-vectors.py`; atem-client's `tests/custody.rs` runs its
keys, chain, objects, reads, bridges, the Station's sequences and which
copies it keeps, and the host's readings of answers, and
`tests/custody_unlock.rs` its unlock requests, a custodian's checks of
them, the release logs, the unlock runs, the grants and the host's checks
of them, and `tests/unlock_carrier.rs` its `unlock_requested` hints. The
custody frames' vectors (`custody_put`, `custody_put_result`) are
`r9-vectors-station-calls.json`'s `custody`; the carrier's (the
`unlock_requested` hints, their refusals and acks, and the `host.unlock`
ops, session-v1 R9.9 and R9.15) are `r9-vectors-push-hint.json`'s
`unlock_*`, run by `tests/unlock_carrier.rs`.
`keys/keys-v1.json` holds the K rotation v2 vectors (e2e-encryption.md,
"K rotation v2 (#234)"), written by `scripts/gen-key-vectors.py`:
atem-client's `tests/account_key.rs` runs its chain, statements, grants,
judgements, books and migration reports, and `tests/key_carrier.rs` its
`host.keys` messages (session-v1 R9.16); the `key_needed` hints (R9.9)
are `r9-vectors-push-hint.json`'s `key_*`, run by `tests/key_carrier.rs`.
`projects/project-repos-v1.json` holds the account-key field seal and a
project's repos document vectors ([projects.md](../projects.md) §3), written
by `scripts/gen-repos-vectors.py`: atem-client's and atem-client-ffi's
`tests/project_repos.rs` run its field seals, the fields that don't open, the
remotes' keys, the documents built, read and refused, and the acceptance in
its order.
`rows/rows-v1.json` holds the memory, skill and vault row vectors
([memory-and-vault-scopes.md](../memory-and-vault-scopes.md)), written by
`scripts/gen-row-vectors.py`: atem-client's and atem-client-ffi's
`tests/rows.rs` run its scopes, fact, skill version, vault, directory of repo
names and refusals.
Atem and Astation share the fixtures, so a
change needs both sides. When code and a fixture disagree, the fixture
wins, unless it contradicts the contract text: then stop and report.

| Runner | What it runs | Command |
|---|---|---|
| Core runner (`src/session_protocol/fixtures.rs`) | every base and `r8-*` scenario: host ones against `SessionHost` in a fake runtime (with the memory journal and with the `FileJournal`), each client attached through `welcome_r9` as an r9 channel is; client ones against the client machines (registry, lease, chat); reports `r9-*` and r8's four admission scenarios as not run | `cargo test --bin atem session_protocol::fixtures` |
| atem-client (`crates/atem-client/tests/`) | the r9 vectors, client and relay scenarios (against a reference relay; the Station's acknowledgment scenarios `r9-control-ack-*` against the reference ledger; the mailbox calls' scenarios of `r9-vectors-mailbox-calls` against the reference mailbox), host scenarios against a test host, and the unlock custody vectors' objects, reads, bridges, Station sequences, the host's readings of answers, unlock requests and their checks, release logs, unlock runs, grants and grant checks, and the `unlock_requested` hints (`custody/custody-v1.json`), and the carrier's hints and ops (`r9-vectors-push-hint.json`'s `unlock_*`) | `cargo test -p atem-client -p atem-client-ffi` |
| r9 engine (`src/session_protocol/r9/fixtures_tests.rs`) | the `r9-envelope-*` fixtures in process | `cargo test --bin atem session_protocol::r9::fixtures_tests` |
| r9 host, in process (`src/session_protocol/membership/fixtures_tests.rs`) | every r9 host scenario but the envelope's, against the real r9 admission engine, device-list store and session host over a `FileJournal` (the fake runtime's PTY and dispatcher); in the `r9-delegated-*` ones the harness plays host-work (session-v1 R9.14) | `cargo test --bin atem session_protocol::membership::fixtures_tests -- --nocapture` (`ATEM_R9_FIXTURE=<name>`) |
| Real runtime, r8 rules (`tests/runtime_fixtures_binary.rs`) | host scenarios against the `atem runtime` binary, real `atem worker`s running a fake Claude Code, and a fake Astation playing the client through an r9 channel | `cargo test --test runtime_fixtures_binary` (`ATEM_FIXTURE=<name>` runs one) |
| Real runtime, r9 (`tests/r9_runner/`) | every r9 host scenario: a device list pinned as `atem pair` writes it, clients that speak `atem-ch1` in the envelope, a fake Astation that also plays the relay; the `r9-delegated-*` ones with `host.delegated` on and host-work's side played through the debug-only drive hook (`ATEM_TEST_HOST_WORK_DRIVE`) | `cargo test --test runtime_fixtures_binary r9_fixtures -- --nocapture` (`ATEM_FIXTURE=<name>[,…]`; `ATEM_R9_PARALLEL` runtimes at once, default 6) |
| Session descriptors (`crates/atem-client/tests/session_descriptors.rs`, `crates/atem-client-ffi/tests/session_descriptors.rs`) | `session/descriptors-v1.json`: each descriptor refused for a broken v1 field, or its optional `model`, `models`, `sign_in` and `last_message` (`session.last_message`) as a client reads them; also checked by `scripts/check-r9-vectors.py` | `cargo test -p atem-client -p atem-client-ffi session_descriptors` |
| Session submits (`crates/atem-client/tests/session_submit.rs`, `src/session_protocol/host_tests.rs`) | `session/submit-v1.json`: a `prompt` submit with and without `deliver` (`chat.force_send`): decoded or refused, `deliver` as read, the payload digest (never with `deliver`), a host's verdict (`accepted`, `invalid_request` for another value or kind, `stale_lease`); also checked by `scripts/check-r9-vectors.py` | `cargo test -p atem-client session_submit`, `cargo test --bin atem submit_vectors` |
| A host's identity (`crates/atem-client/tests/identity.rs`, `crates/atem-client-ffi/tests/identity.rs`) | `session/identity-v1.json`: the `atem_id` rule (1–128 bytes of `[A-Za-z0-9-]`, ASCII only) and the `display_name` rule (NFC, trimmed, 1–64 scalar values, no Cc, Cf (but ZWJ and ZWNJ between two visible characters and the tag characters of a flag tag sequence), Zl, Zp or Co, not blank-like only: the name, or the refusal's code and character, and whether the input travels as it is); designs/atem-identity.md, owner decision 2026-12-16; also checked by `scripts/check-r9-vectors.py` | `cargo test -p atem-client -p atem-client-ffi --test identity` |
| Bindings | Swift, Kotlin and WASM conformance over the r9 vectors, the host-work prompt-framing vectors (`prompt-framing-v1.json`, `framing-size-v1.json`, `framing-host-result-v1.json`), the session descriptors (`session/descriptors-v1.json`), the identity vectors (`session/identity-v1.json`), the field-seal and repos-document vectors (`projects/project-repos-v1.json`), the row vectors (`rows/rows-v1.json`) and the acknowledgment fixtures | `./scripts/check-atem-client-bindings.sh [kotlin] [wasm] [swift] [e2e]` |

Notes:

- The real-runtime runners need a debug build on Linux: they drive the
  runtime through debug-only hooks in `src/runtime/test_hooks.rs` (clock
  files, PTY and device-list faults, a state dump). Release builds ignore
  them. CI runs them on every pull request (`.github/workflows/test.yml`,
  the `debug-hooks` job's two shards, `scripts/ci-debug-hooks.sh`).
- What the real runtime can't express is printed with its reason and runs
  in the core runner or atem-client's tests instead. For r8 that is mostly
  scenarios with more than one attachment (the r8 runner opens one native
  r9 channel), journal faults and history eviction; an r8 scenario on that list
  that starts passing fails the test until it is taken off. For r9 it is a
  few items (fixed handshake bytes, a stalled link writer, a host outside
  the vectors).
- With r8 admission removed (v0.9.0, #128), the real-runtime r8 runner no
  longer sends a clear `hello` on the link of a host with no device list (no
  host welcomes one); its scenarios run inside r9 channels, as the r9
  runner's do.
- `SessionHost` admits no `hello` at all (after v0.9.0, #128), so the core
  runner creates each fixture attachment through `welcome_r9` for the
  modeled principal; `reconnect` and `resume` create a fresh attachment of
  the same principal. A core-harness attachment exercises the host state
  machine; the real-runtime runner supplies the encrypted-handshake
  evidence. Both host runners report
  `r8-hello-without-revision-8-is-refused-before-any-attachment` and
  `second-hello-replaces-the-attachment` as NOT RUN (retired outer
  admission). atem-client's r8 client admission machine is retired too, so
  the core runner reports `r8-client-refuses-a-host-without-revision-8` and
  `r8-client-enables-only-advertised-features` as NOT RUN; the other
  client scenarios still run against the registry, lease and chat
  machines. The fixture files stay as they are (historical).
- The `r9-delegated-*` host scenarios (session-v1 R9.14) run in the two
  host runners above only. No client-side runner (atem-client, the
  bindings, Astation's) runs them: their `host_work_*` and `adopted_chat`
  steps are host-internal, and what a client observes is in their
  `expect` steps.
- More r9 behavior in the real runtime, beyond the fixtures:
  `tests/r9_*_binary.rs` (admission, several devices, push, services,
  two enrolled hosts, revoked grants, host route proof) and
  `tests/membership_binary.rs`; behind the debug-only hook, delegated host
  work against a fake Station: `tests/delegated_binary.rs`,
  `tests/control_feed_binary.rs`, and host senders'
  `tests/host_mail_binary.rs` and `tests/host_senders_binary.rs` (two real
  hosts); the `runtime.toml` opt-in in every build:
  `tests/host_features_binary.rs` and `tests/host_senders_binary.rs`. `tests/approvals_real_agents.rs` answers
  approvals with the real Claude Code and Codex
  (`ATEM_REAL_AGENTS=1 cargo test --test approvals_real_agents -- --ignored --nocapture --test-threads=1`;
  real API calls).
- Conformance of Astation's own Swift client is Astation's. Its apps link
  atem-client through the bindings.

### The r9 multi-device harness

`tests/r9_harness.rs` runs one real host and simulated phones, bots and
browsers, all through atem-client. Each client goes through admission, the
session list, a lease, a prompt to its turn's end, an approval with sealed
push hints opened per device, a `seen` and a lease-free answer. The run
prints a transcript.

```bash
cargo test --test r9_harness -- --nocapture
# client counts (defaults 2, 1, 1) and a JSON-lines copy of the transcript
ATEM_HARNESS_PHONES=3 ATEM_HARNESS_BOTS=2 ATEM_HARNESS_BROWSERS=2 \
  ATEM_HARNESS_OUT=/tmp/r9-harness.jsonl cargo test --test r9_harness -- --nocapture
```

It is a test target only, never in a release build. Limits: Linux only,
the fake Claude Code only (no fake Codex), a fixed flow, and no entry point
for Astation's own router or relay (its fake Astation plays both).

For Astation, who doesn't build Atem, `.github/workflows/r9-harness.yml`
packages a prebuilt copy with `./scripts/package-atem-r9-harness.sh <ver>
<out>` on pushes to `main` that touch the sources, on pull requests that
touch the harness or its packaging, and on manual runs. The
workflow artifact `atem-r9-harness-NONPRODUCTION-<version>-linux-x86_64`
holds the harness binary, an `atem` built for the harness only (never
install it), the fake agent and `run-harness.sh`, plus a sample transcript,
a `SOURCE.json` pin and `SHA256SUMS`. It is non-production test tooling.
Check the sums and the pin, then run `./run-harness.sh` on Linux x86_64
with python3 (the same `ATEM_HARNESS_*` variables apply). There is no macOS
build.
