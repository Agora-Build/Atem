# Atem runtime: one owner for every agent session and the Astation connection

Status: **current design, implemented and released in Atem v0.8.0
(2026-10-31)**. The host served atem-session r8 on the Astation link, and r9
on a host with a device list. Since v0.9.0 (#128) it is r9 only: no host
welcomes an r8 `hello` on the link (see
[protocol/atem-session-v1.md](protocol/atem-session-v1.md), "No r8
admission"). "Product decisions" are the approved rules; "Implementation
status" says what was built and where it differs from the design text after
it. The wire contract is [protocol/atem-session-v1.md](protocol/atem-session-v1.md)
(overview: [protocol/README.md](protocol/README.md)); see also
[shared-terminal.md](shared-terminal.md), [agent-chat-host.md](agent-chat-host.md)
and [account-trust.md](account-trust.md).

Hosting is described separately in [agent-hosting.md](agent-hosting.md):
remote session creation from a profile and directed-work notifications; see
[the host-work extension](protocol/atem-host-work-v1.md). A host with a
pinned device list hosts, and a paired host's runtime never exits when idle;
the private `runtime.toml` only says where agents may start (`folders`, which
`atem pair` asks for once) and changes the built-in profiles. On a machine
that isn't paired the on-demand lifetime below is unchanged.

## Product decisions

Approved by the user and Astation (2026-10-15); where the text below
disagrees, this section and "Implementation status" win. Device trust
(enrollment, freshness, browser grants, recovery, relay confidentiality) was
decided later: [account-trust.md](account-trust.md) and the contract's r9 appendix.

- **One runtime per profile** (OS user and config directory) owns the
  Astation link, the session registry and cred agent access; every other
  `atem` is its client, and concurrent starts elect one owner without
  displacing it. Pairing, verification and unlock never disturb a session.
- **Sessions outlive frontends.** Closing a launch window detaches; the
  session keeps running and stays visible in Astation. The runtime starts on
  demand (on a paired host also with the machine, through its service) and
  exits when idle only on a profile that isn't paired. Several sessions run at
  once, several of one provider included (at most 16). Launching is local
  and needs no pairing; a remote client the device list lets launch can
  also launch from a profile of the host, in a folder `runtime.toml` lists.
- **Workers own agents** and survive the broker, which adopts them only on a
  matching session id, process generation and OS start time. A worker or
  agent crash or a reboot shows `interrupted`/`recovery_required`: nothing is
  restarted, and a transcript is never replayed into a new process.
- **One controller at a time.** Many viewers; one controller per session on a
  15 s lease (capped by the authorization), renewed by the client, taken over
  explicitly (the old controller stays a viewer). Local typing takes control
  back: it revokes any remote lease before it is written. Every mutation
  names the session and process generation and is checked against the lease
  epoch; queued bytes of an old lease or process are dropped. A disconnect
  lets the lease expire; a reconnect replays nothing. Approvals need
  `control`, not the lease (r8 §G), and the lease never approves anything.
- **Receipts.** A submission is accepted once its record is durable (in the
  broker's journal); its `request_id` binds target and payload digest. A
  duplicate gets the recorded receipt; work executing at a crash is
  `outcome_unknown`, never retried; accepted work outlives its controller's
  lease. Raw keystrokes are a live stream, never replayed. Receipts last the
  session plus 7 days (at most 4096 per session). The journal keeps no prompt
  text past acceptance (owner-only, not encrypted), and Atem keeps no
  conversation store. **Not implemented:** the approved 30-day history.
- **Transports.** The direct port-8080 link and the relay are thin adapters
  over one registry, lease and receipt implementation; neither grants trust.
  Remote access is bounded (24 h per r9 native channel, a
  grant's expiry), then pauses until it authenticates again; agents and the
  local terminal go on.
- **Astation** views sessions, terminals and chats; with `control` and the
  lease it types, prompts (a chat Send may take the lease), interrupts and
  stops; with `control` alone it answers approvals and revokes session rules;
  it publishes Chisel/mark through the shared authenticated task queue.
- **CLI.** `atem status` is the one status command (no `atem cred status`),
  offline; it changes nothing, but as the first command it sets an older
  Atem's profile aside (below). `atem pair` on a paired, verified profile only
  reports; replacing a pairing is `atem unpair`, then `atem pair`. On a
  paired profile that isn't verified with its device list pinned, `atem
  pair` verifies the existing pairing and keeps it on failure. `atem cred
  unlock|lock` never start pairing or verification (lock works offline).
  `atem unpair` commits a new host trust generation and ends remote access,
  keeping account data, keys and running agents.

## Implementation status (built 2026-10-16, released in v0.8.0)

Built as "Product decisions" says, not as the older text below where they
differ:

- **Broker and workers.** `atem runtime` is the broker; every session runs in
  its own `atem worker` (agent PTY, canonical screen, Claude chat adapter,
  session log) that survives the broker. A new broker adopts a surviving
  worker only after its `hello` matches the record's session id and process
  generation and the OS start time of its pid; otherwise the session is
  `interrupted` or `recovery_required`. The "agents end with the runtime" and
  "sessions do not survive a runtime restart" statements below no longer
  hold.
- **One writer authority.** The broker grants input epochs; the worker drops
  a write whose epoch is older than its current one at the PTY write
  boundary. Local input revokes any remote lease first. A remote write also
  carries its lease's deadline (`not_after`, on CLOCK_MONOTONIC), and the
  worker drops it there once that has passed.
- **Session host.** The broker runs atem-session (r6.2 when built; r8's rules are the inner protocol of r9 channels,
  which are the only way in; `designs/protocol/atem-session-v1.md`) over a
  `FileJournal` in `<config>/runtime/journal/`; the runtime's Astation link
  gets no attachment and no principal, and every host refuses an r8 `hello`
  on it. Terminal-v1 and chat-v1 are bound to session-v1
  (bindings and leases); `agentInput`, `agentPrompt`, voice, `userCommand`,
  terminal-v1 `control`/`list`, provider-name terminal ids and the agent list
  are removed with no compatibility. A host without a pinned device list
  serves no remote client until `atem pair` pins one; `atem status` and
  runtime.log say why (since v0.9.0, #128: no r8 admission).
- **Operations.** `atem pair` (a first pairing, or the verification of an
  existing one) and `atem cred unlock` run in the broker on its link, as
  described below; `atem unpair` tells a running runtime, which drops the
  link of a changed pairing.
- **Session logs** are written by the worker when an agent that printed
  something ends (`<config>/logs/<session_id>/session.ansi`, `summary.md`).

Deviations from the text below:

- Remote viewers and controllers are not limited to "one viewer per session"
  by the runtime: r9 has one attachment per channel, several devices at
  once.
- The shared atem-session host fixtures run against the real runtime through
  an r9 channel (`tests/runtime_fixtures_binary.rs`); [protocol/README.md](protocol/README.md)
  says where each set runs.

## Problem

Every `atem` process opens its own Astation connection with the machine's one
identity (`atem_id` in `config.toml`). The relay keeps one socket per
`(room, atem_id)` and closes the older one; a long-lived Atem reconnects at
once. Observed on Genie: an Atem hosting Claude reconnected 0.5 s after
`atem pair` authenticated, the relay closed the pair connection, and Astation
cancelled the pending Touch ID approval, which is bound to that connection
("Astation connection closed during device verification"). Two
`atem agent launch` processes evict each other the same way, so Astation sees
only one of them at a time.

## Requirements

From the user and Astation:

- Several agents run at once on one machine and profile (Codex, Claude, and
  several sessions of the same provider); Astation shows and addresses all of
  them at the same time.
- Each session has its own ID and process generation; the provider kind is
  not a session ID. Commands, replies, status, terminal control and chat stay
  scoped to the addressed session.
- Pairing, device verification and credential operations never interrupt or
  displace a running session, and never lose its process, conversation or
  unfinished input.
- Trust stays per device/profile: one `atem_id`, one pairing, one set of
  device keys. A new identity per launch is not acceptable.
- Coordination through the owner's connection over local IPC, not retry
  delays. Astation keeps its connection-generation checks and owner approval;
  an approval is never redirected to another socket and a verification is
  never replayed.

## Architecture

```
atem agent launch codex  ─┐                 ┌─ ses-…  Codex   (PTY, terminal, status)
atem agent launch claude ─┤                 ├─ ses-…  Claude  (PTY, terminal, chat, status)
atem agent attach <id>   ─┼─ local socket ──┤  ses-…  Claude …
atem pair / cred / list  ─┘  (same user)    └─ one authenticated Astation connection
                                   atem runtime (one per config directory)
```

### The runtime process

- `atem runtime` (bare) is the runtime process, a subcommand of the same
  binary (`atem runtime restart` is its client command), started detached
  by a client when no runtime answers (the `atem cred-agent` pattern: same
  binary, `setsid`, `chdir($HOME)`, output to `~/.config/atem/runtime.log`).
- One per config directory: an exclusive `flock` on
  `~/.config/atem/runtime.lock` for its life, with its pid in it; a second
  runtime exits. Its socket path is recorded in `runtime.socket`.
- Socket: `$XDG_RUNTIME_DIR/atem/runtime.sock`, else
  `~/.config/atem/runtime.sock`; directory 0700, socket 0600, peers checked to
  be the same UID (`SO_PEERCRED` / `getpeereid`, as `agent_socket.rs` does).
  No network listener.
- Version check: `welcome` carries a protocol version (and the build, shown by
  `atem agent list` so a user can see which build is serving). A client with
  another protocol version may restart a runtime that has no live sessions;
  with live sessions it refuses with "stop your sessions (`atem agent list`)
  or use the atem that started them".
- The runtime owns what `App` owns today for Astation and agents: the Astation
  connection (local or relay, re-authentication, encryption messages), the session registry (session-v1), every session's PTY (in its worker), canonical
  screen and terminal-v1 sharing, the chat-v1 adapters and sessions, mark
  tasks, voice requests and `AgentInput`/`AgentPrompt` routing (removed in atem-session r6; see designs/protocol/atem-session-v1.md: voice requests, `AgentInput`/`AgentPrompt`). It uses the key
  agent for keys exactly as `App` does now.
- Without a pairing the runtime runs local-only (sessions and frontends, no
  Astation), as `atem agent launch` works without Astation today.
- Each session's tasks and each client's handler run isolated: a panic ends
  that session or client (recorded in `runtime.log` with the cause), not the
  runtime. If the runtime itself exits or crashes, its workers and their
  agents keep running and the next runtime adopts them (see "Implementation
  status"); a reboot ends them.

### Sessions

- `session_id` = `ses-` + 12 lowercase base32 characters, random. It is the
  agent registry id, the terminal-v1 `terminal_id` and the chat-v1 `agentId`.
- One process per session; `generation` (a UUID) is kept on the wire as today.
  Restarting an agent is `stop` then `launch` (a new session).
- Attributes: provider (`claude`, `codex`), working directory, created-at,
  status (from chat-v1 where an adapter exists, else `Unknown`), local
  frontend attached (yes/no), remote controller (yes/no), exited (status).
- At most 16 live sessions per runtime; a launch beyond that is refused.
- Launch environment: a launch carries the frontend's working directory and
  environment (at most 512 entries, 256 KiB in total). The agent is spawned
  with it, so it has the same `PATH`, provider credentials and settings as if
  started from that shell; `CLAUDE_CLI_*`/`CODEX_CLI_*` are read from it, not
  from the runtime's own environment. The environment is dropped after the
  spawn and never logged or listed.
- An exited session keeps its final screen for an attached frontend and is
  removed 10 minutes after exit (or at `stop`).

### Local frontends

- `atem agent launch [--project <address>] <provider> [args…]` = launch +
  attach. `--project` names the session's project when several match its
  directory ([projects.md](projects.md) §4); it stands before the provider,
  since everything after goes to the agent.
  `atem agent attach <id>`, `atem agent list`, `atem agent stop <id>`.
- A frontend sends keys, paste and resize; the runtime sends a restore
  snapshot followed by output (the canonical-screen frames terminal-v1 uses).
  The status row, prefix keys and `terminal_prefix` stay in the frontend;
  `h`/`m` (hide) become detach, which prints one line saying the session is
  still running and how to reattach or stop it; `x` still stops it.
- One local frontend per session: attaching from a second terminal moves the
  session there and the first frontend detaches with a notice.
- Local input counts as terminal input for chat-v1's draft check; the remote
  control lease rules (prefix `g` reclaims) are unchanged.
- Bare `atem` keeps its menu; its Claude/Codex entries launch a session
  through the runtime.

### Lifetime

A paired host's runtime never exits when idle: while a pairing record exists
there is no idle exit, and Astation finds this device online. On a profile
that isn't paired the runtime exits after 10 minutes with no live session, no
launch in progress and no non-passive client (an Astation operation's CLI
stays connected while it runs); after `atem unpair` that applies again.

SIGTERM and SIGINT are taken before the runtime takes `runtime.lock`, so a stop
while it starts is never the default action: a wait for the session journal's
lock gives up at once (nothing opened, nothing closed cleanly), and a stop after
the journal opened, while workers are still adopted, ends the run in order.
Its clean close resolves the start first (r8 §I), so it never vouches for work
an unclean run left queued.

### The first run on an older Atem's profile

The profile has one mark, the file `layout` with this layout's number in it
(`src/paths.rs`). Every command that reads or writes the profile first looks
at it (`profile::ready`, called by `main`; so do the runtime, the workers and
the cred agent as they start). A profile without the mark is an older Atem's.
It is renamed as a whole to `~/.config/atem.before-0.20` (`-2`, `-3`, … when
that name is taken), a new one is made with the mark, and two lines on stderr
say where the old files are and to run `atem pair`. With no profile, or an
empty directory (a volume's own `lost+found` doesn't count), the new one is
made and nothing is said.

- **The host stays the same one.** The new `config.toml` starts with the old
  one's `instance_id`, `atem_id` and `display_name`, each only when it is valid
  by its rule (atem-identity.md), and nothing else of it. Nothing else in the
  old profile is read, converted or removed. The host trust generation starts
  at 1 again: the account's device list starts afresh with v0.20.0, and what
  the Station keeps about a host it keeps per list.
- **An older Atem still runs.** A held `runtime.lock`, `cred/agent.lock` or
  `runtime/workers/<session>.lock` names it: the command fails, lists those
  processes with their ids, says that stopping them ends their agents' work
  and that an agent leaves that to its user, and moves nothing. It offers the
  `kill` (the commands that stop them are refused too) only for processes it
  confirmed (`daemon::confirmed_atem_pid`; on macOS none). A lock that can't be
  opened refuses as well.
- **A newer Atem's profile,** whose mark has a higher number, is an error;
  nothing moves. Any other content of the mark counts as none.
- **Another user's profile** (`sudo atem` with the user's `HOME`) is an error
  too; nothing changes.
- **Commands at once.** One holds `~/.config/atem.lock`, beside the profile;
  the others, the service's `atem runtime` among them, wait for it and find
  the new profile. With nothing to move, a lock that can't be made (a volume
  mounted in a directory of root's) is done without.
- **A failure.** A rename that is refused (no permission, a mount point)
  leaves the old profile where it was. When the new one can't be made, the
  old one is moved back, or the error says where it is whole. The identity is
  written before the mark. A command killed after the rename leaves the rest
  to the next one: it finds no mark and, at most, that identity, reads it from
  the last profile set aside, finishes the new one and says the two lines.
- **A symlink** at `~/.config/atem` is renamed itself; the directory it leads
  to stays where it is.
- **Commands that leave the profile alone:** `--help`, `token … decode`,
  `token … create` with App ID and certificate in the environment, `serv
  convo --setup --validate --config FILE` and the hidden `log-prefix`
  (`Cli::uses_profile`). `atem --version` prints its first line alone until
  there is a profile of this layout.

### Replacing a runtime of another build

A non-passive client (every command that uses the runtime; never `atem
status` or `atem --version`, which only look) whose build differs from the
runtime's replaces it by its own (`client::replace_other_build`): `restart`,
wait until the old process is gone (its socket stops answering and
`runtime.lock` is free), start this build, which adopts the workers, and
print `Atem's runtime updated to <build> (was <build>); sessions kept.` A
runtime from before `restart` gets SIGTERM instead, only when `runtime.lock`
names its pid and that pid is confirmed as this user's `atem runtime`. The
runtime is kept, with a message saying why, when its `worker_protocol`
differs from this build's (the message names the running sessions that block
it), while an Astation operation runs, within 60 s of the last replacement
(`runtime.replaced`), so two atem builds in use don't keep replacing each
other. `runtime.toml` never keeps it: a mistake there costs the new runtime
only the entry it is in. `atem runtime restart` does the same on request,
without the 60 s guard.

`atem agent tag` and `atem message …` are not such clients: agents run them
inside the runtime, so they only connect to the one that is running
(`RuntimeClient::connect_existing`). They never start a runtime, never replace
one of another build and fail with a message when none runs or its protocol
differs, so an agent can't restart the runtime in the middle of its own task.
`atem cred get|run|list|default`, and on a host in a project a memory, skill or
vault command that needs the default scope, which agents run too, can't go on
without the runtime's answer (`caller`): they wait for one that is restarting and start one
when none runs (`RuntimeClient::reconnect`), and never replace one of another
build either.

### Local protocol (v1)

JSON lines, `{"v":1,"op":…,"request_id"?:…}`. Terminal bytes are base64.

| op | from | fields |
|---|---|---|
| `hello` / `welcome` | client / runtime | `protocol`, `build`, `passive` (a client that never keeps an idle runtime running, e.g. the menu's look); runtime adds its pid, `astation` (link up), `host_error?` and `worker_protocol` |
| `paste` | client | `session_id`, `bytes` (base64 UTF-8, ≤ 1 MiB): one local input, written whole (bracketed when the agent asked for it) |
| `stopped` | runtime | `session_id`, `removed`: the answer to `stop` |
| `launch` | client | `provider`, `args`, `cwd`, `env`, `rows`, `cols` → `launched {session}` |
| `attach` / `detach` | client | `session_id`, `rows`, `cols` → `attached {session, restore}` |
| `input` | client | `session_id`, `bytes` |
| `resize` | client | `session_id`, `rows`, `cols` |
| `output` | runtime | `session_id`, `bytes`, `offset` |
| `exited` | runtime | `session_id`, `generation`, `status` |
| `list` / `sessions` | client / runtime | session attributes |
| `stop` | client | `session_id` |
| `notice` | runtime | text for the frontend |
| `session` | runtime | the attached session's changed summary (status, remote control, state) |
| `astation` | runtime | `connected`, on every change of the Astation link |
| `reclaim` | client | `session_id`: take control back from a remote lease holder (prefix `g`) |
| `reload` | client | sent by `atem unpair`: re-read the pairing; a link whose pairing is gone is dropped with its channels |
| `status` | client / runtime | read-only → `status {status}`: the link (`astation`, `transport` local/relay, `relay` label `<host> as <atem_id>`, `retrying`, `reauthenticating`), `list_pinned` (a device list is pinned and opened), `journal_halted`, `host_error`, `adopting`, `sessions` (each with its worker's `worker_build`); never a secret |
| `caller` | client / runtime | which session the client runs in, by its verified process ancestry (every request judged by that waits while the client's agent is still being launched or adopted) → `caller {place?: {session, repo?, project?}, untold?}`: where its credentials are looked up from and what it saves goes, or `untold`, why its repo and project can't be told yet; nothing in no session |
| `restart` / `restarting` | client / runtime | the runtime exits after this pass so the client can start its own build, which adopts the workers; refused (`error`, "An Astation operation is running…") while an operation runs |
| `astation_op` | client | `request_id`, `kind` (`pair`, `cred_unlock`: from an agent session, by the client's verified process ancestry, the unlock is that session's; else the whole host's) |
| `print` | runtime | `request_id`, `level` (info/warn/error), `text` |
| `ask` / `answer` | runtime / client | `request_id`, `question_id`, `kind` (yes_no, text), `text` → `answer` `{request_id, question_id, value}`; `value` is `{"kind":"yes"}`, `{"kind":"no"}`, `{"kind":"text","text":…}`, or why there is none: `{"kind":"no_terminal","text":…}`, `{"kind":"unanswered","text":…}` |
| `done` | runtime | `request_id`, `ok`, `error?` |
| `cred_lock` | client | `atem cred lock` locked the keys: the `credentials` sessions drop their credential and every open unlock ends → `notice` |
| `host_lock` | client | `lock`: this host's newest lock statement, as a credential read got it from the Station → `notice` once it was judged (and the host locked, with `locked` set), or `error` |

Backpressure: at most 256 KiB of unsent output per frontend; beyond that the
runtime drops the stream and sends a fresh restore snapshot. When a session's
PTY input queue is full the runtime stops reading that client's socket until
it drains (input is never dropped silently).

### Astation operations through the runtime

Only the runtime opens Astation WebSockets. `atem pair` and `atem cred
unlock` become runtime clients (starting it if needed). If the runtime can't be started or reached, or speaks another
protocol version with live sessions, these commands fail with a clear message;
they never fall back to their own socket.

The CLI is only the user interface. The operation code (today in
`cli.rs::run_pair`, `pair_verify.rs`, `memory/unlock.rs`) moves to the runtime
and writes through a UI trait (`print`, `ask`) instead of `println!` and
`/dev/tty`; the CLI renders `print`, reads `ask` answers from `/dev/tty`, and
exits with `done`. `unlock.rs`'s `AstationLink` abstraction is the model.

- **What runs side by side.** A pairing runs alone: an operation asked
  while it runs, or a pairing asked while another runs, is refused ("another
  pairing or unlock is in progress"). One unlock runs for the whole host and
  one for each agent session; a second request for the same joins the running
  one, and an unlock ends when its last client leaves, unless a manager's app
  began it (session-v1 R9.17) or the host did by itself (`credentials.md`,
  "Automatic unlock"). The host's own holds nothing up while no client and no
  app waits for it: it ends for a pairing, and opens again if that made no
  new one, and it doesn't keep the runtime from being replaced.
- **Reply routing.** While an operation is active, the handshake and key
  messages (`verifyKeys`, `deviceVerified`, `verifyAbort`, `unlockGrant`,
  `unlockDenied`, and pairing replies; the `storageKey*` messages are gone
  since unlock custody's cutover)
  go to it, not to the general handler. When no operation is active, or after
  it ended (success, refusal, Touch ID timeout, client gone), such messages
  are dropped with a log line; a late `deviceVerified` is never applied.
  The retired key messages (`encryptionMode`, `keyGrant`, K rotation v2)
  are dropped with one runtime.log line per kind per socket.
- **Client gone.** If the CLI disconnects or is interrupted mid-operation, the
  runtime ends it as a failure: device verification sends `verifyAbort`
  (as `atem pair` does today); the saved pairing stays.
- **Connection lost mid-operation.** The operation fails (best-effort
  `verifyAbort` if the socket is still writable); the runtime reconnects for
  its sessions only. The ceremony is never resumed or replayed; the user runs
  `atem pair` again. A reply read before the socket closed still reaches the
  operation: the link counts as down only once what it read was handled. So
  a `deviceVerified` followed by the Station's 1013 close (it asks a
  re-verified host to prove its route under the new device list) is applied
  and the verification succeeds (K rotation v2: it has no tail on the link;
  a host lacking `K` asks the managers with its `key_needed` hint). When that certificate came over the relay, the
  next connect attempt (its local step too) waits until the operation ended
  and the next pass read the list it pinned, at most 10 s, and that 1013
  close skips the 30 s short-link backoff.
- **`atem pair` cases**, by the profile's state when the operation runs
  (`status::pair_start`). A paired and verified profile only gets its status.
  1. Paired, and this pairing isn't verified with its device list pinned: the
     runtime verifies the device on its current authenticated connection;
     sessions, terminal viewers and chats stay connected.
  2. Not paired: the runtime pairs (pairing code, relay identity), makes the
     new connection its own and verifies the device on it; running sessions
     appear in that Astation's list. Another Astation takes this path after
     `atem unpair`, which closed the old connection with its viewers and
     chats.
  3. Local Astation (loopback): same as 1/2 over the local connection.
  To confirm with Astation: (a) `verifyCommit` is accepted on a connection
  that authenticated before the re-pair; (b) re-pairing does not send
  `auth_required` over that connection (which would start re-authentication
  mid-ceremony; an unchanged one keeps the link's r9 channels and their
  leases, session-v1 R9.7a item 6); (c) whether loopback connections
  are also replaced by `atem_id`.

HTTP-only commands (`atem sync`, `memory`, `skill`, `vault`) are unchanged.

### Astation-visible changes

Everything Astation sees of sessions is atem-session: the contract is
[protocol/atem-session-v1.md](protocol/atem-session-v1.md), and
[protocol/README.md](protocol/README.md) gives the overview. Since v0.8.2,
Chisel/mark tasks arrive as tasks (`work_enqueue`) with a mark and an
uploaded screenshot
([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md#6-attachments-and-mark));
an old `markTaskAssignment` fails with "Chisel/mark requires work_enqueue
with a mark payload and uploaded screenshot; upgrade the Astation/Chisel
sender".

## Failure handling

| Case | Behaviour |
|---|---|
| Frontend closed or crashed | Session keeps running; `atem agent attach` reopens it |
| Agent process exits | Session shows exited (final screen kept 10 min); Astation gets `exited`, chat gets `unknown` |
| Session or client handler panics | That session or client ends; cause in `runtime.log`; others continue |
| Runtime crashes | Workers and agents keep running; frontends report it; the next command starts a new runtime, which adopts them (receipts executing at the crash become `outcome_unknown`) |
| Astation disconnects / re-authenticates | Sessions unaffected; the runtime reconnects as `App` does today. An unchanged re-authentication keeps the link's r9 channels (session-v1 R9.7a item 6, as amended) |
| Connection replaced by another process (an older Atem binary) | Close code 4001, or two closes without a reason within 5 s of authenticating: notice naming the cause and no reconnect for 60 s, then backoff up to 10 min |
| Connection lost during an Astation operation | Operation fails, no replay; sessions reconnect |
| CLI gone during an operation | Operation fails (`verifyAbort` for verification) |
| Second Astation operation while one runs | Refused |
| Two runtimes started at once | The `flock` loser exits; clients connect to the winner |
| Runtime unreachable for pair/cred | The command fails; it never opens its own socket |

Older Atem binaries on the same machine still open their own connections and
can still displace the runtime's (or be displaced); the docs say to upgrade
every atem on a machine together.

## Security

- Local socket is same-UID only, in a 0700 directory; no network listener.
  Any process of the user can already type into that user's terminals, so the
  trust boundary is unchanged.
- The runtime never holds device keys; the cred agent keeps them.
- Launch environments may contain provider credentials: bounded, passed only
  to the spawned agent, dropped after spawn, never logged or listed.
- Remote authorization: the verified Astation pairing (r9: the
  device list, [account-trust.md](account-trust.md)), re-authentication and
  session-v1 control leases.

## Testing

Atem side:

- Unit: session ids, registry, protocol encode/decode and limits, version
  check, backpressure, shared task routing by approved project/session, operation
  serialization and reply routing.
- In-process with fake agents and a fake Astation (`runtime/*_tests.rs`):
  session-v1 registry, leases and receipts; terminal-v1 subscribe by session
  id; chat on the Claude one; stop one while the other runs; broker restart
  with adopted workers.
- The shared atem-session host fixtures against the real binaries
  (`tests/runtime_fixtures_binary.rs`; see
  [protocol/README.md](protocol/README.md)).
- Pairing and unlock (fake Astation, a session attached throughout):
  verification completes on the runtime's connection and the session's
  terminal and chat are still attached and unchanged afterwards; Touch ID
  timeout; CLI interrupted (Ctrl-C) → `verifyAbort`; connection dropped
  mid-ceremony → failure, no replay, sessions reconnect; a late
  `deviceVerified` after abort/timeout is dropped; a competing connection for
  the same `atem_id` during pairing (fake old binary) → failure reported, no
  tight reconnect loop; `cred unlock` while sessions are attached; `pair`
  while `cred unlock` runs → refused.
- Binary (temp `HOME`/`XDG_RUNTIME_DIR`): `atem agent launch` starts the
  runtime; a second launch uses the same runtime; closing the frontend leaves
  the session listed; `attach` restores the screen; `stop` ends it; idle exit
  (shortened by a test-only setting); `pair` refuses when the runtime is
  unreachable.

Astation/relay side (for the Astation team):
cross-replica replacement, stale approval rejection on their side, close code
4001, and owner-authenticated device verification in a separately owned test
session.

Manual: Codex and Claude launched separately, `atem pair` again, both visible
and controllable in Astation throughout, verification approved with Touch ID.

## Out of scope

Sessions surviving a reboot; a GPUI desktop frontend; attaching to agent
processes Atem did not start; several runtimes per profile; session names.
A paired host's runtime starts with the machine through a per-user service
([agent-hosting.md](agent-hosting.md), section 3, "The boot service").
