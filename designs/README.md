# Atem designs

Design only: how Atem works today, and what is planned. Implementation plans,
review replies and handoffs were removed once their work shipped; they are in
git history. AGENTS.md at the repository root describes the current behaviour
in detail and wins where a design differs.

A design that also describes work not built yet marks it: a sentence or
bullet starts with **Not implemented:**, a heading ends with "(not
implemented)", and a design with nothing built says so in its status line.

## Current design

| Document | What it covers |
|---|---|
| [protocol/README.md](protocol/README.md) | The protocols Atem speaks, how atem-session evolved (r8, r9), where the shared fixtures run |
| [protocol/atem-session-v1.md](protocol/atem-session-v1.md) | The atem-session wire contract (the r9 appendix is authoritative on a host with a device list) |
| [protocol/atem-client-bindings.md](protocol/atem-client-bindings.md) | atem-client, the shared client core, and its Swift, Kotlin and WASM bindings |
| [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) | Host work in r9 channels: remote launch, directed work, messages, screenshots and Chisel/mark |
| [protocol/station-route-v1.md](protocol/station-route-v1.md) | How Astation tells Atem which Station (relay) to use |
| [agent-runtime.md](agent-runtime.md) | `atem runtime` and its `atem worker`s: sessions, leases, receipts, the local protocol, Astation operations |
| [shared-terminal.md](shared-terminal.md) | The shared terminal (terminal-v1): canonical-screen frames, credit, keys |
| [agent-chat-host.md](agent-chat-host.md) | Agent chat (chat-v1) on the host: Claude and Codex adapters, status, approvals |
| [agent-chat-api.md](agent-chat-api.md) | Developer guide for chat clients |
| [agent-hosting.md](agent-hosting.md) | Remote launch from `runtime.toml` profiles, messages, notices, directed work and Chisel/mark on the host; delegated senders' tasks and host senders, a release opt-in (`[host_senders] enabled = true`; delegated host work), and a dev host for their joint checks |
| [agent-collaboration.md](agent-collaboration.md) | Stage 1: local selectors and tags, durable messages, verified context, correlated results and optional launch on message (released in v0.8.5) |
| [astation-connection.md](astation-connection.md) | How Atem reaches Astation: local then relay, authentication, pairing, relay only, Stations |
| [account-trust.md](account-trust.md) | Account trust for r9: the signed device list, recovery, the Recovery Kit |
| [e2e-encryption.md](e2e-encryption.md) | End-to-end encryption of memory, skills and vault; credentials (the formats in the shared core; the host's read path built: the cred agent's credential ops, the floor, `atem cred get|list`, `resolve_anthropic`; the Station read API agreed with Astation, its HTTP binding waiting for the Station to serve it; `atem cred add` and the `credentials` launch mode planned) |
| [atem-memory.md](atem-memory.md) | Atem Memory: facts and skills shared across agents and machines |
| [vault.md](vault.md) | The shared, versioned context store for handing work between agents |
| [atem-identity.md](atem-identity.md) | `instance_id` and the relay `atem_id` |
| [atem-core.md](atem-core.md) | The atem-core token library and its C ABI |
| [convo.md](convo.md) | ConvoAI: `atem serv convo` and the `atem config convo` wizard |

## Planned

| Document | What it covers |
|---|---|
| [task-results.md](task-results.md) | Agreed with Astation (#120 7689758065; owner decisions 2026-12-13); tasks 1 to 6 built (the reader, the turn-end rule, the `direct` route, the history marks): a task (`work_enqueue`) completes at its turn's end with the turn's final answer as its result (`host.turn_results`); one implied route, `direct`, for native members holding `control`; task turns marked in the chat history (`chat.task_turns`) |
| [task-delete.md](task-delete.md) | Owner decisions 2026-12-15, the wire for Astation's agreement; built: Delete is `work_cancel` for a task not started, else one `work_interrupt`, with an optional `rollback: {task_id}` (`host.interrupt_rollback`) that queues a rollback task to the same session, run next after the stopped turn (ahead of the tasks queued there), a done task's too; the agent does the rollback, Atem touches no file (replaces the `work_delete` design agreed in #120 7689759379 and the two-call composition of #263, both withdrawn) |
| [offline-tasks.md](offline-tasks.md) | Agreed with Astation (#120 7689760742; owner, 2026-12-13: tasks are never lost; decisions 2026-12-14): a phone's task to an offline host travels as a sealed `atem-native-envelope` (signed with its device key, sealed to the host's key) through a native mailbox at the Station, and the host admits it at reconnect under `work_enqueue`'s checks (`host.native_mail`, with `host.delegated`). Built: the object, the native mailbox's wire (`native_put_check`, natives' quotas) and the phone's builders in the bindings (§8 rows 1 to 3); the host's side (rows 4 to 8: `host.native_mail`, the native mailbox read on the Station link, admission with closed records and early stops, natives' gate with `waiting for the Station's mailbox`, binary tests against the fake Station); a task padded over 4 KiB and the host's readings listed in host-work-v1 §11.5 are Atem's, for Astation's agreement. **Not implemented:** stage 2's `task_status` hint (row 9) and the rest of row 10's documents (session-v1 R9.6, R9.9, R9.14; delegated-host-work.md Part II note) |
| [agent-hosting.md](agent-hosting.md) | OS service and boot startup, launch when work arrives, durable delivery through the Station (outbox, replay, offline senders) |
| [agent-workspaces.md](agent-workspaces.md) | Stages 1 and 2 built (existing workspaces, `runtime.toml` version 2, `workspace_list`, `workspace_browse`; created workspaces: `{create}`, `workspace_delete`, idle expiry and the pruning of bare clones); Astation's side (Stage 3) and the sandbox (Stage 4) planned. Owner decisions 2026-12-06/07: profile, workspace and route kept apart. The owner sets the bounds (`[workspaces]` roots and limits, `[[repos]]` with ref patterns); Astation picks the agent, the path or repo, the ref and the workspace; the runtime prepares it (an existing directory, an empty one, or a worktree of an allowed repo) and launches. `runtime.toml` version 2; `workspace_list`, `workspace_browse`, `workspace_delete`, `host_launch` with a `workspace` |
| [agent-auth.md](agent-auth.md) | Agent sign-in modes and models (owner decision, Astation #327, 2026-12-12). Built: a profile's `auth` (`none`, `env`, `oauth`), `model` and `models`; `host.agent_options` (`host_agent_options`, `host_launch_report`, `host_launch_sign_in`; a signed-out `oauth` launch signed in through Astation, the login's link sent, its code written back, one sign-in per login identity, a launch bound to its principal while it waits); `session.model` (an idle Claude session's model switched, the descriptor's `model`, `models` and `sign_in`). Not implemented: the sign-in of a session found signed out and its `--resume` restart; the `credentials` mode (a per-session key proxy) |
| [agent-collaboration.md](agent-collaboration.md) | The parts of local collaboration not built: launch on message for Codex, atomic write-and-notify in the Station, a sandbox for agents (cross-instance delivery, as host senders, is in [delegated-host-work.md](delegated-host-work.md)) |
| [delegated-host-work.md](delegated-host-work.md) | Agreed 2026-11-08 and amended by the owner on 2026-11-15 (agreed with Astation 2026-11-16): delegated host work (Part I) and agents on different Atem hosts as host senders (Part II: no Station integration between Atem hosts, addressing through the device list, the host encryption key signed in the verification ceremony). Built: its prompt framing (III.2, with stage 1); the host's side of the encryption key in the verification ceremony, in every build (the reveal requires it); and, as a release opt-in since #227 (`[host_senders] enabled = true`, default off; the debug-only hook `ATEM_TEST_HOST_FEATURES` adds `host.alerts`), step 4 (Part I's host side) and Atem's side of Part II (both hosts, run end to end by two real hosts in the tests). Astation's side (the Station's mailbox, the native app's part, signing behind the gate) is Astation's, built and running on station-dev, where the physical Truck → Genie → Truck run used it. Not built: activation, after the joint checks (VII.A, VII.B); the directory. Wire: [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §11 (the readings still waiting for Astation: §11.5, "Readings waiting for Astation"); a dev host: [agent-hosting.md](agent-hosting.md) §14; diagram: [delegated-host-work-flows.html](delegated-host-work-flows.html) |
| [build-by-talk.md](build-by-talk.md) | Build by Talk: get the whole project clear by talking, with tool calls to the coding agents (Astation and Atem; nothing built) |
| [e2e-encryption.md](e2e-encryption.md) | Owner decision 2026-11-08: encryption as the only mode for memory, skills and vault (new accounts on, forced migration of accounts still off with relay-sourced content quarantined until its author republishes it or the owner approves it in Astation, relay refuses plain text, `off` and `disabling` removed), signed writes and an anti-rollback check on pulled rows (the replay and rollback residual of On), and performance budgets that block a release when broken. Also credentials (`atem cred get` and the rest; formats, vectors and the `credentials` launch mode proposed for Atem #236, the signer and recovery questions decided by the owner on 2026-12-13), the recovery secret, auto-unlock |
| [e2e-encryption.md, "Unlock custody (#234)"](e2e-encryption.md#unlock-custody-234-not-implemented) | Agreed with Astation for Atem #234 (#120 7727695614; owner decision 2026-12-12: unlock custody follows the device list); not implemented: the custody object (`atem-custody`) a host writes to the Station for each custodian (a current P-256 manager) at every storage-key rotation, sealed to its `enc_key` and signed by the host's `host_channel_key`; the Station's order of copies (`host_trust_gen`, `epoch`) and its signed answers; a custodian's checks; the `atem-unlock-grant-v2` it signs back and the r9 carrier of unlock requests (`unlock_requested`, `host.unlock`); the host's lifecycle (removal, a kit-restored manager, the bridge while locked, no custodian left; no legacy migration and no `atem pair verify --again`, owner decision 2026-12-16: v1 retired at the switch-over, every existing host pairs again); the time bound on old disk images (W = 7 days, owner decision 2026-12-14; the owner accepts the residual: within 7 days of a disk image, through a custodian the Station kept stale, with the owner's approval); vectors `protocol/fixtures/custody/custody-v1.json` |
| [atem-memory.md](atem-memory.md) | Owner decision 2026-11-08, a transition measure until encryption is the only mode: facts and skills are injected into agents' files only while the account's encryption is On; with it off they still sync and stay searchable |
| [protocol/atem-session-v1.md](protocol/atem-session-v1.md) | Owner decisions 2026-11-08: remote sessions only over r9 (built in v0.9.0, #128: no r8 on any host; a host without a pinned device list serves none), and approval deny text only from principals that also hold `prompt` |
| [astation-connection.md](astation-connection.md) | Remote sessions need r9: Atem doesn't authenticate Astation on the link, so session traffic no longer rides on it (owner decision 2026-11-08, built in v0.9.0, #128) |
| [agora-account-grouping.md](agora-account-grouping.md) | Proposed: merge Astations under one Agora login (opt-in) |

## Test data

[fixtures/](fixtures/) holds agent hook fixtures, and
[protocol/fixtures/](protocol/fixtures/) the shared protocol fixtures. Tests
read both, so they stay with the designs they check.
