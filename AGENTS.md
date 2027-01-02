# AGENTS.md

Guidance for AI coding agents working in this repository. `CLAUDE.md` is a symlink to this file.

Keep this file short: it is loaded into every agent session. It says where things are and which rules hold everywhere. What a feature does belongs in `designs/` and in the module's own comments; history belongs in git. Add a line here only for a new top-level module, test binary, command or rule.

## Project

Atem is a terminal that connects builders, AI agents and the resources they build with:

- a runtime (`atem runtime`) that hosts Claude Code and Codex sessions on this machine, so that Astation (the Mac, iOS and Android apps) can view and drive them remotely over end-to-end encrypted channels;
- Atem Memory, skills and the vault: context shared across agents and machines, end-to-end encrypted;
- credentials: the account's keys and its connections to services (Agora, OpenAI and any other), which a program can use without the agent seeing them;
- a CLI and TUI for Agora tokens and local test servers (`atem serv …`).

It runs on macOS and Linux (README "Supported platforms"). Only `atem-core` builds on Windows.

## Commands

```bash
cargo build                        # debug build (--release for release)
cargo run -- [command]             # run the CLI; bare `cargo run` opens the TUI
cargo check --all-targets
cargo clippy --all-targets --all-features
rustfmt --edition 2024 <file>      # only the files you touch (see Rules)

cargo test --bin atem [filter]     # unit tests
cargo test --test <name>           # one binary test, tests/<name>.rs
cargo test -p atem-client -p atem-client-ffi   # shared client core and bindings
cargo test -p atem-core -p atem-core-ffi       # token library and C ABI
cargo test                         # everything (slow)

python3 -I scripts/check-r9-vectors.py designs/protocol/fixtures    # independent check of the shared vectors
python3 -I scripts/gen-<command|cred|cred-request|custody|host-lock|key|repos|row>-vectors.py --check <file>   # a generator's vectors (without --check it writes the file)
./scripts/check-atem-client-bindings.sh [kotlin] [wasm] [swift] [e2e]   # binding conformance (KOTLINC, JNA_JAR, WASM_BINDGEN from env)
./scripts/check-atem-core-ffi.sh                # atem-core's C ABI from C (and Swift on macOS)
./scripts/ci-debug-hooks.sh <1|2> [--dry-run]   # CI's debug-only tests, in two shards
./scripts/run-local-dev-tests.sh                # CLI smoke test (build first)
./scripts/release.sh [VERSION]                  # bump, commit and tag; no push
```

## Testing

- Each `tests/<name>.rs` starts with a comment that says what it covers.
- Run these serially (`-- --test-threads=1`): `host_work_binary`, `delegated_binary`, `host_senders_binary`, `host_features_binary`, `service_suspended_binary`, `control_feed_binary`, `custody_binary`, `custody_plumbing_binary`, `custody_unlock_binary`.
- `ATEM_FIXTURE=<name>` runs one fixture of `runtime_fixtures_binary`.
- `approvals_real_agents`, `codex_credentials_real` and `mid_turn_capture` are `#[ignore]` and need `ATEM_REAL_AGENTS=1` and the real `claude` and `codex` CLIs; two of them make real API calls. Don't run them unless asked.
- `cargo test --release --bin atem perf_ -- --ignored --nocapture --test-threads=1` prints the encrypted path's numbers for the budgets in `designs/e2e-encryption.md` "Performance".
- When a timing test fails on a loaded machine, read its captured output, then run it alone. Don't call it a flake without the cause.

## Rules

1. **Tests never touch the real profile.** Under `cfg(test)`, resolving `~/.config/atem`, the runtime directory or the cred agent panics unless the test injected a temp one (`src/test_profile.rs`: `use_dir`, `temp`, `use_agent`). Binary tests run `atem` with a temp `HOME` and `XDG_RUNTIME_DIR` and fake agents (`tests/support/`), and signal only processes they started.
2. **Debug hooks stay out of release builds.** The `ATEM_TEST_*` variables (`src/runtime/test_hooks.rs`) exist only in debug builds, and a client never passes them to a runtime it starts. A test that needs one is `#[cfg_attr(not(debug_assertions), ignore = "…")]`, and its binary is listed in exactly one shard of `scripts/ci-debug-hooks.sh`, which checks that.
3. **Format only what you touch.** Never run rustfmt project-wide: `app.rs`, `main.rs`, `cli.rs`, `websocket_client.rs` and `memory/{mod,crypto,secrets}.rs` aren't rustfmt-clean.
4. **One definition per shared format.** Wire formats, signing inputs and checks shared with Astation live in `crates/atem-client`; the host calls or re-exports them and never keeps a second copy. A change there also changes `crates/atem-client-ffi`, the three conformance suites (`crates/atem-client-ffi/bindings/{swift,kotlin,js}`), their totals in `designs/protocol/atem-client-bindings.md`, and the vectors under `designs/protocol/fixtures/`.
5. **No compatibility shims on shared wire formats.** Atem, Astation's apps and the Station are updated together.
6. **Never log or store a credential value.** Logs carry ids, codes and outcome words, not content.
7. **The profile is private.** Directories are 0700, files 0600, writes are atomic. `src/paths.rs` is the one definition of the layout.
8. **New cross-machine or cross-agent features need a pairing:** gate them with `auth::require_pairing` (see What needs a pairing).
9. **A design changes with its code.** Update the design in the same change, and delete the text it replaces.
10. **A development build leaves your own profile and service alone.** Run it with a temp `HOME` and `ATEM_SERVICE=off`: its commands would otherwise work in your profile and point the installed service at that build.

## Where things are

The repository is a Cargo workspace: the `atem` binary at the root and four library crates. `designs/README.md` is the index of the designs; paths in the last column are under `designs/`.

| Area | Code | Design |
|---|---|---|
| CLI entry and commands | `src/main.rs`, `cli.rs`, `repl.rs` | |
| `atem status`, `atem --version` | `src/status.rs`, `version.rs` | |
| Runtime (the broker), its local protocol, workers | `src/runtime/{mod,server,protocol,client,commands,broker,adopt}.rs`, `worker*.rs` | `agent-runtime.md` |
| The per-user service that starts the runtime with the machine | `src/service.rs` | `agent-hosting.md` |
| Session host: sessions, leases, receipts, journal | `src/session_protocol/`, `src/runtime/host_bridge.rs` | `protocol/atem-session-v1.md` |
| Device list, groups, r9 channel admission, push hints, host route | `src/session_protocol/{membership,r9}/`, `src/runtime/session_group.rs` | `groups.md`, `account-trust.md`, the r9 appendix of `protocol/atem-session-v1.md` |
| Astation link: connect, authentication, the selected Station | `src/app.rs`, `app/`, `websocket_client.rs`, `station_route.rs` | `astation-connection.md`, `protocol/station-route-v1.md` |
| Pairing and device verification | `src/pairing.rs`, `pairing_wire.rs`, `pair_verify.rs`, `pair_folders.rs`, `memory/verification.rs`, `runtime/ops.rs` | `astation-connection.md`, `e2e-encryption.md` |
| Agent PTY and the shared terminal | `src/pty_session.rs`, `pty_open.rs`, `terminal_share.rs`, `tui/` | `shared-terminal.md` |
| The machine's CPU, memory and disk use, for the terminal's row and the apps | `src/health.rs`, `tui/health.rs`, `runtime/load_bridge.rs` | `shared-terminal.md`, session-v1 R9.18 |
| Agent chat and approvals (Claude and Codex adapters, the hook script), files sent with a prompt, messages that wait | `src/chat/`, `runtime/worker_chat.rs`, `runtime/worker_approvals.rs`, `runtime/chat_files.rs`, `runtime/waiting_bridge.rs`, `runtime/worker_aside.rs` | `agent-chat-host.md`, `agent-chat-api.md` |
| Hosting: `runtime.toml`, remote launch, tasks, messages, attachments | `src/runtime/host_work*.rs`, `host_attachments.rs`, `task_turns_bridge.rs` | `agent-hosting.md`, `protocol/atem-host-work-v1.md`, `task-results.md`, `task-delete.md` |
| The owner's shell commands in a session's folder, from Astation | `src/runtime/command_{runs,session,switch,pass}.rs` | `agent-hosting.md` section 15, session-v1 R9.19 |
| Delegated work, messages between hosts, mailboxes, control feeds | `src/runtime/delegated/`, `host_clock/` | `messages-and-tasks.md`, `offline-tasks.md`, `protocol/atem-host-work-v1.md` |
| Schedules: a task that repeats (`atem schedule`) | `src/runtime/delegated/schedules*.rs` | `messages-and-tasks.md` section 16 |
| Agent workspaces | `src/runtime/workspaces/`, `workspace_*.rs` | `agent-workspaces.md` |
| Sign-in modes, models, the `credentials` launch mode | `src/runtime/{agent_auth*,sign_in,session_model*,cred_launch,worker_creds,key_proxy}.rs` | `agent-auth.md` |
| Messages and tasks between agents (`atem message`) | `src/runtime/collab*.rs`, `delegated/{target,message_agents,send_plan,remote_*}.rs` | `messages-and-tasks.md` |
| Atem Memory, skills, sync | `src/memory/`, `src/runtime/memory_pass.rs` | `atem-memory.md`, `memory-and-vault-scopes.md` |
| Keys: the cred agent, unlock custody, the account key | `src/memory/` (`cred_agent.rs`, `agent_socket.rs`, `custody*.rs`, `account_keys.rs`), `src/runtime/{custody,keys}/` | `e2e-encryption.md` |
| Account Credentials (`atem cred get`, `run`, `list`, `default`, `request`), Agora connections (`agora.rs`) | `src/creds/`, `src/runtime/cred_requests*.rs` | `credentials.md`, `e2e-encryption.md` |
| MCP servers of the account in a session | `src/runtime/mcp_servers.rs`, `src/creds/mcp_server.rs` | `credentials.md` |
| Vault | `src/vault_client.rs` | `vault.md`, `memory-and-vault-scopes.md` |
| Identity, config, the profile's layout | `src/identity.rs`, `config.rs`, `paths.rs`, `profile.rs`, `records.rs`, `machine_key.rs` | `atem-identity.md` |
| The machine proof (Secure Enclave, TPM 2.0, fingerprint) | `src/machine_proof/` (`build.rs` compiles its Swift for macOS) | `credentials.md` |
| Pairing gate, tokens | `src/auth.rs`, `token.rs` | `credentials.md` |
| `atem serv` (rtc, convo, webhooks, files), the ConvoAI wizard | `src/web_server/`, `*_server.rs`, `convo_*.rs` | `convo.md` |
| Token library and its C ABI | `crates/atem-core`, `crates/atem-core-ffi` | `atem-core.md` |
| Shared client core (sans-I/O) and its Swift, Kotlin and WASM bindings | `crates/atem-client`, `crates/atem-client-ffi` | `protocol/atem-client-bindings.md` |
| Debug-only test hooks | `src/runtime/test_hooks.rs` | |
| Test support: sandbox, fake Astation, fake Station, r9 clients | `tests/support/`, `tests/r9_runner/` | `protocol/README.md` |

`groups.md`, `memory-and-vault-scopes.md`, `messages-and-tasks.md` and `credentials.md` are contracts with Astation: agree a change to one with Astation first.

Kept but unused, don't build on it: the Agora RTM wrapper (`src/rtm_client.rs`, `native/`, feature `real_rtm`).

## How it fits together

- **One runtime per profile.** `atem runtime` is the broker: it holds the machine's one link to Astation and the session host, and serves local frontends over a same-user Unix socket. The commands that need it start it on demand. Bare `atem` (the TUI) and `atem agent …` are its clients.
- **One worker per session.** Each agent runs in its own detached `atem worker`, which owns the agent's PTY, screen and chat adapter and outlives the broker. A new broker adopts the workers it finds.
- **Remote clients come in only over r9.** Each client (an Astation app, a service, a browser grant) has its own end-to-end `atem-ch1` channel, authorized by the account's signed device list. `atem pair` pins that list. A host without a pinned list serves no remote client.
- **Atem reaches Astation only through the relay** (the Station), pairing included.
- **Keys stay in the cred agent.** The hidden `atem cred-agent` holds this device's unlocked keys and does every seal and open; no reply carries a key. Memory, skills and the vault are always encrypted.
- **Hosting follows the device list.** A paired host serves whoever the device list lets launch and send work. The private `runtime.toml` is optional: it lists the folders agents may start in, and may replace the built-in `claude` and `codex` profiles.

## Profile

`~/.config/atem/` holds everything. The owner edits four TOML files: `config.toml` (settings), `runtime.toml` (the folders agents may start in; private), `convo.toml` and `webhooks.toml`. The rest is generated state: `pairing/`, `cred/`, `runtime/`, `knowledge.db`, `logs/`, `servers/`.

`layout` marks a profile of this layout. Every command that uses the profile first checks it (`profile::ready`): a new user gets one, and files without the mark are refused.

The Agora project of a command resolves in this order: `AGORA_APP_ID` with `AGORA_APP_CERTIFICATE`, used as they are; `AGORA_APP_ID` alone, the Agora connection with that App ID; the default Agora connection, or what `convo.toml`'s `[atem] app_id` names. A connection's certificate never leaves the cred agent, which signs the tokens.

## What needs a pairing

| Needs | Commands |
|---|---|
| nothing | `status`, `config`, `serv files`, `serv webhooks`, and `token`, `serv rtc` and `serv convo` with `AGORA_APP_ID` and `AGORA_APP_CERTIFICATE` |
| paired with Astation (verified, for remote sessions) | `vault`, `sync`, `memory`, `skill`, `cred`, `message`, `schedule`, the Agora connections, hosting, and everything Astation drives |

The gate is `require_pairing(feature)` in `src/auth.rs`: a local check that returns an error saying what to run.

## Feature flags

- `real_rtm`: link the real Agora RTM SDK instead of the stub (unused).
- `openssl-vendored`: build OpenSSL from source (CI cross-compilation).

## Release

Use `./scripts/release.sh [VERSION]`. It bumps `Cargo.toml`, refreshes `Cargo.lock`, commits and tags `vX.Y.Z` locally, and doesn't push. Don't bump `Cargo.toml` or tag by hand: the two drift.

Pushing the tag runs `.github/workflows/release.yml`: binaries for Linux and macOS (x64 and arm64), a GitHub release, the npm package `@agora-build/atem`, and the atem-core macOS package. After a toolchain or runner change, re-check the platforms the README names (the darwin binaries' minimum OS, the highest non-weak `GLIBC_` version the Linux binaries need).

The `atem-client-sdk-*` prereleases are SDK pins for Astation's apps (`scripts/package-atem-client-bindings.sh`, `.github/workflows/atem-client-bindings.yml`), not CLI releases.

## Integration points

- **Astation:** the Mac, iOS and Android apps that pair with Atem and drive its agents; they link `atem-client` through the bindings.
- **Station:** the relay Astation and Atem meet on; it also keeps the account's encrypted stores (memory, vault, credentials) and the hosts' mailboxes.
- **Claude Code and Codex:** the agent CLIs a worker runs in a PTY.
- **Chisel:** the dev panel whose annotated screenshots arrive as mark tasks (`designs/protocol/atem-host-work-v1.md`).
- **Agora:** RTC/RTM tokens, ConvoAI.
