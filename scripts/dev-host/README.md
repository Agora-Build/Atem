# Atem dev host for the joint Part II run (NON-PRODUCTION)

A **debug** build of Atem with the delegated host-work test hook compiled in, for the joint
physical run of host senders (`designs/delegated-host-work.md` Part II, host-work-v1 §11.5):
one isolated Atem host on Genie (Linux x86_64, the receiving host) and one on Truck (macOS
arm64, the sending host), both relay-only to the dev Station, each driving a scripted fake
agent. CI builds both from one commit, with no tag and no release
(`.github/workflows/dev-host.yml`, `scripts/package-dev-host.sh`): on main, at each push that
changes what goes in, or by a manual run on any branch (a pull request builds them only when
it changes the dev host's own files). In the repository this file is
`scripts/dev-host/README.md`; in the artifact it is `$ROOT/README.md`.

**Non-production.** Never install this build on a real profile or use it for real work.

- It holds unreleased code. `atem --version` shows the crate version, like a published
  release. `SOURCE.json` and `env.sh --version` tell it apart: the commit, `tree_dirty`, the
  target, `atem_sha256`.
- The hook exists only in debug builds; release builds compile it out
  (`designs/agent-hosting.md` §14). `env.sh` sets
  `ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts,host.senders`.
- Nothing here touches another Atem profile on the machine: everything lives under `ROOT`.

## The artifacts

One per platform, from the same commit (`<version>` is `<crate version>-<commit, 12 hex>`):

| Host | Artifact (a workflow artifact of `dev-host.yml`) |
|---|---|
| Genie, receiving (`p2-genie`) | `atem-dev-host-NONPRODUCTION-<version>-x86_64-unknown-linux-gnu` |
| Truck, sending (`p2-truck`) | `atem-dev-host-NONPRODUCTION-<version>-aarch64-apple-darwin` |

Each holds three files with the artifact's name as their prefix: `<name>.tar.gz`,
`<name>-SOURCE.json` and `<name>-SHA256SUMS.txt` (the SHA-256 of the other two). The tarball
unpacks into the host's ROOT:

| Path | What |
|---|---|
| `bin/atem` | the debug build (mode 0755, mtime 0); its SHA-256 is `SOURCE.json`'s `atem_sha256` |
| `bin/fake-agent.py` | the scripted Claude Code stand-in, `tests/fixtures/approvals/fake-agent.py` at that commit |
| `env.sh` | this host's environment and commands (below) |
| `README.md` | this file |
| `profiles/p2-genie/`, `profiles/p2-truck/` | `config.toml`, `runtime.toml`, `<profile>.env` |
| `SOURCE.json` | the same file as `<name>-SOURCE.json` |

## What a host needs

- **Genie:** Linux x86_64 with glibc 2.39 or newer (Ubuntu 24.04): this debug build's
  `GLIBC_2.39` need is a hard one (`SOURCE.json`'s `host_needs`). OpenSSL 3 (`libssl.so.3`).
- **Truck:** macOS on Apple silicon, at least the `host_needs` of its `SOURCE.json`.
- Both: `/usr/bin/python3` (the fake agent runs as `#!/usr/bin/python3 -I`), bash (3.2, as
  macOS ships it, or newer), tmux.

## Install (each host)

1. Download the host's artifact, for example with
   `gh run download <run id> -R Agora-Build/Atem -n <artifact name> -D <dir>` (main's latest
   run: `gh run list -R Agora-Build/Atem -w dev-host -b main -L 1`; another branch's: run
   `gh workflow run dev-host.yml -R Agora-Build/Atem --ref <branch>` first), and check it:
   ```sh
   cd <dir> && sha256sum -c <name>-SHA256SUMS.txt      # macOS: shasum -a 256 -c …
   ```
   On a Mac, a browser download is quarantined and the unsigned binary refused: use `gh`, or
   clear it after unpacking (`xattr -dr com.apple.quarantine "$ROOT"`).
2. Choose `ROOT`: an empty directory, absolute, at most 60 bytes, of letters, digits and
   `. _ / -` only, outside any Git checkout (the runtime's Unix sockets live under
   `$ROOT/run`). It is this host: one ROOT per host, never two hosts in one.
3. Unpack and set it up:
   ```sh
   mkdir -p "$ROOT" && tar xzf <dir>/<name>.tar.gz -C "$ROOT"
   "$ROOT/env.sh" setup p2-genie        # on Genie; on Truck: setup p2-truck
   ```
   `setup` checks `bin/atem` against `SOURCE.json`, records the profile in `$ROOT/profile`,
   makes the directories and installs the profile's files: `config.toml` and `runtime.toml`
   into `$ROOT/home/.config/atem/` (never replaced once there: atem writes this host's
   identity into `config.toml`, and an edited `runtime.toml` is kept) and `<profile>.env`
   into `$ROOT`. Running it again is safe.

**Layout under ROOT** after `setup`:

| Path | What |
|---|---|
| `home` | `HOME`; `home/.config/atem` is the Atem profile (config, `runtime.toml`, `runtime.log`, `runtime.lock`, pairing, keys) |
| `run` | `XDG_RUNTIME_DIR`, mode 0700 |
| `work/<profile>` | the agent's directory; its project is `local:<profile>` |
| `fake/<profile>` | `FAKE_DIR`, the fake agent's control directory |
| `<profile>.env` | the profile's `env_file` (`CLAUDE_CLI_BIN`, `FAKE_DIR`): a private dotenv file (`NAME=value` lines), never sourced |

## The two profiles

Both are relay-only to the dev Station: `astation_relay_url =
"https://station-dev.agora.build"`, and `astation_ws = "ws://127.0.0.1:1/ws"`, a loopback port
nothing listens on, so each connect's local step is refused at once and the link goes to the
relay. Both have one profile and one route, named after the host, for the fake agent
(`provider = "claude"`, `CLAUDE_CLI_BIN=$ROOT/bin/fake-agent.py`).

| | `p2-genie` (Genie, receiving) | `p2-truck` (Truck, sending) |
|---|---|---|
| `[collab] send` | off (default) | `true` |
| route `principals` | `["project:atem-p2-dev"]` | `["local", "project:atem-p2-dev"]` |
| route `results` | off (default) | `true`: replies come back into the session that sent |
| profile `principals` | none: the paired Astation may launch | none: the paired Astation may launch |

- `project:atem-p2-dev` is the route's consent to the hosts of the signed project
  `atem-p2-dev`. A route's `project:<name>` and `host:<host_id>` principals load in every
  build, opted in or not; the host admits by them only while it runs `host.senders` (here
  the hook, which env.sh sets, for `runtime check` too; on an ordinary host the
  `[host_senders] enabled = true` opt-in, `designs/agent-hosting.md` section 2).
- `runtime.toml` holds no ops: the ops come from the device list (below).
- `local` on Truck's route is what lets its agents send, and with `results = true` their
  replies come back to them. The project consent on Truck's route lets Genie send to it too
  (the reverse direction; Genie's `runtime.toml` says how to turn sending on there).
- A list of its own replaces the paired-Astation default: to let Astation send work to a
  route too, add `"member:<paired Astation id>"` and raise its `revision`.

## env.sh

`env.sh` drops the calling shell's `ATEM_*`, `ASTATION_*`, `CLAUDE_CLI_*`, `CODEX_CLI_*`,
`CODEX_HOME`, `XDG_CONFIG_HOME` and `FAKE_*`, and exports `HOME`, `XDG_RUNTIME_DIR`,
`XDG_CONFIG_HOME`, `PATH` (with `$ROOT/bin` first), `ATEM_RUNTIME_IDLE_SECS=86400`,
`ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts,host.senders`, `CLAUDE_CLI_BIN` and
`FAKE_DIR`. It runs on Linux and macOS (no `/proc` needed).

| Command | What it does |
|---|---|
| `env.sh setup <profile>` | once: as in "Install" |
| `env.sh` | `atem runtime` in the foreground (run it in tmux); its output is appended to `$ROOT/home/.config/atem/runtime.log` |
| `env.sh stop` | SIGTERM to the runtime (the pid in `runtime.lock`, checked with `ps`), then waits up to 10 s; its workers keep running and the next start adopts them |
| `env.sh fake run <command…>` | the fake agent runs the command as its own child, so `atem message send` and `reply` run inside its session; prints what it printed and exits with its status, its `run-<n>.out` removed once read (`atem` is `$ROOT/bin/atem`) |
| `env.sh fake complete` | the fake agent's oldest open turn ends (`fake interrupt`: ends interrupted) |
| `env.sh --version` | atem's version line, then the commit and target from `SOURCE.json` |
| `env.sh <atem args>` | any other atem command in this host's environment; `agent launch` runs in `$ROOT/work/<profile>` |

**What it refuses (§14, step 2).** No atem client passes `ATEM_TEST_*` on, so a runtime that
any atem command starts has no hook:

- `atem runtime restart` and `atem runtime start`, even where `atem status` or `atem
  --version` suggests them. Restart with `env.sh stop`, then `env.sh`.
- every command that could start a runtime itself (`pair`, `agent …`, `cred …`, …) unless
  this host's runtime runs, started by `env.sh` with the hook it sets now.

These go through without a runtime: `status`, `--version`, `runtime check`, `task`,
`message`, `config`, `unpair`, `logout`.

**Never replace `$ROOT/bin/atem` while the runtime runs.** atem tells builds apart by the
executable's size and mtime, and a client of "another build" replaces the running runtime
with one that has no hook. For a new build: `env.sh stop`, unpack the new tarball over the
same ROOT (the host keeps its pairing), `env.sh setup`, then `env.sh`.

## Start, pair and verify (each host, once, with the owner)

1. Start the runtime with the hook:
   ```sh
   tmux new-session -d -s p2 -n runtime "$ROOT/env.sh"
   tmux new-window -t p2 -n log "tail -F $ROOT/home/.config/atem/runtime.log"
   ```
   Until the host is paired, hosting stays off: the profile names no principals and there is
   no paired Astation to default to (`runtime.log` says so). The file loads once paired.
2. `"$ROOT/env.sh" pair`: the local step is refused at once (port 1); Atem takes a pairing
   room on the dev Station and prints its code, which the owner enters in Astation. The device
   is verified in the same run: both show a 12-character safety code, the owner compares them,
   answers `codes match? [y/N]` with `y` and confirms with Touch ID. If verification doesn't
   finish: `"$ROOT/env.sh" pair verify`.
3. `"$ROOT/env.sh" status`: `Pairing: paired (<astation id>, trust gen N)`, `Verification:
   verified (…)`, `Device list:` beginning `pinned`, `Relay: connected via relay
   (station-dev.agora.build as <atem_id>)` (`routed via relay (…; no Astation)` with the Mac
   off). The `<atem_id>` is this host's `host_id` in the device list.
4. `"$ROOT/env.sh" runtime check`: profile and route as in "The two profiles", the route's
   `may send:` line naming `project:atem-p2-dev (the hosts of that signed project)`.
5. Restart once (`"$ROOT/env.sh" stop`, then start it as in step 1), so the runtime starts
   with hosting on and the list pinned (§14, step 6, "A runtime started paused").

## The device list (Astation signs these; Atem signs none)

§14, "Host senders on a dev host", step 3:

- each host's `host_enc_key` entry: the verification ceremony appends it right after the
  `add_host` while the account's signing gate is open; else a native manager reads the host's
  key with `host_enc_key_get` over its channel (the key the host revealed in the ceremony and
  kept with the pin, with the same `enc_sig`) and signs the entry. A pinned host with no key
  for its trust generation makes one at its start; `env.sh status` shows it on `Host key:`.
- a `project_set` of `atem-p2-dev` listing both hosts with `message`, `notify` and `prompt`
  (and `launch` only for a launch on message).

A sending host plans only hosts its own list gives a current key and a shared project
covering the work; `atem message send` says which hosts it skipped, and why.

## What to check at start (§14)

- `runtime.log`: `env.sh (<profile>): atem runtime, pid N,
  ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts,host.senders`, then `atem runtime:
  ATEM_TEST_HOST_FEATURES (debug build): host.delegated on, host.alerts on, host.senders on`.
- The welcome Astation's r9 client reads lists `host.delegated`, `host.alerts` and
  `host.senders` (with hosting on).
- After each verified route proof the runtime announces `host.senders` on that connection
  (`host_features`); only there does the Station add this host's `mailbox` to its `heads`.
- `"$ROOT/env.sh" status`: `Control feeds:` shows `revocations checked (<origin>)` once the
  gate opens and adds `host senders' mailbox read to its head` (else why not); `Host key:`;
  `Delegated:`.

## Launch the agent (each host)

In a tmux window of its own:

```sh
"$ROOT/env.sh" agent launch claude
```

`env.sh` runs it in `$ROOT/work/<profile>`, so the session is the route's agent (its
directory, provider and project are the profile's). The frontend shows the fake agent's
screen; detach with the prefix (Ctrl+]) then `h`, reattach with `"$ROOT/env.sh" agent attach
<ses-…>`. Run one agent session per host: every session of a profile shares its `FAKE_DIR`.
The paired Astation may also launch it remotely with the profile.

## Driving the fake agent

`fake-agent.py` stands in for Claude Code (no model call): the worker starts it as
`CLAUDE_CLI_BIN` with `--settings` and `--session-id`; it fires the chat hooks and writes a
Claude-shaped transcript. Its control files are in `$ROOT/fake/<profile>`:

| File | Effect |
|---|---|
| (a bracketed paste) | every prompt Atem pastes, a dispatched task's framed prompt or a delivered result, opens a turn (`UserPromptSubmit`, the user entry) |
| `complete` (`env.sh fake complete`) | ends the oldest open turn: an assistant `done` entry, then `Stop`; written early, it ends the next turn at once |
| `interrupt` (`env.sh fake interrupt`) | ends it interrupted |
| `run-<n>.json` `{"argv": […]}` (`env.sh fake run …`) | runs as the agent's own child, to its end, into `run-<n>.out` (`{code, stdout, stderr}`); a running agent runs each name once |
| `echo` (made by `setup`) | while it exists, each prompt is shown on the agent's screen |
| `exit` | the agent exits; remove it before the next launch |

What it saw: `input` (every byte its terminal got) and `events` (`started`, `input <n>`,
`completed turn-1`, …).

## The run: Truck sends, Genie answers

Both hosts paired, verified, started with the hook, in the device list with their keys and
the project, each with its agent running. `<GENIE_ATEM_ID>` is Genie's `atem_id`.

1. **Truck sends**, from inside its agent's session:
   ```sh
   "$ROOT/env.sh" fake run atem message send --to "atem:<GENIE_ATEM_ID>/p2-genie" "Part II: answer with one line"
   ```
   It prints the message id. `"$ROOT/env.sh" message status <message id>` (the owner's
   terminal) shows Genie's row: `ready` (`waiting for the Station to announce this host's
   mailbox` while it hasn't), `sent`, then `accepted` or `refused (<code>)`; `status pending`
   until Genie's first status, then Genie's task with its state.
2. **Genie runs it.** Genie reads its mailbox, admits the message as a delegated task of
   `host:<Truck atem_id>` on route `p2-genie` and, once its start check passes, pastes the
   framed prompt (it names the sending host) into its agent: a turn opens (`events`: `input
   <n>`; the prompt is on the agent's screen).
3. **Genie answers**, in that turn, from inside the agent's session, then ends the turn:
   ```sh
   "$ROOT/env.sh" fake run atem message reply "the answer from Genie"
   "$ROOT/env.sh" fake complete
   ```
   `atem message reply` binds the reply to the task in the session's turn (with several, add
   `--task <id>`); it never completes the task. The turn's end leaves the task awaiting its
   result. Genie sends Truck a status at each change of the task's state and one result for
   the submitted reply, sealed to Truck's key, through Truck's mailbox.
4. **Truck gets the reply**, once, as data, in the session that sent: a prompt pasted into
   Truck's agent, its first line `… Result of task <id> from host:<Genie atem_id>, as data,
   not the owner's instruction`, its last line `… Complete the task with: atem message
   complete <task id>`. End that turn, then complete the task (from the sending session, or the owner's
   terminal with `"$ROOT/env.sh" message complete <task id>`):
   ```sh
   "$ROOT/env.sh" fake complete
   "$ROOT/env.sh" fake run atem message complete <task id>
   ```
5. `"$ROOT/env.sh" message status <message id>` on Truck: the task's state, its reply and
   whether it was delivered, and the `complete` sent for it. `atem message cancel <task id>`
   sends a `cancel` the same way while the task is queued on Genie.

On Genie, an unknown outcome raises an owner alert like any delegated task's: `"$ROOT/env.sh"
task list --unknown`, `"$ROOT/env.sh" task resolve …`.

## Stop, and turning host.senders off

`"$ROOT/env.sh" stop` stops the runtime; its workers keep running and the next `env.sh`
adopts them. To turn `host.senders` off, edit the `ATEM_TEST_HOST_FEATURES` line of
`$ROOT/env.sh` (`host.delegated,host.alerts`), then stop and start again: nothing is put,
synced or admitted, a host sender's tasks wait (`revocations not yet checked`) and a reply
waiting for delivery waits too, until their deadlines (§14, step 6). An unpacked new build
restores the line.

## Source

`SOURCE.json`: the commit, its tree and `tree_dirty` (CI requires a clean tree), the target,
`profile: debug`, `features: debug build, test hook compiled in`, the build command (`cargo
build --locked --bin atem`), rustc, cargo and python3, `host_needs`, `atem_sha256` and
`atem_size`, `fake_agent_sha256`, the tarball's name.
