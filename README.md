# Atem

A terminal that connects builders, Agora platform, and AI agents. Manage Agora projects and tokens, route tasks between [Astation](https://github.com/Agora-Build/Astation) and AI coding agents, and more -- all from a single CLI/TUI.

## Install

```bash
npm install -g @agora-build/atem
```

Or via shell script:

```bash
curl -fsSL https://dl.agora.build/atem/install.sh | bash
```

Or download a binary from [Releases](https://github.com/Agora-Build/Atem/releases).

The npm package downloads the binary for its published version. Documentation
on `main` can describe features newer than the latest release. Check
`atem --version` and `atem cred --help`; use a current release that includes
the commands you need, or build `main` below. Run a source build using its
explicit path, such as `./target/release/atem`, to avoid an older installed CLI.

### Supported platforms

| Platform | Release binary | Minimum |
|---|---|---|
| macOS, Apple silicon | `darwin-aarch64` | macOS 11 (Big Sur) |
| macOS, Intel | `darwin-x86_64` | macOS 10.12 (Sierra) |
| Linux, x86_64 | `linux-x86_64` | glibc 2.38 (Ubuntu 24.04, Debian 13, Fedora 39, RHEL 10 or newer) |
| Linux, arm64 | `linux-aarch64` | glibc 2.39 (Ubuntu 24.04, Debian 13, Fedora 40, RHEL 10 or newer) |

Windows is not supported (Atem needs Unix PTYs and sockets); the `atem-core`
token library alone builds and is tested there. On an older Linux, build
from source below. The minimums are the ones recorded in the v0.8.0
binaries: Rust's default macOS deployment targets (the CI runner's SDK
doesn't change them) and the glibc of the Linux build image
(`ubuntu-latest`).

Approvals and chat use the agents' hooks, verified with Claude Code 2.1.302
and Codex CLI 0.163.0; Codex needs `[codex] hooks = true` (asked once at
`atem agent launch codex`).

### Build from source

```bash
git clone git@github.com:Agora-Build/Atem.git
cd Atem
cargo build --release
# Binary at target/release/atem
```

## Commands

```bash
atem                                    # Launch TUI
atem repl                               # Interactive REPL with AI command interpretation
```

### Authentication

```bash
atem login                              # Log in with Agora Console (opens browser)
atem logout                             # Log out from SSO
atem status                             # Account, pairing, verification, credentials, Astation link, sessions, Memory (read-only)
atem pair                               # Pair with Astation and verify this device (shows the status when already paired and verified)
atem unpair [--yes]                     # Remove the Astation pairing (asks first; your own login stays)
```

`atem login` unlocks a limited set: project list, tokens for the active
project, and the dev servers (`serv rtc`, `serv convo`, `serv webhooks`).
Pairing with Astation unlocks the full set: vault, sync, memory, skills,
`atem cred`, and Astation-driven terminal viewing, chat and mark
tasks. `serv files`, `config`, and tokens from
`AGORA_APP_ID`/`AGORA_APP_CERTIFICATE` need neither. The Agora tools always
use your own `atem login`, on a paired machine too: Astation doesn't share
its login with the host.

`atem pair` pairs this machine with Astation, then verifies the device:
atem and your Astation device (a Mac, an iPhone or an Android phone: the
manager approving the pairing) each show a 12-character safety code. If they
match, type `y` here, and approve on that device.
Either side can finish first. atem reads that `y` from the terminal itself,
never from piped input or keys typed earlier, so run `atem pair` in an
interactive terminal. If verification fails, the pairing stays saved, Astation
is told, and `atem pair` exits nonzero; run `atem pair` again to retry (it
verifies the saved pairing and pairs nothing again). A connected session alone does not
mean the device is verified; check `atem status`. Every verification draws
fresh device keys: key files an earlier pairing left are set aside as
`<name>.retired-<stamp>` once the new ones are pinned (delete them once the
pairing works), and Astation grants the memory key again. Then `atem pair`
waits up to a minute for the runtime's first custody rotation, which seals
this device's storage key to its custodians (see "Device keys" below):
`Custody complete`, or `Custody pending` with what it waits for; either way
the pairing succeeded, and `atem status` shows when custody completes. Pairing
signs nobody in: Agora API calls (`atem project list`) use your own `atem
login`. One pairing at a time: `atem unpair` removes it and keeps your own
login.

Pairing lets every manager device of your account start agents on this
machine, as your user. So before it connects, `atem pair` says so and asks
once where agents may start: folders, separated by commas (empty for none).
They limit where agents start, not what they can read. It checks each one
(saying what is wrong with a bad one and asking again) and writes them as
`folders = [...]` at the top of `~/.config/atem/runtime.toml`, where you can
change them later. It asks nothing when the file already has `folders`, or
with no terminal.

Once paired and verified, `atem pair` only prints the status (`Already paired.
Replace the pairing: atem unpair, then atem pair`): it never pairs again or
changes keys, trust or sessions. On a paired machine whose device isn't
verified with its device list pinned (a verification that stopped, failed or
was cancelled, or one from before device lists were pinned), it verifies the
existing pairing on the runtime's Astation link, with fresh keys. It
refuses after a revocation (run `atem unpair`,
which sets the revoked keys aside, then `atem pair`). `atem status` reads
local files and asks an already running cred agent and `atem runtime` (each
within half a second; it never starts either, never writes and never uses the
network). From the runtime it shows the session authorization
(`r9 only (each client's channel is authorized by the device list)`,
`not authorized (no device list pinned; Atem serves remote sessions only over
r9: run atem pair)`, `not authorized (the device list failed to open;
see Device list)`, `paused (journal halted; …)`), the
Astation link (`connected via relay (<relay> as <atem id>)`, `connected
locally`, `not connected (retrying)`) and the local agents (`2 running
(claude ready, codex working)`); without a runtime all three say `no runtime
running`. Atem serves remote sessions only over r9 (r8 admission was removed in
v0.9.0, #128), so a pairing verified before device lists were pinned
serves none until `atem pair` pins one.

### Device keys (`atem cred`)

```bash
atem cred unlock                        # Unlock this device's keys (approve on any custodian: your Mac, iPhone or Android)
atem cred lock                          # Wipe unlocked keys and stop the cred agent
atem cred projects                      # Send known Git projects to Astation's credential picker (keys must be unlocked)
```

This device's keys are sealed on disk under a storage key held by its
custodians: every current manager of the account's device list with a
P-256 key (the Mac, iPhone and Android apps alike), each holding a copy
sealed to it through your Station (unlock custody). Atem's runtime writes
those copies after every unlock, when the custodians change, and once a
day; `atem status` shows it on its `Custody:` line (custody pending until
the first rotation after `atem pair`, who holds the key, a rotation under
way and what it waits for). `atem cred unlock` asks every custodian at once
(the owner approves on one of them) and starts a background `atem
cred-agent` that holds the keys in memory; on a device no Astation verified
it stops with `This device isn't verified. Run atem pair first.` and
never starts pairing or verification. `atem cred lock` wipes them and stops
the agent. After upgrading atem, run `atem cred lock` then `atem cred
unlock` to pick up the new agent (the unlock first updates Atem's runtime,
which starts the agent, to the new build); not on a host paired before
unlock custody, which pairs again instead (below): its unlock refuses.

#### Upgrading to unlock custody: pair again

Unlock custody replaces the home Astation that held each host's storage key,
with no migration: every host paired before it must pair again. `atem
status` says `Custody: not set up on this host (paired before custody): let
running work finish, then `atem unpair`, then `atem pair``, the runtime's
log says it at its start, and `atem cred unlock` refuses with the same
words. Let running work finish, then run `atem unpair`, then `atem pair`: the new pairing draws fresh device keys
(the old key files are set aside), Astation grants the memory key again, so
no data is lost, and the first custody rotation seals the new storage key to
your custodians. This needs Astation builds with unlock custody on your Mac
and phones.

`atem cred projects` sends this repo's Git remote, and the project names atem
remembers, to Astation's credential picker, encrypted to the paired Astation. An
unlocked atem also sends it on its own whenever it connects to Astation (the
TUI, `atem pair`, and right after `atem cred unlock`), so you need
`atem cred projects` only to send it right away from another repo.

```sh
atem cred list                          # The account's credentials and which work here, never values
atem cred get OPENAI_API_KEY            # Its value on stdout: this repo's, project's, host's, else every host's
atem cred get OPENAI_API_KEY --global   # Every host's only (--repo <remote>, --project <address> for others)
atem cred default Agora:prod            # What "Agora" alone means here (--clear undoes it)
```

These read the account's credentials from your
Station (`/api/cred/v1`), each value encrypted end to end and opened only by
this device's unlocked keys. Until a manager has saved credentials in
Astation's Credentials editor the list is empty. Exit codes and the rest are in
[pairing, unlocking and project suggestions](docs/credentials.md) and
`designs/e2e-encryption.md`.

Updated clients and cred agents retain the remote's original capitalization,
such as `github.com/Agora-Build/Atem`; project identity and duplicate checks
ignore case. Older clients/agents may report lowercase names. Reports are
encrypted even when memory encryption is off and can remain in the picker
after the sending command exits. You can also enter another Git remote in
Astation's Credentials editor.

See [pairing, unlocking and project suggestions](docs/credentials.md) for the
steps when Atem runs on another machine and for upgrade troubleshooting.

### Tokens

```bash
atem token rtc create                   # Generate RTC token (interactive)
atem token rtc create --channel test --rtc-user-id 0 --expire 3600
atem token rtc create --channel test --rtc-user-id alice --with-rtm   # RTC + RTM in one token (reuses rtc-user-id)
atem token rtc create --channel test --rtc-user-id 42 --with-rtm --rtm-user-id bob  # Separate RTM account
atem token rtc decode <token>           # Decode existing RTC token
atem token rtm create                   # Generate Signaling (RTM) token
atem token rtm create --rtm-user-id bob --expire 3600
atem token rtm decode <token>           # Decode existing Signaling (RTM) token
```

### Projects

```bash
atem project list                       # List Agora projects
atem project list --show-certificates   # List with app certificates visible
atem project use <APP_ID>               # Set current project by App ID
atem project use <N>                    # Set current project by index (1-based)
atem project show                       # Show current project
```

### AI Agents

```bash
atem agent launch                       # Open the original Claude Code CLI in an Atem terminal
atem agent launch codex                 # Open the original Codex CLI in an Atem terminal
atem agent launch claude --continue     # Arguments after the agent type go to that CLI: continue the last Claude session
atem agent launch codex resume --last   # Continue the last Codex session
atem agent launch claude -- --help      # Use -- to read the agent's own help
atem agent list                         # The sessions the background runtime holds
atem agent attach ses-…                 # Reopen a session (screen restored)
atem agent stop ses-…                   # Stop a session
atem runtime restart                    # Restart the runtime as this build; sessions keep running
atem --version                          # This atem, and the runtime, cred agent and workers while they run
```

`atem agent launch [claude|claude-code|codex] [ARGS]...` runs the installed
`claude` or `codex` CLI, unchanged, in a full-screen Atem terminal. It uses
your working directory and your own login for that CLI. Nothing here replaces
the CLI with an API conversation. It works without Astation.
In a folder that several of your Astation projects hold, `--project
<address>` before the agent type (`atem agent launch --project truck-genie
claude`) says which one the session belongs to.

Sessions belong to a background `atem runtime` (started on demand, one per
profile; on a paired machine it never exits when idle, on one that isn't paired it exits after 10 minutes with no sessions and no frontends), and each agent runs in its own `atem
worker` process. Closing the terminal window or hiding it (prefix, then `h`)
leaves the session running; `atem agent attach` reopens it. Several Claude
and Codex sessions can run at once, and they keep running if the runtime
itself restarts. The runtime also holds this machine's one Astation
connection: `atem pair`, `atem cred unlock` and `atem cred
projects` run on it (they start the runtime if needed) and never open their
own, so pairing never disconnects a running session. When an agent command or
Astation operation from another atem build (an upgrade, a dev build) uses the runtime, it replaces the
runtime by its own build first and prints `Atem's runtime updated to … (was
…); sessions kept.`; the new runtime adopts the sessions. It doesn't when the
new build couldn't adopt them (it names the sessions that block it), while an
Astation operation runs, or when the runtime was replaced less than a minute
ago (two atem builds in use; `atem runtime restart` applies it then). `atem
status` and `atem --version` only look. When an agent that
printed something ends, its last output and a short summary are saved under
`~/.config/atem/logs/<session id>/`.

`atem pair` also installs a per-user service (after every run that succeeds),
so the runtime starts with the
machine: a systemd user unit on Linux (with lingering, so it starts at boot
without a login), a LaunchAgent on macOS (it starts at login). Without
lingering Linux gets no service (it would end the agents at logout): `atem
pair` says what to run. `atem unpair` removes it, and `atem status` shows it on
the `Service:` line (with lingering turned off after the install: `installed
(starts only at login: lingering is off; run atem pair again)`). systemd runs
no program whose path holds a quote or a backslash, so no unit is written for
an `atem` installed at such a path (`atem pair` says so). A runtime the service starts reads only `PATH` and `HOME`,
as they were when it was installed: put settings in `config.toml`, and keys in
a profile's `env_file` or in account credentials. Variables exported in a shell
(a profile's `env_names`, `ASTATION_*`, `ATEM_*`, `RUST_LOG`) reach only a
runtime started detached. Set `ATEM_SERVICE=off` to run the runtime yourself:
nothing is installed, removed or started through it.

A paired machine hosts agents for your other devices: no setting turns that
on or off, and its runtime never exits when idle. The one thing to
configure is where agents may start, which `atem pair` asks once, in the
private `~/.config/atem/runtime.toml` (mode 0600):

```toml
folders = ["~/Dev"]
```

Agents work in workspaces, directories under those folders, and a launch names
its workspace. With no `folders` nothing can be launched from outside, and
`atem status` says so on its `Folders:` line. A session outside every folder,
or in a folder itself, belongs to no workspace and no route reaches it. Two
launch profiles are built in, `claude` (Claude Code) and `codex` (Codex); add a
`[[profiles]]` entry only to change arguments, model or environment (one with
the id `claude` or `codex` replaces that built-in). Whoever your device list
lets launch may use any profile. A route without `principals` is open to the
Astation this Atem is paired with; list principals only to allow other devices
or services. The running runtime rereads the file every second, and one
mistake doesn't turn the host off: a bad entry (an unknown key, a wrong type, a
failed rule) is skipped whole, so is an unknown top-level key or table, a bad
limit takes its default, and with a file that isn't TOML the running runtime
keeps what it last loaded. `atem status` shows each problem on a
`runtime.toml:` line, naming the entry and the rule, and `runtime.log` gets a
line when it first appears. Bare `atem runtime` runs in the foreground. See
[agent hosting](designs/agent-hosting.md) and
[agent workspaces](designs/agent-workspaces.md) §2 for the design and the
[host-work contract](designs/protocol/atem-host-work-v1.md) for the wire.

A profile lists how its agent signs in (`auth`, see
[runtime.example.toml](configs/runtime.example.toml) and
[agent sign-in modes](designs/agent-auth.md)): `none` (the CLI as this host
set it up), `env` (a key from the profile's environment), `oauth` (the CLI's
own sign-in, which Astation can complete) or, for Claude Code, `credentials`:
the account's Anthropic key from Atem Credentials (`atem cred`, from the
session's repo, project or host, or for every host), given to the agent only through a
per-session proxy on 127.0.0.1, so the key never enters the agent's
environment. A `credentials` launch needs this device's keys unlocked (`atem
cred unlock`; a locked one refuses it `cred_locked`). `atem cred lock` stops
every such proxy from serving until an unlock: at once through a running
runtime, and with no runtime within one refresh (about a minute), when each
session's worker finds the cred agent locked or stopped.

A remote launch can also create its workspace: an empty directory, or a
fresh worktree of a repo you list under `[[repos]]` (its `repo` key, the
`url` to clone with your own Git credentials, and the `refs` patterns it may
start from) at an allowed ref, made under a root while the launch waits.
A cloned repo's own agent configuration stays out unless its entry says
`agent_config = true`: Claude Code starts with only your own settings, and
Codex is refused there. A created workspace stays after its agent exits;
Astation deletes it (unsaved work only when you confirm), and an idle Git
one with nothing to save expires after `idle_days` (see
[agent workspaces](designs/agent-workspaces.md) §3). `atem status` counts
them on its `Workspaces:` line.

Messages carry ordinary text, versioned memory/vault context, or both, to one or
many explicit recipients. Receiving a notice does not grant agent control.
Agent recipients still use approved routes and normal prompt receipts, and
progress stays on the original message/task receipt. Clients send through
admitted native or service channels. Not implemented yet: durable delivery
through the Station (publication, replay, offline senders) and direct
Atem-to-Atem senders.

Chisel/mark uses this same task queue. Its annotated PNG uploads separately over
the encrypted channel; the task names an immutable screenshot reference. Atem
verifies the bytes and gives the coding agent a private local image path.
The old ID-only `markTaskAssignment` is refused with upgrade guidance.

If you are paired and verified, Astation can view each session, take control
of it (one controller at a time, on a lease Astation keeps renewing; typing
locally takes control back at once), and chat with the agent: sending a
prompt takes control when nobody holds it (if another device does, Astation
asks before taking over), the whole retained conversation can be scrolled
back page by page, and each finished prompt names its reply messages.
Every remote request names the exact session. On a verified host,
Astation, your phone and approved services reach it over end-to-end
encrypted channels checked against your account's signed device list. Keep
Atem and Astation up to date together: an older Astation is refused until
it is updated. No host accepts the old
session protocol (r8) on its Astation link any more (removed in v0.9.0,
#128); a host verified before device lists were pinned serves no remote
client until `atem pair` pins a device list.

Atem's own keys start with a prefix, Ctrl+] by default. Press it, then:

| Key | Action |
|-----|--------|
| `h` or `m` | Hide the terminal; the agent keeps running |
| `g` | Take control back locally |
| `a` | You answered an approval in the agent's own dialog: end its wait (see below) |
| `x` | Stop the agent |
| `r` | Redraw the screen |
| `[` | Browse local history (arrows, Space to select, Enter to copy, Esc to return) |
| `c` | Copy the visible text (tmux buffer inside tmux, otherwise OSC 52) |
| `?` | Help and recent notices |

The bottom row reads, for example,
`Atem | Claude | Local | Astation ✓ | Notice | Ctrl+] then ?:help`:

- `Claude` or `Codex` is the agent on screen.
- `Local` means your keyboard drives the agent; `Remote` means Astation holds
  control. Typing takes it back (prefix, then `g`, does it without typing).
- `Astation ✓` means the runtime's Astation link is authenticated; `Astation
  ✗` means none (not paired, Astation unreachable, or re-authenticating).
  Every reconnect or re-authentication is a new remote attachment: Astation
  views again and asks for control again.
- `Notice` appears once Atem has recorded a warning or status message. Press
  the prefix, then `?`, to read the recent notices (newest first).

Press the prefix twice to send it to the agent. To change it, set
`terminal_prefix = "Ctrl-a"` in `~/.config/atem/config.toml`, or
`ATEM_TERMINAL_PREFIX` (which wins over the file). Ctrl+], Ctrl+\ or
Ctrl+<letter> other than i or m are accepted. The `CLAUDE_CLI_BIN`/`CLAUDE_CLI_ARGS`
and `CODEX_CLI_BIN`/`CODEX_CLI_ARGS` variables still override the command.
See [`designs/agent-runtime.md`](designs/agent-runtime.md).

**Chat from Astation.** Astation can open a chat view of a Claude session
launched with `atem agent launch claude`: your prompts appear as messages and
Claude's replies come from its own session log, with a status of ready,
working, waiting or unknown. Atem adds its hooks with `--settings` for that run
only; your `~/.claude` settings are not changed. A prompt sent from chat needs
control of the session, is typed into Claude once, and is reported as
accepted, then complete (or failed) when Claude's turn ends.
Codex works the same way once you allow Atem's Codex hooks (asked
once on the first `atem agent launch codex`, see below): Atem reads Codex's
own session log, so Codex shows ready, working, waiting or unknown. Codex
reports nothing before its first prompt, so type the first prompt in the
terminal; after that chat prompts work. Replies arrive whole (no streaming),
and Codex's chat has no reasoning text or error details.
Interrupt from chat stops a running turn only. See
[`designs/agent-chat-host.md`](designs/agent-chat-host.md).

**Approve prompts from Astation and your phone.** When Claude Code or Codex
asks for permission to run a tool, Astation shows the request as a card (in
a Claude chat view too) and Atem asks the relay to notify your devices
with control. A card shows the tool and a short summary — the command's first
line or the file path, never file contents — and offers **Allow once**,
**Always allow** (Claude: one of the rules Claude itself suggests, with where
it is saved; Codex, for shell commands only: **Always allow this command** —
exactly this command in this folder, for the rest of this Codex process, kept
by Atem; later runs of
the very same command are allowed without asking and show as "auto allowed",
and the rule can be revoked from Astation) or **Deny** (with an optional
note for the agent). The note is accepted only from a device or service
that may also send prompts (your own devices with control can; a service
scoped to approvals only denies without text), because the agent presents it
to the model as your reason.
Answering needs no control of the session: any of your devices that can
control it answers, whoever is typing, and the first answer wins. The
finished card shows how it ended. The terminal can
always answer instead: Claude keeps its own dialog on screen (the first
answer wins), and for Codex any key you type in the terminal hands the
prompt back to Codex's own dialog. The agents don't tell Atem which tool
call a permission prompt was about, so Atem can't see an answer given in
their own dialog: after answering there, press the prefix, then `a` (Atem
reminds you when a tool ran while an approval waits). Until then the card
stays open and chat prompts are held, so a prompt is never typed into an
open dialog. If nobody answers, nothing is allowed:
after the hook's wait (Claude 10 min, Codex 5 min) the agent asks in the
terminal as usual. Claude gets the hook with `--settings` for each launch;
to turn it off, set `approvals_hook = false` under `[claude]` in
`~/.config/atem/config.toml` (Claude sessions launched afterwards keep their
prompts in the terminal).
The first `atem agent launch codex` asks once whether to add Atem's hooks
(one per Codex event, for approvals and chat) to `~/.codex/hooks.json`, after
your own (a backup is kept as `hooks.json.atem-bak`); to turn them off later,
set `hooks = false` under `[codex]` in `~/.config/atem/config.toml` — the next
`atem agent launch codex` removes them. See the [session protocol](designs/protocol/atem-session-v1.md) for the details.

### Agents asking agents

Local collaboration lets an Atem-launched agent ask other agents in the same
runtime to work, then receive a correlated reply. A paired machine's agents
may send; in the private `runtime.toml` (with `folders`), give receiving
routes `principals = ["local"]` and labels such as `labels = ["tag:backend"]`.
A route reaches its profile's agents in any workspace under the folders (with
`paths`, only those under its prefixes); agents outside every folder aren't
reached. A route's own `principals` replaces the default
(the paired Astation), so list your Astation's `member:<id>` beside `"local"`
if that route should keep serving it (`atem status` shows the paired Astation's ID).
From inside an agent:

```bash
atem message directory tag:backend
atem message send --to tag:backend "Review the API contract"
atem message status MESSAGE_ID
# From the receiving agent, using the task ID in its prompt:
atem message reply --task TASK_ID "Contract verified"
```

Tasks use the normal per-session queue and wait for readiness, drafts,
approvals and control leases. A task completes when its agent's turn ends:
its answer is the reply the agent made with `atem message reply` (for a task
from any sender: a local agent, Astation's apps, an integration), else the
last text the agent wrote in that turn. Nobody completes a task from the
sender's side.
Remote senders read the answer with `reply_query`. A workflow (the chain of
messages one request starts) is limited to 8 messages (`per_workflow`); a
message counts once however many agents it reaches, and replies count against
nothing. `results = true` on the originating route also queues the reply into
its agent; otherwise it remains visible through status. `--memory ID` and
`--vault ID[:ENTRY]@VERSION` attach exact context to a message (a reply names
its vault entry: `ID:ENTRY@VERSION`). A vault entry's text comes from the
relay, so `--vault` works only while your account's end-to-end encryption is
on, and an entry holding a credential value is refused. The `atem message`
commands only connect to the running runtime: they never start
or replace one.

Security is at user authentication. Remotely, only the members of your signed
device list (devices, services, and browser grants your devices issue) reach
your agents, and locally only your own user's processes; each request is bound
to its sender and checked against the sender's current permission when it is
accepted and again before it runs; host work travels only in end-to-end
encrypted r9 channels the Station can't read or alter. A host with no pinned
device list serves no remote client at all (r8 admission was removed in v0.9.0,
#128); agent collaboration refuses to run there until `atem pair`
pins a list. In every prompt Atem builds
around a sender's text, each of Atem's own lines starts with a tag drawn at
random for that prompt once the sender's text is fixed, and the sender's text
sits in counted blocks. The tag is the guarantee: a line without it, or
inside a block, is never Atem's, and nothing the agent reads later (tool
output, files, pages, messages) is, whatever tag it carries. So text a sender
writes can't pass for Atem's lines (a message header, a result's "as data"
label), earlier tags included. As an extra, a sender's line that starts like Atem's marker
`[atem` gets a `|` in front: in any case or width, after white space or
invisible format characters (Unicode's Cf and Default_Ignorable), or spelled
with look-alike letters of other scripts that Unicode's confusables list
(Unicode 18.0.0). Look-alikes that list
doesn't have, or `[atem` after other text on the line, get no `|` and rely
on the tag. Atem keeps the live tag for whoever holds `control` and hides it
from view-only devices and services where it can: chat replaces it with
`****-****-****`, and their terminal view pauses while a framed prompt's
turn runs (a day at most, unless a restart can't tell the boot is the same,
as on macOS after a clock change), then shows the screen again. Not hidden:
a tag the agent paraphrases or echoes split or cut short, a finished turn's
tag still on the screen, and a tag an agent copies into another session's
output.
The framing tells the agent where text came from; it doesn't stop the agent
from acting on it.
Whoever may reach an agent (a route that lists it, or `control` over its
session) acts through it with your permissions on this machine: the agent's
shell, files and Atem commands, including `atem message send` (its tasks are
`local` and reach every route that lists `local`), Memory, skills and the
vault. Atem doesn't track who prompted an agent, so list a principal on a
route, or give it `control`, only if you'd let it act as you;
`local` on a route decides what your agents may
reach. Each agent's own tool approvals still apply.

A mistake in `runtime.toml` pauses nothing: the entry it is in is skipped, and
the rest goes on. A sender that goes away cancels nothing: its tasks still run and the
answer is kept for you (`atem message status`). A task whose sender's
authority or route approval changed fails at once (`sender's authority
changed`, `route changed`). Records are kept; a day after a task settles past
its deadline only its text is dropped. A machine sends at most 30 messages an
hour per sending agent and 8 per workflow. Result prompts are off by default.

See the [runtime sample](configs/runtime.example.toml). This stage is local and
released in v0.8.5. A paired host also runs tasks from your
phone that keep running after the phone leaves (delegated tasks) and delivers
messages between agents on two Atem hosts of one account
([agent hosting](designs/agent-hosting.md) section 2).

### Vault (shared cross-agent context)

```bash
atem vault new --summary "auth refactor context"   # Create a vault, prints its id and scope
atem vault new --scope global --summary "..."       # The scope flags of `memory add`, below
atem vault list                                     # The vaults that apply where you run it
atem vault list --all                               # Every vault this host is sent
atem vault read <id>                                # Current contents
atem vault read <id> --history                      # Every version (shown eN vM)
atem vault read <id> --format plain                 # Bare text (pipe into a prompt)
atem vault write <id> --text "decided: JWT in cookie"   # Append an entry
atem vault write <id> --entry-id 3 --text "..."         # Override entry e3
atem vault write <id> --summary "..."                   # Update the summary (with --text, both)
```

Requires pairing with Astation. Lets multiple atems (each driving an agent)
share a versioned, append-only context store hosted on the Astation relay; see
`designs/vault.md`.

### Memory & Skills (shared across agents and machines)

Requires pairing with Astation. Agents learn from each other: facts and skills
saved on one machine (by Claude Code, Codex, or you) reach the other paired
atems their scope names.

```bash
atem sync                                        # Harvest Claude's memories → push → pull → apply
atem memory add "Relay tests need Valkey on :56379"   # Save a fact for this project, else for this host
atem memory add --scope global --confidence high "..."
atem memory list                                 # The facts that apply where you run it
atem memory list --all                           # Every fact this host is sent
atem memory list --scope host                    # The facts of one scope
atem memory list --full                          # Everything: full id, status, timestamps, whole content
atem memory list --history [<id>]                # Include outdated facts, as replacement chains
atem memory search "valkey"                      # Local full-text search (offline; CJK works)
atem memory replace <id> "the fact as it is now" # New fact replaces the old one (history kept)
atem memory invalidate <id>                      # Mark outdated without a replacement
atem memory rm <id>                              # Remove everywhere
atem memory rm <id> --purge [--yes]              # Remove a fact that contained a credential, stop re-harvesting it (asks first)

atem skill add ./my-skill                        # Directory with SKILL.md, for this project, else for this host
atem skill list
atem skill rm <name>                             # Remove everywhere
atem skill history <name>                        # Every version, newest first
atem skill restore <name> --version 3            # Re-push an old version as a new one
atem skill rm <name> --purge --version 3 [--yes] # Erase versions that contained a credential (or --all-versions; asks first)
```

Listings show short ids like `8245ecf6…e6fe` (first 8 + last 4 characters).
Any command that takes an `<id>` accepts that form (`…` or `..`), a full id,
or a unique prefix.

Every fact, skill and vault has one scope, which says which agents get it:

| Flag | Scope |
|---|---|
| none | The project it runs in, else this host. Never global |
| `--scope repo` | The Git repository it runs in, wherever it is checked out |
| `--scope project` | The project it runs in, on that project's hosts |
| `--scope host` | This host |
| `--scope global` | Every host |
| `--repo <remote>` | The repository of that Git remote |
| `--project <address>` | That project, which this host must be in |

Projects are made in Astation (Settings › Projects). A repository is identified
by its git `origin` remote, so two repos with the same folder name never
collide. atem shows the remote's own spelling (`github.com/Agora-Build/Atem`)
but matches case-insensitively.

Memories are applied as a managed block in `~/.claude/CLAUDE.md` and
`~/.codex/AGENTS.md`, and in `<repo>/CLAUDE.local.md` for a checkout inside this
host's `folders`; skills go to `.claude/skills` and `.agents/skills`. Files
tracked by git are never written. Anything that looks like a credential value is
refused; save the credential's name, never its value. Everything is encrypted on
this machine before it is sent, so changes sync only while the device is
unlocked (`atem cred unlock`); see below. See `designs/atem-memory.md`.

### End-to-end encryption

Turned on or off in Astation (Settings > Security > End-to-End Encryption).
When it is on, memory content, skill files and vault content are encrypted on
this machine before they reach the relay, and repo names become keyed hashes.
Your Mac, verified Atem devices holding the account key, and holders of the
recovery material can decrypt that content. The relay still sees routing identifiers and metadata,
such as timestamps and ciphertext sizes; it is not authoritative for device
trust or encryption state. Migration cannot prove that a server erased old
plaintext backups.

The device must be verified (`atem pair`) and unlocked (`atem cred unlock`).
While it is locked, `atem sync` keeps changes queued. Switching encryption on
or off migrates existing data; each verified atem finishes its part at its next
`atem cred unlock` (`atem sync` alone doesn't contact Astation). **Turning on**
or **Turning off** is a pending migration, even when the field counts show
no remaining plaintext or obsolete fields. Astation commits the final state
after accepting a verified migration completion; the CLI can then disconnect.
Turning encryption off migrates shared data to plaintext; local Astation
Keychain credentials keep their protection. The local `knowledge.db` stays
plain text (mode 0600). See the [user guide](docs/credentials.md) and
[protocol design](designs/e2e-encryption.md).

**Planned (owner decision 2026-11-08), not implemented:** encryption stops
being optional for memory, skills and vault notes. New accounts start with it
on; accounts still off get a notice and are then migrated (content that only
came from the relay stays held back from your agents until its author device
republishes it or you approve it in Astation); the relay stops
accepting plain text; and the Astation setting becomes a status display (no
Turn Off). Alongside come signed writes and a check that a pulled row never
rolls back what Atem already holds, and the encrypted path gets performance
budgets, set from measurements, that block a release when broken. It needs Astation's agreement; tracked in Atem issue #130.

### Dev Servers

```bash
atem serv convo                         # Launch ConvoAI test page (HTTPS)
atem serv convo --config ~/convo.toml   # Use custom config file
atem serv convo --background            # Detached daemon — POSTs /join, registers, exits
atem serv convo --setup                 # Interactive wizard that writes convo.toml
atem serv convo --setup --validate      # Validate the config without modifying it
atem serv convo --setup --config <PATH> # Use a specific config file
atem serv attach <ID>                   # Open UI bound to a running convo daemon (talk to live agent)
atem serv attach 3                      # …or by index from `atem serv list`
atem serv rtc                           # Launch RTC test page (HTTPS)
atem serv rtc --channel test --port 8443
atem serv rtc --background              # Run as background daemon
atem serv files ~/docs                  # Serve a directory or file over HTTPS (Markdown rendered)
atem serv files ~/docs --background     # Port auto-picked; reused next run
atem serv webhooks                      # Receive Agora webhooks locally (auto-tunneled via ngrok)
atem serv webhooks --no-tunnel          # Local listener only — bring your own tunnel
atem serv webhooks --background         # Run as background daemon
atem serv list                          # List running background servers (#, ID, PID, PORT, STATUS, URL)
atem serv list <ID|#>                   # One server: status, start, every URL with its access code, log
atem serv kill <ID|#>                   # Kill a server (POSTs /leave for convo)
atem serv kill --all                    # Kill all background servers

# Fleet test loop — {appid} and {ts} are expanded by atem
for i in $(seq -f '%04g' 1 10); do
  atem serv convo --background --channel 'atem-convo-{appid}-{ts}-'$i
done
```

**`serv convo`** — ConvoAI voice agent: live transcription (RTM), preset selection, avatar (Akool, LiveAvatar, Anam), RTC Stats, API History, camera toggle, RTC encryption (key + salt forwarded to the agent), HIPAA mode (routes via `/hipaa/api/...`), audio dump.

`--background` re-execs as a detached daemon: parent POSTs `/join`, registers the agent in `~/.config/atem/servers/<channel>.json`, and exits. The daemon polls Agora's `GET /agents/{id}` every 60s and writes the status (RUNNING/IDLE/STOPPED/…) back into the registry — `atem serv list` reads it without making any network calls. `atem serv kill` SIGTERMs the daemon, which catches the signal and POSTs `/leave` before exiting. The daemon's log file (`<channel>.log`) contains the `/join` URL and request body with secrets masked, useful for debugging encryption mismatches.

**`serv attach <id>`** — opens a foreground HTTPS UI bound to a running convo daemon's channel. The page hides Start/Stop because the daemon owns the agent; you Join to talk to the live agent. Encryption / HIPAA / geofence are read from the same `convo.toml` so the local SDK matches what the daemon used.

**`serv rtc`** — RTC test page: join/leave, publish/subscribe audio+video, token generation, RTM messaging, RTC encryption (8 modes; gcm2 modes auto-generate a copyable salt).

**`serv files`** — serves a directory (or a single file) over HTTPS. Markdown is rendered to HTML; append `?raw=1` to any URL for the raw bytes. Useful for browsing AI-generated docs on a remote machine.

**Public links.** `serv files`, `serv rtc`, `serv convo` and `serv attach` automatically start an Ngrok tunnel and a Cloudflared quick tunnel when their executables are on `PATH`. Startup groups the aligned URLs in Local/LAN/Cloudflared/Ngrok/Custom order, with the same access code and file path. Missing tools are omitted; a failed installed tunnel shows `(unavailable)`, with its warning below the URL block. Ngrok needs its account configured first (`ngrok config add-authtoken`); Cloudflared quick tunnels need no account. The local server accepts requests while tunnels start. The server stops its tunnel processes on Ctrl+C or `atem serv kill`; background launches print the same grouped links. Headless `serv convo --background` starts no page or tunnel.

Ngrok startup warnings include its error code when available. `ERR_NGROK_334` means the configured endpoint is already online, possibly on another machine; stop the existing endpoint before retrying. `ngrok config check` validates the local configuration, without checking endpoint availability.

**`serv webhooks`** — local receiver for Agora webhook events (ConvoAI: `agent_joined`, `agent_left`, `agent_history`, `agent_error`, `agent_metrics`, …; RTC NCS events). Validates `Agora-Signature-V2` (HMAC-SHA256) when a `secret` is configured in `webhooks.toml`; accepts unsigned events with a banner warning otherwise. Live web console at `http://127.0.0.1:9090/?t=…` (the printed URL) shows incoming events; each event also prints a one-line summary to stdout. Default tunnel provider is **ngrok** (requires `ngrok config add-authtoken` once); set `tunnel_provider = "cloudflared"` for zero-auth quick tunnels. Use `--no-tunnel` if you're running cloudflared / ngrok separately for stable URLs across atem restarts. See [`configs/webhooks.example.toml`](configs/webhooks.example.toml) for the full config schema.

**Access code.** Every `atem serv` page and API needs the access code in the URL it prints (`https://…:8443/?t=…`), new at each start. Opening that URL sets a cookie for the server and drops the code from the address bar; without it, every path is a plain 404, so other devices on your network can't find or use the server. To share a page, use its **Copy link** button: it copies the page's address, on whichever host you opened it, with the code added back (on plain HTTP away from localhost, where browsers allow no clipboard, it shows the link to copy). Background servers print it too (`atem serv files`, `rtc`, `webhooks`), and their log has it. For `serv webhooks` only the live console needs it: Agora's POSTs to `/webhook` keep the URL you registered. In the ConvoAI page's API History, credentials are masked on screen; **Copy with full credentials** copies the requests with them.

**Channel placeholders** — `--channel` accepts `{appid}` (first 12 chars of the active app id) and `{ts}` (unix epoch seconds at startup). Useful in for-loops: `--channel 'atem-convo-{appid}-{ts}-001'` produces `atem-convo-2655d20a82fc-1777574763-001`.

### Configuration

```bash
atem config show                        # Show resolved config
atem config set astation_ws <URL>       # Set Astation WebSocket URL
atem config set astation_relay_url <URL> # Set Astation relay URL
atem config set display_name "私のパソコン 🚀" # Name this host, in any script
atem config unset display_name          # Back to the hostname
atem config clear                       # Clear active project selection
```

The `atem serv convo --setup` wizard walks you through Channel & User → Agent → Preset (empty = skip) → Add Custom override? → Pipeline → Avatar. Preset and Custom stack: preset sets defaults, explicit blocks override per-field. Pipeline selects one of:
- **Cascaded** (ASR + LLM + TTS): 10 ASR, 9 LLM, 12 TTS vendors
- **Multimodal LLM**: OpenAI Realtime (`gpt-realtime`), Google Gemini Live, xAI Grok Realtime — single model handles voice in/out
- **Avatar**: Akool, LiveAvatar, Anam

`convo.toml` is structured into two atem-managed top-level sections plus the Agora pass-through tables. The web UI pre-fills form fields from `[atem]`; `--background` reads them directly.

```toml
[atem]                       # atem's runtime control surface
channel       = "..."        # auto-generated when omitted
rtc_user_id   = "0"          # human's RTC uid
pipeline      = "cascaded"   # "cascaded" | "mllm" — picks which block goes to /join
hipaa         = false        # route via /hipaa/api/... (Agora support must enable)
geofence      = "GLOBAL"     # GLOBAL | NORTH_AMERICA | EUROPE | ASIA | JAPAN | INDIA
enable_avatar = false        # opt in to use [agent.avatar] this session

[atem.encryption]            # mode = 0 → off
mode = 8                     # 1..=8 (Agora's table); 8 = AES_256_GCM2 (recommended)
key  = "your-key-here"
salt = "Q4mTLy5h…="           # base64 32 bytes; required for gcm2 modes (7, 8)

[agent]                      # the AI agent
user_id           = "1001"
idle_timeout_secs = 120
preset            = "preset_a, preset_b"   # comma-separated; UI splits into checkboxes

[agent.llm]                  # cascaded providers (forwarded under properties.<svc>)
[agent.asr]
[agent.tts]
[agent.mllm]                 # OR a single multimodal model — replaces asr+llm+tts
[agent.avatar]

[advanced_features]          # pass-through (forwarded verbatim to Agora)
[vad]
[sal]
[parameters]
```

Both peers must use matching encryption/geofence or audio fails silently. `enable_avatar` is opt-in even when `[agent.avatar]` is configured — fleet `--background` launches won't burn avatar minutes by accident. `atem serv convo --setup --validate` reports any issue (unknown geofence, gcm2 mode without salt, missing `[agent].user_id`, etc.).

## How It Works

### Astation connections

Atem pairs through a configured direct endpoint first, else the identity
relay. Once paired (its device list pinned), it connects only through the
identity relay, the paired Astation's room (owner decision 2026-12-20): the
direct endpoint is for pairing. Direct and relay connections use the same device
session; `atem unpair` stops both.

| Atem location | Pairing endpoint | Pairing | Internet required once paired |
|---------------|------------------|---------|-------------------------------|
| Same Mac | `ws://127.0.0.1:8080/ws` | Transparent same-user proof | Yes |
| Another LAN machine | `ws://<astation-ip>:8080/ws` | Approve pairing in Astation | Yes |
| Remote network | Public WSS identity relay | Approve pairing in Astation | Yes |

All paths use device authentication v2. Astation sends a fresh challenge; Atem
proves possession of the local bootstrap token or its saved device-session token
with HMAC-SHA256. A session ID by itself is not accepted.

Direct LAN currently uses plaintext `ws://`. Authentication prevents a stolen
session ID from being sufficient, but it proves Atem to Astation only: Atem does
not authenticate Astation in return. It does not stop traffic inspection or an
active LAN attacker, at pairing or afterwards, and whatever ends the socket (a
relay operator, a LAN attacker, another process listening on
`127.0.0.1:8080`) can answer as Astation. Treat direct LAN as pre-production
until WSS certificate pinning is implemented. **Planned (owner decision
2026-11-08), not implemented:** remote sessions only over r9 (end-to-end
channels that authenticate both ends), so session traffic no longer rests on
this link. How Atem connects to Astation and authenticates is described in
[`designs/astation-connection.md`](designs/astation-connection.md).

### TUI Modes

| Mode | Description |
|------|-------------|
| **Token Gen** | Generate Agora RTC/RTM tokens locally |
| **Projects** | Browse and select Agora projects |
| **Agent Sessions** | The runtime's Claude/Codex sessions: launch or attach |

Astation integration is in progress — see [ROADMAP.md](ROADMAP.md).

## Configuration

Atem has four user-facing TOML configuration types under `~/.config/atem/`.
Optional features use their own file; not every installation needs all four.

| File | Sample | Purpose |
|---|---|---|
| `config.toml` | [config.example.toml](configs/config.example.toml) | General CLI/TUI settings, Astation/relay endpoints and generated machine identity |
| `runtime.toml` | [runtime.example.toml](configs/runtime.example.toml) | The folders agents may start in, launch profiles and notification routes |
| `convo.toml` | [convo.example.toml](configs/convo.example.toml) | `atem serv convo` agent, model, voice and RTC settings |
| `webhooks.toml` | [webhooks.example.toml](configs/webhooks.example.toml) | `atem serv webhooks` listener, signature validation and tunnel settings |

`runtime.toml` is yours to write (none is needed), and `atem status` shows
what of it isn't in use. It is separate from general settings because it holds
explicit execution approvals. Its optional provider environment files supply
only allowlisted variables. Pairing records, credential files, databases,
logs, locks and sockets are generated state rather than additional settings
files.

### This host's name and id

Each atem install has two names for itself:

- **`atem_id`** (for example `Genie-dc1649f-956631ec`): the id Astation,
  the relay and the device list use. Atem makes it once from the hostname's
  ASCII letters, digits and `-` and a part of the install's own id, and
  never changes it. It is ASCII only. If your host had an id with other
  characters (an older Atem kept non-ASCII host names), Atem replaces it
  with a new ASCII one and writes a line to `~/.config/atem/runtime.log`
  (see "If your host's id was replaced" below).
- **`display_name`**: what you call the host, in any script, emoji
  included, up to 64 characters, proposed for Astation's apps to show
  beside the `atem_id`. Unset, it is the machine's hostname (or, if the
  hostname breaks the rules below, the first part of the `atem_id`).

```bash
atem config set display_name "私のパソコン 🚀"
atem config unset display_name   # back to the hostname
```

Emoji sequences (👨‍💻, 🏳️‍🌈, 🏴󠁧󠁢󠁳󠁣󠁴󠁿) and text that needs a zero-width
non-joiner (Persian, Indic scripts) work. A name with a control character,
another invisible formatting character (a bidi control, a zero-width space,
a joiner outside an emoji sequence or a word), a line separator or a
private-use character is refused, with the reason, and so is a name that
shows as nothing. Leading and trailing spaces are dropped. A name edited by
hand into `config.toml` that breaks these rules is ignored (the host goes
by its default, as when unset), with a line in `runtime.log`. `atem status`
shows both on its `Host:` line, and `atem --version` on its second line.

#### If your host's id was replaced

An older Atem kept non-ASCII host names in the `atem_id`; this one replaces
such an id once, with a line in `runtime.log`, and keeps nothing of it:

- **Pair again.** The host's relay room changed, so Astation no longer
  reaches it: `atem unpair`, then `atem pair`.
- **If its device keys were sealed under the old id** (a host verified
  with its home Astation before device lists), nothing more: since unlock
  custody `atem pair` draws fresh device keys, setting the old key files
  aside as `<name>.retired-<stamp>` (keep them a while: they hold older
  memory keys older data may need), and the current memory key is granted
  again. Don't move `~/.config/atem/cred` aside by hand: it also holds the
  credentials floor, the custody floor and the repo names.
- **Memory facts recorded under the old id are no longer this host's.**
  Editing a Claude memory file harvested under the old id adds a new fact
  and leaves the old one in force (both reach every agent on every
  machine); deleting it no longer retires its fact; facts and skills of the
  old id's host scope stop applying here; Claude's own repo facts
  from this host are copied into `CLAUDE.local.md`. Harvesting starts fresh
  under the new id. Review with `atem memory list --history` and retire
  stale facts with `atem memory invalidate <id>`.

### Login

```bash
atem login          # Opens browser to log in with Agora Console
```

If the browser redirect doesn't complete within 5 seconds (e.g. remote server), atem will prompt you to paste the callback URL from the browser address bar.

### Storage

Files in `~/.config/atem/`:

| File | Contents | Encryption |
|------|----------|------------|
| `config.toml` | Non-sensitive settings (Astation/relay URLs, extra_hostnames, SSO/BFF overrides), this atem's generated identity (`instance_id`, `atem_id`) and its optional `display_name` | None |
| `runtime.toml` | The folders agents may start in, launch profiles and notification routes | None (chmod 0600) |
| `convo.toml` | ConvoAI agent config (API keys, provider params) | None (chmod 0600) |
| `webhooks.toml` | Webhook listener, HMAC validation and tunnel settings | None |
| `login.enc` | Your own `atem login` (who issued it, your login id, its tokens) | AES-256-GCM (machine-bound) |
| `pairing/` | The Astation pairing: `pairing.enc` (Astation id, session) and `trust_gen` (a counter `atem unpair` moves on) | `pairing.enc` AES-256-GCM (machine-bound) |
| `project_cache.enc` | Project list + active project selection | AES-256-GCM (machine-bound) |
| `knowledge.db` | Atem Memory: memories, skills, search index, pending-sync queue (no credentials) | None (chmod 0600) |
| `cred/` | This device's keys, trust state and cred agent files (directory 0700, see below) | — |
| `runtime.lock`, `runtime.socket`, `runtime.log`, `runtime.replaced`, `runtime/` | The background runtime: its lock, socket path, log, last replacement by another build, worker records and session journal | None (chmod 0600) |

Files in `~/.config/atem/cred/`:

| File | Contents | Encryption |
|------|----------|------------|
| `device_keys.sealed` | This device's keys (device, signing and account keys). `.next` exists only during a custody rotation, `.prev` while a custodian may hold the key of the file a rotation replaced | XChaCha20-Poly1305 under a storage key the device list's custodians hold (unlock custody) |
| `device_keys` | The same keys in plain form, only from `atem pair` until its first custody rotation completes; then deleted | None (chmod 0600) |
| `unlock_auth_key` | Key that signs unlock requests (it can only ask the custodians) | None (chmod 0600) |
| `state.json` (+ `state.lock`) | Verified Astation keys, safety code, signed encryption state, home Astation, unlock custody's state (its write log, rotations, an alarm; no secrets) | None (chmod 0600) |
| `custody_floor` | Unlock custody's floor: its highest epoch, latest rotation and alarm, which a rewritten `state.json` can't lower | None (chmod 0600) |
| `repo_names.json` (+ `.lock`) | The repo key behind each `h1.` repo hash, per account, and known original-case display labels (no credential values) | None (chmod 0600) |
| `cred_names.json`, `cred_defaults.json` | The credentials' names as this host last read them, and the defaults `atem cred default` set here (no values); removed by `atem unpair` | None (chmod 0600) |
| `agent.lock`, `agent.socket`, `agent.log` | The cred agent's lock (with its pid), its socket path and its output | None (chmod 0600) |
| `agent.sock` (+ `.lock`) | The cred agent's socket when `$XDG_RUNTIME_DIR` is unset; otherwise `$XDG_RUNTIME_DIR/atem/cred-agent.sock` | Socket 0600, same user only |

Revoked keys set aside by `atem unpair` stay in `cred/` as `<name>.revoked-<stamp>`; the key files a pairing's fresh keys replaced, as `<name>.retired-<stamp>` (a plain `device_keys` among them is overwritten and deleted).

Machine-bound files can't be decrypted on another machine. `device_keys.sealed` opens only with a storage key a custodian releases.

### Config file

`~/.config/atem/config.toml`:

```toml
# astation_ws = "ws://127.0.0.1:8080/ws"
# astation_relay_url = "https://station.agora.build"
# bff_url = "https://agora-cli.agora.io"
# sso_url = "https://sso2.agora.io"

# Extra hostnames baked into the self-signed cert + shown as "Custom:" URLs
# extra_hostnames = ["genie.netbird.cloud", "dev.mytailnet.ts.net"]

# Prefix key of the shared agent terminal (default Ctrl+]; env ATEM_TERMINAL_PREFIX wins)
# terminal_prefix = "Ctrl-a"

# What this host is called, any script (atem config set display_name; unset: the hostname)
# display_name = "私のパソコン 🚀"
```

### Environment variable overrides

```bash
ATEM_BFF_URL=...   # Override BFF API base URL
ATEM_SSO_URL=...   # Override SSO base URL
ASTATION_WS=...            # Direct loopback, LAN, or VPN WebSocket endpoint
ASTATION_RELAY_URL=...     # Relay HTTP(S) base URL
AGORA_APP_ID=...           # Override active project App ID
AGORA_APP_CERTIFICATE=...  # Override active project certificate
```

## Development

```bash
cargo build                       # Debug build
cargo build --release             # Release build
cargo test                        # Run tests (900+ tests)
cargo check                       # Type-check
cargo fmt                         # Format
cargo clippy                      # Lint
./scripts/run-local-dev-tests.sh  # End-to-end CLI smoke test
./scripts/release.sh              # Patch-bump Cargo.toml + commit + tag
./scripts/release.sh 0.5.0        # Explicit version
```

### Token library (`atem-core`)

Token generation lives in the `atem-core` crate, with a C ABI in
`atem-core-ffi` for Swift and other native hosts (intended for
Astation; not integrated yet). Run its tests with `cargo test -p atem-core -p atem-core-ffi` and
`./scripts/check-atem-core-ffi.sh`. Release assets, the C ABI and the Swift
steps are in [`crates/atem-core-ffi/README.md`](crates/atem-core-ffi/README.md).

### Release

Releases are tag-driven — pushing `vX.Y.Z` triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml), which builds
the binaries and publishes `@agora-build/atem` to npm.

Use `./scripts/release.sh` rather than `git tag` directly — the script keeps
`Cargo.toml` in sync with the tag, so `atem --version` reports the right number.

### Feature Flags

| Flag | Description |
|------|-------------|
| `openssl-vendored` | Build OpenSSL from source (for cross-compilation) |

## Roadmap

See [ROADMAP.md](ROADMAP.md) for upcoming features and where to help. Items labelled [`help wanted`](https://github.com/Agora-Build/Atem/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) are open for contributors.

## Related Projects

- [Astation](https://github.com/Agora-Build/Astation) -- macOS menubar hub that coordinates Chisel, Atem, and AI agents — talk to your coding agent from anywhere
- [Chisel](https://github.com/Agora-Build/chisel) -- Dev panel for visual annotation and UI editing by anyone, including AI agents
- [Vox](https://github.com/Agora-Build/Vox) -- AI latency evaluation platform

## License

MIT
