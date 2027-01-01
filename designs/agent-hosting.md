# Agent hosting: remote launch and directed work

Agent hosting lets an authorized device or service start a new Claude Code or
Codex session on this machine and queue work for its agents. Every
paired host does it, on the machine's one `atem runtime`. The wire contract is
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md). The runtime,
workers and sessions are described in [agent-runtime.md](agent-runtime.md);
principals, scopes and the device list in [account-trust.md](account-trust.md)
and the r9 appendix of [protocol/atem-session-v1.md](protocol/atem-session-v1.md).

Agents send each other messages and tasks too, on this host and on the
account's other hosts, by an address:
[messages-and-tasks.md](messages-and-tasks.md). Workspaces are in
[agent-workspaces.md](agent-workspaces.md). What isn't built is in section 12.

## 1. What it does

- **Remote launch.** A client picks a launch profile (the built-in `claude`
  or `codex`, or one of `runtime.toml`'s) and a workspace: a directory under
  one of the owner's folders, which it can find with `workspace_list` and
  `workspace_browse`. The
  runtime starts the original `claude` or `codex` CLI there in a new worker,
  as `atem agent launch` does. No agent needs to run beforehand.
- **Directed work.** A task, with exact memory/vault snapshots when it needs
  them, waits per session and is delivered as a normal
  prompt when the agent is ready. It completes when its turn ends, with the
  agent's answer.
- **Screenshots.** Chisel/mark tasks carry an uploaded PNG that the agent reads
  from a private local file.

Everything travels inside admitted, end-to-end encrypted r9 `atem-ch1`
channels on the runtime's existing Astation link. Atem opens no port. It runs a
shell command only for one of the owner's own devices, and only once a manager
turned that on for this host (section 15).

Hosting needs:

- A verified pairing with a pinned device list (r9). The host-work features
  exist only in r9's `welcome`; a host without a pinned list serves no remote client.
- `atem runtime` running, with no host-work database error. No setting turns
  hosting on or off: a host with a pinned device list hosts.
- A folder in `runtime.toml`'s `folders`, for anything to be launched from
  outside.
- The selected CLI installed and set up on this machine.

## 2. Configuration: `runtime.toml`

`~/.config/atem/runtime.toml` says where agents may start and, optionally,
how they are launched. None is needed: with no
file the host has the built-in profiles and no folder. The sample is
[configs/runtime.example.toml](../configs/runtime.example.toml).

`atem pair` asks for the folders once (`src/pair_folders.rs`). Pairing is the
consent to run agents on this machine, so before it connects, when the file
has no `folders` key (or doesn't exist) and a terminal is there, the command
says that every manager device of the account can start agents on this
machine as this user, that the folders limit where agents start, not what
they can read, and which file changes them later. Then it asks for them on
one line, separated by commas (empty for none), read from the terminal, never
from stdin. The list goes through the loader's own folder checks
(`host_work::read_folders`, `usable_folders`); what a load would skip is said
in its words, and the question is asked again. The answer is written as
`folders = [...]` at the top of the file (a new file is 0600; an existing one
keeps every other line and its mode; replaced atomically), an empty answer as
`folders = []`, so the question comes once, and a running runtime is told to
reload. Nothing is asked with the key already there, with no terminal, or
about a file the loader refuses (not private, a link, not TOML): a key in it
would have no effect. A terminal that closes before the answer fails the
command before it connects.

The file must be a regular file owned by this user, mode 0600 (no group or
other bits), at most 256 KiB, UTF-8, and not a symlink.

```toml
folders = ["~/Dev"]                             # where agents may start

# [workspaces]                                  # optional limits
# idle_days = 14
# max = 64
# min_free_gb = 10

# [[repos]]                                     # what Atem may clone into created workspaces
# repo = "github.com/your-org/backend"
# url = "git@github.com:your-org/backend.git"
# refs = ["main", "release/*"]                  # default ["*"]
# agent_config = false                          # a clone's own agent configuration loads?

# [[profiles]]                                  # optional: `claude` and `codex` are built in
# id = "backend-codex"
# revision = 1
# label = "Backend Codex"
# provider = "codex"
# args = ["--profile", "oss"]
# env_names = ["OSS_API_KEY"]
# env_file = "/home/me/.config/atem/backend-env.json"
```

A profile says how to launch an agent, a workspace where it works
([agent-workspaces.md](agent-workspaces.md) §2). Who may give it work is the
device list's (section 4).

**Built-in profiles.** Every host has `claude` (Claude Code) and `codex`
(Codex), revision 1, each its provider's minimal profile: no extra
arguments, `auth` its default, the base environment and no `env_names` or
`env_file`. A `[[profiles]]` entry with the id `claude` or `codex` replaces
that built-in whole; another id adds a profile. A profile has no
`principals`: pairing is the consent to launch, so whoever the device list
lets launch (section 4) may use any profile.

**One mistake doesn't turn the host off.** The file is read tolerantly, and
what isn't in use is a problem, reported:

- A bad entry is skipped whole, never one key of it (dropping one key can
  widen access: a repo without its `refs` would allow every ref): a
  `[[profiles]]` or `[[repos]]` entry with an unknown key, a
  wrong type or a failed rule, or sharing its id with another entry; a
  `folders` path that fails its checks. A built-in profile whose
  replacement was skipped is not used either: that id is unavailable, and
  the problem says so.
- An unknown top-level key or table is skipped. A bad value of a limit is
  too, and the limit takes its default.
- A file that isn't TOML (or isn't private, or isn't UTF-8): a running
  runtime keeps what it last loaded; a runtime that starts with it runs with
  the built-in profiles and no folder. A syntax error's problem names its
  line.

A problem names the entry (its table and position, and its id) and the
rule, never a value that could be a secret: ``[[profiles]] entry 1
(`backend`) skipped: unknown key `cwd` ``. `atem status` shows a `Folders:`
line with the folders in use (with none: `none (nothing can be launched
from outside: set `folders` in runtime.toml)`) and one `runtime.toml:` line
per problem, at most 8, then a count; `runtime.log` gets one line per
problem when it first appears (`atem runtime: runtime.toml: …`).

| Profile field | Rule |
|---|---|
| `id` | Opaque id: 1–128 bytes of letters, digits, `.`, `_`, `:`, `-`; unique |
| `revision` | 1 to 2^53 − 1 (what every client reads); raise it when the profile's approvals or launch settings change |
| `label` | 1–128 bytes, no control character (C0, DEL or C1); the label clients show (`host_profiles`) |
| `provider` | `claude` or `codex` |
| `args` | Extra CLI arguments (≤ 256, ≤ 64 KiB, no NUL); a Claude profile's may not pass `--settings` (the entry is skipped), nor `CLAUDE_CLI_ARGS` in its environment (a launch is refused `settings_args`) |
| `env_names` | Variable names the agent may receive (≤ 128) |
| `env_file` | Optional absolute path to a private JSON object of names to string values, or a dotenv file when its name ends in `.env`. A value `credential:REF` is filled in from Atem Credentials at each launch ([agent-auth.md](agent-auth.md) §1) |
| `auth` | Optional sign-in modes a launch may choose, 1–4 of `env`, `oauth`, `none` and `credentials`, the first the default; absent: `none` only ([agent-auth.md](agent-auth.md) §1) |
| `model` | Optional default model, passed as `--model` (Claude) or `-m` (Codex) after `args`; in `models` when both are set |
| `models` | Optional models a launch may pick and a session may switch to (1–32); absent with `model` set: `[model]`. With `model` or `models`, `args` may not choose a model |

A profile names no directory and no repo: a launch names its workspace,
and the session's repo key is the workspace directory's (its normalized
Git `origin`, else `local:<the checkout's folder>`, else `local:<its
name>`), read from the directory at each use.

**Folders and workspaces.** `folders` (at most 64; the wire calls them
roots) are the directories every workspace lives under: each absolute or
`~/…`, listed once, no `.` or `..` component. They are checked on
disk at each load: each an existing directory of this user's with no
symlinked component, writable by no other user (its group only when it's
this user's private group), its ancestors this user's or the system's, and
no folder inside another; one that fails is skipped and reported, and the
others stay in use. A workspace is any directory under a folder (not
hidden, every directory on its way this user's and writable by no one
else); Atem records one the first time an agent runs in it, in
`runtime/workspaces.sqlite`. `[workspaces]`' `idle_days` (default 14), `max` (64) and
`min_free_gb` (10) bound the workspaces Atem creates: a created Git
workspace idle `idle_days` days with nothing unsaved expires (0: never; a
created non-Git directory never does, and `workspace_delete` removes
either); a `host_launch` that would make more than `max` is `busy`; a
launch whose workspace would go where less than `min_free_gb` is free
fails with that reason. `[[repos]]` (at most 64) bounds what Atem may
clone: `repo` is the repo key of its `origin`, `url` how to clone it
(never sent to a client), `refs` its branch and tag patterns (1 to 64, each
once; `main` exact, `release/*` any name under it, `*` every name; default
`["*"]`), and `agent_config` whether a clone's own agent configuration
loads (default `false`). A directory inside one of Atem's clones (its `.git`
naming a worktree of Atem's bare clones, `runtime/repos/`) is to load that
configuration only when every such clone on its way is of a repo listed
with `agent_config = true`; the owner's own directories load theirs as
usual. That decision is made at a launch and checked again at the spawn
boundary; with it off, Claude Code is started with `--setting-sources user
--strict-mcp-config` (Claude Code 2.1.302's flags: the user's own
configuration only, so also none of the repo's `CLAUDE.md`, `.claude/`,
`CLAUDE.local.md` with Atem Memory's per-repo block, or an ancestor's
`CLAUDE.md`, and no MCP server but the account's, which Atem gives it by
`--mcp-config` ([credentials.md](credentials.md) "MCP servers"); Atem's
`--settings` hooks still load),
and Codex is refused (its CLI, 0.173.0, has no flag that keeps a
project's configuration out: owner decision 2026-12-12; `forbidden`,
naming `agent_config = true` as the way to allow it). A root itself is
never a workspace: a session in a root itself belongs to no workspace, as
one outside every root. A created workspace is an empty directory or a
worktree of one bare clone per repo, kept in `runtime/repos/` (the repo's
last segment, 8 hex of its key's hash, `.git`); how one is made, deleted,
expired and pruned is [agent-workspaces.md](agent-workspaces.md) §3.

**Tasks and host senders.** Every paired host runs both; no setting turns
them on or off. A task keeps running after its sender leaves, whoever sent
it, and only signed data stops it (the device list, the task's expiry,
the Station's control records; section 4, "What a task needs"). The welcome
lists `host.interrupt_rollback`, `host.native_mail`, `host.task_hints` and
`host.senders`.

Other Atem hosts of the account send this host tasks under one
rule, the device list's ([groups.md](groups.md) §6): both are current
hosts, and a live group whose `messaging` is `true` lists both (a
manager's entry, groups.md §2).
Host senders' work travels through each receiving host's mailbox on the Station, sealed end to end.
A `runtime/host-work.sqlite` that can't be opened (damaged, not private,
held locked) holds host work until it opens: services are refused (`busy`,
`revocations not yet checked`), no task is admitted,
`runtime.log` says why once per reason, and the runtime tries again every
minute, so host work resumes by itself once the file is repaired. One that
opened and then can't be recovered, or whose write failed, stops host work
until `atem runtime restart`. Restore a damaged one from a backup; moving it
aside instead loses its records and the evidence they hold. A store a crash
left mid-write is rolled back and read as usual.

**Environment.** A remote request never carries paths, commands, arguments or
environment values. The agent gets `HOME`, `PATH`, `USER`, `LOGNAME`, `SHELL`,
`LANG`, `LC_ALL`, `TERM`, `TMPDIR`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME` and
the profile's `env_names`, as far as the runtime's own environment has them.
Values from `env_file` override those. The file follows the same private-file
rules as `runtime.toml`, is never sourced, and may hold only names listed in
`env_names`. It is parsed as JSON unless its name ends in `.env` and its first
non-whitespace byte isn't `{`: then each line
is blank, a comment (first non-space character `#`) or `NAME=value`, the value
taken literally but for one pair of matching surrounding quotes, with no
escapes, expansion, `export` or repeated name; an error names the line, never
its text. Name what the CLI needs: a provider's API key and base URL,
`CODEX_HOME`, and so on. A value `credential:REF` names a credential of the
account, so the file holds no key ([agent-auth.md](agent-auth.md) §1). Values
never appear in results, journals or logs.

The launch's sign-in mode then shapes it ([agent-auth.md](agent-auth.md) §2):
`none` (a profile without `auth`) leaves it as built; `env` refuses a Claude
launch whose environment holds no `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`
or `CLAUDE_CODE_OAUTH_TOKEN` (`no_key`); `oauth` removes the provider's key
names, refuses a key set in Claude Code's settings (`settings_key`) and checks
the CLI's own sign-in first: signed out, the launch stays `starting` while the
person launching signs the CLI in through Astation (agent-auth.md §4); a
launch with no channel behind it (a local launch) fails instead; `credentials` removes them
too, runs the same settings check, and resolves the account's Anthropic
credential from Atem Credentials before the spawn, the session's worker
holding the key proxy the agent reaches it through (refused `no_key` or a
`cred_*` code otherwise; e2e-encryption.md "The `credentials` launch mode").
The model argument follows the profile's `args`.

The runtime's environment depends on how it started:

- Started detached by any `atem` command (`atem agent launch`, `atem agent
  list`, a restart): only `PATH`, `HOME`, `XDG_RUNTIME_DIR`, `RUST_LOG`,
  `ATEM_*` (never `ATEM_TEST_*`), `ASTATION_*` and the
  names in the profiles' `env_names`, taken from the starting command.
- A foreground `atem runtime` keeps its shell's environment.

- Started by the service `atem pair` installs: only `PATH` and `HOME` (plus what
  the service manager adds). Put keys in `env_file`.

A running runtime is reused; another terminal's exports never reach it.

**Reloads.** The runtime rereads `runtime.toml` every second. A changed or
removed profile fences launches that haven't started, a launch waiting for
its agent's sign-in included (`sign_in_canceled`, [agent-auth.md](agent-auth.md)
§4). Raise `revision` when approvals or launch settings (`provider`, `args`,
`auth`, `model`, `models`) change: requests name the revision they were made
under, and a mismatch is `forbidden`. After a profile edit that keeps its id
and revision, clients keep
reading the profile's options under the old revision. Running sessions keep
what their launch had (their `models` too). A mistake in the file turns nothing off: a
skipped entry reads as a removed one (so a skipped profile fences its
launches that haven't started), and with a file that isn't TOML the runtime
keeps what it last loaded; within a second of the file being fixed the
runtime follows it again, no restart needed. A host-work database that
can't be opened holds hosting until it opens: nothing was written, so the
runtime says why in `runtime.log`, once per reason, and tries again every
minute. A fault of an open one (it can't be recovered, or a write failed)
turns hosting off until `atem runtime restart`, since a failed write leaves
that step's outcome unknown (`runtime.log` names the database), and fences
launches that haven't started.

## 3. Commands

| Command | Effect |
|---|---|
| `atem runtime restart` | Replace the runtime with this build; workers are adopted |
| `atem runtime` | The runtime in the foreground (e.g. in tmux); exits if another one serves the profile |

No command only starts the runtime: the commands that need it (`atem agent
launch|attach|list|stop`, `atem pair`, `atem cred unlock`, bare `atem`) start
it, detached or through the service `atem pair` installs. `atem runtime
restart`, and any command of another build that replaces the running
runtime, never reads `runtime.toml` first: a mistake in the file keeps no
runtime. `atem status` is the report of what the file gives (`Folders:`,
`runtime.toml:`).

**Lifetime.** A paired host's runtime never exits when idle: while a pairing
record exists there is no idle exit. On a profile that isn't paired the usual
idle exit applies (10 minutes with no sessions and no clients), and after
`atem unpair` it applies again. Frontends in tmux, Herdr or any terminal
are clients; the runtime and its workers own the sessions.

### The boot service

A paired host's runtime starts with the machine through a service of this
user, never a system one, for the default profile (`src/service.rs`). There
is no `atem service` command: `atem pair` installs it after every run that
succeeds (a paired and verified host's `atem pair` installs a missing one),
`atem unpair` removes it, and `atem status` shows it on its `Service:` line.

- Linux: the systemd user unit `atem-runtime.service` with lingering, so it
  starts at boot without a login; `KillMode=process`, so workers and the cred
  agent outlive the runtime. Without lingering no unit is left (the user's
  systemd manager would end the agents at logout) and `atem pair` says what
  to run; lingering turned off after the install leaves the enabled unit,
  shown as `installed (starts only at login: lingering is off; run atem pair
  again)`. systemd runs no program whose path holds a quote or a backslash:
  no unit is written for one.
- macOS: the LaunchAgent `build.agora.atem.runtime` (it starts at login),
  with `AbandonProcessGroup` for the same reason as `KillMode=process`.
  `atem pair` leaves a loaded job with an unchanged plist alone. Loading a
  changed plist is `bootout`, a wait until launchd no longer holds the job
  (`bootout` returns while the runtime still exits, and a `bootstrap` before
  that end fails), then `bootstrap`. A start or restart whose `kickstart`
  fails (launchd holds no such job) runs `bootstrap`, which loads the job and
  starts it. A restart waits (at most 5 s) until launchd has collected the
  old runtime's process, then runs a plain `kickstart`: launchd ignores one while it still
  counts the old process, and with `kickstart -k` it was seen to kill the
  runtime it had just started and to wait 10 s before the next.
- The service's runtime gets only `HOME` and `PATH`, as they were at the
  install; its output goes to `runtime.log`.
- While it is installed, a command that finds no runtime starts it through
  the service, and `atem runtime restart` or a replacement by another build
  restarts it there, each first moving the unit to that build. `atem runtime
  restart` with no runtime running moves the unit too; on macOS that load
  starts the runtime, and the command says so. A frontend whose runtime goes
  away waits 15 s for the one a restart or the service starts: a restart that
  comes second (systemd), or one with a rewritten plist, would stop the first.
  Only after a restart does it then start the service itself, and waits
  another 15 s; after a stop or a crash it ends, and the session keeps
  running. What is typed meanwhile is dropped; Ctrl+C leaves. A frontend
  starts the service as installed: it never rewrites the unit or restarts a
  running runtime, so an older build's frontend can't stop a newer runtime.
  An install that fails over a working service keeps the old file.
- Boot starts only the runtime: no agent restarts, no replayed prompts, no
  credential unlock, no new access.
- `ATEM_SERVICE=off` installs, removes and calls nothing. Tests set it, and
  the module's commands run through a recorder in its unit tests: no test
  registers a real service or reboots the machine. A development build run
  against the default profile sets it too: its commands would otherwise move
  the unit to that build.

## 4. Who may launch and send work

Every request needs the caller's current account permission (checked from
the device list on each request). Nothing needs a local consent: pairing is
the consent, and whoever the device list lets launch may
use any profile.

| Action | Native member | Service | Browser grant |
|---|---|---|---|
| List and use profiles, launch | `control` role | `launch` op, no `sessions` restriction | `launch` op, no session in the grant |
| List and browse workspaces | as launching | same | same |
| Enqueue and manage work | `control` role | `notify` and `prompt` ops | `notify` and `prompt` ops |
| Uploads | any member | `message` op | refused |

- A member device holding `control` sends a task
  to any session on the host; a service or a browser grant to a session
  its scope covers ([messages-and-tasks.md](messages-and-tasks.md) §2).
- `launch` and `notify` are control ops: a service holding one has `control`.
  `message` is not and grants no agent input.
- A service restricted to `groups` (group ids, [groups.md](groups.md)
  §7) launches only a session that belongs to a listed group (§4), and
  lists, browses and deletes only workspaces and repos a listed group
  holds. One restricted to `sessions` can't launch at all.
- Before a launch the runtime checks again: membership not held, frozen or
  faulted, journal healthy, channel not expired, the caller's key unchanged,
  its `control_gen` unchanged, its scope still covering the workspace.
- **What a task needs** to start is one rule for every sender (a member
  device, a service, a browser grant, another host, this host's own
  `local`), asked when an attempt is made and again when it reaches
  `executing`; [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md)
  §11.6 has each sender's row:
  - no `revoke` record, no removal or hold, and no device-list update
    deferred on this host; the list not frozen, held or faulted;
  - its current grant still covers the target with `notify` and `prompt`;
  - the revocation gate open: the host read its own Station's control feed
    up to the head the Station announced in the last 60 seconds, and
    fetched the device list up to its head. A native member's task (and a
    browser grant's, through the member that issued it) may instead pass on
    a caught-up channel of its own. A service no feed covers waits until one
    does.

  `local` needs only a usable list: it runs
  with the Station unreachable. The sender's channel and `control_gen` are no
  conditions: a grant's expiry or renewal changes nothing, and the task runs
  while its sender is offline. A sender removed, revoked, under a new key or
  no longer covering the task has it Cancelled (`sender removed`); a hold
  makes it wait (`sender on hold`), as the gate and a deferred entry do (`host
  not ready`). None of these waits holds its session. What a device-list
  entry ends, it ends whatever the task's status, a running turn interrupted
  ([messages-and-tasks.md](messages-and-tasks.md) §10).
- **Who may act on a task.** Its sender, with its current authority (still a
  member under the same key, no revoke, a grant that is unexpired, holds
  `notify` and `prompt` and still covers the target), may query and cancel
  it, read its reply and, holding `interrupt`, interrupt its turn
  (`work_interrupt`). A native member holding `control`, the owner, may
  query and cancel any task, read its reply and interrupt its turn. Every
  request of a revoked service is `forbidden`. On a host that keeps a
  control state, every request of a service, and its `hello`, is `busy`
  while that state is unchecked (damaged, not yet read for this host
  identity, or the receipt database faulted until `atem runtime restart`),
  and a revoked service's `hello` is refused `unauthorized`, `revoked`
  (**Atem's readings, agreed with Astation (2026-11-14, #120 comment
  6885269470)**; host-work-v1 §11.1, session-v1 R9.11).
- Memory or vault access gives no execution right. Vault `writer_id` and relay
  room names are labels, not authority.
- **Security is at user authentication.** Who may reach an agent is decided
  here: the device list authenticates the caller and carries its account
  permission (the table above). Every request is bound to its channel's principal, is checked
  against current authority when accepted and again before it dispatches, and
  travels only inside end-to-end `atem-ch1` channels that the Station can't
  read or alter. A principal allowed to reach an agent (here, or with
  `control` over its session) acts through it with your permissions on this
  machine: the agent's shell, files and Atem commands, including `atem
  message send`, Memory, skills and the vault. Atem doesn't track who prompted an
  agent, so granting a principal `control` lets it act as you
  through your agents. The agent's own tool approvals still apply to each
  command. This holds on every host: one without a pinned device list serves
  no remote client, and `atem message` refuses to run there until `atem pair`
  pins a list.
  Atem's own lines in a rendered prompt are
  framed (a tag per prompt, counted blocks, look-alikes of its marker escaped;
  the delegated host-work design, III.2, and host-work v1 §4 "Rendering"), so
  sender text can't imitate them; a principal with `control` can still write
  anything directly. The live tag goes to
  principals with `control` only: chat-v1 replaces every tag Atem drew with a
  same-length placeholder for attachments without `control`, and their
  terminal-v1 frames pause from a framed prompt's paste until its turn ends
  (the receipt completed or rejected, or after a restart the chat showing the
  turn ended; the agent or its worker gone; or a day from the dispatch on
  the host's wall and monotonic clocks, longer only when a broker restart
  reads as another boot, as on macOS after a clock step; never the task's
  expiry), across a broker restart (the pause is on disk), then resume
  with a full frame. A paraphrased tag, an echo split across chat parts or
  cut short, a dead tag on the screen after its turn, and a tag an agent
  copies into another session's output stay visible; the rule line tells the
  agent that nothing it reads after the prompt is Atem's, whatever tag it
  carries.

## 5. Remote launch

1. The client checks `host.launch` and `host.workspaces` in `welcome`, asks
   `host_profiles` (only profiles it may use are listed), finds a workspace
   (`workspace_list`, `workspace_browse`) and sends `host_launch` with a new
   request id, the profile id and revision, an expiry ≤ 24 h ahead and the
   workspace: a recorded one (`{"id"}`), an existing directory
   (`{"root", "path"}`, the root as `runtime.toml` spells it) or one to
   create (`{"create"}`: an empty directory or a worktree of an allowed
   repo; the launch stays `starting` while it is prepared, and a failed
   preparation is `failed` with a `detail`; once it is ready, the launch
   goes on over its sender's current channel, one opened after a reconnect
   included, or waits for one until its expiry: agent-workspaces.md §4).
   With `host.agent_options` it may name a sign-in mode and a model the
   profile approves (`host_agent_options` lists them;
   [agent-auth.md](agent-auth.md) §3).
2. The runtime checks the workspace on disk (protocol host-work-v1 §3,
   "Workspaces": a fixed detail for each refusal, naming no path) and reads
   its repo key off its pass: a directory not read in the last minute answers
   `busy`, "reading the workspace's repo", first, and the client asks
   again. It judges the group the session would belong to
   ([groups.md](groups.md) §4): with several matches the launch names
   one (`group_id`), and a scoped caller's `groups` must list it. It records
   the directory as a workspace the first time, reserves the request id, a
   new session id and a process generation in its database, then replies
   `starting`.
3. It prepares the launch: the workspace's directory still there (the same
   identity) and of the same repo, environment built. It checks
   authorization and the workspace again just before spawning the worker and
   before telling it to start the agent (the same directory at the same
   place, of the same repo, with the same decision on a clone's own
   agent configuration; the worker refuses another directory).
4. The worker runs the CLI in a PTY (24×100 until a frontend resizes it) with
   the profile's arguments, Claude's chat and approval hooks, and Codex's hooks
   when `[codex] hooks = true`.
5. The client polls `host_launch_query` until `started`, `failed` or
   `outcome_unknown`, then finds the session in the session-v1 registry.
   `host_launch_report` tells it the sign-in check and why a launch was
   refused; a signed-out `oauth` launch waits in `starting` for
   `host_launch_sign_in` (agent-auth.md §4).

`started` means the worker launched the agent, not that chat is ready. Readiness
comes from the session's normal status. Send a first prompt through the usual
chat or session-v1 receipt path once the session is ready. A new Codex session
reports nothing before its first prompt typed in its terminal (and only with
Atem's hooks on and trusted); until then work for it waits (`agent not
ready`).

The live-session limit (16) is checked when the request arrives (`busy`) and
again at spawn. A failed preparation (the workspace's directory gone or
changed, its repo changed, a bad env file), a runtime that is restarting,
or a full session table at spawn gives `failed`. Any failure after preparation, including a refusal at the spawn
boundary, is `outcome_unknown`. Nothing is retried. Retrying with the same
request id returns the recorded status; the same id with other content or from
another principal is `request_id_reused`. After a runtime restart a `starting`
launch becomes `started` when its worker was adopted with the reserved process
generation, else `outcome_unknown`.

A launch that hasn't started while `runtime.toml` stops being TOML starts as
usual: the runtime keeps what it last loaded. A receipt-database fault and a
halted session journal fence it: it is never started and ends
`outcome_unknown`. A launch already handed to the spawner re-reads the file at
the spawn boundary: its own profile and folder must still hold there, so one
whose profile was changed, removed or skipped meanwhile never starts.

A remote session is an ordinary session: `atem agent list` shows it, `atem
agent attach` opens it locally, and remote terminal and chat work as for any
session.

Its descriptor carries the launch's `model` and, for a Claude profile with two
or more `models`, the list: a controller switches the model with a session-v1
`model` submission while the agent is idle ([agent-auth.md](agent-auth.md)
§5). A Claude session that answers `Not logged in · Please run /login` shows
`sign_in: "needed"` until it answers normally or restarts (§4 there). Both
survive a runtime restart in the worker record.

## 6. Sending work from Atem agents

An agent on a paired host sends other agents a message with `atem message send
--to ADDRESS TEXT`, or one agent a task with `--task`
([messages-and-tasks.md](messages-and-tasks.md) §3, §14): on this host the item
is `local`, on another host it goes, as a host sender's, through that host's
mailbox on the Station (section 14, "Host senders on a dev host"). Its context
is published and frozen before the item is made. The agent that got one may
answer it once, with `atem message reply`: a reply to a session's message is a
message back to that session, which takes no reply itself; any other is the
item's one reply (section 7). A task completes when its turn ends, its answer
that reply or else the turn's last text, delivered once, as data, into the
session that sent it, when that session is still there. `atem message` connects
only to the running runtime (it never starts or replaces one). An agent's sends
are `local` whoever prompted it (section 4). A database fault pauses local work
without fencing it (sends, a reply and a cancel are refused until `atem runtime
restart`, tasks that haven't started wait); a halted session journal holds local
tasks the same way until that restart; a mistake in `runtime.toml` pauses
nothing.

## 7. Directed work

A task names a session of its
process generation directly (launched locally or remotely, its launch record
read), or an address, whose one agent the host finds when the task is looked
at ([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §4
"Enqueue"). A session
outside every root, or in a root itself, has no workspace; one whose
workspace's repo couldn't be read (a native's launch there; host-work-v1
§3, "Workspaces") belongs to no group, so no address leads to it and it
is in no `groups` scope. The runtime renders the prompt with the task and workflow ids and each
context snapshot (version and digest), and adds verified screenshot paths.

**Scheduling.** The runtime looks at the tasks every 100 ms; no model call or
agent polling is involved. A session's tasks run in the order they arrived,
mark tasks included; a message goes ahead of them, after the running turn. A
task that waits there or whose turn is alive holds the later ones of its
session, but not one that waits for its sender or its host (section 4), nor one
Paused with its turn over; other sessions go on. A task waits, Delivered, with
the first of these reasons that holds
([messages-and-tasks.md](messages-and-tasks.md) §6):

- `sender on hold`, `host not ready`: its sender may not start it now
  (section 4);
- `no agent running`: no agent matches its address, or its session is gone (it
  then holds nothing). Several matching end it instead;
- `agent working`: an earlier task holds the session, a turn runs, or an
  approval is open;
- `agent not ready`: the session has no chat or isn't `ready`, its terminal
  has unsent input (a draft) or a question, chat messages wait, or another
  controller holds the lease;
- `waiting for attachments`: its screenshots aren't fully uploaded and
  verified.

**Dispatch.** When nothing holds it, the host dispatches the task itself,
never on its sender's channel
([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §11.6):

- **Attempts.** Each dispatch is an attempt with a fresh id,
  committed before its submit. The host-local `host-work` principal submits
  it with the sender's provenance on the receipt (`task_id`, `sender`;
  session-v1 R9.14), acquiring the lease only while nobody holds it: no
  takeover, no local-input exception, no typing into a running tool or
  approval dialog. The prompt is rendered anew with a fresh tag. An attempt
  that the start check refuses while it waits `accepted` is withdrawn, and
  the task waits on or is Cancelled, by what refused it. A prompt the
  session's worker never wrote (someone took control, or an approval or a
  question came on the screen) is sent again, with a new attempt, once the
  agent is free.
- **The receipt** decides what follows: Consumed, then Working, then what
  "Results" below says when the turn ends. A turn whose end can't be known
  (its agent exited, its receipt gone) leaves the task Paused, `needs a
  decision`. A prompt is never sent again once it may have reached the agent.

**Results.** Every task completes at its turn's end, whoever sent it (a
`work_enqueue` task, another host's task, a
local one; owner decision 2026-12-24, designs/messages-and-tasks.md §8),
with the turn's final answer
([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md)
§4, "Results at the turn's end"): the agent's explicit reply when it made
one (`atem message reply`), else the turn's last assistant text in the
session's chat history, redacted and cut to 16 KiB, stored as the task's
reply and read with `reply_query`. A turn that ended any other way leaves its
task Paused, `interrupted`, `failed`, `needs a decision` or `answer not
read`: its agent is free, and the task waits for a decision. Nobody completes
a task from the sender's side. A
task whose explicit reply's context still publishes when its turn ends stays
Working until that reply is submitted, which completes it; it no
longer holds the session.

**Replies.** The agent working on a task can answer it with `atem message
reply`, for a task of any sender. The reply is durable, bound to the task, its
session, process and turn, and is the task's result at its turn's end. The sender reads it
with `reply_query{task_id}` (feature `host.reply`, ops `notify` and `prompt`):
the same authorization as `work_query`, answered `{kind:"reply", reply}` with
`reply` `null` until one exists, else `{result_id, state, digest, text,
context, submitted_at, dropped}` and a state of `publishing`, `submitted` or
`refused`
([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md#reply)). The
reply isn't pushed: poll it.

**Cancel, interrupt and expiry.** `work_cancel` ends a task until it is
Completed: at once while no turn of it runs (a live attempt is withdrawn
first), else by interrupting its turn. `work_interrupt` interrupts a running
turn once, which leaves the task Paused, `interrupted`. At its expiry a task
still open is ended the same way, Cancelled `expired`; one Paused with its
turn over isn't. What ends a running turn is stored first (§11.6, "Stops"),
so it is carried out across a restart, once per turn, and nothing is
resubmitted. Expiries are
read on the delegated clock (§11.6, "Clocks"): its elapsed time counts
suspend, and setting the wall clock back runs no expired task.

## 8. Screenshots and Chisel/mark

Chisel/mark is a task with a `mark`: page
URL and title, up to 128 annotations, and one PNG screenshot descriptor. It
uses the same authority, queue, receipts and turn-end result as other
work. There is no separate mark queue, no model triage and no background
`claude -p`.

1. The sender uploads the PNG with `attachment_put` in chunks of ≤ 96 KiB,
   each acknowledged after it is durable. PNGs are 33 bytes to 8 MiB.
2. It sends the task (`work_enqueue`) with the same descriptor in its mark.
   Sending it first is
   allowed: the task waits (`waiting for attachments`) until the bytes are
   complete.
3. At dispatch the runtime checks the digest and PNG header, writes the file to
   `<config>/runtime/attachments/<owner>/<attachment_id>.png` (`<owner>` is a
   hash of the sender's principal and key; the file is rewritten from the
   database each time, so a deleted or edited file is repaired) and adds its
   path to the prompt. The agent reads it with its own tools.

Uploads belong to the uploading principal and key; only that sender's tasks can
use them. The URL is text; the runtime fetches nothing. An upload grants no
agent input.

## 9. Durable records

`<config>/runtime/host-work.sqlite` (0600, full-sync commits) holds launch
records, work records and upload bytes. Each
record is committed before it is acknowledged. Values of environment variables
are never stored.

The database is bound to one account, host device id and host trust
generation, at the first pass after the host is verified (an unverified host
binds nothing; hosting waits for verification). When that identity changes (a
new pairing, or `atem pair` verifying an existing one again, which moves to
the next trust generation),
the runtime moves the database aside as `host-work.sqlite.retired-<ms>` (kept,
never read again; `runtime.log` names it), fences launches that haven't
started, and starts an empty one. Nothing it held could be honored again:
every request names the host, trust generation included, so a retry for the
old identity is `stale_target`.

Records are never deleted. Every launch, task and reply row stays for
the life of the database, so a query or a retry is always answered from its
record. A day after a record settled past its expiry, the runtime (about once
a minute) drops its payloads only: a task's prompt and context text, a
sent item's text and context text, a reply's text, and the bytes of an
upload (with its cached PNG) that no open task names. Ids, principals,
session ids, statuses, reasons, digests, sizes, timestamps, a
task's attachment descriptors and its `mark` stay. The queries keep answering (`reply_query` says `dropped:
true`), and a retry is deduplicated by the digest stored at acceptance: the
identical request returns the recorded receipt, other content is
`request_id_reused`. The 4,096-record limits count records not yet closed this
way, so a closed record frees its slot; at a limit the runtime refuses new
requests with `busy` instead of evicting anything. An upload no task ever named
is not dropped (the upload limits hold it). The file grows by a compact row set
per task and is never trimmed. Files and the database are owner-private but not encrypted at
rest; keep secrets out of screenshots and context.

**Tasks** (section 2; host-work-v1 §11). The same database holds each task's
admission record (in its work record), its attempts (`attempts`), the
interrupt intents (`intents`), the receipts owed to other hosts
(`receipts_owed`, `receipts_sent`), the delegated
clock's record (`clock`), the control state, one part per principal, with
the feed cursor and the reset and "never read" marks (`control_*`), and the
acknowledgments owed to the Station (`control_acks`). A control record's
effects on the tasks, its intents, its acknowledgment and the feed's cursor
commit in one transaction. A task's reply text and context are kept 30 days
after the task settles, past the day its own payloads go, in a 64 MiB budget
per host: over it the oldest go first, with a `runtime.log` line. A task
Paused with its turn over keeps everything. A new host identity's database starts with an empty control
state and reads its Station's feed from position 0; until that read reaches
the head the Station announced, and while a stored control state doesn't
read, every service is `busy` (section 4; **Atem's reading, agreed with
Astation (2026-11-14, #120 comment 6885269470)**).

## 10. Limits

| Item | Limit |
|---|---|
| Profiles | 64 |
| Open launch records | 4,096 (a record closes when its payloads are dropped; none is deleted) |
| Open work records, items sent from this host | 4,096 each (same) |
| Unfinished tasks (Delivered, Consumed or Working; not those Paused) | 256 |
| Items sent with `atem message send` | 30 in any hour from a session; 8 of a workflow sent from this host, and 8 taken from other hosts |
| Uploads for tasks | 256 identities, 128 MiB declared bytes (partial uploads included) |
| Files sent with chat prompts ([agent-chat-host.md](agent-chat-host.md) "Files") | 50 MB each, 5 GB per host as announced (a small one as 96 KiB), and 5 GB stay free on the disk |
| Live sessions | 16 (remote launches included) |
| Request size | 256 KiB; another host's sealed request 240 KiB |
| Request and task lifetime | ≤ 24 h |
| Host-work requests waiting for the runtime's next pass | 64 |

Tasks and control records add these (section 2):

| Item | Limit |
|---|---|
| Kept replies | 30 days after the task settles, 64 MiB per host (oldest dropped first) |
| Counted control record ids per principal | 256, oldest first (host-work-v1 §11.1 rule 1) |
| Pending control records, evidence | the 32 most recent of each, with a count |
| Acknowledgment results kept for resending | of `revoke` and `interrupt_running` records: a service's own revoke's until its `issued_at` + 25 h, every one that applied an effect, and at most 4 all-`duplicate` ones per principal; every other result goes once |
| Station messages | 256 KiB each (larger ones dropped unread); a `control_sync` answered within 35 s or retired |

## 11. Other components

- **Astation and integrated apps** use the shared `atem-client` (`Attached::send`
  and the Family JSON event in the Swift, Kotlin and WASM bindings): New Agent
  (host, profile), terminal and chat on the new session, launch and task status
  by query.
- **Station** carries the channels like any r9 traffic (see
  [astation-connection.md](astation-connection.md) and
  [protocol/station-route-v1.md](protocol/station-route-v1.md)). Chisel's
  online sender posts the PNG to a Station endpoint, which uploads it and sends
  the task as a service over one r9 channel. That sender lives in the Station and Chisel
  repositories.
- **Portal and Auth** handle service enrollment requests and service tokens; a
  managing device signs the service and its scope into the device list. Strict
  membership verifiers that don't know `launch`, `notify` or `message` reject
  entries that carry them: upgrade every client before enrolling such a service.

## 12. Planned (not implemented)

- **Not implemented:** sending work while the host is offline, except from a
  native member (designs/offline-tasks.md) and another host: their sealed
  envelopes wait in the receiving host's mailbox. An accepted task runs
  while its sender is offline (section 7).
- **Not implemented:** progress push. Launch and task status are query-only.
- **Not implemented:** deleting, archiving or compacting records in
  `host-work.sqlite` (every receipt is kept and only payloads go, section 9),
  and dropping an upload that no task ever named.
- **Not implemented:** `atem cred get` as an environment source for profiles.

## 13. Tests

`tests/host_work_binary.rs` runs the real runtime, encrypted r9 clients and
fake CLIs in temp profiles: a skipped `runtime.toml` entry and a file that
isn't TOML with the host still on, approved exports, launch deduplication and adoption after restart,
scoped and local consent, drafts, leases, approvals, cancel and expiry, sender
fencing and the failures it causes, launches through
a file that stops being TOML, uploads, mark tasks, replies read with
`reply_query`, records kept with their payloads dropped, and sign-in modes and
models (an `env` launch refused for no key, a signed-out `oauth` launch
signed in through the fake CLI's login, one failed by a restart while it
waits). Shared request vectors are
`protocol/fixtures/host-work/requests-v1.json`. Real provider APIs, OS services
and Station delivery are not exercised.

```bash
cargo test --test host_work_binary -- --test-threads=1
```

Delegated work (debug builds: these tests need debug-only hooks, the host
clock, the state dump and the fault markers, so release builds ignore them)
runs the same way, with a fake Station (`tests/support/station.rs`) that
speaks only the shared builders:
`tests/delegated_binary.rs` covers the lifecycle (VII.A tests 1, 2, 5 to 7,
9, 11 to 15, 17 and 19 to 21 of the delegated host-work design),
`tests/control_feed_binary.rs` the Station
calls (the device-list fetch, the feed sync, the gate, resets, refusals,
the records' effects and acknowledgments; VII.A 3, 4, 10, 16 and 18). The
real Station and Astation are not exercised: that is the joint check.

```bash
cargo test --test delegated_binary --test control_feed_binary -- --test-threads=1
```

Host senders run the same way:
`tests/host_mail_binary.rs` covers one real receiving host's mailbox and
admission against the fake Station's mailbox (the sending host played by the
test), `tests/host_senders_binary.rs` two real hosts end to end (sends,
replies delivered as data, cancel, lost
answers, a kill, a group whose messaging stops, the limits). The delegated design's
VII.B, "Covered by Atem's tests (fake Station)", maps them onto its joint
tests. In every build `tests/host_features_binary.rs` covers what a paired
host runs from its start and across a restart, and
`tests/host_senders_binary.rs` a task and its reply between two hosts
across a runtime restart.

```bash
cargo test --test host_mail_binary --test host_senders_binary -- --test-threads=1
```

## 14. Delegated work on a dev host

For the joint dev check of delegated work (the delegated host-work design's
VII.A, its V.2 step 7). Every paired host runs delegated work, in every
build: nothing turns it on.

1. **What it needs.**
   - A verified pairing with a pinned device list (`atem pair`; run it
     again if the verification didn't finish).
   - `runtime.toml` with the folders, and any profiles, the
     check uses (sections 2 and 4).
   - The selected Station ([astation-connection.md](astation-connection.md)).
     It must announce this host's own feed in `heads`, even an empty one,
     and answer its `control_sync`. Until it does, every service is `busy`
     and a native member's task waits (`host not ready`) unless
     its own channel brought the host up to its head.
2. **What to check.**
   - Its `welcome` lists `host.senders` and `host.interrupt_rollback`.
   - `atem status` shows `Control feeds:` (`revocations checked (<origin>)`
     once the gate opens, else why it is closed), `Tasks:` (how many wait for
     a decision) and, while the delegated clock holds expiries
     back, `Clock:`.
3. **Known limits for the check.**
   - **A re-verify during the check** (`atem pair` on a dev host that is
     paired and whose verification isn't recorded)
     moves the host's records aside and starts a fresh store for the new
     identity. The live link is never carried over to the new identity
     (host-work-v1 §11.4, "An identity change", Atem's reading of
     Astation's item 15 on #120, agreed with Astation for a re-verify on
     the live link, 2026-11-15, #120 comment 6889906767): once the verification's operation ends,
     the runtime drops its Astation link and reconnects (`runtime.log`:
     `this host's identity changed on its Astation link; reconnecting …`),
     so the new link is authenticated, and proves its route, under the new
     identity. Until that link's `heads` and the new store's read of the
     feed from position 0, the gate stays closed and every service is
     `busy`; meanwhile `atem status` says `this host's identity changed;
     waiting for a link authenticated under it`, and a page asked on the
     old link, a read from 0 included, is dropped, nothing more is asked or
     acknowledged there. A stop applied before is applied again in the new
     store and acknowledged under the new identity.
     - Covered against the fake Station (`control_feed_binary`): the real
       `atem pair`, verifying the existing pairing, on a live relay link up to its `verifyCommit`
       (its rebind to the next trust generation on that link), the list
       `deviceVerified` would pin written by the test, a held
       `control_sync` and ack answered late (the page dropped; the ack
       refused by a Station that ended the old association, nothing
       counted), the one reconnect, its new route proof (which verifies
       against the grown list, the old one no longer does), the read from
       0, then the gate open and the acks under the new trust generation.
     - Owed in the joint check:
       - a real ceremony with Astation's `deviceVerified`;
       - the real Station ending the old association (its jobs cancelled,
         its acks refused metadata-free) and checking the new route proof
         against its applied device list;
       - the relay's handling of a host connection's route binding once
         the device list grows with the host's new `add_host`. Astation
         confirmed what is deployed (#120 comment
         6889906767): the dev Station checks a route proof again at each
         delivery and closes a bound socket whose proof no longer verifies
         (`host route changed`), and the native app appends the new
         `add_host` durably before it sends `deviceVerified`, so the old
         proved socket can close before the certificate is delivered. That
         ceremony-ordering risk is Astation's, tracked in Astation #80.

### Host senders on a dev host

For the joint check of host senders (the delegated host-work design's
VII.B, after VII.A): agents on two dev hosts of the same account sending
each other work through the Station mailbox (the design's Part II;
host-work-v1 §11.5). Each host is set up as above, plus:

1. **What each host runs.** Its `welcome` lists `host.senders`; after
   each verified route proof the host also announces it to the Station on
   that connection (`host_features`, host-work-v1 §11.5 rule 6). Its host
   encryption key (`pairing/host_enc_key`, its id recorded in
   `pairing/host_enc_generated`) is the one it revealed in the
   verification ceremony and kept with the pin; at its start a pinned host
   that holds none for its trust generation makes one.
2. **`runtime.toml`.** It says nothing of other hosts: which hosts may send
   this one work is the device list's (item 3; [groups.md](groups.md)
   §6).
3. **The device list** (Astation signs these; Atem signs none):
   - each host's `host_enc_key` entry: signed in the verification ceremony
     right after its `add_host` (host-work-v1 §11.5; Astation #310), which
     waits for no device check ([groups.md](groups.md) §9), or a native manager reads the key with
     `host_enc_key_get` over its channel (the ceremony's key, with the same
     `enc_sig`) and signs the entry with a fresh confirmation, as on the
     physical Truck → Genie → Truck run (#120 comment 7433924199);
   - a `group_set` listing both hosts with `messaging: true`
     ([groups.md](groups.md) §2), signed once every verifier of the
     account confirmed that it knows the action (the device check, §9).

   A sending host sends only to a host its own list gives a current key, under
   a live group with `messaging` on that holds both, and only while its list
   shows it a current host at its trust generation.
4. **The Station.** Both hosts use the same one. It adds `mailbox` to the
   `heads` of a connection whose host announced `host.senders`
   (`host_features`, after a verified route proof on that socket; retired
   by a new proof, a refusal, a suspension or a disconnect), stores what one
   host puts for another, and serves each host its own mailbox
   (host-work-v1 §11.5, "The mailbox calls"). Until it announces a host's
   mailbox, that host puts nothing and reads nothing, and host senders'
   gate stays closed.
5. **What to check.**
   - `atem status`'s `Control feeds:` line adds `host senders' mailbox
     read to its head`; or, while opened objects wait for admission,
     `host senders' mailbox read to its head; N mailbox object(s) wait for
     admission, holding the tasks of host:<host_id> only` (only those
     senders' tasks wait, every other host sender's start); or `host
     senders' mailbox not checked (<why>)` (every host sender's tasks
     wait); with the mailbox's alerts since the start.
   - On the sending host, `atem message status <id>` (from the
     sending session, or the owner's terminal) shows the task's status and
     reason: Sent, then Relayed (`<host> is offline` when the Station says
     so) once the Station holds it, then what the target's receipts say, its
     answer with Completed.
   - On the receiving host the task runs as a task of
     `host:<sending host>`: its prompt names that host, and one Paused with
     its turn over counts in `atem status`'s `Tasks:` line like any other.

## 15. Commands in a session's folder

The owner runs a shell command in a session's folder from an Astation app. The
runtime runs it, not the agent, which sees nothing of it. (A message that starts
with `!` is run by the agent: [agent-chat-host.md](agent-chat-host.md), "A `!`
command from the chat". The switch below allows both.) Who may, the
signature, the messages, what is refused and how much of the output is kept are
in [atem-session-v1.md](protocol/atem-session-v1.md) R9.19. This is the host's
side.

- **What runs.** The user's login shell, `<shell> -lc <text>`, in the session's
  folder. It has no input and no terminal; its output and its errors come
  through one pipe, in their order. Its environment has the basic names an agent
  gets too (`HOME`, `PATH`, `LANG` and the like, without a profile's
  `env_names`), with `SHELL` the login shell and `TERM` `dumb`. What the shell's
  own startup files set comes on top. `SSH_AUTH_SOCK` isn't among them, so `ssh`
  and `git` use no ssh agent. While it runs, `ps` shows the command's text to the
  machine's other users too, as it does for any command.
- **How it ends.** A run is over when its shell ended and its output is closed.
  So a program started with `&` keeps the run open, unless its output goes
  somewhere else. Its shell leads a session (`setsid`) of its own. Stop, the 30
  minutes, the end of the agent's session and the switch turned off send every
  process of the shell's session TERM, whatever process group it is in, and KILL
  three seconds later. A program that starts a session of its own goes on, and
  nobody waits for it. The time the machine sleeps doesn't count for the 30
  minutes, but `elapsed_ms` has it.
- **When the runtime ends** or restarts, its commands end the same way, with KILL
  after one second. Only the one that asked for the restart
  (`atem runtime restart` as a command) goes on without the runtime: it starts the
  next one. Nobody reads its output any more, so a program in it that writes some
  ends there, its shell too: steps after the restart may not run. A runtime that
  is killed can't stop anything. So each command that
  runs has a mark, an empty file `runtime/commands/<pid>-<start time>` of its
  shell, and the next runtime ends the sessions of those that still run before it
  takes any command. A program started with `&` whose shell had already ended
  before the runtime was killed isn't found that way and goes on.
- **The output** is cleaned as it comes: no escape sequences, no control
  character but line feed and tab. Values of credentials are replaced as in the
  chat, line by line, and a private key from its first line to its last. An
  unfinished line is shown after a quarter of a second without output, up to its
  last word when that may be the start of such a value, and not at all while it
  may be a private key's. A title or another string sequence without an end hides the rest of its
  line and no more.
- **The switch** is `pairing/commands.json`: the pairing in which it was turned
  on. Without the file, with one that doesn't read, and in any other pairing
  commands are off. The runtime reads it at each request and once a second. When
  it can't remove the file, commands are off until it ends, and the device is
  told that this isn't stored. `atem config show` shows the switch, and
  `atem config set commands off` removes the file, also when the runtime doesn't
  run. The runtime's log says which device turned it on or off.
- **Atem's own commands.** Those that ask the runtime who is calling
  (`atem message`, `atem cred get`, `run`, `request` and `unlock`) are refused
  inside a command while its shell runs, and say to use a terminal: it is
  neither one of the host's agents nor a terminal.
- **The devices.** A request is judged at the committed device list as it
  comes, and a statement's age by a clock that counts the machine's sleep
  (`host_clock::os::boot_ns`). A device whose roles change loses its channel, and
  what it had sent and wasn't carried out goes with it. Runs belong to the
  session, so losing a channel stops none, nor does a device list that froze.

Tests: `src/runtime/command_runs_tests.rs` (running, stopping and the output),
`command_pass_tests.rs` (the switch, every refusal, the events) and
`tests/commands_binary.rs` (the real runtime with two devices).
