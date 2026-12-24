# Agent hosting: remote launch, messages and notifications

Status: implemented and released (Atem v0.8.2; principals default to the paired Astation since v0.8.3).
**Delegated work** (step 4 of [delegated-host-work.md](delegated-host-work.md), Part I: the host runs a
native member's or a covered service's task while its sender is offline) is also used by the
ordinary host-sender opt-in described in section 2. The debug hook in section 14 remains available
for isolated development.
**Agent workspaces, Stages 1 and 2** ([agent-workspaces.md](agent-workspaces.md)):
`runtime.toml` version 2 (profiles name no directory), launches into
workspaces under the owner's roots, routes that cover any workspace,
`workspace_list` and `workspace_browse`, and created workspaces (`{create}`
in `host_launch`, `workspace_delete`, idle expiry, the pruning of bare
clones, `atem status`'s `Workspaces:`). Not built: launch on message with a
created workspace.
**Not implemented:** OS service installation and boot startup, automatic
remote launch when work arrives, and durable delivery through the Station (outbox,
replay, offline senders); section 12 lists the rest.

Agent hosting lets an authorized device or service start a new Claude Code or
Codex session on this machine, send it messages and queue work for it. It is
opt-in and uses the machine's one `atem runtime`. The wire contract is
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md). The runtime,
workers and sessions are described in [agent-runtime.md](agent-runtime.md);
principals, scopes and the device list in [account-trust.md](account-trust.md)
and the r9 appendix of [protocol/atem-session-v1.md](protocol/atem-session-v1.md).

[Agent collaboration](agent-collaboration.md) adds opt-in messaging between
agents in this runtime, including selectors, context publication, correlated
replies and local launch on message (stage 1, released in v0.8.5). It adds one
read-only remote op, `reply_query` (section 7); the remote contract described
here otherwise retains its existing admission rules.

## 1. What it does

- **Remote launch.** A client picks a launch profile the owner approved in
  `runtime.toml` and a workspace: a directory under one of the owner's
  roots, which it can find with `workspace_list` and `workspace_browse`. The
  runtime starts the original `claude` or `codex` CLI there in a new worker,
  as `atem agent launch` does. No agent needs to run beforehand.
- **Messages.** Text, exact memory/vault snapshots, or both, to one or many
  recipients: a host notice, a project notice or a task for one agent.
- **Directed work.** A task is queued per session and delivered as a normal
  prompt when the agent is ready. Completion is an explicit, correlated result.
- **Screenshots.** Chisel/mark tasks carry an uploaded PNG that the agent reads
  from a private local file.

Everything travels inside admitted, end-to-end encrypted r9 `atem-ch1`
channels on the runtime's existing Astation link. Atem opens no port and runs
no shell command a client sends.

Hosting needs:

- A verified pairing with a pinned device list (r9). The host-work features
  exist only in r9's `welcome`; a host without a pinned list serves no remote client.
- `atem runtime` running, with `enabled = true` in `runtime.toml` and no
  configuration or database error.
- The selected CLI installed and set up on this machine.

## 2. Configuration: `runtime.toml`

`~/.config/atem/runtime.toml` holds the owner's approvals. `atem runtime start`
creates it from [configs/runtime.example.toml](../configs/runtime.example.toml)
when it is missing, with `enabled = false`. An existing file is never
overwritten.

The file must be a regular file owned by this user, mode 0600 (no group or
other bits), at most 256 KiB, UTF-8, and not a symlink. A missing file means
hosting is off. Unknown keys are errors.

```toml
version = 2
enabled = true

[workspaces]
roots = ["~/Dev"]                               # every workspace lives under one of these

# [[repos]]                                     # what Atem may clone into created workspaces
# repo = "github.com/your-org/backend"
# url = "git@github.com:your-org/backend.git"
# refs = ["main", "release/*"]                  # default ["*"]
# agent_config = false                          # a clone's own agent configuration loads?

[[profiles]]
id = "backend-codex"
revision = 1
label = "Backend Codex"
provider = "codex"
args = ["--profile", "oss"]
env_names = ["OSS_API_KEY"]
# principals = ["member:<id>", "service:<id>"]  # default: the paired Astation
# env_file = "/home/me/.config/atem/backend-env.json"

[[routes]]
id = "backend"
revision = 1
profile_id = "backend-codex"
# principals = [...]                            # default: the paired Astation
# paths = ["src/backend"]                       # default: any workspace under the roots
```

`version = 2` is required ([agent-workspaces.md](agent-workspaces.md) §2): a
profile says how to launch an agent, a workspace where it works, a route
who may give it work.

| Profile field | Rule |
|---|---|
| `id` | Opaque id: 1–128 bytes of letters, digits, `.`, `_`, `:`, `-`; unique |
| `revision` | 1 to 2^53 − 1 (what every client reads); raise it when the profile's approvals or launch settings change |
| `label` | 1–128 bytes, no control character (C0, DEL or C1); the label clients show (`host_profiles`, `host_routes`) |
| `provider` | `claude` or `codex` |
| `args` | Extra CLI arguments (≤ 256, ≤ 64 KiB, no NUL); a Claude profile's may not pass `--settings` (the file doesn't load), nor `CLAUDE_CLI_ARGS` in its environment (`atem runtime check`; a launch is refused `settings_args`) |
| `principals` | Who may launch with it, and list and browse workspaces (below); ≤ 64 |
| `env_names` | Variable names the agent may receive (≤ 128) |
| `env_file` | Optional absolute path to a private JSON object of names to string values, or a dotenv file when its name ends in `.env` |
| `auth` | Optional sign-in modes a launch may choose, 1–4 of `env`, `oauth`, `none` and `credentials` (Claude only), the first the default; absent: `none` only ([agent-auth.md](agent-auth.md) §1) |
| `model` | Optional default model, passed as `--model` (Claude) or `-m` (Codex) after `args`; in `models` when both are set |
| `models` | Optional models a launch may pick and a session may switch to (1–32); absent with `model` set: `[model]`. With `model` or `models`, `args` may not choose a model |

A profile names no directory and no project: a launch names its workspace,
and the session's project key is the workspace directory's (its normalized
Git `origin`, else `local:<the checkout's folder>`, else `local:<its
name>`), read from the directory at each use.

**Workspaces.** `[workspaces] roots` (required, 1 to 64) are the
directories every workspace lives under: each absolute or `~/…`, listed
once, no `.` or `..` component. With `enabled = true` they are checked on
disk at each load: each an existing directory of this user's with no
symlinked component, writable by no other user (its group only when it's
this user's private group), its ancestors this user's or the system's, and
no root inside another. A workspace is any directory under a root (not
hidden, every directory on its way this user's and writable by no one
else); Atem records one the first time an agent runs in it, in
`runtime/workspaces.sqlite`. `idle_days` (default 14), `max` (64) and
`min_free_gb` (10) bound the workspaces Atem creates: a created Git
workspace idle `idle_days` days with nothing unsaved expires (0: never; a
created non-Git directory never does, and `workspace_delete` removes
either); a `host_launch` that would make more than `max` is `busy`; a
launch whose workspace would go where less than `min_free_gb` is free
fails with that reason. `[[repos]]` (at most 64) bounds what Atem may
clone: `repo` is the project key of its `origin`, `url` how to clone it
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
`CLAUDE.md`, and no MCP server; Atem's `--settings` hooks still load),
and Codex is refused (its CLI, 0.173.0, has no flag that keeps a
project's configuration out: owner decision 2026-12-12; `forbidden`,
naming `agent_config = true` as the way to allow it). A root itself is
never a workspace: a session in a root itself belongs to no workspace, as
one outside every root. A created workspace is an empty directory or a
worktree of one bare clone per repo, kept in `runtime/repos/` (the repo's
last segment, 8 hex of its key's hash, `.git`); how one is made, deleted,
expired and pruned is [agent-workspaces.md](agent-workspaces.md) §3.
`atem runtime check` warns for a `[[repos]]` entry whose `repo` isn't the
normalized project key of its `url` (the clone's sessions take the url's).

A route (`id`, `revision`, `profile_id`, `principals`) names a profile and who
may send work to sessions that match it; its `revision` follows the profile's
rule. It covers its profile's sessions in any workspace under the roots;
with `paths` (root-relative prefixes, matched by component: `a` covers
`a/b`, not `ab`; no hidden component), only those in a workspace at or
under one of them. A route with `launch = "on_message"` launches into the
workspace the send names (`--workspace`, `--path`), else its one `paths`
entry. At most 64 profiles and 64 routes. A route has no display label of its
own (its `labels` are selectors that address agents in local collaboration,
never sent to clients): clients show its profile's `label`.

A native member holding `control` (a phone, the Mac) needs no route to send
a task: it names `direct`, the implied route that reaches every live session
(section 4; [task-results.md](task-results.md) §2). Routes are for
services, browser grants, host senders, messages and local collaboration.
The id `direct` is reserved: a route or a profile of that id doesn't load
("route `direct`: the id is reserved for native members' tasks; rename the
route"), and `atem runtime check` says, before the routes, `Tasks from
native members holding control: any live session (route direct; no route
needed).`

**Upgrading from version 1.** There is no shim and no migration tool
(owner): a version 1 file, a missing `version`, or a profile with `cwd` or
`project` doesn't load. Hosting stays off, and `runtime.log`, `atem runtime
check` and `atem status` (`Agent hosting:`) name the field and point to
[agent-workspaces.md](agent-workspaces.md) §2; rewrite the file (Atem never
does). A client of this build never replaces an older running runtime
while the file is version 1 (the file fails this build's check, so the
older one is kept, saying why). An older build refuses a version 2 file, so
downgrading turns hosting off until the file is put back. Workers adopted from an older build have no
workspace: no route reaches them (their queued tasks don't run) until
they're launched again, and `runtime.log` says so for each as it is adopted.

**Principals.** Entries are `member:<device_id>`, `service:<device_id>` or
`browser:<grant_id>`: enrolled identities, not hostnames or logins. A profile
or route with no `principals` is open to the paired Astation only:
`member:<astation id>`, the id `atem status` shows on its Pairing line. A list
of its own replaces that default. Without a pairing and without a list, the
file is invalid. The local list adds consent; it never widens the caller's
account permissions (section 4).

**Delegated tasks (off by default).** A host can run delegated host work
alone, without host senders (the owner's decision of 2026-12-13): a native
member's task, or a service's whose Station's control feed covers it,
keeps running after its sender leaves, and only signed data stops it (the
device list, the task's deadline, the Station's control records; section
4, "Delegated senders"). In the private `runtime.toml`:

```toml
[delegated]
enabled = true
```

It needs the top-level `enabled = true`, and is applied as host senders'
setting is (below): read only at a runtime's start (`atem runtime check`,
then `atem runtime restart`); a file that doesn't load at the start leaves
it off for that whole run. Its welcome then lists `host.delegated` (and,
with it, `host.interrupt_rollback`: `work_interrupt`'s optional `rollback`,
designs/task-delete.md, and `host.native_mail`, designs/offline-tasks.md
§3.1), not `host.senders`: the host reads its Station's control feed and
fetches its device list as the revocation gate needs, and, for
`host.native_mail`, makes its host encryption key at its start when it has
none, hands it to a manager (`host_enc_key_get`, `host_enc_key_new`),
keeps it following the device list, shows it as `atem status`'s `Host
key:`, and announces `host.native_mail` alone in `host_features`; it reads
no host senders' mailbox, and `host_senders_status` answers `disabled`.
It reads its native mailbox, admits what it opens and holds natives'
starts behind it (offline-tasks.md §8 rows 5 to 7, built, with row 8's
binary tests). `[host_senders] enabled = true`
implies it, so `[delegated] enabled = false` beside it doesn't load (the
error names both fields). The start's `runtime.log` line names the setting
(`delegated host work: on (opted in: runtime.toml [delegated] enabled =
true)`; `[host_senders]` where both are set), and `atem runtime check`
says `Delegated tasks after runtime restart:` (`on (opted in: …)`,
`paused` with the top-level `enabled = false`, `controls only (…)` or
`off (…)`). Opting out keeps what an earlier opt-in left, as "Host
senders" says below.

**Host senders (off by default).**
A route's `principals` also take two forms for host senders, other Atem hosts
of the account ([delegated host work](delegated-host-work.md) II.2.3):

| Entry | Accepts | Account permission |
|---|---|---|
| `project:<name>` | Every host the signed project lists, when this host is in it too | That project's ops |
| `host:<host_id>` | That host only | The ops of every project in effect that lists both hosts |

`<name>` is 1 to 32 of `a-z`, `0-9` and `-`; `<host_id>` is the host's id in
the device list. These forms belong to routes and remain valid while host senders are disabled.
Labels never authorize:
`labels = ["project:astation"]` addresses agents, `principals =
["project:astation"]` consents to the signed project's hosts; `atem runtime
check` prints them on separate lines and says so for a route that names one.
Host senders' work travels through each receiving host's mailbox on the Station, sealed end to end.
In the private `runtime.toml`, opt in on both hosts:

```toml
[host_senders]
enabled = true
```

Set the top-level `enabled = true` for agent hosting and configure the receiving route and
signed project grants. Sending from an agent also needs `[collab].send = true`.
Run `atem runtime check` and `atem runtime restart` to apply the host-sender setting.
The restart preserves running workers and reconnects the native and Station links.
The setting is read only at a runtime's start. A `runtime.toml` that doesn't
load at the start leaves it unread, so host senders stay off for that whole
run, even once the file is fixed: the start's `runtime.log` line says so; fix
the file, run `atem runtime check`, then `atem runtime restart`. Opted in with
the top-level `enabled = false`, `atem runtime check` says `paused`, as the
running host's status read does: the host offers no host work until hosting
is enabled.

To opt out, set `[host_senders].enabled = false` and restart. The host stops
sending, syncing and admitting mailbox work, and its welcome no longer lists
`host.senders`. Without `[delegated] enabled = true` (above) it lists no
`host.delegated` either: new tasks of native members and services are v1.
Pending host-sender work cannot start while disabled. What an earlier
opt-in left in `runtime/host-work.sqlite` is read at each start. While it
holds a service revoked or held, a control state not yet settled, or a
delegated task still open, the host keeps only the control-feed enforcement
security needs: it reads its Station's control feed, services are `busy`
until it has, and revoked or held services stay refused. Delegated tasks
already accepted finish or expire: unstarted ones wait `blocked`
(`host.delegated is off`) until their deadlines, started ones follow their
receipts, and an unknown outcome waits for `atem task resolve`. A revoked
service keeps the host reading its feed until a manager removes that service
from the device list (the removal: agreed with Astation, #120 7450924202) and
the acknowledgments for its records are delivered (the acknowledgments:
Atem's own condition, stricter than that answer): a result that goes once per
connection is delivered once a connection it went on ended with no
`control_ack_refused`, or lasted 10 minutes with none; one that goes once is
owed until spent, and a service's own revoke until the store's book drops it,
its window over (host-work-v1 §11). The revoke itself, its results and
receipts stay in the store; a service held, then revoked, counts as revoked,
so the removal ends its hold too. Any other hold lasts until it is released.
Once nothing is kept, the next start runs host work v1 with no Station
control call (results it still owed the Station for records that left
nothing in force are then never sent).
`atem status` (`Host senders:`) and `atem runtime check` say what is kept and
what ends it. Moving `runtime/host-work.sqlite` aside is no way to opt out:
it discards the evidence the store holds. Re-enabling goes through the
existing authority and freshness checks before anything resumes.
At each start `runtime.log` names what runs and why (`delegated host work:
on`, `controls only` or `off`, with the reason). A `runtime/host-work.sqlite`
that exists and can't be read at the start (damaged or not private), whether
or not the host ever opted in, keeps for that run what reading a control
state needs: the Station link with its device-list fetch, the relay link's route
proof and the delegated clock. Services are refused
(`busy`, `revocations not yet checked`) while the runtime can't open the store,
and follow what it finds once it can; nothing delegated is admitted or
advertised. Restore it from a backup, then `atem runtime restart`; moving it
aside instead loses its records and the evidence they hold. A store a crash
left mid-write is rolled back and read as usual.
An authenticated native manager can read the running host's state even while disabled
([status wire contract](protocol/atem-host-work-v1.md#host-sender-status)).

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
`CODEX_HOME`, and so on. Values never appear in results, journals or logs.

The launch's sign-in mode then shapes it ([agent-auth.md](agent-auth.md) §2):
`none` (a profile without `auth`) leaves it as built; `env` refuses a Claude
launch whose environment holds no `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`
or `CLAUDE_CODE_OAUTH_TOKEN` (`no_key`); `oauth` removes the provider's key
names, refuses a key set in Claude Code's settings (`settings_key`) and checks
the CLI's own sign-in first: signed out, the launch stays `starting` while the
person launching signs the CLI in through Astation (agent-auth.md §4); a
launch with no channel behind it (a local launch, a launch on message through
a local route or by a host sender) fails instead; `credentials` removes them
too, runs the same settings check, and resolves the account's Anthropic
credential from Atem Credentials before the spawn, the session's worker
holding the key proxy the agent reaches it through (refused `no_key` or a
`cred_*` code otherwise; e2e-encryption.md "The `credentials` launch mode").
The model argument follows the profile's `args`.

The runtime's environment depends on how it started:

- Started detached by any `atem` command (`atem runtime start`, `atem agent
  launch`, a restart): only `PATH`, `HOME`, `XDG_RUNTIME_DIR`, `RUST_LOG`,
  `ATEM_*` (never `ATEM_TEST_*`), `ASTATION_*` and, when `enabled = true`, the
  names in the profiles' `env_names`, taken from the starting command.
- A foreground `atem runtime` keeps its shell's environment.

- Started by the service `atem pair` installs: only `PATH` and `HOME` (plus what
  the service manager adds). Put keys in `env_file`.

A repeated `atem runtime start` reuses the process; another terminal's exports
never reach it.

**Reloads.** The runtime rereads `runtime.toml` every second. A changed or
removed profile fences launches that haven't started, a launch waiting for
its agent's sign-in included (`sign_in_canceled`, [agent-auth.md](agent-auth.md)
§4). Raise `revision` when approvals or launch settings (`provider`, `args`,
`auth`, `model`, `models`) change: requests name the revision they were made
under, a mismatch is `forbidden`, and work queued under an older revision, or
under a route that no longer lists its sender, fails at once for every sender
(`route changed`; [agent collaboration](agent-collaboration.md) section 10,
"Lifecycle"). A profile edit that keeps its id and revision is no change of
approval: its queued work stays blocked until it expires, and clients keep
reading the profile's options under the old revision. Running sessions keep
what their launch had (their `models` too). A file that fails to load turns hosting off while it
fails: launches that haven't started wait, requests are `busy`, queued work
waits (nothing dispatches, fails or expires), and `runtime.log` names the
problem once (the parser's reason and line, or the profile and rule); within a
second of the file being fixed hosting follows it again, no restart needed. A host-work
database fault (it can't be opened or recovered, or a write failed) turns
hosting off until `atem runtime restart`, since a failed write leaves that
step's outcome unknown (`runtime.log` names the database), and fences launches
that haven't started.

## 3. Commands

| Command | Effect |
|---|---|
| `atem runtime start` | Create the disabled `runtime.toml` if missing, then start the runtime detached or reuse the running one (another build is kept; it says so and points to `atem runtime restart`) |
| `atem runtime check` | Validate `runtime.toml`, its roots on disk (with `enabled = true`) and each profile's env file; list who may launch and each profile's sign-in modes and models; start nothing |
| `atem runtime restart` | Run the check first, then replace the runtime with this build; workers are adopted |
| `atem runtime` | The runtime in the foreground (e.g. in tmux); exits if another one serves the profile |

`start` and `check` need a pairing (`atem pair`) and refuse before any side
effect. `start` with an invalid existing file fails and leaves the file and the
running runtime alone. Errors name the parser's reason and line, or the
profile or route and the broken rule. `atem runtime restart`, and any command
of another build that would replace the running runtime, first run what
`atem runtime check` checks, as the new build reads the file: if it fails,
nothing is stopped, the runtime is kept, and the message names the problem
(fix the file, then run `atem runtime restart`). Without a `runtime.toml`
there is nothing to check; starting a runtime when none runs is never
refused for it.

`atem runtime check` prints whether hosting is enabled, the workspace roots
and limits (and, with hosting off, why the roots wouldn't do), each repo
with its ref patterns and `agent_config` (never its URL), each profile
(provider, revision, who may launch), each route (profile, who may send,
the workspaces it covers), then
the device list's members and services with their principal ids and whether
each may launch (natives with the `control` role; services with `launch`, no
session restriction and an unexpired grant). The paired Astation is marked.

**Lifetime.** With healthy hosting (`enabled = true`, no error) the runtime
stays up with zero sessions. Otherwise the usual idle exit applies (10 minutes
with no sessions and no clients). Enabling hosting doesn't install a service,
start an agent or grant anyone access. Frontends in tmux, Herdr or any terminal
are clients; the runtime and its workers own the sessions.

## 4. Who may launch and send work

Every request needs two things: the caller's current account permission
(checked from the device list on each request) and, for launch and work, the
owner's local consent in `runtime.toml`.

| Action | Native member | Service | Browser grant |
|---|---|---|---|
| List and use profiles, launch | `control` role | `launch` op, no `sessions` restriction | `launch` op, no session in the grant |
| List and browse workspaces | as launching, with a profile it may launch | same | same |
| List routes (`host_routes`) | `control` role (`direct` alone) | `notify` op (routes listed only with `prompt` too) | `notify` op (routes listed only with `prompt` too) |
| Enqueue and manage work | `control` role | `notify` and `prompt` ops | `notify` and `prompt` ops |
| Host or project notices, uploads | any member | `message` op | refused |
| Local consent | profile or route `principals` (messages); tasks need no route (`direct`) | profile or route `principals` | same |

- **Natives' tasks need no route** (owner decision 2026-12-13; agreed with
  Astation, #120 7689758065; [task-results.md](task-results.md) §2). A
  native member holding `control` sends a task to any live session through
  the implied route `direct` (revision 1), which `host_routes` lists to it
  alone: no `[[routes]]` entry is needed for phones or the Mac. Routes stay
  the consent for services, browser grants, host senders, messages and
  local collaboration. `direct` is reserved: a route or profile of that id
  is refused when `runtime.toml` loads.

- Notices need no local consent. A native member can store host and project
  notices; a service needs `message` and its scope must cover the destination.
  A task sent as a message's `agent` recipient needs both rows: the message
  permission and the work permission with route consent.
- `launch` and `notify` are control ops: a service holding one has `control`.
  `message` is not and grants no agent input.
- A service restricted to `projects` launches only into workspaces whose
  project key is in its scope, and lists and browses only those (by the
  key a launch there takes, `local:<name>` for a plain directory) and the
  repos whose key is in its scope; one restricted to `sessions` can't
  launch at all.
- Before launch and before each dispatch the runtime checks again: membership
  not held, frozen or faulted, journal healthy, channel not expired, the
  caller's key unchanged, its `control_gen` unchanged, scope and local consent
  still in place. A task whose sender's `control_gen` moved on (a fence) or
  whose authorization expired fails at once (`sender's authority changed`,
  `sender's authorization expired`), whether it is queued, blocked, awaiting
  its result or of unknown outcome; a running turn is never interrupted. A new
  grant doesn't revive it, and its sender can no longer read it (`forbidden`).
  A sender that merely has no authorized channel open waits, and its task holds
  its session's queue until the task's deadline.
- **Delegated senders** (on a host that opted in, section 2, "Delegated
  tasks" and "Host senders"; host-work-v1 §11's **On** mode). With `host.delegated` on, the task of a native member, or
  of a service whose Station's control feed covers it, is delegated (decided
  when it is admitted; [delegated-host-work.md](delegated-host-work.md)
  I.1.3). For it, the start check replaces the checks above, made when an
  attempt is created and again when it reaches `executing`
  ([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §11.6):
  - no `revoke` record, no removal or hold, and no device-list update
    deferred on this host; the list not frozen, held or faulted;
  - its current grant still covers the target with `notify` and `prompt`,
    and the route still lists it at the recorded revision;
  - the revocation gate open: the host read its own Station's control feed
    up to the head the Station announced in the last 60 seconds, and
    fetched the device list up to its head. A native member's task may
    instead pass on a caught-up channel of its own.

  The sender's channel, key and `control_gen` are no conditions: expiry and
  renewal change nothing, and the task runs while its sender is offline. A
  narrowing or a route change fails only unstarted tasks (`sender's
  authorization narrowed`, `route changed`), a removal or a revoke cancels
  them (`sender revoked`), and a hold pauses them (`paused`). A task waiting
  for the gate (`revocations not yet checked`), a hold or a deferred entry
  (`device list update pending`) doesn't hold its session. Browser grants,
  services no feed covers and `local` keep the rules above.
- **Who may act on a delegated task.** Its sender, with its current
  authority (still a member under the same key, no revoke, a grant that is
  unexpired, holds `notify` and `prompt` and still covers the target), may
  query, cancel and complete it, read its reply, resolve its unknown
  outcome (`work_resolve`) and, holding `interrupt`, interrupt its turn
  (`work_interrupt`). A native member holding `control`, the owner, may
  query any delegated task, read its reply, resolve it and interrupt its
  turn. Every request of a revoked service is `forbidden`. On a host that
  keeps a control state, every request of a service, and its `hello`, is
  `busy` while that state is unchecked (damaged, not yet read for this
  host identity, or the receipt database faulted until `atem runtime
  restart`), and a revoked service's `hello` is refused `unauthorized`,
  `revoked` (**Atem's readings, agreed with Astation (2026-11-14, #120 comment 6885269470)**; host-work-v1
  §11.1, session-v1 R9.11).
- Memory or vault access gives no execution right. Vault `writer_id` and relay
  room names are labels, not authority.
- **Security is at user authentication.** Who may reach an agent is decided
  here: the device list authenticates the caller and carries its account
  permission (the table above), and a profile or route that lists it is your
  consent. Every request is bound to its channel's principal, is checked
  against current authority when accepted and again before it dispatches, and
  travels only inside end-to-end `atem-ch1` channels that the Station can't
  read or alter. A principal allowed to reach an agent (here, or with
  `control` over its session) acts through it with your permissions on this
  machine: the agent's shell, files and Atem commands, including `atem
  message send` (its tasks are `local` and may reach every route that lists
  `local`), Memory, skills and the vault. Atem doesn't track who prompted an
  agent, so listing a principal, or granting it `control`, lets it act as you
  through your agents. The agent's own tool approvals still apply to each
  command (agent collaboration, section 6). This holds on every host: since
  v0.9.0 (#128) a host without a pinned device list serves no remote client
  (earlier builds served r8 sessions to the paired Astation over a link that
  is neither end to end nor authenticated at Atem's end), and agent
  collaboration refuses to run there until `atem pair verify` pins a list.
  Atem's own lines in a rendered prompt are
  framed (a tag per prompt, counted blocks, look-alikes of its marker escaped;
  the delegated host-work design, III.2, and host-work v1 §4 "Rendering"), so
  sender text can't imitate them; a principal with `control` can still write
  anything directly (agent collaboration, section 17). The live tag goes to
  principals with `control` only: chat-v1 replaces every tag Atem drew with a
  same-length placeholder for attachments without `control`, and their
  terminal-v1 frames pause from a framed prompt's paste until its turn ends
  (the receipt completed or rejected, or after a restart the chat showing the
  turn ended; the agent or its worker gone; or a day from the dispatch on
  the host's wall and monotonic clocks, longer only when a broker restart
  reads as another boot, as on macOS after a clock step; never the task's
  deadline), across a broker restart (the pause is on disk), then resume
  with a full frame. A paraphrased tag, an echo split across chat parts or
  cut short, a dead tag on the screen after its turn, and a tag an agent
  copies into another session's output stay visible; the rule line tells the
  agent that nothing it reads after the prompt is Atem's, whatever tag it
  carries (section 17 has the details).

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
   its project off its pass: a directory not read in the last minute answers
   `busy`, "reading the workspace's project", first, and the client asks
   again. A scoped caller's `projects` must hold that project. It records
   the directory as a workspace the first time, reserves the request id, a
   new session id and a process generation in its database, then replies
   `starting`.
3. It prepares the launch: the workspace's directory still there (the same
   identity) and of the same project, environment built. It checks
   authorization and the workspace again just before spawning the worker and
   before telling it to start the agent (the same directory at the same
   place, of the same project, with the same decision on a clone's own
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
Atem's hooks on and trusted); until then work for it stays blocked.

The live-session limit (16) is checked when the request arrives (`busy`) and
again at spawn. A failed preparation (the workspace's directory gone or
changed, its project changed, a bad env file), a runtime that is restarting,
or a full session table at spawn gives `failed`. Any failure after preparation, including a refusal at the spawn
boundary, is `outcome_unknown`. Nothing is retried. Retrying with the same
request id returns the recorded status; the same id with other content or from
another principal is `request_id_reused`. After a runtime restart a `starting`
launch becomes `started` when its worker was adopted with the reserved process
generation, else `outcome_unknown`.

A launch that hasn't started while `runtime.toml` doesn't load waits and starts
once it loads again, while its sender's channel, `control_gen` and the profile
approval hold and its expiry hasn't passed; requests are `busy` meanwhile.
Switching hosting off (`enabled = false`) is a deliberate stop and fences it,
as a receipt-database fault and a halted session journal do: it is never
started and ends `outcome_unknown`, and switching hosting on again doesn't
revive it. A launch already handed to the spawner re-reads the file at the
spawn boundary: a file that doesn't load or hosting off fences it there too.

A remote session is an ordinary session: `atem agent list` shows it, `atem
agent attach` opens it locally, and remote terminal and chat work as for any
session.

Its descriptor carries the launch's `model` and, for a Claude profile with two
or more `models`, the list: a controller switches the model with a session-v1
`model` submission while the agent is idle ([agent-auth.md](agent-auth.md)
§5). A Claude session that answers `Not logged in · Please run /login` shows
`sign_in: "needed"` until it answers normally or restarts (§4 there). Both
survive a runtime restart in the worker record.

## 6. Messages and notices

A message is one immutable envelope: a sender (the channel's principal),
1–32 recipients in one account, inline text, up to 8 exact context snapshots,
or both, and an expiry ≤ 24 h after creation. Each recipient has its own id,
host and destination:

| Destination | Effect |
|---|---|
| `host` | A durable notice for this host; no agent input |
| `project` | A durable notice for a route; no agent input |
| `agent` | A task for one live session through the route (section 7) |

The envelope, every local recipient decision and every task commit in one
transaction before the reply. One refused recipient doesn't drop the others; a
refusal is final for that message id. The sender queries progress with
`message_query`; agent recipients carry their task's state. There is no inbox
command and no separate mailbox.

The receiver takes the sender from the authenticated channel and pins its key.
A forwarding service can't speak for a member: it publishes as itself.

A service scoped to `projects` reaches an `agent` recipient whose session's
launch project its scope holds, and a `project` notice's route only when
`host_routes` would list that route to it: the route consents to it and at
least one of its live sessions is in the service's scope (a profile names
no project, its workspaces do; Atem's reading, for Astation, host-work-v1
§5, "Publish").

The client helper `Message::publications()` builds one request per host from
one envelope. It is an in-memory builder, not an outbox: the client keeps the
envelope and retries each host until it accepted.

**Not implemented:** nothing on the host shows or applies a stored remote
notice. The remote receiver accepts only snapshots the publisher resolved,
and checks their digests, not their publication. The local collaboration
sender publishes Memory and reads back pinned Memory/Vault versions before
it queues their exact snapshots.

## 7. Directed work

A task comes from `work_enqueue` or from an `agent` message recipient. It names
a route and an exact target: a live session (launched locally or remotely)
of its process generation; through `direct` (a native member holding
`control`, below), any such session whose launch record the runtime has
read; through a configured route, one whose provider is the route's profile's and whose
workspace the route covers (under a root configured now and, with `paths`,
at or under one of them). A session outside every root, or in a root
itself, has no workspace, and no route reaches it. A session whose
workspace's project couldn't be read (a native's launch there; host-work-v1
§3, "Workspaces") is in no `projects` scope but matches routes as any
other for callers not scoped to `projects`. The runtime renders the prompt with the task and workflow ids and each
context snapshot (version and digest), and adds verified screenshot paths.

**Which route (a task composer).** A client that composes a task for a
session asks `host_routes` (feature `host.routes`, listed with hosting on;
under the `notify` op; agreed with Astation, #120 comment 7370905131;
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §4, "Routes
for a task composer"), for that session (its `session_id` and
`process_gen`) or for all. The runtime answers from the same checks
`work_enqueue` makes: the routes whose `principals` name the caller (or the
paired Astation by default) while it holds `notify` and `prompt`, each with
its current revision, its profile's id and label, and the live sessions in
the caller's scope that match the profile; asked with `include_workspace:
true` (a host listing `host.workspaces` too), the `workspace_routes` form
names each session's workspace. To a native member holding `control` it
lists one route, `direct` (revision 1, `profile_id` `direct`, label `Any
session`), whatever routes name it, with every live session in its scope
(in the workspace form, those in a workspace); `work_enqueue` names it at
revision 1, and still takes a configured route that names the native (a
task composed before). A service or browser grant never gets `direct`, and
a message can't name it (agreed with Astation, #120 7689758065;
[task-results.md](task-results.md) §2). It never names a route's
principals. It lists and accepts only live sessions: a named session that is
unknown, ended, of another process generation or out of scope is
`forbidden` (an ended one only here: `work_enqueue` still queues a task for
a registered session that isn't live, which waits blocked; Atem's reading,
for Astation's confirmation). It is a read: `work_enqueue` still names the
`route_id` and `route_revision`, so when the owner approves a new revision
in between, the enqueue is `forbidden`, with no detail (Atem's reading, for
Astation's confirmation: the agreed text named `route changed`, a settled
task's detail), and on any `forbidden` from `work_enqueue` the client reads
the routes again (one route: it selects it; several: it shows a choice),
never re-sending the prompt by itself.

**Scheduling.** The runtime checks the queue every 100 ms; no model call or
agent polling is involved. Tasks run FIFO per session, mark tasks included. An
earlier task that is blocked, being submitted, submitted or uncertain holds
later tasks for its session (an offline sender's task, until its deadline);
other sessions go on. A task is blocked while:

- an earlier task holds the session;
- the sender has no authorized channel open (its route consent changing fails
  the task instead: `route changed`);
- the target session is gone, not live, has no chat, or isn't `ready`
  (working, waiting or unknown);
- the terminal has unsent input (a draft);
- another controller holds the lease;
- an approval is open on the session;
- its screenshots aren't fully uploaded and verified.

**Dispatch.** When nothing blocks it, the runtime records `submitting` with a
fixed receipt id, then submits a session-v1 `prompt` with `acquire: true` on the
sender's channel. It is remote input under the sender's principal: no takeover,
no local-input exception, no typing into a running tool or approval dialog. The
scheduler never renews or takes over a lease. The prompt receipt decides the
task's state: `submitted`, then, for a message's task, `awaiting_result` when
the turn ends (detail `turn interrupted` when it ended interrupted; a
`work_enqueue` task follows "Results" below), `failed` when rejected (with the
receipt's own detail, for example `control revoked`, `host trust changed` or
`session closed`), `outcome_unknown` when uncertain. A submitted task whose
receipt the session host no longer has becomes `outcome_unknown` (detail
`receipt no longer available`). After a restart, a task left `submitting`
becomes `outcome_unknown` and is reconciled from its receipt; it is never sent
again.

**Results.** A `work_enqueue` task completes at its turn's end, with the
turn's final answer as its result (feature `host.turn_results`, listed with
hosting on; designs/task-results.md §1, agreed with Astation, #120
7689758065; [protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md)
§4, "Results at the turn's end"): the agent's explicit reply when it made
one (`atem message reply`), else the turn's last assistant text in the
session's chat history, redacted and cut to 16 KiB, stored as the task's
reply; its `result` is the snapshot naming that reply, read with
`reply_query`. An interrupted turn fails the task (`turn interrupted`), the
deadline's interrupt expires it (`interrupted at deadline`); the details
are exact texts clients match. For a message's task a finished turn is not
a finished task: the sender calls `work_complete` with an immutable result
snapshot (e.g. the vault entry the work produced); the task becomes
`completed`. A task awaiting its result no longer holds the session.

**Replies.** The agent working on a task can answer it with `atem message
reply`, for a task of any sender. The reply is durable, bound to the task, its
session, process and turn; it never completes a message's task, and is a
`work_enqueue` task's result at its turn's end. The sender reads it
with `reply_query{task_id}` (feature `host.reply`, ops `notify` and `prompt`):
the same authorization as `work_query`, answered `{kind:"reply", reply}` with
`reply` `null` until one exists, else `{result_id, state, digest, text,
context, submitted_at, dropped}` and a state of `publishing`, `submitted` or
`refused`
([protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md#reply)). The
reply isn't pushed: poll it, and complete a message's task with
`work_complete` (a `work_enqueue` task completed at its turn's end takes none:
`request_id_reused`).

**Cancel and expiry.** `work_cancel` works only while a task is `queued` or
`blocked`; it never interrupts a turn (use session-v1 `interrupt`, which ends
the turn and leaves a message's task awaiting its result, and fails a
`work_enqueue` task, `turn interrupted`). A task not submitted by its
`expires_at`, or still awaiting its result or of unknown outcome at it,
becomes `expired`; nothing is resubmitted. A task whose sender's authority or
whose route approval changed fails before its deadline (section 4, section 2).

**Delegated senders** (on a host that opted in, section 2;
[protocol/atem-host-work-v1.md](protocol/atem-host-work-v1.md) §11.6). A delegated sender's task (section 4) is dispatched by the host
itself, not on its sender's channel:

- **Attempts.** Each dispatch is an attempt with a fresh `receipt_id`,
  committed before its submit. The host-local `host-work` principal submits
  it with the sender's provenance on the receipt (`task_id`, `sender`;
  session-v1 R9.14), acquiring the lease only while nobody holds it, and the
  prompt is rendered anew with a fresh tag. An attempt that the start check
  refuses while it waits `accepted` is withdrawn, never retried, and the
  task takes the event's state (`cancelled`, `failed`, or `blocked` for a
  hold). At most 8 attempts count (`too many attempts`); those a hold
  withdrew don't.
- **The deadline.** A turn still running at the task's deadline is
  interrupted (`interrupted at deadline`), and the task then expires (a
  `work_enqueue` task at once, `expired`, `interrupted at deadline`). An
  attempt still waiting `accepted` then is withdrawn (`expired before
  submission`). Deadlines are read on the delegated clock (§11.6,
  "Clocks"): its elapsed time counts suspend, and setting the wall clock
  back runs no expired task.
- **Interrupts.** `work_interrupt` interrupts a running turn once. A
  Station's `interrupt_running` writes a durable interrupt intent for each
  turn of its principal that may run, carried out once per turn.
- **Unknown outcomes** never expire. At its deadline such a task stops
  holding its session (`deadline passed; outcome unknown`) and waits for a
  person: an owner alert (`alert_list`, and with `host.alerts` a push hint
  to the owner's devices), then `work_resolve` (`failed` or `done` with a
  result snapshot) or the owner's `atem task resolve` on the host (`atem
  task list --unknown` lists them). A sender with 64 unresolved outcomes,
  or a host with 256, gets `busy`, `too many unresolved outcomes`, for new
  remote tasks; `local` never does.
- **Cancel** withdraws a live attempt first; it never interrupts a running
  turn.

## 8. Screenshots and Chisel/mark

Chisel/mark is a message with an `agent` recipient and a `mark` payload: page
URL and title, up to 128 annotations, and one PNG screenshot descriptor. It
uses the same route, authority, queue, receipts and explicit result as other
work. There is no separate mark queue, no model triage and no background
`claude -p`.

1. The publisher uploads the PNG with `attachment_put` in chunks of ≤ 96 KiB,
   each acknowledged after it is durable. PNGs are 33 bytes to 8 MiB.
2. It publishes the message with the same descriptor. Publishing first is
   allowed: the task stays blocked until the bytes are complete.
3. At dispatch the runtime checks the digest and PNG header, writes the file to
   `<config>/runtime/attachments/<owner>/<attachment_id>.png` (`<owner>` is a
   hash of the sender's principal and key; the file is rewritten from the
   database each time, so a deleted or edited file is repaired) and adds its
   path to the prompt. The agent reads it with its own tools.

Uploads belong to the uploading principal and key; only that sender's tasks can
use them. The URL is text; the runtime fetches nothing. An upload grants no
agent input.

The old ID-only `markTaskAssignment` is answered with a failed
`markTaskResult` asking to upgrade the Chisel/Astation sender. Atem no longer
reads `.chisel/tasks/` files.

## 9. Durable records

`<config>/runtime/host-work.sqlite` (0600, full-sync commits) holds launch
records, work records, messages with their receipts, and upload bytes. Each
record is committed before it is acknowledged. Values of environment variables
are never stored.

The database is bound to one account, host device id and host trust
generation, at the first pass after the host is verified (an unverified host
binds nothing; hosting waits for verification). When that identity changes (a
new pairing, or `atem pair verify`, which moves to the next trust generation),
the runtime moves the database aside as `host-work.sqlite.retired-<ms>` (kept,
never read again; `runtime.log` names it), fences launches that haven't
started, and starts an empty one. Nothing it held could be honored again:
every request names the host, trust generation included, so a retry for the
old identity is `stale_target`.

Records are never deleted. Every launch, task, message and reply row stays for
the life of the database, so a query or a retry is always answered from its
record. A day after a record settled past its deadline, the runtime (about once
a minute) drops its payloads only: a task's prompt and context text, a
message's inline text and context text, a reply's text, and the bytes of an
upload (with its cached PNG) that no open task names. Ids, principals,
revisions, session ids, states, details, digests, sizes, timestamps and a
task's attachment descriptors stay, and so do a `work_complete` result and a
message's `mark`. The queries keep answering (`reply_query` says `dropped:
true`), and a retry is deduplicated by the digest stored at acceptance: the
identical request returns the recorded receipt, other content is
`request_id_reused`. The 4,096-record limits count records not yet closed this
way, so a closed record frees its slot; at a limit the runtime refuses new
requests with `busy` instead of evicting anything. An upload no task ever named
is not dropped (the upload limits hold it). The file grows by a compact row set
per task and is never trimmed: moving it aside is the only reset. [Agent
collaboration](agent-collaboration.md) section 10 ("Records and retention") has
the details. Files and the database are owner-private but not encrypted at
rest; keep secrets out of screenshots and context.

**Delegated work** (made by a host that opted in, section 2; what an earlier
opt-in left is read at each start, host-work-v1 §11). The same database holds
the delegated state: each delegated task's
admission record (in its work record), its attempts (`attempts`), the
interrupt intents (`intents`), the owner alerts (`alerts`), the delegated
clock's record (`clock`), the control state, one part per principal, with
the feed cursor and the reset and "never read" marks (`control_*`), and the
acknowledgments owed to the Station (`control_acks`). A control record's
effects on the tasks, its intents, its acknowledgment and the feed's cursor
commit in one transaction. A delegated task's reply text and context are kept
30 days after the task settles, past the day its own payloads go, in a 64 MiB
budget per host: over it the oldest go first, with a `runtime.log` line. An
unresolved unknown outcome drops its payloads a day after its deadline and
keeps its alert. A new host identity's database starts with an empty control
state and reads its Station's feed from position 0; until that read reaches
the head the Station announced, and while a stored control state doesn't
read, every service is `busy` (section 4; **Atem's reading, agreed with Astation (2026-11-14, #120 comment 6885269470)**).

## 10. Limits

| Item | Limit |
|---|---|
| Profiles, routes | 64 each; 64 principals each |
| Open launch records | 4,096 (a record closes when its payloads are dropped; none is deleted) |
| Open work records, messages, local sends | 4,096 each (same) |
| Unfinished tasks (queued, blocked, submitting, submitted; not those awaiting a result or of unknown outcome) | 256 |
| Local collaboration (`[collab]`) | 32 agents per message; 30 messages per session per hour and 8 per workflow by default (a message counts once, however many agents it reaches) |
| Uploads | 256 identities, 128 MiB declared bytes (partial uploads included) |
| Live sessions | 16 (remote launches included) |
| Request size | 256 KiB; message envelope 240 KiB |
| Request and task lifetime | ≤ 24 h |
| Host-work requests waiting for the runtime's next pass | 64 |

Delegated work adds these (on a host that opted in, section 2):

| Item | Limit |
|---|---|
| Unresolved delegated unknown outcomes | 64 per sender, 256 per host: new remote tasks are `busy`, `too many unresolved outcomes` (`local` never is) |
| Attempts per delegated task | 8 counted (`too many attempts`); those a hold withdrew don't count |
| Kept delegated replies | 30 days after the task settles, 64 MiB per host (oldest dropped first) |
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
  online sender posts the PNG to a Station endpoint, which uploads and publishes
  as a service over one r9 channel. That sender lives in the Station and Chisel
  repositories.
- **Portal and Auth** handle service enrollment requests and service tokens; a
  managing device signs the service and its scope into the device list. Strict
  membership verifiers that don't know `launch`, `notify` or `message` reject
  entries that carry them: upgrade every client before enrolling such a service.

## 12. Planned (not implemented)

- **Not implemented:** automatic launch when remote work arrives. A coordinator
  can launch, wait for readiness, then enqueue. Local collaboration supports
  `launch = "on_message"` on an explicitly approved route, and so, with host
  senders on (section 2), does a host sender's message that asks for it
  (host-work-v1 §11.5, "A `select`'s `launch`").
- **Not implemented:** durable delivery through the Station: atomic
  write-and-notify with memory or vault, an outbox, replay with cursors across
  replicas, and delivery to an offline host. Today a sender must reach the host
  while it is online.
- **Not implemented:** work from an offline sender. Dispatch uses the sender's
  live channel, so its tasks wait until it reconnects. There is no origin proof
  that would let the Station replay an envelope. On a host that opted in
  (section 2), a delegated sender's accepted task runs while the sender is
  offline (section 7); it still has to reach the host to send it.
  Cross-instance sending, as host senders whose sealed envelopes wait in the
  receiving host's mailbox, is the same release opt-in
  ([delegated-host-work.md](delegated-host-work.md), Part II).
- **Not implemented:** remote selector routing and context subscriptions.
  Remote senders resolve recipients (host, route, session, process)
  themselves; `host_routes` (section 7) tells them the routes they may name
  and the sessions each matches.
  Local collaboration expands selectors once and persists that resolution, and
  so, with host senders on, does a host sender's receiving host.
- **Not implemented:** cross-instance result routing and workflow limits.
  A remote sender reads an agent's reply with `reply_query` (feature
  `host.reply`) and completes the task with `work_complete`; progress goes back
  through `work_query`/`message_query`. Local collaboration has durable workflow
  limits counted in messages and one correlated reply per task for every
  sender, delivered into a local sender's agent only with origin-route
  consent. With host senders on, a host sender's results come back
  through the mailbox and are delivered the same way, and its workflow's
  limits count across hosts (host-work-v1 §11.5).
- **Not implemented:** progress push. Launch and task status are query-only.
- **Not implemented:** resolving an `outcome_unknown` task by hand. It holds
  its session's queue until it expires at its deadline ("expired with its
  outcome unknown"; nothing is resubmitted), unless its agent submits a reply
  first (the task becomes `awaiting_result`) or, for a local task, its sender
  completes it. On a host that opted in, a delegated sender's unknown
  outcome is resolved by hand (`work_resolve`; `atem task resolve`, which
  also works once the host opted out; section 7).
- **Not implemented:** deleting, archiving or compacting records in
  `host-work.sqlite` (every receipt is kept and only payloads go, section 9),
  and dropping an upload that no task ever named.
- **Not implemented:** `atem cred get` as an environment source for profiles.
- **Not implemented:** launching into a new clone or Git worktree; profiles name
  existing directories.
- **Not implemented:** hosting state in `atem status` and `atem --version`;
  `atem runtime check` is the only report.

### Sending work from Atem agents

[Agent collaboration](agent-collaboration.md) stage 1 is released in
v0.8.5: agents in this runtime can address work by project, tag or
`atem_id`, with a durable outbox, publish-before-notify, status reports and
explicit correlated results. It uses this receiver and its approved routes.
The agent answers any task, whoever sent it, with `atem message reply`; the
sending agent completes its own task with `atem message complete`, a remote
sender with `work_complete`. `atem message` and `atem agent tag` connect only
to the running runtime (they never start or replace one). An agent's sends are
`local` whoever prompted it, so a route that lists `local` takes work from
every principal that may reach the agents that send (agent collaboration,
section 6). A `runtime.toml` that doesn't load, hosting off or a database
fault pauses local work without fencing it (sends are refused, queued tasks
wait, replies are stored, except that a database fault refuses a reply, a
completion and a cancel until `atem runtime restart`), though hosting off
fences launches not yet started; a halted session journal holds local tasks
the same way until that restart; `[collab] send = false` only refuses new
sends. A session is launched only for `atem message send --launch` on a route
with `launch = "on_message"`, and only for a Claude Code profile.
Cross-instance sending, as host senders through the Station mailbox, is a
release opt-in (section 2, "Host senders"; [delegated-host-work.md](delegated-host-work.md),
Part II; section 14, "Host senders on a dev host"). **Not implemented:** the
shared directory.

### OS service and boot startup (not implemented)

There is no `atem service` command; nothing starts Atem at boot. The approved
design:

- Optional and explicit. Installing or upgrading Atem creates no service.
  `atem service install|status|start|stop|restart|update|uninstall` would
  manage it for the current user and profile, never as root.
- Linux: a `systemd --user` unit with lingering enabled (checked at install),
  the broker in the foreground, `KillMode=process` so workers and the cred agent
  survive broker restarts. macOS: a system LaunchDaemon with `UserName` for boot
  start (a LaunchAgent only starts at login), detached workers preserved.
- Install hands an existing runtime to the service without a duplicate broker:
  the old broker exits, the managed one adopts the workers.
- A manager-owned runtime is replaced only through the manager; clients of
  other builds must not replace or downgrade it. An explicit stop stays stopped.
- Boot starts only the runtime: no agent restarts, no replayed prompts, no
  credential unlock, no new access.
- Tests use isolated profiles and unit names and never register a real service
  or reboot the machine.

## 13. Tests

`tests/host_work_binary.rs` runs the real runtime, encrypted r9 clients and
fake CLIs in temp profiles: `runtime start`/`check` and pairing, concurrent
starts, approved exports, launch deduplication and adoption after restart,
scoped and local consent, drafts, leases, approvals, cancel and expiry, sender
fencing and the failures it causes, route changes, a task composer's
`host_routes` read and read again after a revision change, launches that
wait out a pause, message fanout, uploads, mark tasks, replies read with
`reply_query`, records kept with their payloads dropped, and sign-in modes and
models (an `env` launch refused for no key, a signed-out `oauth` launch
signed in through the fake CLI's login, one failed by a restart while it
waits). Shared request vectors are
`protocol/fixtures/host-work/requests-v1.json`. Real provider APIs, OS services
and Station delivery are not exercised.

```bash
cargo test --test host_work_binary -- --test-threads=1
```

Delegated work (debug builds; release builds ignore these tests) runs the
same way, with `ATEM_TEST_HOST_FEATURES` and a fake Station
(`tests/support/station.rs`) that speaks only the shared builders:
`tests/delegated_binary.rs` covers the lifecycle (VII.A tests 1, 2, 5 to 7,
9, 11 to 15, 17 and 19 to 21 of the delegated host-work design, and the
owner's `atem task` commands), `tests/control_feed_binary.rs` the Station
calls (the device-list fetch, the feed sync, the gate, resets, refusals,
the records' effects and acknowledgments; VII.A 3, 4, 10, 16 and 18). The
real Station and Astation are not exercised: that is the joint check.

```bash
cargo test --test delegated_binary --test control_feed_binary -- --test-threads=1
```

Host senders run the same way, with `host.senders` in the hook:
`tests/host_mail_binary.rs` covers one real receiving host's mailbox and
admission against the fake Station's mailbox (the sending host played by the
test), `tests/host_senders_binary.rs` two real hosts end to end (sends,
replies delivered as data, cancel, complete, launch on message, lost
answers, a kill, a revoke, the limits, hook off). The delegated design's
VII.B, "Covered by Atem's tests (fake Station)", maps them onto its joint
tests. The `runtime.toml` opt-in itself (section 2) runs in every build:
`tests/host_features_binary.rs` turns it on and off across restarts and
covers a host that never opted in and an opted-out host that keeps a
revoke; `tests/host_senders_binary.rs` runs two hosts opted in through
`runtime.toml` and restarts one opted out and in again.

```bash
cargo test --test host_mail_binary --test host_senders_binary -- --test-threads=1
```

## 14. Delegated work on a dev host (debug builds only)

For the joint dev check of delegated work (the delegated host-work design's
VII.A, its V.2 step 7). A release build ignores the hook: it compiles it
out, whatever its environment holds; there the `runtime.toml` opt-ins of
section 2 turn on `host.delegated` (`[delegated]`, the owner's decision of
2026-12-13) or it and `host.senders` (`[host_senders]`), never
`host.alerts`, and a host that isn't opted in runs the modes host-work-v1
§11 names. A dev host that checks delegated work without the hook's
`host.alerts` can set `[delegated] enabled = true` in any build instead.

1. **A debug build.** Build with `cargo build` (no `--release`), and use
   that one binary for every `atem` command on the dev host's profile (put
   it first on `PATH` in `env.sh`). A client of another build replaces the
   running runtime with its own build ([agent-runtime.md](agent-runtime.md)),
   which starts without the hook.
2. **The hook, in `env.sh`.** `env.sh` exports
   `ATEM_TEST_HOST_FEATURES=host.delegated,host.alerts` and runs `atem
   runtime` directly, in the foreground (for example in a tmux window). The
   runtime reads the variable once, from its own environment, when it
   starts. No client passes `ATEM_TEST_*` on, so a runtime started by `atem
   runtime start`, `atem runtime restart`, `atem agent launch` or bare `atem`
   has no hook:
   - start and restart the runtime only through `env.sh`, never with `atem
     runtime restart`, even where `atem status` suggests it;
   - a runtime already serving the profile without the hook keeps `atem
     runtime` from starting: stop it first (SIGTERM to the pid in
     `runtime.lock`); its workers are adopted by the next one.
3. **What else it needs.**
   - A verified pairing with a pinned device list (`atem pair`, then `atem
     pair verify` if it isn't verified).
   - Hosting enabled in `runtime.toml`, with the profiles and routes the
     check uses (sections 2 and 4).
   - The selected Station ([astation-connection.md](astation-connection.md)).
     It must announce this host's own feed in `heads`, even an empty one,
     and answer its `control_sync`. Until it does, every service is `busy`
     and a native member's task waits (`revocations not yet checked`) unless
     its own channel brought the host up to its head.
4. **What to check.**
   - At start the runtime prints `ATEM_TEST_HOST_FEATURES (debug build):
     host.delegated on, host.alerts on` (a value it refuses: `… refused (…);
     nothing turned on`). Its output goes to the terminal it runs in, not to
     `runtime.log`, unless `env.sh` redirects it there.
   - Its `welcome` lists `host.delegated`, `host.interrupt_rollback` and
     `host.alerts`.
   - `atem status` shows `Control feeds:` (`revocations checked (<origin>)`
     once the gate opens, else why it is closed), `Delegated:` (the
     unresolved outcomes) and, while the delegated clock holds deadlines
     back, `Clock:`.
5. **Turning it off.** Remove the variable and start the runtime again
   through `env.sh`. The runtime then works as if the hook had never been
   set, except for what its store already holds:
   - delegated tasks already accepted aren't dispatched: unstarted ones
     stay `blocked` (`host.delegated is off`) and expire at their deadlines;
     started ones follow their receipts, and a turn still running at its
     deadline is still interrupted;
   - `atem task list --unknown` and `atem task resolve` still work;
   - while the store keeps a service revoked or held, a control state not
     yet settled or a delegated task open, the runtime keeps only the
     control-feed enforcement for services, as an opted-out host does
     (section 2, "Host senders"): it reads its Station's feed, and revoked
     or held services stay refused; once nothing is kept, the next start
     makes no Station call.
6. **Known limits for the check.**
   - **A runtime started paused** (hosting off in `runtime.toml`, or a file
     that doesn't load) carries out no stop until hosting resumes. Control
     records still apply and a revoked service is refused, but a revoke's
     interrupt, the withdrawal of an attempt waiting `accepted` and the
     deadline interrupt of a turn that was running before the start all
     wait for the start's recovery, which runs once hosting is on
     (`work_interrupt` is `busy` meanwhile). A runtime paused after it
     started carries them out. Start the runtime with hosting on for the
     stop checks.
   - **A re-verify during the check** (`atem pair verify` on the dev host)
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
       `atem pair verify` on a live relay link up to its `verifyCommit`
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
       - the same over Astation's `:8080`;
       - the relay's handling of a host connection's route binding once
         the device list grows with the host's new `add_host`, hook or
         no hook. Astation confirmed what is deployed (#120 comment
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

(CI builds ready-made, NON-PRODUCTION debug artifacts for Genie and Truck
from one commit: `scripts/dev-host/README.md`, `scripts/package-dev-host.sh`,
`.github/workflows/dev-host.yml`. They come from main, built on each push
that changes what goes in, or from a manual run of the workflow on any
branch; a pull request builds them only when it changes the dev host's own
files.)

1. **The hook** in each host's `env.sh`:
   `ATEM_TEST_HOST_FEATURES=host.delegated,host.senders` (add `host.alerts`
   for the alerts' checks; `host.senders` without `host.delegated` is
   ignored). The runtime's start line then ends `host.senders on`, and its
   `welcome` lists `host.senders` while hosting is on; after each verified
   route proof the host also announces it to the Station on that connection
   (`host_features`, host-work-v1 §11.5 rule 6). Its host encryption key
   (`pairing/host_enc_key`, its id recorded in
   `pairing/host_enc_generated`) is the one it revealed in the
   verification ceremony and kept with the pin, in every build; at its
   start a pinned host that holds none for its trust generation makes
   one. Run `atem runtime check` with the same
   variable in its environment (source `env.sh` first), so its `Host
   senders after runtime restart:` line reads the hook as the runtime will
   (a route that names a host-sender principal loads in every build). An
   opted-in `runtime.toml` (section 2) does the same without the hook, in
   any build, but without `host.alerts`.
2. **`runtime.toml`.** A route takes work from other hosts only when its
   `principals` consent: `project:<name>` (every host of that signed
   project) or `host:<host_id>` (that host; a host's `host_id` is its
   `atem_id`), beside its other principals (section 2). To send, `[collab]
   send = true` and a route for the sending agents that lists `local`; with
   `results = true` on that route, replies come back into the session that
   sent. Labels only address: a `project:` selector reaches the agents of
   routes or instances labelled `project:<name>`, and an `atem:<atem_id>`
   selector every agent of that host. For example, on both hosts (each
   sends and receives), with the profiles of section 2:

   ```toml
   [collab]
   send = true

   [[routes]]
   id = "backend"
   revision = 1
   profile_id = "backend"
   principals = ["local", "project:build"]  # local agents, and the hosts of the signed project "build"
   results = true                           # replies to what this route's agents sent come back to them

   [[routes]]
   id = "launcher"
   revision = 1
   profile_id = "launched"
   principals = ["project:build"]
   launch = "on_message"                    # `--launch` with `atem:<this host>/launcher` starts its agent
   ```
3. **The device list** (Astation signs these, behind its signing gate for
   an enumerated test account; Atem signs none):
   - each host's `host_enc_key` entry: signed in the verification ceremony
     right after its `add_host` (host-work-v1 §11.5; Astation #310) while
     the signing gate is open, or a native manager reads the key with
     `host_enc_key_get` over its channel (the ceremony's key, with the same
     `enc_sig`) and signs the entry with a fresh confirmation, as on the
     physical Truck → Genie → Truck run (#120 comment 7433924199);
   - a `project_set` listing both hosts with `message`, `notify` and
     `prompt`, and `launch` for launch on message.

   A sending host plans only hosts its own list gives a current key and a
   shared project covering the work (`atem message send` says which hosts
   a `project:` fan-out skipped, and why), and sends only while its list
   shows it a current host at its trust generation, not revoked.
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
   - On the sending host, `atem message status <message id>` (from the
     sending session, or the owner's terminal) shows a row per host:
     `ready` (`waiting for the Station to announce this host's mailbox`
     while it hasn't), `sent`, `accepted` or `refused (<code>)`; `status
     pending` until the first status; then that host's tasks, each with its
     state and detail, its reply with whether it was delivered (or why
     not), and the `cancel` and `complete` sent for it.
   - On the receiving host the task runs as a delegated task of
     `host:<sending host>`: its prompt names that host, and an unknown
     outcome raises an owner alert like any delegated task's (`atem task
     list --unknown`).
6. **Turning `host.senders` off** (the variable without it, started
   again through `env.sh`): nothing is put, synced or admitted; a host
   sender's tasks wait (`revocations not yet checked`) and a reply waiting
   for delivery waits too (`host senders are off on this host`), until
   their deadlines. The store keeps its tables.
